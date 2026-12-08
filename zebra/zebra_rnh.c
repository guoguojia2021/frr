// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra next hop tracking code
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "prefix.h"
#include "table.h"
#include "memory.h"
#include "command.h"
#include "if.h"
#include "log.h"
#include "sockunion.h"
#include "linklist.h"
#include "frrevent.h"
#include "workqueue.h"
#include "prefix.h"
#include "routemap.h"
#include "stream.h"
#include "nexthop.h"
#include "vrf.h"

#include "zebra/zebra_router.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/zserv.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/redistribute.h"
#include "zebra/debug.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_srte.h"
#include "zebra/interface.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_trace.h"

DEFINE_MTYPE_STATIC(ZEBRA, RNH, "Nexthop tracking object");

/* UI controls whether to notify about changes that only involve backup
 * nexthops. Default is to notify all changes.
 */
static bool rnh_hide_backups;

/*
 * The endpoint of the policy this RNH is bound to. It is the policy's endpoint
 * rather than the tracked prefix because a color-only match binds to a wildcard
 * endpoint, which the prefix alone does not reveal.
 */
static struct prefix *rnh_endpoint(struct rnh *rnh)
{
	if (rnh->policy)
		return &rnh->policy->endpoint;
	if (rnh->backup_policy)
		return &rnh->backup_policy->endpoint;
	return &rnh->node->p;
}

/*
 * An RNH is keyed by (prefix, color tuple, type_flags), so one prefix can hold
 * many entries. They share a route_node, hence %pRN alone cannot tell their
 * logs apart and a single route change fanning out to one notify per color
 * looks like the same line repeated.
 */
#define RNH_KEY_FMT "color %u/%u bcolor %u/%u endpoint %pFX type %u"
#define RNH_KEY_ARGS(rnh)                                                      \
	(rnh)->srte_color, (rnh)->srte_color_flag,                             \
		(rnh)->srte_backup_color, (rnh)->srte_backup_color_flag,       \
		rnh_endpoint(rnh), (rnh)->type_flags

static void free_state(vrf_id_t vrf_id, struct route_entry *re);
static void copy_state(struct rnh *rnh, const struct route_entry *re);
static bool compare_state(struct route_entry *r1, struct route_entry *r2);
static void print_rnh(struct route_node *rn, struct vty *vty,
		      json_object *json);
static int zebra_client_cleanup_rnh(struct zserv *client);

void zebra_rnh_init(void)
{
	hook_register(zserv_client_close, zebra_client_cleanup_rnh);
}

static inline struct route_table *get_rnh_table(vrf_id_t vrfid, afi_t afi,
						safi_t safi)
{
	struct zebra_vrf *zvrf;
	struct route_table *t = NULL;

	zvrf = zebra_vrf_lookup_by_id(vrfid);
	if (zvrf) {
		if (safi == SAFI_UNICAST)
			t = zvrf->rnh_table[afi];
		else if (safi == SAFI_MULTICAST)
			t = zvrf->rnh_table_multicast[afi];
	}

	return t;
}

static void zebra_rnh_remove_from_routing_table(struct rnh *rnh)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(rnh->vrf_id);
	struct route_table *table = zvrf->table[rnh->afi][rnh->safi];
	struct route_node *rn;
	rib_dest_t *dest;

	if (!table)
		return;

	rn = route_node_match(table, &rnh->resolved_route);
	if (!rn)
		return;

	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
		zlog_debug("%s: %s(%u):%pRN removed from tracking on %pRN",
			   __func__, VRF_LOGNAME(zvrf->vrf), rnh->vrf_id,
			   rnh->node, rn);

	dest = rib_dest_from_rnode(rn);
	rnh_list_del(&dest->nht, rnh);
	route_unlock_node(rn);
}

static void zebra_rnh_store_in_routing_table(struct rnh *rnh)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(rnh->vrf_id);
	struct route_table *table = zvrf->table[rnh->afi][rnh->safi];
	struct route_node *rn;
	rib_dest_t *dest;

	rn = route_node_match(table, &rnh->resolved_route);
	if (!rn)
		return;

	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
		zlog_debug("%s: %s(%u):%pRN added for tracking on %pRN",
			   __func__, VRF_LOGNAME(zvrf->vrf), rnh->vrf_id,
			   rnh->node, rn);

	dest = rib_dest_from_rnode(rn);
	rnh_list_add_tail(&dest->nht, rnh);
	route_unlock_node(rn);
}

static void zebra_rnh_store_in_srte_table(struct rnh *rnh,
					  struct zebra_sr_policy *policy,
					  struct zebra_sr_policy *backup_policy)
{
	struct route_node *rn;
	struct zebra_sr_policy *default_policy;
	struct zebra_sr_policy *default_backup_policy;
	struct srte_table_key srte_key = {0};
	struct srte_table_key backup_srte_key = {0};
	struct srte_table_key *srte_key_table = NULL;
	struct srte_table_key *backup_srte_key_table = NULL;
	struct prefix resolved_prefix = {0};
	struct prefix backup_resolved_prefix = {0};

	if (policy) {
		rnh_srte_list_add_tail(&policy->nht, rnh);
		rnh->policy = policy;
	} else {
		srte_key.afi = rnh->afi;
		srte_key.color = rnh->srte_color;

		resolved_prefix.family = afi2family(rnh->afi);

		srte_key_table = hash_get(srte_table_hash, &srte_key,
					  srte_table_alloc);
		rn = route_node_match(srte_key_table->table, &resolved_prefix);
		if (rn) {
			default_policy = (struct zebra_sr_policy *)rn->info;
			if (default_policy) {
				rnh_srte_list_add_tail(&default_policy->nht,
						       rnh);
				rnh->policy = default_policy;
			}
			route_unlock_node(rn);
		}
	}

	if (backup_policy) {
		rnh_backup_srte_list_add_tail(&backup_policy->backup_nht, rnh);
		rnh->backup_policy = backup_policy;
	} else if (rnh->srte_backup_color) {
		backup_srte_key.afi = rnh->afi;
		backup_srte_key.color = rnh->srte_backup_color;

		backup_srte_key_table = hash_get(srte_table_hash,
						 &backup_srte_key,
						 srte_table_alloc);
		rn = route_node_match(backup_srte_key_table->table,
				      &backup_resolved_prefix);
		if (rn) {
			default_backup_policy =
				(struct zebra_sr_policy *)rn->info;
			if (default_backup_policy) {
				rnh_backup_srte_list_add_tail(
					&default_backup_policy->backup_nht,
					rnh);
				rnh->backup_policy = default_backup_policy;
			}
			route_unlock_node(rn);
		}
	}
}

static void zebra_rnh_remove_from_srte_table(struct rnh *rnh)
{
	if (rnh->policy) {
		rnh_srte_list_del(&rnh->policy->nht, rnh);
		rnh->policy = NULL;
	}
	if (rnh->backup_policy) {
		rnh_backup_srte_list_del(&rnh->backup_policy->backup_nht, rnh);
		rnh->backup_policy = NULL;
	}
}

void zebra_rnh_info_add(struct route_node *dest, struct rnh *pi)
{
	struct rnh *top;

	top = dest->info;

	pi->next = top;
	pi->prev = NULL;
	if (top)
		top->prev = pi;
	dest->info = pi;

	route_lock_node(dest);
}

void zebra_rnh_info_del(struct route_node *dest, struct rnh *pi)
{
	if (pi->next)
		pi->next->prev = pi->prev;
	if (pi->prev)
		pi->prev->next = pi->next;
	else
		dest->info = pi->next;
}

struct rnh *zebra_add_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi,
			  bool *exists, uint32_t srte_color,
			  uint8_t srte_color_flag,
			  uint32_t srte_backup_color,
			  uint8_t srte_backup_color_flag,
			  uint8_t rnh_type_flag)
{
	struct route_table *table;
	struct route_node *rn;
	struct rnh *rnh = NULL;
	afi_t afi = family2afi(p->family);

	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(vrfid);

		zlog_debug("%s(%u): Add RNH %pFX for safi: %u",
			   VRF_LOGNAME(vrf), vrfid, p, safi);
	}

	table = get_rnh_table(vrfid, afi, safi);
	if (!table) {
		struct vrf *vrf = vrf_lookup_by_id(vrfid);

		flog_warn(EC_ZEBRA_RNH_NO_TABLE,
			  "%s(%u): Add RNH %pFX - table not found",
			  VRF_LOGNAME(vrf), vrfid, p);
		*exists = false;
		return NULL;
	}

	/* Make it sure prefixlen is applied to the prefix. */
	apply_mask(p);

	/* Lookup (or add) route node.*/
	rn = route_node_get(table, p);
	/* Check previously received route. */
	for (rnh = rn->info; rnh; rnh = rnh->next)
		if (rnh->srte_color == srte_color &&
		    rnh->srte_color_flag == srte_color_flag &&
		    rnh->srte_backup_color == srte_backup_color &&
		    rnh->srte_backup_color_flag == srte_backup_color_flag &&
		    rnh->type_flags == rnh_type_flag)
			break;

	if (!rnh) {
		rnh = XCALLOC(MTYPE_RNH, sizeof(struct rnh));

		/*
		 * The resolved route is already 0.0.0.0/0 or
		 * 0::0/0 due to the calloc right above, but
		 * we should set the family so that future
		 * comparisons can just be done
		 */
		rnh->resolved_route.family = p->family;
		rnh->client_list = list_new();
		rnh->vrf_id = vrfid;
		rnh->seqno = 0;
		rnh->afi = afi;
		rnh->safi = safi;
		rnh->zebra_pseudowire_list = list_new();
		rnh->srte_color = srte_color;
		rnh->srte_color_flag = srte_color_flag;
		rnh->srte_backup_color = srte_backup_color;
		rnh->srte_backup_color_flag = srte_backup_color_flag;
		rnh->type_flags = rnh_type_flag;
		rnh->srp_status = ZEBRA_SR_POLICY_DOWN;
		rnh->backup_srp_status = ZEBRA_SR_POLICY_DOWN;
		rnh->node = rn;
		*exists = false;

		zebra_rnh_info_add(rn, rnh);
		zebra_rnh_store_in_routing_table(rnh);
		if (srte_color)
			zebra_rnh_store_in_srte_table(rnh, NULL, NULL);
	} else
		*exists = true;

	route_unlock_node(rn);
	return rnh;
}

struct rnh *zebra_lookup_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi)
{
	struct route_table *table;
	struct route_node *rn;

	table = get_rnh_table(vrfid, family2afi(PREFIX_FAMILY(p)), safi);
	if (!table)
		return NULL;

	/* Make it sure prefixlen is applied to the prefix. */
	apply_mask(p);

	/* Lookup route node.*/
	rn = route_node_lookup(table, p);
	if (!rn)
		return NULL;

	route_unlock_node(rn);
	return (rn->info);
}

void zebra_free_rnh(struct rnh *rnh)
{
	struct zebra_vrf *zvrf;
	struct route_table *table;
	struct route_table *srte_table = NULL;
	struct route_table *backup_srte_table;

	zebra_rnh_remove_from_routing_table(rnh);
	if (rnh->srte_color && rnh->policy) {
		srte_table = rnh->policy->node->table;
		zebra_rnh_remove_from_srte_table(rnh);
		zebra_free_sr_table(srte_table);
	}
	if (rnh->srte_backup_color && rnh->backup_policy) {
		backup_srte_table = rnh->backup_policy->node->table;
		if (!srte_table)
			zebra_rnh_remove_from_srte_table(rnh);
		if (backup_srte_table != srte_table)
			zebra_free_sr_table(backup_srte_table);
	}
	rnh->flags |= ZEBRA_NHT_DELETED;
	list_delete(&rnh->client_list);
	list_delete(&rnh->zebra_pseudowire_list);

	zvrf = zebra_vrf_lookup_by_id(rnh->vrf_id);
	table = zvrf->table[family2afi(rnh->resolved_route.family)][rnh->safi];

	if (table) {
		struct route_node *rern;

		rern = route_node_match(table, &rnh->resolved_route);
		if (rern) {
			rib_dest_t *dest;

			dest = rib_dest_from_rnode(rern);
			rnh_list_del(&dest->nht, rnh);
			route_unlock_node(rern);
		}
	}
	free_state(rnh->vrf_id, rnh->state);
	XFREE(MTYPE_RNH, rnh);
}

/*
 * Iterate every RNH registered at exact prefix `p` (ignoring srte_color and
 * type_flags) in the given (vrf, safi) table and invoke cb() for each one.
 * Returns the number of RNHs visited before iteration completed (or stopped
 * by a non-zero callback return).
 *
 * This mirrors the reference-repo helper of the same name and is the
 * mechanism the SR-MPLS policy-notify path relies on: BGP registers an RNH
 * for a colored nexthop with srte_color=0, so walking policy->nht (which
 * only holds srte_color != 0 entries) would miss it.
 */
int zebra_rnh_iterate_prefix(struct prefix *p, vrf_id_t vrfid, safi_t safi,
			     rnh_iter_cb cb, void *ctx)
{
	struct route_table *table;
	struct route_node *rn;
	struct rnh *rnh;
	int count = 0;

	table = get_rnh_table(vrfid, family2afi(PREFIX_FAMILY(p)), safi);
	if (!table)
		return 0;

	apply_mask(p);
	rn = route_node_lookup(table, p);
	if (!rn)
		return 0;

	for (rnh = rn->info; rnh; rnh = rnh->next) {
		count++;
		if (cb(rnh, ctx) != 0)
			break;
	}

	route_unlock_node(rn);
	return count;
}

static void zebra_delete_rnh(struct rnh *rnh)
{
	struct route_node *rn;

	if (!list_isempty(rnh->client_list)
	    || !list_isempty(rnh->zebra_pseudowire_list))
		return;

	if ((rnh->flags & ZEBRA_NHT_DELETED) || !(rn = rnh->node))
		return;

	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(rnh->vrf_id);

		zlog_debug("%s(%u): Del RNH %pRN", VRF_LOGNAME(vrf),
			   rnh->vrf_id, rnh->node);
	}

	zebra_rnh_info_del(rn, rnh);
	zebra_free_rnh(rnh);
	route_unlock_node(rn);
}


/* Clear the NEXTHOP_FLAG_RNH_FILTERED flags on all nexthops
 */
static void zebra_rnh_clear_nexthop_rnh_filters(struct route_entry *re)
{
	struct nexthop *nexthop;

	if (re) {
		for (nexthop = re->nhe->nhg.nexthop; nexthop;
		     nexthop = nexthop->next) {
			UNSET_FLAG(nexthop->flags, NEXTHOP_FLAG_RNH_FILTERED);
		}
	}
}

/* Apply the NHT route-map for a client to the route (and nexthops)
 * resolving a NH.
 */
static int zebra_rnh_apply_nht_rmap(afi_t afi, struct zebra_vrf *zvrf,
				    struct route_node *prn,
				    struct rnh *rnh, int proto)
{
	int at_least_one = 0;
	struct nexthop *nexthop;
	route_map_result_t ret;

	if (prn && rnh->state) {
		if (CHECK_FLAG(rnh->type_flags, ZEBRA_NHT_TYPE_IMPORT_CHECK)
			|| CHECK_FLAG(rnh->type_flags, ZEBRA_NHT_TYPE_TRACK_MATCH)) {
			for (nexthop = rnh->state->nhe->nhg.nexthop; nexthop;
			     nexthop = nexthop->next)
				at_least_one++;
		} else {
			for (nexthop = rnh->state->nhe->nhg.nexthop; nexthop;
			     nexthop = nexthop->next) {
				ret = zebra_nht_route_map_check(
					afi, proto, &prn->p, zvrf, rnh->state, nexthop);
				if (ret != RMAP_DENYMATCH)
					at_least_one++;
				else {
					SET_FLAG(nexthop->flags,
						 NEXTHOP_FLAG_RNH_FILTERED);
				}
			}
		}
	}
	return (at_least_one);
}
/*
 * This code will send to the registering client
 * the looked up rnh.
 * For a rnh that was created, there is no data
 * so it will send an empty nexthop group
 * If rnh exists then we know it has been evaluated
 * and as such it will have a resolved rnh.
 */
void zebra_add_rnh_client(struct rnh *rnh, struct zserv *client,
			  vrf_id_t vrf_id)
{
	struct route_table *route_table;
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(vrf_id);
	struct prefix *p = &rnh->node->p;
	struct route_node *rn = NULL;
	int num_resolving_nh;

	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(vrf_id);
		zlog_debug("%s(%u): Client %s registers for RNH %pRN flags %u color %d",
					VRF_LOGNAME(vrf), vrf_id,
					zebra_route_string(client->proto), rnh->node,
					rnh->flags, rnh->srte_color);
	}
	if (!listnode_lookup(rnh->client_list, client))
		listnode_add(rnh->client_list, client);

	route_table = zvrf->table[family2afi(p->family)][rnh->safi];
	if (route_table)
		rn = route_node_match(route_table, p);

	if (rn && rnh->state) {
		zebra_rnh_clear_nexthop_rnh_filters(rnh->state);
		num_resolving_nh = zebra_rnh_apply_nht_rmap(
				family2afi(p->family), zvrf, rn, rnh, client->proto);
		if (num_resolving_nh)
			rnh->filtered[client->proto] = 0;
		else
			rnh->filtered[client->proto] = 1;

		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug(
				"%s:%s(%u):%pRN: Notifying client %s about NH %s",
				__func__, VRF_LOGNAME(zvrf->vrf),
				zvrf->vrf->vrf_id, rn,
				zebra_route_string(client->proto),
				num_resolving_nh
					? ""
					: "(filtered by route-map)");
	} else if (rnh->srp_status == ZEBRA_SR_POLICY_UP) {
		rnh->filtered[client->proto] = 0;
		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug(
				"%s:%s(%u):%pRN: Notifying client %s about NH (srte-up)",
				__func__, VRF_LOGNAME(zvrf->vrf),
				zvrf->vrf->vrf_id, rn,
				zebra_route_string(client->proto));
	} else {
		rnh->filtered[client->proto] = 0;
		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug(
				"%s:%s(%u):%pRN: Notifying client %s about NH (unreachable)",
				__func__, VRF_LOGNAME(zvrf->vrf),
				zvrf->vrf->vrf_id, rn,
				zebra_route_string(client->proto));
	}
	/*
	 * We always need to respond with known information,
	 * currently multiple daemons expect this behavior
	 */
	zebra_send_rnh_update(rnh, client, vrf_id);
	if(rnh->state)
		zebra_rnh_clear_nexthop_rnh_filters(rnh->state);
}

void zebra_remove_rnh_client(struct rnh *rnh, struct zserv *client)
{
	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(rnh->vrf_id);

		zlog_debug("Client %s unregisters for RNH %s(%u)%pRN",
			   zebra_route_string(client->proto), VRF_LOGNAME(vrf),
			   vrf->vrf_id, rnh->node);
	}
	listnode_delete(rnh->client_list, client);
	zebra_delete_rnh(rnh);
}

/* XXX move this utility function elsewhere? */
static void addr2hostprefix(int af, const union g_addr *addr,
			    struct prefix *prefix)
{
	switch (af) {
	case AF_INET:
		prefix->family = AF_INET;
		prefix->prefixlen = IPV4_MAX_BITLEN;
		prefix->u.prefix4 = addr->ipv4;
		break;
	case AF_INET6:
		prefix->family = AF_INET6;
		prefix->prefixlen = IPV6_MAX_BITLEN;
		prefix->u.prefix6 = addr->ipv6;
		break;
	default:
		memset(prefix, 0, sizeof(*prefix));
		zlog_warn("%s: unknown address family %d", __func__, af);
		break;
	}
}

void zebra_register_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw,
				   bool *nht_exists)
{
	struct prefix nh;
	struct rnh *rnh;
	bool exists;
	struct zebra_vrf *zvrf;

	*nht_exists = false;

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return;

	addr2hostprefix(pw->af, &pw->nexthop, &nh);
	rnh = zebra_add_rnh(&nh, vrf_id, SAFI_UNICAST, &exists,
			    0, 0, 0, 0, 0);
	if (!rnh)
		return;

	if (!listnode_lookup(rnh->zebra_pseudowire_list, pw)) {
		listnode_add(rnh->zebra_pseudowire_list, pw);
		pw->rnh = rnh;
		zebra_evaluate_rnh(zvrf, family2afi(pw->af), 1, rnh,
				   SAFI_UNICAST);
	} else
		*nht_exists = true;
}

void zebra_deregister_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw)
{
	struct rnh *rnh;

	rnh = pw->rnh;
	if (!rnh)
		return;

	listnode_delete(rnh->zebra_pseudowire_list, pw);
	pw->rnh = NULL;

	zebra_delete_rnh(rnh);
}

/*
 * Notify clients registered for this nexthop about a change.
 */
static void zebra_rnh_notify_protocol_clients(struct zebra_vrf *zvrf, afi_t afi,
					      struct rnh *rnh,
					      struct route_node *prn,
					      struct route_entry *re)
{
	struct listnode *node;
	struct zserv *client;
	int num_resolving_nh;

	if (IS_ZEBRA_DEBUG_NHT) {
		if (prn && re) {
			zlog_debug("%s(%u):%pRN: NH resolved over route %pRN " RNH_KEY_FMT,
				   VRF_LOGNAME(zvrf->vrf), zvrf->vrf->vrf_id,
				   rnh->node, prn, RNH_KEY_ARGS(rnh));
		} else
			zlog_debug("%s(%u):%pRN: NH has become unresolved " RNH_KEY_FMT,
				   VRF_LOGNAME(zvrf->vrf), zvrf->vrf->vrf_id,
				   rnh->node, RNH_KEY_ARGS(rnh));
	}

	for (ALL_LIST_ELEMENTS_RO(rnh->client_list, node, client)) {
		if (prn && re) {
			/* Apply route-map for this client to route resolving
			 * this
			 * nexthop to see if it is filtered or not.
			 */
			zebra_rnh_clear_nexthop_rnh_filters(re);
			num_resolving_nh = zebra_rnh_apply_nht_rmap(
				afi, zvrf, prn, rnh, client->proto);
			if (num_resolving_nh)
				rnh->filtered[client->proto] = 0;
			else
				rnh->filtered[client->proto] = 1;

			if (IS_ZEBRA_DEBUG_NHT)
				zlog_debug(
					"%s(%u):%pRN: Notifying client %s about NH%s " RNH_KEY_FMT,
					VRF_LOGNAME(zvrf->vrf),
					zvrf->vrf->vrf_id, rnh->node,
					zebra_route_string(client->proto),
					num_resolving_nh
						? ""
						: " (filtered by route-map)",
					RNH_KEY_ARGS(rnh));
		} else {
			rnh->filtered[client->proto] = 0;
			if (IS_ZEBRA_DEBUG_NHT)
				zlog_debug(
					"%s(%u):%pRN: Notifying client %s about NH (unreachable) " RNH_KEY_FMT,
					VRF_LOGNAME(zvrf->vrf),
					zvrf->vrf->vrf_id, rnh->node,
					zebra_route_string(client->proto),
					RNH_KEY_ARGS(rnh));
		}

		zebra_send_rnh_update(rnh, client, zvrf->vrf->vrf_id);
	}

	/* One-shot indication: every client tracking this RNH was notified
	 * above and will reinstall the affected routes.
	 */
	rnh->srte_policy_changed = false;

	if (re)
		zebra_rnh_clear_nexthop_rnh_filters(re);
}

/*
 * Utility to determine whether a candidate nexthop is useable. We make this
 * check in a couple of places, so this is a single home for the logic we
 * use.
 */

static const int RNH_INVALID_NH_FLAGS = (NEXTHOP_FLAG_RECURSIVE |
					 NEXTHOP_FLAG_DUPLICATE |
					 NEXTHOP_FLAG_RNH_FILTERED);

bool rnh_nexthop_valid(const struct route_entry *re, const struct nexthop *nh)
{
	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
	{
		zlog_debug("re(%p)->status 0x%0x nh(%p)->flags 0x%0x", re, re->status, nh, nh->flags);
	}
	return ((CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED) 
			|| CHECK_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING))
		&& CHECK_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE)
		&& !CHECK_FLAG(nh->flags, RNH_INVALID_NH_FLAGS));
}

/*
 * Determine whether an re's nexthops are valid for tracking.
 */
static bool rnh_check_re_nexthops(const struct route_entry *re,
				  const struct rnh *rnh)
{
	bool ret = false;
	const struct nexthop *nexthop = NULL;

	/* Check route's nexthops */
	for (ALL_NEXTHOPS(re->nhe->nhg, nexthop)) {
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_SRV6_TUNNEL))
			continue;
		if (rnh_nexthop_valid(re, nexthop))
			break;
	}

	/* Check backup nexthops, if any. */
	if (nexthop == NULL && re->nhe->backup_info &&
	    re->nhe->backup_info->nhe) {
		for (ALL_NEXTHOPS(re->nhe->backup_info->nhe->nhg, nexthop)) {
			if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_SRV6_TUNNEL))
				continue;
			if (rnh_nexthop_valid(re, nexthop))
				break;
		}
	}

	if (nexthop == NULL) {
		if (IS_ZEBRA_DEBUG_NHT_DETAILED)
			zlog_debug(
				"        Route Entry %s no nexthops",
				zebra_route_string(re->type));

		goto done;
	}

	/*
	 * Some special checks if registration asked for them.
	 * LOCAL routes are by their definition not CONNECTED
	 * and as such should not be considered here
	 */
	if (CHECK_FLAG(rnh->flags, ZEBRA_NHT_CONNECTED)) {
		if ((re->type == ZEBRA_ROUTE_CONNECT) ||
		    (re->type == ZEBRA_ROUTE_STATIC))
			ret = true;
		if (re->type == ZEBRA_ROUTE_NHRP) {

			for (nexthop = re->nhe->nhg.nexthop;
			     nexthop;
			     nexthop = nexthop->next)
				if (nexthop->type == NEXTHOP_TYPE_IFINDEX)
					break;
			if (nexthop)
				ret = true;
		}
	} else {
		ret = true;
	}

done:
	return ret;
}

/*
 * Determine appropriate route (route entry) resolving a tracked
 * nexthop.
 */
static struct route_entry *
zebra_rnh_resolve_nexthop_entry(struct zebra_vrf *zvrf, afi_t afi,
				struct route_node *nrn, const struct rnh *rnh,
				struct route_node **prn)
{
	struct route_table *route_table;
	struct route_node *rn;
	struct route_entry *re;

	*prn = NULL;

	route_table = zvrf->table[afi][rnh->safi];
	if (!route_table)
		return NULL;

	rn = route_node_match(route_table, &nrn->p);
	if (!rn)
		return NULL;

	/* Unlock route node - we don't need to lock when walking the tree. */
	route_unlock_node(rn);

	/* While resolving nexthops, we may need to walk up the tree from the
	 * most-specific match. Do similar logic as in zebra_rib.c
	 */
	while (rn) {
		if (IS_ZEBRA_DEBUG_NHT_DETAILED)
			zlog_debug("%s: %s(%u):%pRN Possible Match to %pRN",
				   __func__, VRF_LOGNAME(zvrf->vrf),
				   rnh->vrf_id, rnh->node, rn);

		/* Do not resolve over default route unless allowed &&
		 * match route to be exact if so specified
		 */
		if (is_default_prefix(&rn->p)
		    && (!CHECK_FLAG(rnh->flags, ZEBRA_NHT_RESOLVE_VIA_DEFAULT)
			&& !rnh_resolve_via_default(zvrf, rn->p.family))) {
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug(
					"        Not allowed to resolve through default prefix: rnh->resolve_via_default: %u",
					CHECK_FLAG(
						rnh->flags,
						ZEBRA_NHT_RESOLVE_VIA_DEFAULT));
			return NULL;
		}

		/* Identify appropriate route entry. */
		RNODE_FOREACH_RE (rn, re) {
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
			{
				zlog_debug("%s: rn %p re %p <0x%0x, 0x%0x>", __func__,rn, re, re->status, re->flags);
			}
			if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED)
				&& !CHECK_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING)) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug(
						"        Route Entry %s removed",
						zebra_route_string(re->type));
				continue;
			}
			if (!CHECK_FLAG(re->flags, ZEBRA_FLAG_SELECTED) &&
			    !CHECK_FLAG(re->flags, ZEBRA_FLAG_FIB_OVERRIDE)) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug(
						"        Route Entry %s !selected",
						zebra_route_string(re->type));
				continue;
			}

			if (CHECK_FLAG(re->status, ROUTE_ENTRY_QUEUED) &&
			    !CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED) &&
			    !CHECK_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING)) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug(
						"        Route Entry %s queued 0x%0x",
						zebra_route_string(re->type), re->status);
				continue;
			}

			/* Just being SELECTED isn't quite enough - must
			 * have an installed nexthop to be useful.
			 */
			if (rnh_check_re_nexthops(re, rnh))
				break;
		}

		/* Route entry found, we're done; else, walk up the tree. */
		if (re) {
			*prn = rn;
			return re;
		} else {
			/* Resolve the nexthop recursively by finding matching
			 * route with lower prefix length
			 */
			rn = rn->parent;
		}
	}

	return NULL;
}

static void zebra_rnh_process_pseudowires(vrf_id_t vrfid, struct rnh *rnh)
{
	struct zebra_pw *pw;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(rnh->zebra_pseudowire_list, node, pw))
		zebra_pw_update(pw);
}

/*
 * See if a tracked nexthop entry has undergone any change, and if so,
 * take appropriate action; this involves notifying any clients and/or
 * scheduling dependent static routes for processing.
 */
static void zebra_rnh_eval_nexthop_entry(struct zebra_vrf *zvrf, afi_t afi,
					 int force, struct route_node *nrn,
					 struct rnh *rnh,
					 struct route_node *prn,
					 struct route_entry *re)
{
	int state_changed = 0;

	/* If we're resolving over a different route, resolution has changed or
	 * the resolving route has some change (e.g., metric), there is a state
	 * change.
	 */
	zebra_rnh_remove_from_routing_table(rnh);
	if (!prefix_same(&rnh->resolved_route, prn ? &prn->p : NULL)) {
		if (prn)
			prefix_copy(&rnh->resolved_route, &prn->p);
		else {
			/*
			 * Just quickly store the family of the resolved
			 * route so that we can reset it in a second here
			 */
			int family = rnh->resolved_route.family;

			memset(&rnh->resolved_route, 0, sizeof(struct prefix));
			rnh->resolved_route.family = family;
		}

		copy_state(rnh, re);
		state_changed = 1;
	} else if (compare_state(re, rnh->state)) {
		copy_state(rnh, re);
		state_changed = 1;
	}
	zebra_rnh_store_in_routing_table(rnh);

	if (state_changed || force ||
	    (re && CHECK_FLAG(re->status, ROUTE_ENTRY_SEND_NHT_REMOVAL))) {
		if (IS_ZEBRA_DEBUG_NHT) {
			if (prn && re)
				zlog_debug("%s(%u):%pRN: NHT notify %u client(s) (changed=%d force=%d nht_removal=%d) via %pRN " RNH_KEY_FMT,
					   VRF_LOGNAME(zvrf->vrf),
					   zvrf->vrf->vrf_id, nrn,
					   listcount(rnh->client_list),
					   state_changed, force,
					   CHECK_FLAG(re->status,
						      ROUTE_ENTRY_SEND_NHT_REMOVAL) ? 1 : 0,
					   prn, RNH_KEY_ARGS(rnh));
			else
				zlog_debug("%s(%u):%pRN: NHT notify %u client(s) (changed=%d force=%d nht_removal=0), unresolved " RNH_KEY_FMT,
					   VRF_LOGNAME(zvrf->vrf),
					   zvrf->vrf->vrf_id, nrn,
					   listcount(rnh->client_list),
					   state_changed, force,
					   RNH_KEY_ARGS(rnh));
		}
		if (re && CHECK_FLAG(re->status, ROUTE_ENTRY_SEND_NHT_REMOVAL)) {
			struct rnh rnh_empty = *rnh;

			if (IS_ZEBRA_DEBUG_NHT)
				zlog_debug("%s(%u):%pRN: send extra NHT removal notification (ROUTE_ENTRY_SEND_NHT_REMOVAL)",
					   VRF_LOGNAME(zvrf->vrf),
					   zvrf->vrf->vrf_id, nrn);
			rnh_empty.state = NULL;
			zebra_rnh_notify_protocol_clients(zvrf, afi, &rnh_empty, prn, NULL);
		}
		/* NOTE: Use the "copy" of resolving route stored in 'rnh' i.e.,
		 * rnh->state.
		 */
		/* Notify registered protocol clients. */
		zebra_rnh_notify_protocol_clients(zvrf, afi, rnh, prn,
						  rnh->state);

		/* Process pseudowires attached to this nexthop */
		zebra_rnh_process_pseudowires(zvrf->vrf->vrf_id, rnh);
	}
}

/* Evaluate one tracked entry */
static void zebra_rnh_evaluate_entry(struct zebra_vrf *zvrf, afi_t afi,
				     int force, struct route_node *nrn,
				     struct rnh *rnh)
{
	struct route_entry *re;
	struct route_node *prn;

	if (IS_ZEBRA_DEBUG_NHT) {
		zlog_debug("%pRN: Evaluate RNH, %s " RNH_KEY_FMT, nrn,
			   force ? "(force)" : "", RNH_KEY_ARGS(rnh));
	}

	/* Identify route entry (RE) resolving this tracked entry. */
	re = zebra_rnh_resolve_nexthop_entry(zvrf, afi, nrn, rnh, &prn);

	/* If the entry cannot be resolved and that is also the existing state,
	 * there is nothing further to do.
	 */
	if (!re && rnh->state == NULL && !force)
		return;

	/* Process based on type of entry. */
	zebra_rnh_eval_nexthop_entry(zvrf, afi, force, nrn, rnh, prn, re);
}

/*
 * Clear the ROUTE_ENTRY_NEXTHOPS_CHANGED flag
 * from the re entries.
 *
 * Please note we are doing this *after* we have
 * notified the world about each nexthop as that
 * we can have a situation where one re entry
 * covers multiple nexthops we are interested in.
 */
static void zebra_rnh_clear_nhc_flag(struct zebra_vrf *zvrf, afi_t afi,
				     struct rnh *rnh)
{
	struct route_entry *re;
	struct route_node *prn;

	/* Identify route entry (RIB) resolving this tracked entry. */
	re = zebra_rnh_resolve_nexthop_entry(zvrf, afi, rnh->node, rnh, &prn);

	if (re)
		UNSET_FLAG(re->status, ROUTE_ENTRY_LABELS_CHANGED);
}

/* Evaluate all tracked entries (nexthops or routes for import into BGP)
 * of a particular VRF and address-family or a specific prefix.
 */
void zebra_evaluate_rnh(struct zebra_vrf *zvrf, afi_t afi, int force,
			struct rnh *rnh, safi_t safi)
{
	struct route_table *rnh_table;
	struct route_node *nrn;
	struct rnh *rnh_tmp = NULL;

	rnh_table = get_rnh_table(zvrf->vrf->vrf_id, afi, safi);
	if (!rnh_table) // unexpected
		return;

	if (rnh) {
		zebra_rnh_evaluate_entry(zvrf, afi, force, rnh->node, rnh);
	} else {
		/* Evaluate entire table. */
		nrn = route_top(rnh_table);
		while (nrn) {
			if (nrn->info) {
				rnh_tmp = nrn->info;
				for (; rnh_tmp; rnh_tmp = rnh_tmp->next)
					zebra_rnh_evaluate_entry(zvrf, afi, force,
								 nrn, rnh_tmp);
			}

			nrn = route_next(nrn); /* this will also unlock nrn */
		}
		nrn = route_top(rnh_table);
		while (nrn) {
			if (nrn->info) {
				rnh_tmp = nrn->info;
				for (; rnh_tmp; rnh_tmp = rnh_tmp->next)
					zebra_rnh_clear_nhc_flag(zvrf, afi, rnh_tmp);
			}
			nrn = route_next(nrn); /* this will also unlock nrn */
		}
	}
}

static void zebra_rnh_eval_nexthop_entry_srte(afi_t afi,
					      struct rnh *rnh,
					      struct zebra_sr_policy *policy,
					      struct zebra_sr_policy *backup_policy)
{
	int state_changed = 0;
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(rnh->vrf_id);
	struct zebra_sr_policy *old_policy = rnh->policy;
	struct zebra_sr_policy *old_backup_policy = rnh->backup_policy;

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: rnh=%pFX color=%u policy=%s(status=%d) backup_policy=%s(status=%d)",
			   __func__, &rnh->node->p, rnh->srte_color,
			   policy ? "found" : "null",
			   policy ? (int)policy->status : -1,
			   backup_policy ? "found" : "null",
			   backup_policy ? (int)backup_policy->status : -1);

	if (rnh->policy != policy) {
		rnh->srp_status = policy ? policy->status
					: ZEBRA_SR_POLICY_DOWN;
		state_changed = 1;
	} else if (policy && (rnh->srp_status != policy->status)) {
		rnh->srp_status = policy->status;
		state_changed = 1;
	}

	if (rnh->backup_policy != backup_policy) {
		rnh->backup_srp_status = backup_policy
						 ? backup_policy->status
						 : ZEBRA_SR_POLICY_DOWN;
		state_changed = 1;
	} else if (backup_policy &&
		   rnh->backup_srp_status != backup_policy->status) {
		rnh->backup_srp_status = backup_policy->status;
		state_changed = 1;
	}

	if (state_changed) {
		if (rnh->policy || rnh->backup_policy)
			zebra_rnh_remove_from_srte_table(rnh);
		zebra_rnh_store_in_srte_table(rnh, policy, backup_policy);

		/* One-shot indication that the resolved policy instance
		 * changed. This must be based on the policies actually
		 * bound by the store above: an unqualified lookup (policy
		 * == NULL) may still resolve to the root color-only policy,
		 * in which case the binding is unchanged and dependent
		 * routes do not need to be reinstalled.
		 */
		if (rnh->policy != old_policy ||
		    rnh->backup_policy != old_backup_policy)
			rnh->srte_policy_changed = true;

		if (IS_ZEBRA_DEBUG_SRV6)
			zlog_debug("%s: state_changed rnh=%pFX srp_status=%d backup_srp_status=%d policy_changed=%d",
				   __func__, &rnh->node->p,
				   rnh->srp_status, rnh->backup_srp_status,
				   rnh->srte_policy_changed);
		zebra_rnh_notify_protocol_clients(zvrf, afi, rnh, NULL,
						  rnh->state);
	}
}

void zebra_evaluate_rnh_by_srte(afi_t afi, struct rnh *rnh)
{
	struct zebra_sr_policy *policy = NULL;
	struct zebra_sr_policy *backup_policy = NULL;

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: rnh=%pFX afi=%d color=%u color_flag=%u backup_color=%u backup_flag=%u",
			   __func__, &rnh->node->p, afi,
			   rnh->srte_color, rnh->srte_color_flag,
			   rnh->srte_backup_color, rnh->srte_backup_color_flag);

	policy = zebra_find_sr_policy_by_flag(&rnh->node->p, afi, rnh->srte_color,
					      rnh->srte_color_flag);
	backup_policy = zebra_find_sr_policy_by_flag(&rnh->node->p, afi,
						     rnh->srte_backup_color,
						     rnh->srte_backup_color_flag);
	if ((!policy && !rnh->policy) &&
	    (!backup_policy && !rnh->backup_policy))
		return;

	zebra_rnh_eval_nexthop_entry_srte(afi, rnh, policy, backup_policy);
}

void zebra_print_rnh_table(vrf_id_t vrfid, afi_t afi, safi_t safi,
			   struct vty *vty, const struct prefix *p,
			   json_object *json)
{
	struct route_table *table;
	struct route_node *rn;

	table = get_rnh_table(vrfid, afi, safi);
	if (!table) {
		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug("print_rnhs: rnh table not found");
		return;
	}

	for (rn = route_top(table); rn; rn = route_next(rn)) {
		if (p && !prefix_match(&rn->p, p))
			continue;

		if (rn->info)
			print_rnh(rn, vty, json);
	}
}

/**
 * free_state - free up the re structure associated with the rnh.
 */
static void free_state(vrf_id_t vrf_id, struct route_entry *re)
{
	if (!re)
		return;

	/* free RE and nexthops */
	zebra_nhg_free(re->nhe);
	zebra_rib_route_entry_free(re);
}

static void copy_state(struct rnh *rnh, const struct route_entry *re)
{
	struct route_entry *state;

	if (rnh->state) {
		free_state(rnh->vrf_id, rnh->state);
		rnh->state = NULL;
	}

	if (!re)
		return;

	state = XCALLOC(MTYPE_RE, sizeof(struct route_entry));
	state->type = re->type;
	state->distance = re->distance;
	state->metric = re->metric;
	state->vrf_id = re->vrf_id;
	state->status = re->status;

	state->nhe = zebra_nhe_copy(re->nhe, 0);

	/* Copy the 'fib' nexthops also, if present - we want to capture
	 * the true installed nexthops.
	 */
	if (re->fib_ng.nexthop)
		nexthop_group_copy(&state->fib_ng, &re->fib_ng);
	if (re->fib_backup_ng.nexthop)
		nexthop_group_copy(&state->fib_backup_ng, &re->fib_backup_ng);

	rnh->state = state;
}

/*
 * Locate the next primary nexthop, used when comparing current rnh info with
 * an updated route.
 */
static struct nexthop *next_valid_primary_nh(struct route_entry *re,
					     struct nexthop *nh)
{
	struct nexthop_group *nhg;
	struct nexthop *bnh;
	int i, idx;
	bool default_path = true;

	/* Fib backup ng present: some backups are installed,
	 * and we're configured for special handling if there are backups.
	 */
	if (rnh_hide_backups && (re->fib_backup_ng.nexthop != NULL))
		default_path = false;

	/* Default path: no special handling, just using the 'installed'
	 * primary nexthops and the common validity test.
	 */
	if (default_path) {
		if (nh == NULL) {
			nhg = rib_get_fib_nhg(re);
			nh = nhg->nexthop;
		} else
			nh = nexthop_next(nh);

		while (nh) {
			if (rnh_nexthop_valid(re, nh))
				break;
			else
				nh = nexthop_next(nh);
		}

		return nh;
	}

	/* Hide backup activation/switchover events.
	 *
	 * If we've had a switchover, an inactive primary won't be in
	 * the fib list at all - the 'fib' list could even be empty
	 * in the case where no primary is installed. But we want to consider
	 * those primaries "valid" if they have an activated backup nh.
	 *
	 * The logic is something like:
	 * if (!fib_nhg)
	 *     // then all primaries are installed
	 * else
	 *     for each primary in re nhg
	 *         if in fib_nhg
	 *             primary is installed
	 *         else if a backup is installed
	 *             primary counts as installed
	 *         else
	 *             primary !installed
	 */

	/* Start with the first primary */
	if (nh == NULL)
		nh = re->nhe->nhg.nexthop;
	else
		nh = nexthop_next(nh);

	while (nh) {

		if (IS_ZEBRA_DEBUG_NHT_DETAILED)
			zlog_debug("%s: checking primary NH %pNHv",
				   __func__, nh);

		/* If this nexthop is in the fib list, it's installed */
		nhg = rib_get_fib_nhg(re);

		for (bnh = nhg->nexthop; bnh; bnh = nexthop_next(bnh)) {
			if (nexthop_cmp(nh, bnh) == 0)
				break;
		}

		if (bnh != NULL) {
			/* Found the match */
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("%s:     NH in fib list", __func__);
			break;
		}

		/* Else if this nexthop's backup is installed, it counts */
		nhg = rib_get_fib_backup_nhg(re);
		bnh = nhg->nexthop;

		for (idx = 0; bnh != NULL; idx++) {
			/* If we find an active backup nh for this
			 * primary, we're done;
			 */
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("%s: checking backup %pNHv [%d]",
					   __func__, bnh, idx);

			if (!CHECK_FLAG(bnh->flags, NEXTHOP_FLAG_ACTIVE))
				continue;

			for (i = 0; i < nh->backup_num; i++) {
				/* Found a matching activated backup nh */
				if (nh->backup_idx[i] == idx) {
					if (IS_ZEBRA_DEBUG_NHT_DETAILED)
						zlog_debug("%s: backup %d activated",
							   __func__, i);

					goto done;
				}
			}

			/* Note that we're not recursing here if the
			 * backups are recursive: the primary's index is
			 * only valid in the top-level backup list.
			 */
			bnh = bnh->next;
		}

		/* Try the next primary nexthop */
		nh = nexthop_next(nh);
	}

done:

	return nh;
}

/*
 * Compare two route_entries' nexthops. Account for backup nexthops
 * and for the 'fib' nexthop lists, if present.
 */
static bool compare_valid_nexthops(struct route_entry *r1,
				   struct route_entry *r2)
{
	bool matched_p = false;
	struct nexthop_group *nhg1, *nhg2;
	struct nexthop *nh1, *nh2;

	/* Start with the primary nexthops */

	nh1 = next_valid_primary_nh(r1, NULL);
	nh2 = next_valid_primary_nh(r2, NULL);

	while (1) {
		/* Find any differences in the nexthop lists */

		if (nh1 && nh2) {
			/* Any difference is a no-match */
			if (nexthop_cmp(nh1, nh2) != 0) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug("%s: nh1: %pNHv, nh2: %pNHv differ",
						   __func__, nh1, nh2);
				goto done;
			}

		} else if (nh1 || nh2) {
			/* One list has more valid nexthops than the other */
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("%s: nh1 %s, nh2 %s", __func__,
					   nh1 ? "non-NULL" : "NULL",
					   nh2 ? "non-NULL" : "NULL");
			goto done;
		} else
			break; /* Done with both lists */

		nh1 = next_valid_primary_nh(r1, nh1);
		nh2 = next_valid_primary_nh(r2, nh2);
	}

	/* If configured, don't compare installed backup state - we've
	 * accounted for that with the primaries above.
	 *
	 * But we do want to compare the routes' backup info,
	 * in case the owning route has changed the backups -
	 * that change we do want to report.
	 */
	if (rnh_hide_backups) {
		uint32_t hash1 = 0, hash2 = 0;

		if (r1->nhe->backup_info)
			hash1 = nexthop_group_hash(
				&r1->nhe->backup_info->nhe->nhg);

		if (r2->nhe->backup_info)
			hash2 = nexthop_group_hash(
				&r2->nhe->backup_info->nhe->nhg);

		if (IS_ZEBRA_DEBUG_NHT_DETAILED)
			zlog_debug("%s: backup hash1 %#x, hash2 %#x",
				   __func__, hash1, hash2);

		if (hash1 != hash2)
			goto done;
		else
			goto finished;
	}

	/* The test for the backups is slightly different: the only installed
	 * backups will be in the 'fib' list.
	 */
	nhg1 = rib_get_fib_backup_nhg(r1);
	nhg2 = rib_get_fib_backup_nhg(r2);

	nh1 = nhg1->nexthop;
	nh2 = nhg2->nexthop;

	while (1) {
		/* Find each backup list's next valid nexthop */
		while ((nh1 != NULL) && !rnh_nexthop_valid(r1, nh1))
			nh1 = nexthop_next(nh1);

		while ((nh2 != NULL) && !rnh_nexthop_valid(r2, nh2))
			nh2 = nexthop_next(nh2);

		if (nh1 && nh2) {
			/* Any difference is a no-match */
			if (nexthop_cmp(nh1, nh2) != 0) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug("%s: backup nh1: %pNHv, nh2: %pNHv differ",
						   __func__, nh1, nh2);
				goto done;
			}

			nh1 = nexthop_next(nh1);
			nh2 = nexthop_next(nh2);
		} else if (nh1 || nh2) {
			/* One list has more valid nexthops than the other */
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("%s: backup nh1 %s, nh2 %s",
					   __func__,
					   nh1 ? "non-NULL" : "NULL",
					   nh2 ? "non-NULL" : "NULL");
			goto done;
		} else
			break; /* Done with both lists */
	}

finished:

	/* Well, it's a match */
	matched_p = true;

done:

	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
		zlog_debug("%s: %smatched",
			   __func__, (matched_p ? "" : "NOT "));

	return matched_p;
}

/* Returns 'false' if no difference. */
static bool compare_state(struct route_entry *r1,
			  struct route_entry *r2)
{
	if (!r1 && !r2)
		return false;

	if ((!r1 && r2) || (r1 && !r2))
		return true;

	if (r1->distance != r2->distance)
		return true;

	if (r1->metric != r2->metric)
		return true;

	if (!compare_valid_nexthops(r1, r2))
		return true;

	return false;
}

int zebra_send_rnh_update(struct rnh *rnh, struct zserv *client,
			  vrf_id_t vrf_id)
{
	struct stream *s = NULL;
	struct route_entry *re;
	unsigned long nump = 0;
	uint16_t num = 0;
	struct nexthop *nh;
	struct route_node *rn;
	int ret;
	uint32_t message = 0;

	rn = rnh->node;
	re = rnh->state;

	/* Get output stream. NHT updates are typically 100-300 bytes;
	 * start small and let the stream grow on demand, millions of
	 * these can queue up to clients during NHT fan-out storms.
	 */
	s = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_NEXTHOP_UPDATE, vrf_id);

	/* Message flags. */
	if (rnh->srte_color)
		SET_FLAG(message, ZAPI_MESSAGE_SRTE);
	if (rnh->srp_status == ZEBRA_SR_POLICY_UP)
		SET_FLAG(message, ZAPI_MESSAGE_SRTE_PRIMARY_VALID);
	if (rnh->backup_srp_status == ZEBRA_SR_POLICY_UP)
		SET_FLAG(message, ZAPI_MESSAGE_SRTE_BACKUP_VALID);
	if (rnh->srte_policy_changed)
		SET_FLAG(message, ZAPI_MESSAGE_SRTE_POLICY_CHANGED);
	{
		struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(vrf_id);

		if (zvrf && rnh_resolve_via_default(zvrf, rn->p.family))
			SET_FLAG(message,
				 ZAPI_MESSAGE_NHT_RESOLVE_VIA_DEFAULT);
	}
	stream_putl(s, message);

	/*
	 * Put what we were told to match against
	 */
	stream_putw(s, rnh->safi);
	stream_putw(s, rn->p.family);
	stream_putc(s, rn->p.prefixlen);
	switch (rn->p.family) {
	case AF_INET:
		stream_put_in_addr(s, &rn->p.u.prefix4);
		break;
	case AF_INET6:
		stream_put(s, &rn->p.u.prefix6, IPV6_MAX_BYTELEN);
		break;
	default:
		flog_err(EC_ZEBRA_RNH_UNKNOWN_FAMILY,
			 "%s: Unknown family (%d) notification attempted",
			 __func__, rn->p.family);
		goto failure;
	}

	/*
	 * What we matched against
	 */
	stream_putw(s, rnh->resolved_route.family);
	stream_putc(s, rnh->resolved_route.prefixlen);
	switch (rnh->resolved_route.family) {
	case AF_INET:
		stream_put_in_addr(s, &rnh->resolved_route.u.prefix4);
		break;
	case AF_INET6:
		stream_put(s, &rnh->resolved_route.u.prefix6, IPV6_MAX_BYTELEN);
		break;
	default:
		flog_err(EC_ZEBRA_RNH_UNKNOWN_FAMILY,
			 "%s: Unknown family (%d) notification attempted",
			 __func__, rn->p.family);
		goto failure;
	}

	if (rnh->srte_color) {
		stream_putl(s, rnh->srte_color);
		stream_putc(s, rnh->srte_color_flag);
		stream_putl(s, rnh->srte_backup_color);
		stream_putc(s, rnh->srte_backup_color_flag);
	}

	if (re) {
		struct zapi_nexthop znh;
		struct nexthop_group *nhg;

		stream_putc(s, re->type);
		stream_putw(s, re->instance);
		stream_putc(s, re->distance);
		stream_putl(s, re->metric);
		num = 0;
		nump = stream_get_endp(s);
		stream_putw(s, 0);

		nhg = rib_get_fib_nhg(re);
		for (ALL_NEXTHOPS_PTR(nhg, nh))
			if (rnh_nexthop_valid(re, nh)) {
				zapi_nexthop_from_nexthop(&znh, nh);
				ret = zapi_nexthop_encode(s, &znh, 0, message);
				if (ret < 0)
					goto failure;

				num++;
			}

		nhg = rib_get_fib_backup_nhg(re);
		if (nhg) {
			for (ALL_NEXTHOPS_PTR(nhg, nh))
				if (rnh_nexthop_valid(re, nh)) {
					zapi_nexthop_from_nexthop(&znh, nh);
					ret = zapi_nexthop_encode(
						s, &znh, 0 /* flags */,
						0 /* message */);
					if (ret < 0)
						goto failure;

					num++;
				}
		}

		stream_putw_at(s, nump, num);
	} else {
		stream_putc(s, 0); // type
		stream_putw(s, 0); // instance
		stream_putc(s, 0); // distance
		stream_putl(s, 0); // metric
		stream_putw(s, 0); // nexthops
	}
	stream_putw_at(s, 0, stream_get_endp(s));

	client->nh_last_upd_time = monotime(NULL);
	
	{
		char pfx_buf[PREFIX_STRLEN];
		prefix2str(&rn->p, pfx_buf, sizeof(pfx_buf));
		frrtrace(5, frr_zebra, zebra_nht_send_update,
			 vrf_id, pfx_buf,
			 zebra_route_string(client->proto),
			 (uint32_t)num,
			 re ? re->metric : 0);
	}

	if (IS_ZEBRA_DEBUG_NHT_DETAILED)
	{
		struct prefix *dp = &rnh->node->p;
		zlog_debug("%s: (%pFX) re %p, num %u <nump %lu>",__func__, dp, re, num, nump);
	}

	return zserv_send_message(client, s);

failure:

	stream_free(s);
	return -1;
}


/*
 * Render a nexthop into a json object; the caller allocates and owns
 * the json object memory.
 */
void show_nexthop_json_helper(json_object *json_nexthop,
			      const struct nexthop *nexthop,
			      const struct route_node *rn,
			      const struct route_entry *re)
{
	bool display_vrfid = false;
	uint8_t rn_family;

	if ((re == NULL || nexthop->vrf_id != re->vrf_id) && nexthop->type != NEXTHOP_TYPE_BLACKHOLE)
		display_vrfid = true;

	if (rn)
		rn_family = rn->p.family;
	else
		rn_family = AF_UNSPEC;

	nexthop_json_helper(json_nexthop, nexthop, display_vrfid, rn_family);
}


/*
 * Helper for nexthop output
 */
void nexthop_vty_helper(struct vty *vty, const struct route_entry *re, const struct nexthop *nexthop,
			bool display_vrfid, uint8_t rn_family)
{
	char buf[MPLS_LABEL_STRLEN];
	char seg_buf[SRV6_SEG_STRLEN];
	struct seg6_segs segs;
	uint8_t i;

	switch (nexthop->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		vty_out(vty, " via %pI4", &nexthop->gate.ipv4);
		if (nexthop->ifindex)
			vty_out(vty, ", %s",
				ifindex2ifname(nexthop->ifindex,
					       nexthop->vrf_id));
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_SRV6_TUNNEL) &&
		    IS_MAPPED_IPV6(&nexthop->gate.ipv6)) {
			struct in_addr ipv4;
			ipv4_mapped_ipv6_to_ipv4(&nexthop->gate.ipv6, &ipv4);
			vty_out(vty, " via %pI4", &ipv4);
		} else
			vty_out(vty, " via %s",
				inet_ntop(AF_INET6, &nexthop->gate.ipv6, buf,
					  sizeof(buf)));
		if (nexthop->ifindex)
			vty_out(vty, ", %s",
				ifindex2ifname(nexthop->ifindex,
					       nexthop->vrf_id));
		break;

	case NEXTHOP_TYPE_IFINDEX:
		if (re && nexthop->nh_srv6
			&& CHECK_FLAG(re->flags, ZEBRA_FLAG_LOCAL_SID_ROUTE)) {
			vty_out(vty, " is directly connected, %s", nexthop->nh_srv6->seg6local_ctx.vrfName);
			break;
		}
		if (CHECK_FLAG(nexthop->alibgp_flags, NEXTHOP_FLAG_VRF_REDIRECT_DEFAULT)) {
			vty_out(vty, " is directly connected, %s", VRF_DEFAULT_NAME);
			break;
		}
		vty_out(vty, " is directly connected, %s",
			ifindex2ifname(nexthop->ifindex, nexthop->vrf_id));
		break;
	case NEXTHOP_TYPE_BLACKHOLE:
		vty_out(vty, " unreachable");
		switch (nexthop->bh_type) {
		case BLACKHOLE_REJECT:
			vty_out(vty, " (ICMP unreachable)");
			break;
		case BLACKHOLE_ADMINPROHIB:
			vty_out(vty, " (ICMP admin-prohibited)");
			break;
		case BLACKHOLE_NULL:
			vty_out(vty, " (blackhole)");
			break;
		case BLACKHOLE_UNSPEC:
			break;
		}
		break;
	}

	if (display_vrfid)
		vty_out(vty, " (vrf %s)", vrf_id_to_name(nexthop->vrf_id));

	if (!CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE))
		vty_out(vty, " inactive");

	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ONLINK))
		vty_out(vty, " onlink");

	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_LINKDOWN))
		vty_out(vty, " linkdown");

	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE))
		vty_out(vty, " (recursive)");

	switch (nexthop->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		if (nexthop->rmap_src.ipv4.s_addr)
			vty_out(vty, ", rmapsrc %pI4", &nexthop->rmap_src.ipv4);
		else if (nexthop->src.ipv4.s_addr)
			vty_out(vty, ", src %pI4", &nexthop->src.ipv4);
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		/* Allow for 5549 ipv4 prefix with ipv6 nexthop */
		if (rn_family == AF_INET && nexthop->rmap_src.ipv4.s_addr)
			vty_out(vty, ", rmapsrc %pI4", &nexthop->rmap_src.ipv4);
		else if (!IPV6_ADDR_SAME(&nexthop->rmap_src.ipv6, &in6addr_any))
			vty_out(vty, ", rmapsrc %pI6", &nexthop->rmap_src.ipv6);
		else if (!IPV6_ADDR_SAME(&nexthop->src.ipv6, &in6addr_any))
			vty_out(vty, ", src %pI6", &nexthop->src.ipv6);
		break;
	case NEXTHOP_TYPE_IFINDEX:
	case NEXTHOP_TYPE_BLACKHOLE:
		break;
	}

	/* SR-TE information */
	if (nexthop->srte_color)
		vty_out(vty, ", SR-TE color %u", nexthop->srte_color);

	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_SRV6_TUNNEL)) {
		vty_out(vty, " segment-list %s", nexthop->sidlist_name);
		vty_out(vty, " discriminator %u", nexthop->my_discriminator);
		vty_out(vty, " color %d", nexthop->srte_color);
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_IS_BACKUP))
			vty_out(vty, " (backup)");
	}

	/* Label information */
	if (nexthop->nh_label && nexthop->nh_label->num_labels) {
		vty_out(vty, ", label %s",
			mpls_label2str(nexthop->nh_label->num_labels,
				       nexthop->nh_label->label, buf,
				       sizeof(buf), nexthop->nh_label_type, 1));
	}

	if (nexthop->nh_srv6) {
		seg6local_context2str(buf, sizeof(buf),
				      &nexthop->nh_srv6->seg6local_ctx,
				      nexthop->nh_srv6->seg6local_action);
		if (nexthop->nh_srv6->seg6local_action !=
		    ZEBRA_SEG6_LOCAL_ACTION_UNSPEC)
			vty_out(vty, ", seg6local %s %s",
				seg6local_action2str(
					nexthop->nh_srv6->seg6local_action),
				buf);
		if (nexthop->nh_srv6->seg6_segs &&
		    IPV6_ADDR_CMP(&nexthop->nh_srv6->seg6_segs->seg[0],
				  &in6addr_any)) {
			segs.num_segs = nexthop->nh_srv6->seg6_segs->num_segs;
			for (i = 0; i < segs.num_segs; i++)
				memcpy(&segs.segs[i],
				       &nexthop->nh_srv6->seg6_segs->seg[i],
				       sizeof(struct in6_addr));
			snprintf_seg6_segs(seg_buf, SRV6_SEG_STRLEN, &segs);
			vty_out(vty, ", seg6 %s", seg_buf);
		}
	}

	if (nexthop->weight)
		vty_out(vty, ", weight %u", nexthop->weight);

	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_HAS_BACKUP)) {
		vty_out(vty, ", backup %d", nexthop->backup_idx[0]);

		for (i = 1; i < nexthop->backup_num; i++)
			vty_out(vty, ",%d", nexthop->backup_idx[i]);
	}
}


/*
 * Helper for nexthop output, used in the 'show ip route' path
 */
void show_route_nexthop_helper(struct vty *vty, const struct route_node *rn,
			       const struct route_entry *re,
			       const struct nexthop *nexthop)
{
	bool display_vrfid = false;
	uint8_t rn_family;

	if ((re == NULL || nexthop->vrf_id != re->vrf_id) && nexthop->type != NEXTHOP_TYPE_BLACKHOLE)
		display_vrfid = true;

	if (rn)
		rn_family = rn->p.family;
	else
		rn_family = AF_UNSPEC;

	nexthop_vty_helper(vty, re, nexthop, display_vrfid, rn_family);
}

static const char *rnh_sr_policy_status_str(enum zebra_sr_policy_status status)
{
	switch (status) {
	case ZEBRA_SR_POLICY_UP:
		return "up";
	case ZEBRA_SR_POLICY_DOWN:
		return "down";
	case ZEBRA_SR_POLICY_INIT:
		return "init";
	default:
		return "unknown";
	}
}

static void print_rnh(struct route_node *rn, struct vty *vty, json_object *json)
{
	struct rnh *rnh;
	struct nexthop *nexthop;
	struct listnode *node;
	struct zserv *client;
	char key[BUFSIZ + 64];
	char prefix_str[BUFSIZ];
	inet_ntop(rn->p.family, &rn->p.u.prefix, prefix_str, sizeof(prefix_str));
	for (rnh = rn->info; rnh; rnh = rnh->next) {
		json_object *json_nht = NULL;
		json_object *json_client_array = NULL;
		json_object *json_client = NULL;
		json_object *json_nexthop_array = NULL;
		json_object *json_nexthop = NULL;
		if (json) {
			json_nht = json_object_new_object();
			json_nexthop_array = json_object_new_array();
			json_client_array = json_object_new_array();
			if (rnh->srte_color || rnh->srte_backup_color ||
			    rnh->srte_color_flag || rnh->srte_backup_color_flag ||
			    rnh->type_flags) {
				snprintf(key, sizeof(key),
					 "%s type=%u color=%u flag=%u bcolor=%u bflag=%u",
					 prefix_str, rnh->type_flags, rnh->srte_color,
					 rnh->srte_color_flag,
					 rnh->srte_backup_color,
					 rnh->srte_backup_color_flag);
			} else {
				strlcpy(key, prefix_str, sizeof(key));
			}
			json_object_object_add(json, key, json_nht);
			json_object_boolean_add(
				json_nht, "nhtConnected",
				CHECK_FLAG(rnh->flags, ZEBRA_NHT_CONNECTED));
			json_object_object_add(json_nht, "clientList",
					       json_client_array);
			json_object_object_add(json_nht, "nexthops",
					       json_nexthop_array);
			if (rnh->srte_color) {
				json_object_int_add(json_nht, "srteColor",
						    rnh->srte_color);
				json_object_int_add(json_nht, "srteColorFlag",
						    rnh->srte_color_flag);
			}
			if (rnh->srte_backup_color) {
				json_object_int_add(json_nht, "srteBackupColor",
						    rnh->srte_backup_color);
				json_object_int_add(json_nht,
						    "srteBackupColorFlag",
						    rnh->srte_backup_color_flag);
			}
			if (rnh->srp_status != ZEBRA_SR_POLICY_INIT)
				json_object_string_add(
					json_nht, "srPolicyStatus",
					rnh_sr_policy_status_str(rnh->srp_status));
			if (rnh->backup_srp_status != ZEBRA_SR_POLICY_INIT)
				json_object_string_add(
					json_nht, "srBackupPolicyStatus",
					rnh_sr_policy_status_str(
						rnh->backup_srp_status));
			if (rnh->policy) {
				json_object_int_add(json_nht, "srPolicyColor",
						    rnh->policy->color);
				json_object_string_add(json_nht, "srPolicyName",
						       rnh->policy->name);
			}
			if (rnh->backup_policy) {
				json_object_int_add(json_nht,
						    "srBackupPolicyColor",
						    rnh->backup_policy->color);
				json_object_string_add(json_nht,
						       "srBackupPolicyName",
						       rnh->backup_policy->name);
			}
		} else {
			vty_out(vty,
				"%s%s - type flag:%u, color %u:%u, backup color %u:%u\n",
				prefix_str,
				CHECK_FLAG(rnh->flags, ZEBRA_NHT_CONNECTED)
					? "(Connected)"
					: "",
				rnh->type_flags, rnh->srte_color_flag,
				rnh->srte_color, rnh->srte_backup_color_flag,
				rnh->srte_backup_color);
		}
		if (rnh->state || rnh->srp_status == ZEBRA_SR_POLICY_UP) {
			if (rnh->state) {
				if (json) {
					json_object_string_add(
						json_nht, "resolvedProtocol",
						zebra_route_string(rnh->state->type));
					json_object_string_addf(json_nht, "prefix",
								"%pFX",
								&rnh->resolved_route);
				} else {
					vty_out(vty, " resolved via %s, prefix %pFX\n",
						zebra_route_string(rnh->state->type),
						&rnh->resolved_route);
				}
				for (nexthop = rnh->state->nhe->nhg.nexthop;
				     nexthop; nexthop = nexthop->next) {
					if (json) {
						json_nexthop =
							json_object_new_object();
						json_object_array_add(
							json_nexthop_array,
							json_nexthop);
						show_nexthop_json_helper(
							json_nexthop, nexthop,
							rn, NULL);
					} else {
						show_route_nexthop_helper(
							vty, rn, NULL, nexthop);
						vty_out(vty, "\n");
					}
				}
			}
			if (rnh->srp_status == ZEBRA_SR_POLICY_UP && rnh->policy) {
				if (json) {
					json_object_string_addf(
						json_nht, "srPolicyPrefix",
						"%pFX", &rnh->policy->node->p);
				} else {
					vty_out(vty,
						" resolved via sr-te:color:%u, endpoint:%pFX\n",
						rnh->policy->color,
						&rnh->policy->node->p);
				}
			}
			if (rnh->backup_srp_status == ZEBRA_SR_POLICY_UP &&
			    rnh->backup_policy) {
				if (json) {
					json_object_string_addf(
						json_nht,
						"srBackupPolicyPrefix",
						"%pFX",
						&rnh->backup_policy->node->p);
				} else {
					vty_out(vty,
						" (backup)resolved via sr-te:color:%u, endpoint:%pFX\n",
						rnh->backup_policy->color,
						&rnh->backup_policy->node->p);
				}
			}
		} else {
			if (json)
				json_object_boolean_add(
					json_nht, "unresolved",
					CHECK_FLAG(rnh->flags,
						   ZEBRA_NHT_CONNECTED));
			else
				vty_out(vty, " unresolved%s\n",
					CHECK_FLAG(rnh->flags,
						   ZEBRA_NHT_CONNECTED)
						? "(Connected)"
						: "");
		}
		if (!json)
			vty_out(vty, " Client list:");
		for (ALL_LIST_ELEMENTS_RO(rnh->client_list, node, client)) {
			if (json) {
				json_client = json_object_new_object();
				json_object_array_add(json_client_array,
						      json_client);
				json_object_string_add(
					json_client, "protocol",
					zebra_route_string(client->proto));
				json_object_int_add(json_client, "socket",
						    client->sock);
				json_object_string_add(
					json_client, "protocolFiltered",
					(rnh->filtered[client->proto]
						 ? "(filtered)"
						 : "none"));
			} else {
				vty_out(vty, " %s(fd %d)%s",
					zebra_route_string(client->proto),
					client->sock,
					rnh->filtered[client->proto]
						? "(filtered)"
						: "");
			}
		}
		if (!list_isempty(rnh->zebra_pseudowire_list)) {
			if (json)
				json_object_boolean_true_add(json_nht,
						     "zebraPseudowires");
			else
				vty_out(vty, " zebra[pseudowires]");
		}
		if (!json)
			vty_out(vty, "\n");
	}
}

static int zebra_cleanup_rnh_client(vrf_id_t vrf_id, afi_t afi, safi_t safi,
				    struct zserv *client)
{
	struct route_table *ntable;
	struct route_node *nrn;
	struct rnh *rnh;

	if (IS_ZEBRA_DEBUG_NHT) {
		struct vrf *vrf = vrf_lookup_by_id(vrf_id);

		zlog_debug("%s(%u): Client %s RNH cleanup for family %s",
			   VRF_LOGNAME(vrf), vrf_id,
			   zebra_route_string(client->proto), afi2str(afi));
	}

	ntable = get_rnh_table(vrf_id, afi, safi);
	if (!ntable) {
		zlog_debug("cleanup_rnh_client: rnh table not found");
		return -1;
	}

	for (nrn = route_top(ntable); nrn; nrn = route_next(nrn)) {
		if (!nrn->info)
			continue;

		rnh = nrn->info;
		zebra_remove_rnh_client(rnh, client);
	}
	return 1;
}

/* Cleanup registered nexthops (across VRFs) upon client disconnect. */
static int zebra_client_cleanup_rnh(struct zserv *client)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf) {
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP,
						 SAFI_UNICAST, client);
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP,
						 SAFI_MULTICAST, client);
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP6,
						 SAFI_UNICAST, client);
			zebra_cleanup_rnh_client(zvrf_id(zvrf), AFI_IP6,
						 SAFI_MULTICAST, client);
		}
	}

	return 0;
}

int rnh_resolve_via_default(struct zebra_vrf *zvrf, int family)
{
	if (((family == AF_INET) && zvrf->zebra_rnh_ip_default_route)
	    || ((family == AF_INET6) && zvrf->zebra_rnh_ipv6_default_route))
		return 1;
	else
		return 0;
}

/*
 * UI control to avoid notifications if backup nexthop status changes
 */
void rnh_set_hide_backups(bool hide_p)
{
	rnh_hide_backups = hide_p;
}

bool rnh_get_hide_backups(void)
{
	return rnh_hide_backups;
}

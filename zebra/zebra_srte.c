// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra SR-TE code
 * Copyright (C) 2020  NetDEF, Inc.
 */

#include <zebra.h>

#include "lib/prefix.h"
#include "lib/zclient.h"
#include "lib/lib_errors.h"

#include "zebra/rib.h"
#include "zebra/zebra_srte.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zapi_msg.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_SR_POLICY, "SR Policy");

struct hash *srte_table_hash;

static void zebra_sr_policy_deactivate(struct zebra_sr_policy *policy);
static int zebra_sr_policy_label_update_walk(struct hash_bucket *hb, void *arg);

/* Generate rb-tree of SR Policy instances. */
static inline int
zebra_sr_policy_instance_compare(const struct zebra_sr_policy *a,
				 const struct zebra_sr_policy *b)
{
	return sr_policy_compare(&a->endpoint, &b->endpoint, a->color,
				 b->color);
}
RB_GENERATE(zebra_sr_policy_instance_head, zebra_sr_policy, entry,
	    zebra_sr_policy_instance_compare)

struct zebra_sr_policy_instance_head zebra_sr_policy_instances =
	RB_INITIALIZER(&zebra_sr_policy_instances);

struct zebra_sr_policy *zebra_sr_policy_add(uint32_t color,
					    struct prefix *endpoint, char *name)
{
	struct zebra_sr_policy *policy;

	policy = XCALLOC(MTYPE_ZEBRA_SR_POLICY, sizeof(*policy));
	policy->color = color;
	prefix_copy(&policy->endpoint, endpoint);
	strlcpy(policy->name, name, sizeof(policy->name));
	policy->status = ZEBRA_SR_POLICY_DOWN;
	rnh_srte_list_init(&policy->nht);
	rnh_backup_srte_list_init(&policy->backup_nht);
	RB_INSERT(zebra_sr_policy_instance_head, &zebra_sr_policy_instances,
		  policy);

	return policy;
}

void zebra_sr_policy_del(struct zebra_sr_policy *policy)
{
	if (policy->status == ZEBRA_SR_POLICY_UP)
		zebra_sr_policy_deactivate(policy);
	RB_REMOVE(zebra_sr_policy_instance_head, &zebra_sr_policy_instances,
		  policy);
	XFREE(MTYPE_ZEBRA_SR_POLICY, policy);
}

struct zebra_sr_policy *zebra_sr_policy_find(uint32_t color,
					     struct prefix *endpoint)
{
	struct zebra_sr_policy policy = {};

	policy.color = color;
	prefix_copy(&policy.endpoint, endpoint);
	return RB_FIND(zebra_sr_policy_instance_head,
		       &zebra_sr_policy_instances, &policy);
}

struct zebra_sr_policy *zebra_sr_policy_find_by_name(char *name)
{
	struct zebra_sr_policy *policy;

	// TODO: create index for policy names
	RB_FOREACH (policy, zebra_sr_policy_instance_head,
		    &zebra_sr_policy_instances) {
		if (strcmp(policy->name, name) == 0)
			return policy;
	}

	return NULL;
}

static int zebra_sr_policy_notify_update_client(struct zebra_sr_policy *policy,
						struct zserv *client)
{
	const struct zebra_nhlfe *nhlfe;
	struct stream *s;
	uint32_t message = 0;
	unsigned long nump = 0;
	uint8_t num;
	struct zapi_nexthop znh;
	int ret;

	/* Get output stream. */
	s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_NEXTHOP_UPDATE, zvrf_id(policy->zvrf));

	/* Message flags. */
	SET_FLAG(message, ZAPI_MESSAGE_SRTE);
	stream_putl(s, message);

	stream_putw(s, SAFI_UNICAST);
	/*
	 * The prefix is copied twice because the ZEBRA_NEXTHOP_UPDATE
	 * code was modified to send back both the matched against
	 * as well as the actual matched.  There does not appear to
	 * be an equivalent here so just send the same thing twice.
	 */
	switch (policy->endpoint.family) {
	case AF_INET:
		stream_putw(s, AF_INET);
		stream_putc(s, IPV4_MAX_BITLEN);
		stream_put_in_addr(s, &policy->endpoint.u.prefix4);
		stream_putw(s, AF_INET);
		stream_putc(s, IPV4_MAX_BITLEN);
		stream_put_in_addr(s, &policy->endpoint.u.prefix4);
		break;
	case AF_INET6:
		stream_putw(s, AF_INET6);
		stream_putc(s, IPV6_MAX_BITLEN);
		stream_put(s, &policy->endpoint.u.prefix6, IPV6_MAX_BYTELEN);
		stream_putw(s, AF_INET6);
		stream_putc(s, IPV6_MAX_BITLEN);
		stream_put(s, &policy->endpoint.u.prefix6, IPV6_MAX_BYTELEN);
		break;
	default:
		flog_warn(EC_LIB_DEVELOPMENT,
			  "%s: unknown policy endpoint address family: %u",
			  __func__, policy->endpoint.family);
		exit(1);
	}
	stream_putl(s, policy->color);

	num = 0;
	frr_each (nhlfe_list_const, &policy->lsp->nhlfe_list, nhlfe) {
		if (!CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_SELECTED)
		    || CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_DELETED))
			continue;

		if (num == 0) {
			stream_putc(s, re_type_from_lsp_type(nhlfe->type));
			stream_putw(s, 0); /* instance - not available */
			stream_putc(s, nhlfe->distance);
			stream_putl(s, 0); /* metric - not available */
			nump = stream_get_endp(s);
			stream_putw(s, 0);
		}

		zapi_nexthop_from_nexthop(&znh, nhlfe->nexthop);
		ret = zapi_nexthop_encode(s, &znh, 0, message);
		if (ret < 0)
			goto failure;

		num++;
	}
	stream_putw_at(s, nump, num);
	stream_putw_at(s, 0, stream_get_endp(s));

	client->nh_last_upd_time = monotime(NULL);
	return zserv_send_message(client, s);

failure:

	stream_free(s);
	return -1;
}

static void zebra_sr_policy_notify_update(struct zebra_sr_policy *policy)
{
	struct rnh *rnh;
	struct zebra_vrf *zvrf;
	struct listnode *node;
	struct zserv *client;

	zvrf = policy->zvrf;

	rnh = zebra_lookup_rnh(&policy->endpoint, zvrf_id(zvrf), SAFI_UNICAST);
	if (!rnh)
		return;

	for (ALL_LIST_ELEMENTS_RO(rnh->client_list, node, client)) {
		if (policy->status == ZEBRA_SR_POLICY_UP)
			zebra_sr_policy_notify_update_client(policy, client);
		else
			/* Fallback to the IGP shortest path. */
			zebra_send_rnh_update(rnh, client, zvrf_id(zvrf));
	}
}

static void zebra_sr_policy_activate(struct zebra_sr_policy *policy,
				     struct zebra_lsp *lsp)
{
	policy->status = ZEBRA_SR_POLICY_UP;
	policy->lsp = lsp;
	(void)zebra_sr_policy_bsid_install(policy);
	zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
				      policy->name, ZEBRA_SR_POLICY_UP);
	zebra_sr_policy_notify_update(policy);
}

static void zebra_sr_policy_update(struct zebra_sr_policy *policy,
				   struct zebra_lsp *lsp,
				   struct zapi_srte_tunnel *old_tunnel)
{
	bool bsid_changed;
	bool segment_list_changed;

	policy->lsp = lsp;

	bsid_changed =
		policy->segment_list.local_label != old_tunnel->local_label;
	segment_list_changed =
		policy->segment_list.label_num != old_tunnel->label_num
		|| memcmp(policy->segment_list.labels, old_tunnel->labels,
			  sizeof(mpls_label_t)
				  * policy->segment_list.label_num);

	/* Re-install label stack if necessary. */
	if (bsid_changed || segment_list_changed) {
		zebra_sr_policy_bsid_uninstall(policy, old_tunnel->local_label);
		(void)zebra_sr_policy_bsid_install(policy);
	}

	zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
				      policy->name, ZEBRA_SR_POLICY_UP);

	/* Handle segment-list update. */
	if (segment_list_changed)
		zebra_sr_policy_notify_update(policy);
}

static void zebra_sr_policy_deactivate(struct zebra_sr_policy *policy)
{
	policy->status = ZEBRA_SR_POLICY_DOWN;
	policy->lsp = NULL;
	zebra_sr_policy_bsid_uninstall(policy,
				       policy->segment_list.local_label);
	zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
				      policy->name, ZEBRA_SR_POLICY_DOWN);
	zebra_sr_policy_notify_update(policy);
}

int zebra_sr_policy_validate(struct zebra_sr_policy *policy,
			     struct zapi_srte_tunnel *new_tunnel)
{
	struct zapi_srte_tunnel old_tunnel = policy->segment_list;
	struct zebra_lsp *lsp;

	if (new_tunnel)
		policy->segment_list = *new_tunnel;

	/* Try to resolve the Binding-SID nexthops. */
	lsp = mpls_lsp_find(policy->zvrf, policy->segment_list.labels[0]);
	if (!lsp || !lsp->best_nhlfe
	    || lsp->addr_family != policy->endpoint.family) {
		if (policy->status == ZEBRA_SR_POLICY_UP)
			zebra_sr_policy_deactivate(policy);
		return -1;
	}

	/* First label was resolved successfully. */
	if (policy->status == ZEBRA_SR_POLICY_DOWN)
		zebra_sr_policy_activate(policy, lsp);
	else
		zebra_sr_policy_update(policy, lsp, &old_tunnel);

	return 0;
}

int zebra_sr_policy_bsid_install(struct zebra_sr_policy *policy)
{
	struct zapi_srte_tunnel *zt = &policy->segment_list;
	struct zebra_nhlfe *nhlfe;

	if (zt->local_label == MPLS_LABEL_NONE)
		return 0;

	frr_each_safe (nhlfe_list, &policy->lsp->nhlfe_list, nhlfe) {
		uint8_t num_out_labels;
		mpls_label_t *out_labels;
		mpls_label_t null_label = MPLS_LABEL_IMPLICIT_NULL;

		if (!CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_SELECTED)
		    || CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_DELETED))
			continue;

		/*
		 * Don't push the first SID if the corresponding action in the
		 * LFIB is POP.
		 */
		if (!nhlfe->nexthop->nh_label
		    || !nhlfe->nexthop->nh_label->num_labels
		    || nhlfe->nexthop->nh_label->label[0]
			       == MPLS_LABEL_IMPLICIT_NULL) {
			if (zt->label_num > 1) {
				num_out_labels = zt->label_num - 1;
				out_labels = &zt->labels[1];
			} else {
				num_out_labels = 1;
				out_labels = &null_label;
			}
		} else {
			num_out_labels = zt->label_num;
			out_labels = zt->labels;
		}

		if (mpls_lsp_install(
			    policy->zvrf, zt->type, zt->local_label,
			    num_out_labels, out_labels, nhlfe->nexthop->type,
			    &nhlfe->nexthop->gate, nhlfe->nexthop->ifindex)
		    < 0)
			return -1;
	}

	return 0;
}

void zebra_sr_policy_bsid_uninstall(struct zebra_sr_policy *policy,
				    mpls_label_t old_bsid)
{
	struct zapi_srte_tunnel *zt = &policy->segment_list;

	mpls_lsp_uninstall_all_vrf(policy->zvrf, zt->type, old_bsid);
}

int zebra_sr_policy_label_update(mpls_label_t label,
				 enum zebra_sr_policy_update_label_mode mode)
{
	struct zebra_sr_policy *policy;

	/* Walk RB-tree for MPLS policies */
	RB_FOREACH (policy, zebra_sr_policy_instance_head,
		    &zebra_sr_policy_instances) {
		mpls_label_t next_hop_label;

		next_hop_label = policy->segment_list.labels[0];
		if (next_hop_label != label)
			continue;

		switch (mode) {
		case ZEBRA_SR_POLICY_LABEL_CREATED:
		case ZEBRA_SR_POLICY_LABEL_UPDATED:
		case ZEBRA_SR_POLICY_LABEL_REMOVED:
			zebra_sr_policy_validate(policy, NULL);
			break;
		}
	}

	/* Walk hash table for SRv6 policies */
	if (srte_table_hash) {
		struct zebra_sr_policy_label_para para = {};
		para.label = label;
		para.mode = mode;
		hash_walk(srte_table_hash,
			  zebra_sr_policy_label_update_walk, &para);
	}

	return 0;
}

struct srte_client_close_ctx {
	int sock;
};

static int zebra_srte_client_close_hash_walk(struct hash_bucket *hb, void *arg)
{
	struct srte_client_close_ctx *ctx = arg;
	struct srte_table_key *srte_key_table = hb->data;
	struct route_table *table;
	struct route_node *rn;
	struct zebra_sr_policy *policy;

	if (!srte_key_table)
		return 0;

	table = srte_key_table->table;
	if (!table)
		return 0;

	for (rn = route_top(table); rn; rn = route_next(rn)) {
		policy = rn->info;
		if (!policy)
			continue;
		if (policy->sock == ctx->sock)
			zebra_sr_policy_delete_by_prefix(policy);
	}

	return 0;
}

static int zebra_srte_client_close_cleanup(struct zserv *client)
{
	int sock = client->sock;
	struct zebra_sr_policy *policy, *policy_temp;

	if (!sock)
		return 0;

	/* Clean up RB-tree MPLS policies */
	RB_FOREACH_SAFE (policy, zebra_sr_policy_instance_head,
			 &zebra_sr_policy_instances, policy_temp) {
		if (policy->sock == sock)
			zebra_sr_policy_del(policy);
	}

	/* Clean up hash+route_table SRv6 policies */
	if (srte_table_hash) {
		struct srte_client_close_ctx ctx = { .sock = sock };
		hash_walk(srte_table_hash,
			  zebra_srte_client_close_hash_walk, &ctx);
	}

	return 1;
}

void zebra_srv6_policy_validate(struct zebra_sr_policy *policy,
				struct zapi_sr_policy *zp, bool new_flag)
{
	memcpy(&policy->binding_v6_sid, &zp->bsid,
	       sizeof(struct zapi_srte_binding_sid));
	policy->srv6_segment_list = zp->srv6_tunnel;
	policy->type = ZEBRA_SR_POLICY_TYPE_SRV6;
	policy->status = ZEBRA_SR_POLICY_UP;

	zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
				      policy->name, ZEBRA_SR_POLICY_UP);
}

/*
 * Hash+route_table infrastructure for SRv6 color-only LPM lookup.
 *
 * Policies are indexed by hash(afi, color) -> route_table.
 * Each route_table stores policies keyed by endpoint prefix.
 * The default prefix node (0.0.0.0/0 or ::/0) holds the color-only policy.
 * LPM lookup walks up the tree to find the best matching policy.
 */

static uint32_t srte_table_hash_key_make(const void *arg)
{
	const struct srte_table_key *srte_key = arg;
	uint32_t key = 0;

	key = jhash_1word(srte_key->afi, key);
	key = jhash_1word(srte_key->color, key);
	return key;
}

static bool srte_table_hash_same(const void *arg1, const void *arg2)
{
	const struct srte_table_key *srte_key1 = arg1;
	const struct srte_table_key *srte_key2 = arg2;

	if (srte_key1->afi != srte_key2->afi)
		return false;
	return (srte_key1->color == srte_key2->color);
}

struct route_table *zebra_srte_table_create(afi_t afi, uint32_t color)
{
	struct route_node *rn;
	struct prefix p;
	struct route_table *table;
	struct zebra_sr_policy *policy;

	table = route_table_init();

	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);

	rn = route_node_get(table, &p);
	policy = rn->info;

	if (!policy) {
		policy = XCALLOC(MTYPE_ZEBRA_SR_POLICY,
				 sizeof(struct zebra_sr_policy));
		route_lock_node(rn);
		policy->node = rn;
		policy->color = color;
		policy->status = ZEBRA_SR_POLICY_INIT;
		prefix_copy(&policy->endpoint, &p);
		rnh_srte_list_init(&policy->nht);
		rnh_backup_srte_list_init(&policy->backup_nht);
		rn->info = policy;
		policy->flags |= ZEBRA_SR_POLICY_FLAG_COLOR_ONLY;
	}
	return table;
}

void *srte_table_alloc(void *arg)
{
	struct route_table *srte_table;
	struct srte_table_key *srte_key = arg;
	struct srte_table_key *srte_key_table = NULL;

	srte_key_table = XCALLOC(MTYPE_ZEBRA_SR_POLICY,
				 sizeof(struct srte_table_key));

	srte_table = zebra_srte_table_create(srte_key->afi, srte_key->color);
	srte_key_table->table = srte_table;
	srte_key_table->afi = srte_key->afi;
	srte_key_table->color = srte_key->color;

	return srte_key_table;
}

struct zebra_sr_policy *zebra_sr_policy_add_by_prefix(struct prefix *p,
						      uint32_t color,
						      char *name)
{
	struct route_node *rn;
	struct zebra_sr_policy *policy;
	struct srte_table_key srte_key = {};
	struct srte_table_key *srte_key_table = NULL;

	srte_key.afi = family2afi(p->family);
	srte_key.color = color;

	srte_key_table = hash_get(srte_table_hash, &srte_key, srte_table_alloc);

	if (!srte_key_table || !srte_key_table->table)
		return NULL;

	apply_mask(p);

	rn = route_node_get(srte_key_table->table, p);
	policy = rn->info;

	if (!policy) {
		policy = XCALLOC(MTYPE_ZEBRA_SR_POLICY,
				 sizeof(struct zebra_sr_policy));
		route_lock_node(rn);
		policy->node = rn;
		policy->color = color;
		prefix_copy(&policy->endpoint, p);
		strlcpy(policy->name, name, sizeof(policy->name));
		rnh_srte_list_init(&policy->nht);
		rnh_backup_srte_list_init(&policy->backup_nht);
		rn->info = policy;
	}
	policy->status = ZEBRA_SR_POLICY_UP;

	route_unlock_node(rn);
	return policy;
}

struct zebra_sr_policy *zebra_sr_policy_lookup_by_prefix(struct prefix *p,
							 uint32_t color)
{
	struct route_node *rn;
	struct srte_table_key srte_key = {};
	struct srte_table_key *srte_key_table = NULL;

	srte_key.afi = family2afi(p->family);
	srte_key.color = color;

	srte_key_table = hash_lookup(srte_table_hash, &srte_key);
	if (!srte_key_table || !srte_key_table->table)
		return NULL;

	apply_mask(p);

	rn = route_node_lookup(srte_key_table->table, p);
	if (!rn || !rn->info)
		return NULL;
	route_unlock_node(rn);
	return rn->info;
}

struct zebra_sr_policy *zebra_sr_policy_match_by_prefix(struct prefix *p,
							uint32_t color)
{
	struct route_node *rn;
	struct srte_table_key srte_key = {};
	struct zebra_sr_policy *policy = NULL;
	struct srte_table_key *srte_key_table = NULL;

	srte_key.afi = family2afi(p->family);
	srte_key.color = color;

	srte_key_table = hash_lookup(srte_table_hash, &srte_key);
	if (!srte_key_table || !srte_key_table->table)
		return NULL;

	apply_mask(p);

	rn = route_node_match(srte_key_table->table, p);
	if (!rn || !rn->info)
		return NULL;

	route_unlock_node(rn);
	while (rn) {
		policy = rn->info;
		if (policy && policy->status != ZEBRA_SR_POLICY_DOWN)
			return policy;
		rn = rn->parent;
	}

	return NULL;
}

void zebra_free_sr_table(struct route_table *table)
{
	struct route_node *rn;
	struct srte_table_key *srte_key_table = NULL;
	struct srte_table_key srte_key = {};
	struct zebra_sr_policy *policyRoot = NULL;

	rn = route_top(table);
	if (!rn)
		return;

	policyRoot = rn->info;
	if (!policyRoot) {
		route_unlock_node(rn);
		return;
	}

	if (route_table_count(table) == 1
	    && policyRoot->status == ZEBRA_SR_POLICY_INIT) {
		rn->info = NULL;
		srte_key.afi = family2afi(rn->p.family);
		srte_key.color = policyRoot->color;
		srte_key_table = hash_release(srte_table_hash, &srte_key);
		route_unlock_node(rn);
		route_unlock_node(rn);
		route_table_finish(table);
		XFREE(MTYPE_ZEBRA_SR_POLICY, policyRoot);
		XFREE(MTYPE_ZEBRA_SR_POLICY, srte_key_table);
	}
}

void zebra_sr_policy_delete_by_prefix(struct zebra_sr_policy *policy)
{
	struct route_node *rn;
	struct route_table *table;

	if (policy->node) {
		if (policy->status == ZEBRA_SR_POLICY_UP)
			zebra_sr_policy_deactivate(policy);

		table = policy->node->table;

		zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
					      policy->name,
					      ZEBRA_SR_POLICY_DOWN);

		if (!is_default_prefix(&policy->node->p)) {
			rn = policy->node;
			rn->info = NULL;
			XFREE(MTYPE_ZEBRA_SR_POLICY, policy);
			route_unlock_node(rn);
		} else {
			policy->type = 0;
			policy->status = ZEBRA_SR_POLICY_INIT;
			memset(&policy->binding_sid, 0, sizeof(mpls_label_t));
			memset(&policy->binding_v6_sid, 0,
			       sizeof(struct zapi_srte_binding_sid));
			memset(&policy->segment_list, 0,
			       sizeof(struct zapi_srte_tunnel));
			memset(&policy->srv6_segment_list, 0,
			       sizeof(struct zapi_srv6te_tunnel));
		}
		zebra_free_sr_table(table);
	} else {
		policy->status = ZEBRA_SR_POLICY_DOWN;
		zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
					      policy->name,
					      ZEBRA_SR_POLICY_DOWN);
		zebra_sr_policy_del(policy);
	}
}

static int zebra_sr_policy_label_update_walk(struct hash_bucket *hb, void *arg)
{
	struct zebra_sr_policy *policy;
	struct srte_table_key *srte_key_table = hb->data;
	struct route_table *table;
	struct route_node *rn;
	struct zebra_sr_policy_label_para *para = arg;

	if (!srte_key_table)
		return 0;

	table = srte_key_table->table;
	if (!table)
		return 0;

	for (rn = route_top(table); rn; rn = route_next(rn)) {
		policy = rn->info;
		if (!policy)
			continue;

		mpls_label_t next_hop_label;

		next_hop_label = policy->segment_list.labels[0];
		if (next_hop_label != para->label)
			continue;

		switch (para->mode) {
		case ZEBRA_SR_POLICY_LABEL_CREATED:
		case ZEBRA_SR_POLICY_LABEL_UPDATED:
		case ZEBRA_SR_POLICY_LABEL_REMOVED:
			zebra_sr_policy_validate(policy, NULL);
			break;
		}
	}

	return 0;
}

struct zebra_sr_policy *
zebra_find_sr_policy_by_flag(struct prefix *p, afi_t afi, uint32_t color,
			     uint8_t color_flag)
{
	struct zebra_sr_policy *policy = NULL;

	if (color_flag == ZEBRA_NHT_TYPE_SRTE_EXTRA_MATCH) {
		policy = zebra_sr_policy_lookup_by_prefix(p, color);
		if (!policy || policy->status != ZEBRA_SR_POLICY_UP)
			policy = NULL;
	} else if (color_flag == ZEBRA_NHT_TYPE_SRTE_VIA_DEFAULT_MATCH) {
		policy = zebra_sr_policy_match_by_prefix(p, color);
	} else if (color_flag == ZEBRA_NHT_TYPE_SRTE_VIA_NULL_MATCH) {
		struct prefix endpoint = {0};

		if (afi == AFI_IP)
			endpoint.family = AF_INET;
		else if (afi == AFI_IP6)
			endpoint.family = AF_INET6;
		policy = zebra_sr_policy_match_by_prefix(&endpoint, color);
	}

	return policy;
}

void zebra_srte_init(void)
{
	srte_table_hash = hash_create(srte_table_hash_key_make,
				      srte_table_hash_same,
				      "SRTE table Hash");
	srte_table_hash->max_size = 1000;

	hook_register(zserv_client_close, zebra_srte_client_close_cleanup);
}

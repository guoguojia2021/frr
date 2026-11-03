// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2020  NetDEF, Inc.
 */

#include <zebra.h>

#include "frrevent.h"
#include "log.h"
#include "lib_errors.h"
#include "if.h"
#include "prefix.h"
#include "zclient.h"
#include "network.h"
#include "stream.h"
#include "linklist.h"
#include "nexthop.h"
#include "vrf.h"
#include "typesafe.h"
#include "hash.h"
#include "srv6.h"

#include "pathd/pathd.h"
#include "pathd/path_ted.h"
#include "pathd/path_sbfd.h"
#include "pathd/path_zebra.h"
#include "lib/command.h"
#include "lib/link_state.h"

static int path_zebra_opaque_msg_handler(ZAPI_CALLBACK_ARGS);

struct zclient *zclient;
static struct zclient *zclient_sync;

/* Event to retry synch zapi setup for label-manager */
static struct event *t_sync_connect;

enum path_sync_level {
	PATH_SYNC_NONE = 0,
	PATH_SYNC_CONN,
	PATH_SYNC_HELLO,
	PATH_SYNC_DONE
};
static enum path_sync_level path_sync_client_level;

/* Global Variables */
bool g_has_router_id_v4 = false;
bool g_has_router_id_v6 = false;
struct in_addr g_router_id_v4;
struct in6_addr g_router_id_v6;
pthread_mutex_t g_router_id_v4_mtx = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_router_id_v6_mtx = PTHREAD_MUTEX_INITIALIZER;

/* SRv6 encapsulation source address learnt from zebra. */
struct ipaddr encap_source_address;

static struct hash *srv6_locators_hash;

static unsigned int locator_hash_key_make(const void *p)
{
	const struct srv6_locator *loc = p;
	return string_hash_make(loc->name);
}

static bool locator_hash_same(const void *p1, const void *p2)
{
	const struct srv6_locator *loc1 = p1;
	const struct srv6_locator *loc2 = p2;
	return strcmp(loc1->name, loc2->name) == 0;
}

static struct srv6_locator *locator_lookup_by_name(const char *name)
{
	struct srv6_locator tmp = {};

	if (!name || name[0] == '\0')
		return NULL;
	strlcpy(tmp.name, name, SRV6_LOCNAME_SIZE);
	return hash_lookup(srv6_locators_hash, &tmp);
}

bool path_validate_sids_by_locator_name(const char *loc_name, struct ipaddr *sid)
{
	struct srv6_locator *loc;
	struct prefix_ipv6 sid_pfx = {}, loc_pfx = {};

	if (!loc_name)
		return false;

	loc = locator_lookup_by_name(loc_name);
	if (!loc)
		return false;

	sid_pfx.family = AF_INET6;
	sid_pfx.prefixlen = loc->block_bits_length + loc->node_bits_length;
	sid_pfx.prefix = sid->ipaddr_v6;
	apply_mask_ipv6(&sid_pfx);

	loc_pfx.family = AF_INET6;
	loc_pfx.prefixlen = loc->block_bits_length + loc->node_bits_length;
	loc_pfx.prefix = loc->prefix.prefix;
	apply_mask_ipv6(&loc_pfx);

	return memcmp(&sid_pfx, &loc_pfx, sizeof(struct prefix_ipv6)) == 0;
}

/*
 * zebra only broadcasts a locator when it is created, so one that already
 * existed when pathd connected has to be pulled explicitly. The reply lands in
 * path_handle_locator_change(), which re-validates the binding SID and pushes
 * the policies that were held back.
 */
void path_zebra_request_locator(const char *name)
{
	if (!name)
		return;

	srv6_manager_get_locator(zclient, name);
}

void path_zebra_srv6_locators_walk(void (*func)(struct srv6_locator *, void *),
				   void *arg)
{
	struct srv6_locator *loc;
	struct hash_bucket *hb;
	unsigned int i;

	if (!srv6_locators_hash)
		return;

	for (i = 0; i < srv6_locators_hash->size; i++) {
		for (hb = srv6_locators_hash->index[i]; hb; hb = hb->next) {
			loc = hb->data;
			func(loc, arg);
		}
	}
}

/**
 * Gives the IPv4 router ID received from Zebra.
 *
 * @param router_id The in_addr strucure where to store the router id
 * @return true if the router ID was available, false otherwise
 */
bool get_ipv4_router_id(struct in_addr *router_id)
{
	bool retval = false;
	assert(router_id != NULL);
	pthread_mutex_lock(&g_router_id_v4_mtx);
	if (g_has_router_id_v4) {
		memcpy(router_id, &g_router_id_v4, sizeof(*router_id));
		retval = true;
	}
	pthread_mutex_unlock(&g_router_id_v4_mtx);
	return retval;
}

/**
 * Gives the IPv6 router ID received from Zebra.
 *
 * @param router_id The in6_addr strucure where to store the router id
 * @return true if the router ID was available, false otherwise
 */
bool get_ipv6_router_id(struct in6_addr *router_id)
{
	bool retval = false;
	assert(router_id != NULL);
	pthread_mutex_lock(&g_router_id_v6_mtx);
	if (g_has_router_id_v6) {
		memcpy(router_id, &g_router_id_v6, sizeof(*router_id));
		retval = true;
	}
	pthread_mutex_unlock(&g_router_id_v6_mtx);
	return retval;
}

static void pathd_zebra_send_srv6_encap_source_get(struct zclient *zc)
{
	struct stream *msg = zc->obuf;

	stream_reset(msg);
	zclient_create_header(msg, ZEBRA_SRV6_ENCAP_SOURCE_GET, VRF_DEFAULT);
	stream_putw_at(msg, 0, stream_get_endp(msg));
	/* Send requests. */
	zclient_send_message(zc);
}

static void path_zebra_connected(struct zclient *zclient)
{
	struct srte_policy *policy;

	zclient_send_reg_requests(zclient, VRF_DEFAULT);
	zclient_send_router_id_update(zclient, ZEBRA_ROUTER_ID_ADD, AFI_IP6,
				      VRF_DEFAULT);

	/* Ask zebra for the current SRv6 encap source address. */
	pathd_zebra_send_srv6_encap_source_get(zclient);

	/* Request locators for all policies that have a binding_locator */
	RB_FOREACH (policy, srte_policy_head, &srte_policies) {
		if (policy->binding_locator[0])
			path_zebra_request_locator(policy->binding_locator);
	}

	RB_FOREACH (policy, srte_policy_head, &srte_policies) {
		struct srte_candidate *candidate;
		struct srte_segment_list *segment_list;

		candidate = policy->best_candidate;
		if (!candidate)
			continue;

		segment_list = candidate->lsp->segment_list;
		if (!segment_list)
			continue;

		path_zebra_add_sr_policy(policy, segment_list);
	}
}

static int path_zebra_sr_policy_notify_status(ZAPI_CALLBACK_ARGS)
{
	struct zapi_sr_policy zapi_sr_policy;
	struct srte_policy *policy;
	struct srte_candidate *best_candidate_path;

	if (zapi_sr_policy_notify_status_decode(zclient->ibuf, &zapi_sr_policy))
		return -1;

	policy = srte_policy_find(zapi_sr_policy.color,
				  &zapi_sr_policy.endpoint);
	if (!policy)
		return -1;

	best_candidate_path = policy->best_candidate;
	if (!best_candidate_path)
		return -1;

	srte_candidate_status_update(best_candidate_path,
				     zapi_sr_policy.status);

	return 0;
}

/* Router-id update message from zebra. */
static int path_zebra_router_id_update(ZAPI_CALLBACK_ARGS)
{
	struct prefix pref;
	const char *family;
	char buf[PREFIX2STR_BUFFER];
	zebra_router_id_update_read(zclient->ibuf, &pref);
	if (pref.family == AF_INET) {
		pthread_mutex_lock(&g_router_id_v4_mtx);
		memcpy(&g_router_id_v4, &pref.u.prefix4,
		       sizeof(g_router_id_v4));
		g_has_router_id_v4 = true;
		inet_ntop(AF_INET, &g_router_id_v4, buf, sizeof(buf));
		pthread_mutex_unlock(&g_router_id_v4_mtx);
		family = "IPv4";
	} else if (pref.family == AF_INET6) {
		pthread_mutex_lock(&g_router_id_v6_mtx);
		memcpy(&g_router_id_v6, &pref.u.prefix6,
		       sizeof(g_router_id_v6));
		g_has_router_id_v6 = true;
		inet_ntop(AF_INET6, &g_router_id_v6, buf, sizeof(buf));
		pthread_mutex_unlock(&g_router_id_v6_mtx);
		family = "IPv6";
	} else {
		zlog_warn("Unexpected router ID address family for vrf %u: %u",
			  vrf_id, pref.family);
		return 0;
	}
	zlog_info("%s Router Id updated for VRF %u: %s", family, vrf_id, buf);
	return 0;
}

/**
 * Adds a segment routing policy to Zebra.
 *
 * @param policy The policy to add
 * @param segment_list The segment list for the policy
 */
void path_zebra_add_sr_policy(struct srte_policy *policy,
			      struct srte_segment_list *segment_list)
{
	struct zapi_sr_policy zp = {};
	struct srte_segment_entry *segment;

	zp.color = policy->color;
	zp.endpoint = policy->endpoint;
	strlcpy(zp.name, policy->name, sizeof(zp.name));
	zp.segment_list.type = ZEBRA_LSP_SRTE;
	zp.segment_list.local_label = policy->binding_sid;
	zp.segment_list.label_num = 0;
	RB_FOREACH (segment, srte_segment_entry_head, &segment_list->segments) {
		if (zp.segment_list.label_num >= MPLS_MAX_LABELS) {
			zlog_warn("SR-TE policy %s: segment list exceeds MPLS_MAX_LABELS (%d), truncating",
				  policy->name, MPLS_MAX_LABELS);
			break;
		}
		zp.segment_list.labels[zp.segment_list.label_num++] =
			segment->sid_value;
	}
	policy->status = SRTE_POLICY_STATUS_GOING_UP;

	(void)zebra_send_sr_policy(zclient, ZEBRA_SR_POLICY_SET, &zp);
}

/**
 * Deletes a segment policy from Zebra.
 *
 * @param policy The policy to remove
 */
void path_zebra_delete_sr_policy(struct srte_policy *policy)
{
	struct zapi_sr_policy zp = {};

	zp.color = policy->color;
	zp.endpoint = policy->endpoint;
	strlcpy(zp.name, policy->name, sizeof(zp.name));
	zp.segment_list.type = ZEBRA_LSP_SRTE;
	zp.segment_list.local_label = policy->binding_sid;
	zp.segment_list.label_num = 0;
	policy->status = SRTE_POLICY_STATUS_DOWN;

	(void)zebra_send_sr_policy(zclient, ZEBRA_SR_POLICY_DELETE, &zp);
}

static void path_zebra_encode_srv6_policy(struct zapi_sr_policy *zp,
					  struct srte_candidate_group *group)
{
	struct srte_candidate *cand;
	uint32_t idx;
	uint32_t cpath_max;

	if (!group)
		return;

	/* the last slot belongs to the implicit (hidden) candidate path */
	cpath_max = CHECK_FLAG(group->flags, F_CPATH_GROUP_HIDDEN)
			    ? ZEBRA_SID_LIST_MAX_NUM
			    : ZEBRA_SID_LIST_MAX_NUM - 1;

	idx = zp->srv6_tunnel.path_num;
	RB_FOREACH (cand, srte_candidate_pref_head, &group->candidate_paths) {
		struct srte_segment_list *sl;

		if (CHECK_FLAG(cand->flags, F_CANDIDATE_DELETED))
			continue;
		if (cand->detect_status == SRTE_DETECT_DOWN)
			continue;
		sl = cand->segment_list;
		if (!sl)
			continue;
		if (idx >= cpath_max) {
			zlog_warn("SR-TE(%s, %u): cpath count reaches max (%u), skip the remaining cpaths",
				  zp->name, zp->color, cpath_max);
			break;
		}

		strlcpy(zp->srv6_tunnel.sidlists[idx].sidlist_name, sl->name,
			sizeof(zp->srv6_tunnel.sidlists[idx].sidlist_name));
		zp->srv6_tunnel.sidlists[idx].weight = 1;
		zp->srv6_tunnel.sidlists[idx].my_discriminator =
			cand->my_discriminator;
		if (CHECK_FLAG(group->flags, F_CPATH_GROUP_BEST))
			zp->srv6_tunnel.sidlists[idx].flags |=
				SRV6_SID_LIST_BEST;
		if (CHECK_FLAG(group->flags, F_CPATH_GROUP_BACKUP))
			zp->srv6_tunnel.sidlists[idx].flags |=
				SRV6_SID_LIST_BACKUP;
		if (CHECK_FLAG(group->flags, F_CPATH_GROUP_HIDDEN))
			zp->srv6_tunnel.sidlists[idx].flags |=
				SRV6_SID_LIST_HIDDEN;
		idx++;
	}
	zp->srv6_tunnel.path_num = idx;
}

void path_zebra_add_srv6_policy(struct srte_policy *policy)
{
	struct zapi_sr_policy zp = {};
	struct srv6_locator *loc = NULL;

	zp.color = policy->color;
	zp.endpoint = policy->endpoint;
	strlcpy(zp.name, policy->name, sizeof(zp.name));
	zp.tunnel_type = SRTE_TUNNEL_TYPE_SRV6;
	zp.segment_list.local_label = policy->binding_sid;

	if (policy->binding_sid_valid)
		loc = locator_lookup_by_name(policy->binding_locator);

	if (loc) {
		char bsid_str[INET6_ADDRSTRLEN];

		zp.bsid.sid_v6 = policy->binding_v6_sid;
		zp.bsid.block_bits_length = loc->block_bits_length;
		zp.bsid.node_bits_length = loc->node_bits_length;
		zp.bsid.function_bits_length = loc->function_bits_length;
		zp.bsid.argument_bits_length = loc->argument_bits_length;
		zp.bsid.format = CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
					 ? SRV6_FORMAT_USID_3216
					 : SRV6_FORMAT_F1;
		zp.bsid.compress = true;

		ipaddr2str(&policy->binding_v6_sid, bsid_str, sizeof(bsid_str));
		PATH_POLICY_DEBUG(
			"SR-TE(%s, %u): sending BSID %s locator=%s lengths=%u/%u/%u/%u",
			policy->name, policy->color, bsid_str,
			loc->name, loc->block_bits_length,
			loc->node_bits_length, loc->function_bits_length,
			loc->argument_bits_length);
	} else {
		PATH_POLICY_DEBUG(
			"SR-TE(%s, %u): BSID not sent (valid=%d locator=%s loc=%p)",
			policy->name, policy->color,
			policy->binding_sid_valid,
			policy->binding_locator, loc);
	}

	path_zebra_encode_srv6_policy(&zp, policy->best_candidate_group);

	path_zebra_encode_srv6_policy(&zp, policy->backup_candidate_group);

	policy->status = SRTE_POLICY_STATUS_UP;

	PATH_POLICY_DEBUG(
		"SR-TE(%s, %u): add_srv6_policy path_num=%u",
		policy->name, policy->color, zp.srv6_tunnel.path_num);

	(void)zebra_send_sr_policy(zclient, ZEBRA_SRV6_POLICY_SET, &zp);
}

void path_zebra_delete_srv6_policy(struct srte_policy *policy)
{
	struct zapi_sr_policy zp = {};
	struct srv6_locator *loc = NULL;

	zp.color = policy->color;
	zp.endpoint = policy->endpoint;
	strlcpy(zp.name, policy->name, sizeof(zp.name));
	zp.tunnel_type = SRTE_TUNNEL_TYPE_SRV6;
	zp.srv6_tunnel.path_num = 0;

	if (policy->binding_sid_valid)
		loc = locator_lookup_by_name(policy->binding_locator);

	if (loc) {
		zp.bsid.sid_v6 = policy->binding_v6_sid;
		zp.bsid.block_bits_length = loc->block_bits_length;
		zp.bsid.node_bits_length = loc->node_bits_length;
		zp.bsid.function_bits_length = loc->function_bits_length;
		zp.bsid.argument_bits_length = loc->argument_bits_length;
		zp.bsid.format = CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
					 ? SRV6_FORMAT_USID_3216
					 : SRV6_FORMAT_F1;
		zp.bsid.compress = true;
	}

	policy->status = SRTE_POLICY_STATUS_DOWN;

	PATH_POLICY_DEBUG(
		"SR-TE(%s, %u): delete_srv6_policy", policy->name, policy->color);

	(void)zebra_send_sr_policy(zclient, ZEBRA_SRV6_POLICY_DELETE, &zp);
}

static void path_zebra_send_srv6_sidlist(int cmd,
					 struct srte_segment_list *segment_list)
{
	struct zapi_srv6_sidlist sidlist = {};
	struct srte_segment_entry *segment;

	strlcpy(sidlist.sidlist_name, segment_list->name,
		sizeof(sidlist.sidlist_name));

	RB_FOREACH (segment, srte_segment_entry_head, &segment_list->segments) {
		if (sidlist.segment_count >= ZEBRA_SID_INDEX_MAX_NUM) {
			zlog_warn("SR-TE segment-list %s: segment count exceeds max (%d), truncating",
				  segment_list->name, ZEBRA_SID_INDEX_MAX_NUM);
			break;
		}
		sidlist.segments[sidlist.segment_count].index = segment->index;
		sidlist.segments[sidlist.segment_count].sid_type =
			(enum zapi_srte_segment_sid_type)segment->sid_type;
		sidlist.segments[sidlist.segment_count].srv6_sid_value =
			segment->srv6_sid_value;
		sidlist.segment_count++;
	}

	(void)zebra_send_srv6_sidlist(zclient, cmd, &sidlist);
}

void path_zebra_add_srv6_sidlist(struct srte_segment_list *segment_list)
{
	path_zebra_send_srv6_sidlist(ZEBRA_SRV6_SIDLIST_SET, segment_list);
}

void path_zebra_delete_srv6_sidlist(struct srte_segment_list *segment_list)
{
	path_zebra_send_srv6_sidlist(ZEBRA_SRV6_SIDLIST_DELETE, segment_list);
}

/**
 * Allocates a label from Zebra's label manager.
 *
 * @param label the label to be allocated
 * @return 0 if the label has been allocated, -1 otherwise
 */
int path_zebra_request_label(mpls_label_t label)
{
	int ret;
	uint32_t start, end;

	ret = lm_get_label_chunk(zclient_sync, 0, label, 1, &start, &end);
	if (ret < 0) {
		zlog_warn("%s: error getting label range!", __func__);
		return -1;
	}

	return 0;
}

/**
 * Releases a previously allocated label from Zebra's label manager.
 *
 * @param label The label to release
 * @return 0 ifthe label has beel released, -1 otherwise
 */
void path_zebra_release_label(mpls_label_t label)
{
	int ret;

	ret = lm_release_label_chunk(zclient_sync, label, label);
	if (ret < 0)
		zlog_warn("%s: error releasing label range!", __func__);
}

/*
 * Initialize and connect the synchronous zclient session for the
 * label-manager. This is prepared to retry on error.
 */
static void path_zebra_label_manager_connect(struct event *event)
{
	if (path_sync_client_level == PATH_SYNC_NONE) {
		/* Connect to label manager. */
		if (zclient_socket_connect(zclient_sync) < 0) {
			zlog_warn("%s: error connecting synchronous zclient!",
				  __func__);
			event_add_timer(master, path_zebra_label_manager_connect,
					NULL, 1, &t_sync_connect);
			return;
		}
		set_nonblocking(zclient_sync->sock);

		path_sync_client_level = PATH_SYNC_CONN;
	}

	/* Send hello to notify zebra this is a synchronous client */
	if (path_sync_client_level == PATH_SYNC_CONN) {
		if (zclient_send_hello(zclient_sync) == ZCLIENT_SEND_FAILURE) {
			zlog_warn("%s: Error sending hello for synchronous zclient!",
				  __func__);
			event_add_timer(master, path_zebra_label_manager_connect,
					NULL, 1, &t_sync_connect);
			return;
		}

		path_sync_client_level = PATH_SYNC_HELLO;
	}

	if (path_sync_client_level == PATH_SYNC_HELLO) {
		if (lm_label_manager_connect(zclient_sync, 0) != 0) {
			zlog_warn("%s: error connecting to label manager!",
				  __func__);
			event_add_timer(master, path_zebra_label_manager_connect,
					NULL, 1, &t_sync_connect);
			return;
		}
		path_sync_client_level = PATH_SYNC_DONE;
	}
}

static int path_zebra_opaque_msg_handler(ZAPI_CALLBACK_ARGS)
{
	int ret = 0;
	struct stream *s;
	struct zapi_opaque_msg info;

	s = zclient->ibuf;

	if (zclient_opaque_decode(s, &info) != 0)
		return -1;

	switch (info.type) {
	case LINK_STATE_UPDATE:
	case LINK_STATE_SYNC:
		/* Start receiving ls data so cancel request sync timer */
		path_ted_timer_sync_cancel();

		struct ls_message *msg = ls_parse_msg(s);

		if (msg) {
			zlog_debug("%s: [rcv ted] ls (%s) msg (%s)-(%s) !",
				   __func__,
				   info.type == LINK_STATE_UPDATE
					   ? "LINK_STATE_UPDATE"
					   : "LINK_STATE_SYNC",
				   LS_MSG_TYPE_PRINT(msg->type),
				   LS_MSG_EVENT_PRINT(msg->event));
		} else {
			zlog_err(
				"%s: [rcv ted] Could not parse LinkState stream message.",
				__func__);
			return -1;
		}

		ret = path_ted_rcvd_message(msg);
		ls_delete_msg(msg);
		/* Update local configuration after process update. */
		path_ted_segment_list_refresh();
		break;
	default:
		zlog_debug("%s: [rcv ted] unknown opaque event (%d) !",
			   __func__, info.type);
		break;
	}

	return ret;
}

static void path_handle_locator_change(struct srv6_locator *loc, bool is_del)
{
	struct srte_policy *policy;
	int changed = 0;

	zlog_debug("Locator %s change event (is_del=%d) lengths=%u/%u/%u/%u",
		   loc->name, is_del, loc->block_bits_length,
		   loc->node_bits_length, loc->function_bits_length,
		   loc->argument_bits_length);

	RB_FOREACH (policy, srte_policy_head, &srte_policies) {
		bool old_valid;

		if (!policy->binding_locator[0] ||
		    strcmp(policy->binding_locator, loc->name) != 0)
			continue;

		old_valid = policy->binding_sid_valid;
		policy->binding_sid_valid =
			!is_del && path_validate_sids_by_locator_name(
					   loc->name, &policy->binding_v6_sid);

		zlog_debug("  policy %s: binding_sid_valid %d -> %d",
			   policy->name, old_valid,
			   policy->binding_sid_valid);

		if (!old_valid && !policy->binding_sid_valid)
			continue;

		changed++;
		SET_FLAG(policy->flags, F_POLICY_BINDING_SID_MODIFIED);
	}

	if (changed) {
		zlog_debug("  %d policies updated, applying changes", changed);
		srte_apply_changes();
	}
}

static int path_zebra_process_srv6_locator_add(ZAPI_CALLBACK_ARGS)
{
	struct srv6_locator *loc;
	struct srv6_locator *old_loc;

	loc = srv6_locator_alloc("");
	if (zapi_srv6_locator_decode(zclient->ibuf, loc) < 0) {
		srv6_locator_free(loc);
		return -1;
	}

	old_loc = locator_lookup_by_name(loc->name);
	if (!old_loc) {
		hash_get(srv6_locators_hash, loc, hash_alloc_intern);
		path_handle_locator_change(loc, false);
	} else if (memcmp(&old_loc->prefix, &loc->prefix,
			  sizeof(old_loc->prefix)) != 0 ||
		   old_loc->block_bits_length != loc->block_bits_length ||
		   old_loc->node_bits_length != loc->node_bits_length ||
		   old_loc->function_bits_length != loc->function_bits_length ||
		   old_loc->argument_bits_length != loc->argument_bits_length ||
		   old_loc->algonum != loc->algonum ||
		   old_loc->flags != loc->flags) {
		old_loc->prefix = loc->prefix;
		old_loc->block_bits_length = loc->block_bits_length;
		old_loc->node_bits_length = loc->node_bits_length;
		old_loc->function_bits_length = loc->function_bits_length;
		old_loc->argument_bits_length = loc->argument_bits_length;
		old_loc->algonum = loc->algonum;
		old_loc->flags = loc->flags;
		old_loc->sid_format = NULL;
		path_handle_locator_change(old_loc, false);
		srv6_locator_free(loc);
	} else {
		srv6_locator_free(loc);
	}

	return 0;
}

static int path_zebra_process_srv6_locator_delete(ZAPI_CALLBACK_ARGS)
{
	struct srv6_locator loc = {};
	struct srv6_locator *loctmp;

	if (zapi_srv6_locator_decode(zclient->ibuf, &loc) < 0)
		return -1;

	loctmp = locator_lookup_by_name(loc.name);
	if (loctmp) {
		hash_release(srv6_locators_hash, loctmp);
		srv6_locator_free(loctmp);
	}

	path_handle_locator_change(&loc, true);
	return 0;
}

static int path_zebra_srv6_encap_source_handle(ZAPI_CALLBACK_ARGS)
{
	struct stream *msg = zclient->ibuf;
	struct zapi_srv6_encap_source_info info = {};

	if (zclient_srv6_encap_source_info_decode(msg, &info) == -1)
		return -1;

	switch (cmd) {
	case ZEBRA_SRV6_ENCAP_SOURCE_ADD:
		/* An all-zero address means the encap source is not
		 * configured; treat it as unset.
		 */
		if (IPV6_ADDR_SAME(&info.src, &in6addr_any)) {
			encap_source_address.ipa_type = IPADDR_NONE;
			memset(&encap_source_address.ipaddr_v6, 0,
			       sizeof(encap_source_address.ipaddr_v6));
			break;
		}
		encap_source_address.ipa_type = IPADDR_V6;
		encap_source_address.ipaddr_v6 = info.src;
		break;
	case ZEBRA_SRV6_ENCAP_SOURCE_DEL:
		encap_source_address.ipa_type = IPADDR_NONE;
		memset(&encap_source_address.ipaddr_v6, 0,
		       sizeof(encap_source_address.ipaddr_v6));
		break;
	default:
		zlog_warn("%s invalid message type %u", __func__, cmd);
		return -1;
	}

	/* Reinstall sbfd sessions with the new outer source address. */
	sbfd_sip_update_by_srv6_config();
	srte_apply_changes();
	return 0;
}

static zclient_handler *const path_handlers[] = {
	[ZEBRA_SR_POLICY_NOTIFY_STATUS] = path_zebra_sr_policy_notify_status,
	[ZEBRA_ROUTER_ID_UPDATE] = path_zebra_router_id_update,
	[ZEBRA_OPAQUE_MESSAGE] = path_zebra_opaque_msg_handler,
	[ZEBRA_SRV6_LOCATOR_ADD] = path_zebra_process_srv6_locator_add,
	[ZEBRA_SRV6_LOCATOR_DELETE] = path_zebra_process_srv6_locator_delete,
	[ZEBRA_SRV6_ENCAP_SOURCE_ADD] = path_zebra_srv6_encap_source_handle,
	[ZEBRA_SRV6_ENCAP_SOURCE_DEL] = path_zebra_srv6_encap_source_handle,
};

/**
 * Initializes Zebra asynchronous connection.
 *
 * @param master The master thread
 */
void path_zebra_init(struct event_loop *master)
{
	srv6_locators_hash = hash_create(locator_hash_key_make, locator_hash_same,
					 "pathd SRv6 locators");

	/* Initialize asynchronous zclient. */
	zclient = zclient_new(master, &zclient_options_default, path_handlers,
			      array_size(path_handlers));
	zclient_init(zclient, ZEBRA_ROUTE_SRTE, 0, &pathd_privs);
	zclient->zebra_connected = path_zebra_connected;

	/* Initialize special zclient for synchronous message exchanges. */
	zclient_sync = zclient_new(master, &zclient_options_sync, NULL, 0);
	zclient_sync->sock = -1;
	zclient_sync->redist_default = ZEBRA_ROUTE_SRTE;
	zclient_sync->instance = 1;
	zclient_sync->privs = &pathd_privs;

	/* Connect to the LM. */
	t_sync_connect = NULL;
	path_zebra_label_manager_connect(NULL);
}

void path_zebra_stop(void)
{
	hash_clean(srv6_locators_hash, (void (*)(void *))srv6_locator_free);
	hash_free(srv6_locators_hash);
	srv6_locators_hash = NULL;

	zclient_stop(zclient);
	zclient_free(zclient);
	event_cancel(&t_sync_connect);
	zclient_stop(zclient_sync);
	zclient_free(zclient_sync);
}

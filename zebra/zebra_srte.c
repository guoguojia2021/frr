// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra SR-TE code
 * Copyright (C) 2020  NetDEF, Inc.
 */

#include <zebra.h>

#include "lib/prefix.h"
#include "lib/zclient.h"
#include "lib/lib_errors.h"
#include "lib/nexthop.h"

#include "zebra/rib.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_srte.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zapi_msg.h"
#include "zebra/debug.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_srv6.h"

DEFINE_MTYPE(ZEBRA, ZEBRA_SR_POLICY, "SR Policy");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_SRV6_SIDLIST, "Zebra Srv6 SidList");

struct hash *srte_table_hash;

static void zebra_sr_policy_deactivate(struct zebra_sr_policy *policy);
static int zebra_sr_policy_label_update_walk(struct hash_bucket *hb, void *arg);
static void zebra_nhg_srv6_add_sidlist(struct nhg_hash_entry *nhe,
				       struct zebra_sr_policy *policy,
				       uint8_t path_num, struct nexthop *nexthop,
				       bool skip_depend);
static void zebra_nhg_srv6_del_sidlist_single(struct nhg_hash_entry *nhe,
					      struct zebra_sr_policy *policy,
					      uint8_t path_num,
					      struct nexthop *nexthop,
					      bool skip_depend);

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

static void zebra_sr_policy_detach_rnh(struct zebra_sr_policy *policy)
{
	struct rnh *rnh;

	frr_each (rnh_srte_list, &policy->nht, rnh) {
		if (rnh->policy == policy)
			rnh->policy = NULL;
	}
	frr_each (rnh_backup_srte_list, &policy->backup_nht, rnh) {
		if (rnh->backup_policy == policy)
			rnh->backup_policy = NULL;
	}
}

void zebra_sr_policy_del(struct zebra_sr_policy *policy)
{
	if (policy->status == ZEBRA_SR_POLICY_UP)
		zebra_sr_policy_deactivate(policy);

	/* Detach RNHs before the policy disappears, otherwise they keep a
	 * dangling pointer and zebra_free_rnh() dereferences freed memory. */
	zebra_sr_policy_detach_rnh(policy);
	rnh_srte_list_fini(&policy->nht);
	rnh_backup_srte_list_fini(&policy->backup_nht);

	RB_REMOVE(zebra_sr_policy_instance_head, &zebra_sr_policy_instances,
		  policy);
	XFREE(MTYPE_ZEBRA_SR_POLICY, policy);
}

struct zebra_sr_policy *zebra_sr_policy_find(uint32_t color,
					     struct prefix *endpoint)
{
	struct zebra_sr_policy policy = {};
	struct zebra_sr_policy *found;

	policy.color = color;
	prefix_copy(&policy.endpoint, endpoint);
	found = RB_FIND(zebra_sr_policy_instance_head,
			&zebra_sr_policy_instances, &policy);
	return found;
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

static struct nhg_hash_entry *
zebra_find_pic_nhe(struct zebra_sr_policy *policy, struct rnh *rnh, bool backup)
{
	struct nexthop *nh = NULL;
	struct nhg_hash_entry lookup = {0};
	struct nhg_hash_entry *pic_nhe = NULL;
	vrf_id_t vrf_id;
	struct prefix *p;
	int ret;

	if (!policy || !policy->zvrf || !policy->zvrf->vrf || !rnh || !rnh->node)
		return NULL;

	vrf_id = rnh->vrf_id;
	p = &rnh->node->p;

	/* Use a temporary nhe to find pic nh */
	lookup.type = ZEBRA_ROUTE_NHG;
	lookup.vrf_id = policy->zvrf->vrf->vrf_id;
	SET_FLAG(lookup.flags, NEXTHOP_GROUP_PIC_NHT);
	SET_FLAG(lookup.flags, NEXTHOP_GROUP_SEGMENTLIST);
	if (CHECK_FLAG(policy->flags, ZEBRA_SR_POLICY_FLAG_COLOR_ONLY))
		SET_FLAG(lookup.flags, NEXTHOP_GROUP_COLOR_ONLY);

	switch (p->family) {
	case AF_INET:
		nh = nexthop_from_ipv4_segment_list(&p->u.prefix4, vrf_id);
		lookup.afi = AFI_IP;
		break;
	case AF_INET6:
		nh = nexthop_from_ipv6_segment_list(&p->u.prefix6, vrf_id);
		lookup.afi = AFI_IP6;
		break;
	default:
		return NULL;
	}

	if (backup) {
		nh->srte_color_flag = rnh->srte_backup_color_flag;
		nh->srte_color = rnh->srte_backup_color;
	} else {
		nh->srte_color_flag = rnh->srte_color_flag;
		nh->srte_color = rnh->srte_color;
	}
	SET_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE);
	if (CHECK_FLAG(policy->flags, ZEBRA_SR_POLICY_FLAG_COLOR_ONLY))
		SET_FLAG(nh->flags, NEXTHOP_FLAG_COLOR_ONLY);

	ret = nexthop_group_add_sorted_nodup(&lookup.nhg, nh);
	if (!ret) {
		nexthop_free(nh);
		return NULL;
	}

	if (IS_ZEBRA_DEBUG_SRV6) {
		char rnh_str[PREFIX_STRLEN];

		prefix2str(&rnh->node->p, rnh_str, sizeof(rnh_str));
		zlog_debug("%s: lookup flags 0x%x afi %u rnh %s color %u flag %u",
			  __func__, lookup.flags, lookup.afi, rnh_str,
			  nh->srte_color, nh->srte_color_flag);
	}

	pic_nhe = hash_lookup(zrouter.nhgs, &lookup);
	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: lookup result pic_nhe %s (id %u)", __func__,
			  pic_nhe ? "found" : "not found",
			  pic_nhe ? pic_nhe->id : 0);

	if (lookup.nhg.nexthop)
		nexthops_free(lookup.nhg.nexthop);

	return pic_nhe;
}

/* ------------------------------------------------------------------------- */
/* SRv6 segment-list nexthop mutation helpers                                */
/*                                                                           */
/* These functions operate on the resolved nexthop list hanging off a base   */
/* recursive nexthop. Each resolved nexthop represents one segment-list path */
/* (sidlist_name) that should be applied to the base next-hop.               */
/* ------------------------------------------------------------------------- */

/*
 * Add or remove a resolved SRv6 segment-list nexthop under a base recursive
 * nexthop.
 *
 * add=true : create a new resolved nexthop carrying sidlist_name and flags;
 *            if an identical sidlist already exists, set *skip_depend and
 *            return NULL.
 * add=false: remove the matching resolved nexthop and return it (caller frees).
 */
static struct nexthop *
zebra_nhg_srv6_add_del_nexthop(struct nexthop *nexthop, char *sidlist_name,
			       uint32_t discriminator, bool add,
			       bool *skip_depend, bool is_backup, bool is_hidden)
{
	struct nexthop *resolved_hop = NULL;
	struct nexthop *exist_hop = NULL;
	char buf[NEXTHOP_STRLEN];

	if (IS_ZEBRA_DEBUG_NHG_DETAIL)
		zlog_debug("%s: nexthop %s add %s sidlist_name %s(%u)",
			   __func__,
			   nexthop2str(nexthop, buf, sizeof(buf)),
			   add ? "true" : "false", sidlist_name, discriminator);

	if (!add) {
		/* Delete path: find by sidlist_name directly, no allocation */
		for (exist_hop = nexthop->resolved; exist_hop;
		     exist_hop = exist_hop->next) {
			if (strncmp(exist_hop->sidlist_name, sidlist_name,
				    sizeof(exist_hop->sidlist_name)) == 0)
				break;
		}

		if (exist_hop) {
			nexthop_del(&nexthop->resolved, exist_hop);
			if (IS_ZEBRA_DEBUG_SRV6)
				zlog_debug("%s: sidlist %s removed",
					   __func__, sidlist_name);
		} else if (IS_ZEBRA_DEBUG_SRV6) {
			zlog_debug("%s: sidlist %s not found for removal",
				   __func__, sidlist_name);
		}
		return exist_hop;
	}

	/* Add path: check for existing sidlist first */
	for (exist_hop = nexthop->resolved; exist_hop; exist_hop = exist_hop->next) {
		if (strncmp(exist_hop->sidlist_name, sidlist_name,
			    sizeof(exist_hop->sidlist_name)) == 0)
			break;
	}

	if (exist_hop) {
		if (IS_ZEBRA_DEBUG_NHT)
			zlog_debug("nexthop sidlist %s already exists",
				   sidlist_name);
		if (IS_ZEBRA_DEBUG_SRV6)
			zlog_debug("%s: sidlist %s already exists, skip depend",
				   __func__, sidlist_name);
		*skip_depend = true;
		return NULL;
	}

	resolved_hop = nexthop_new();
	nexthop_copy_no_recurse(resolved_hop, nexthop, nexthop);

	strlcpy(resolved_hop->sidlist_name, sidlist_name,
		sizeof(resolved_hop->sidlist_name));

	resolved_hop->my_discriminator = discriminator;
	resolved_hop->flags = 0;
	SET_FLAG(resolved_hop->flags, NEXTHOP_FLAG_ACTIVE);
	SET_FLAG(resolved_hop->flags, NEXTHOP_FLAG_SRV6_TUNNEL);
	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_DUPLICATE))
		SET_FLAG(resolved_hop->flags, NEXTHOP_FLAG_DUPLICATE);
	if (is_backup)
		SET_FLAG(resolved_hop->flags, NEXTHOP_FLAG_IS_BACKUP);
	if (is_hidden)
		SET_FLAG(resolved_hop->flags, NEXTHOP_FLAG_IS_HIDDEN);

	_nexthop_add_sorted(&nexthop->resolved, resolved_hop);
	SET_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE);

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: sidlist %s added, recursive set",
			   __func__, sidlist_name);

	return resolved_hop;
}

/*
 * Update discriminator and backup/hidden flags on an existing resolved nexthop.
 * Called when a sidlist is updated (not added or deleted).
 */
static void zebra_nhg_srv6_update_nexthop_content(struct nexthop *nexthop,
						   uint32_t discriminator,
						   bool is_backup,
						   bool is_hidden)
{
	if (nexthop == NULL)
		return;

	if (IS_ZEBRA_DEBUG_NHG_DETAIL) {
		if (nexthop->type == NEXTHOP_TYPE_IPV4)
			zlog_debug("%s: update nexthop %pI4 color %d sidlist %s backup %s",
				   __func__, &nexthop->gate.ipv4,
				   nexthop->srte_color, nexthop->sidlist_name,
				   is_backup ? "true" : "false");
		else
			zlog_debug("%s: update nexthop %pI6 color %d sidlist %s backup %s",
				   __func__, &nexthop->gate.ipv6,
				   nexthop->srte_color, nexthop->sidlist_name,
				   is_backup ? "true" : "false");
	}

	nexthop->my_discriminator = discriminator;

	if (is_backup)
		SET_FLAG(nexthop->flags, NEXTHOP_FLAG_IS_BACKUP);
	else
		UNSET_FLAG(nexthop->flags, NEXTHOP_FLAG_IS_BACKUP);

	if (is_hidden)
		SET_FLAG(nexthop->flags, NEXTHOP_FLAG_IS_HIDDEN);
	else
		UNSET_FLAG(nexthop->flags, NEXTHOP_FLAG_IS_HIDDEN);
}

/*
 * Update all resolved nexthops that match the given sidlist_name.
 * Iterates through resolved nexthops and updates discriminator/flags.
 * Returns false when no resolved nexthop carries that name.
 */
static bool zebra_nhg_srv6_update_nexthop_resolved(struct nexthop *nexthop,
						    char *sidlist_name,
						    uint32_t discriminator,
						    bool is_backup,
						    bool is_hidden)
{
	struct nexthop *nh = NULL;
	bool found = false;

	for (nh = nexthop->resolved; nh; nh = nh->next) {
		if (strncmp(nh->sidlist_name, sidlist_name,
			    sizeof(nh->sidlist_name)) == 0) {
			zebra_nhg_srv6_update_nexthop_content(nh, discriminator,
							      is_backup,
							      is_hidden);
			found = true;
		}
	}

	return found;
}

/* ------------------------------------------------------------------------- */
/* SRv6 dependency propagation helpers                                       */
/*                                                                           */
/* nhg_srv6_depends:     NHEs that this NHE depends on (its segment-lists).  */
/* nhg_srv6_dependents:  NHEs that depend on this NHE (resolved sidlists).   */
/*                                                                           */
/* When a sidlist is updated, both trees must receive the new discriminator/ */
/* backup/hidden flags so that all paths referencing the same endpoint/color */
/* stay consistent.                                                          */
/* ------------------------------------------------------------------------- */

/*
 * Propagate sidlist flag changes to NHEs this NHE depends on.
 */
static void zebra_nhg_srv6_update_depend(struct nhg_hash_entry *nhe,
					  struct nexthop *nexthop,
					  char *policy_sid_name,
					  uint32_t discriminator,
					  bool is_backup, bool is_hidden)
{
	struct nexthop *nh = NULL;
	struct nhg_connected *rb_node_dep = NULL;

	frr_each_safe (nhg_connected_tree, &nhe->nhg_srv6_depends, rb_node_dep) {
		for (nh = rb_node_dep->nhe->nhg.nexthop; nh; nh = nh->next) {
			bool matches = false;

			if (nh->type == NEXTHOP_TYPE_IPV4) {
				matches = IPV4_ADDR_SAME(&nh->gate.ipv4,
							 &nexthop->gate.ipv4);
			} else if (nh->type == NEXTHOP_TYPE_IPV6) {
				matches = IPV6_ADDR_SAME(&nh->gate.ipv6,
							 &nexthop->gate.ipv6);
			}

			if (nh->srte_color != nexthop->srte_color)
				matches = false;

			if (!matches)
				continue;

			if (IS_ZEBRA_DEBUG_NHG_DETAIL) {
				if (nh->type == NEXTHOP_TYPE_IPV4)
					zlog_debug("%s: nhe id %d update nexthop %pI4 color %d sidlist %s backup %s",
						   __func__, nhe->id,
						   &nh->gate.ipv4,
						   nh->srte_color,
						   policy_sid_name,
						   is_backup ? "true"
							     : "false");
				else
					zlog_debug("%s: nhe id %d update nexthop %pI6 color %d sidlist %s backup %s",
						   __func__, nhe->id,
						   &nh->gate.ipv6,
						   nh->srte_color,
						   policy_sid_name,
						   is_backup ? "true"
							     : "false");
			}

			if (strncmp(nh->sidlist_name, policy_sid_name,
				    sizeof(nh->sidlist_name)) == 0) {
				zebra_nhg_srv6_update_nexthop_content(
					nh, discriminator, is_backup, is_hidden);
				return;
			}
		}
	}
}

/*
 * Propagate sidlist flag changes to NHEs that depend on this NHE.
 */
static void zebra_nhg_srv6_update_dependent(struct nhg_hash_entry *nhe,
					     struct nexthop *nexthop,
					     char *policy_sid_name,
					     uint32_t discriminator,
					     bool is_backup, bool is_hidden)
{
	struct nexthop *nh = NULL;
	struct nexthop *nh_res = NULL;
	struct nhg_connected *rb_node_depent = NULL;

	frr_each_safe (nhg_connected_tree, &nhe->nhg_srv6_dependents,
		       rb_node_depent) {
		for (nh = rb_node_depent->nhe->nhg.nexthop; nh; nh = nh->next) {
			bool matches = false;

			if (nh->type == NEXTHOP_TYPE_IPV4) {
				matches = IPV4_ADDR_SAME(&nh->gate.ipv4,
							 &nexthop->gate.ipv4);
			} else if (nh->type == NEXTHOP_TYPE_IPV6) {
				matches = IPV6_ADDR_SAME(&nh->gate.ipv6,
							 &nexthop->gate.ipv6);
			}

			if (nh->srte_color != nexthop->srte_color)
				matches = false;

			if (!matches)
				continue;

			if (IS_ZEBRA_DEBUG_NHG_DETAIL) {
				if (nh->type == NEXTHOP_TYPE_IPV4)
					zlog_debug("%s: nhe id %d update nexthop %pI4 color %d sidlist %s backup %s",
						   __func__, nhe->id,
						   &nh->gate.ipv4,
						   nh->srte_color,
						   policy_sid_name,
						   is_backup ? "true"
							     : "false");
				else
					zlog_debug("%s: nhe id %d update nexthop %pI6 color %d sidlist %s backup %s",
						   __func__, nhe->id,
						   &nh->gate.ipv6,
						   nh->srte_color,
						   policy_sid_name,
						   is_backup ? "true"
							     : "false");
			}

			for (nh_res = nh->resolved; nh_res;
			     nh_res = nexthop_next_no_upward(nh_res)) {
				if (strncmp(nh_res->sidlist_name,
					    policy_sid_name,
					    sizeof(nh_res->sidlist_name)) ==
				    0) {
					zebra_nhg_srv6_update_nexthop_content(
						nh_res, discriminator, is_backup,
						is_hidden);
					continue;
				}
			}
		}
	}
}

/*
 * Apply one UPDATE-flagged sidlist path to a base recursive nexthop and its
 * dependency trees. When skip_depend is set, only the resolved nexthop list
 * is touched; dependency NHEs are left alone because this is a dependent NHE
 * or a resolved segment-list child.
 */
static void zebra_nhg_srv6_update_sidlist(struct nhg_hash_entry *nhe,
					   struct zebra_sr_policy *policy,
					   uint8_t path_num,
					   struct nexthop *nexthop,
					   bool skip_depend)
{
	uint32_t discriminator = 0;
	bool is_backup = false;
	bool is_hidden = false;
	char *policy_sid_name = NULL;

	policy_sid_name =
		policy->srv6_segment_list.sidlists[path_num].sidlist_name;
	discriminator =
		policy->srv6_segment_list.sidlists[path_num].my_discriminator;
	if (CHECK_FLAG(policy->srv6_segment_list.sidlists[path_num].flags,
		       SRV6_SID_LIST_BACKUP))
		is_backup = true;
	if (CHECK_FLAG(policy->srv6_segment_list.sidlists[path_num].flags,
		       SRV6_SID_LIST_HIDDEN))
		is_hidden = true;

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: nhe id %d color %u path %u sidlist %s skip_depend %s",
			   __func__, nhe->id, policy->color, path_num,
			   policy_sid_name,
			   skip_depend ? "true" : "false");

	/*
	 * Updating only re-flags a child that is already there. Withdrawing the
	 * policy and re-adding it can leave this sidlist without one, so fall
	 * back to the add path instead of dropping the segment-list.
	 */
	if (!zebra_nhg_srv6_update_nexthop_resolved(nexthop, policy_sid_name,
						    discriminator, is_backup,
						    is_hidden)) {
		zebra_nhg_srv6_add_sidlist(nhe, policy, path_num, nexthop,
					   skip_depend);
		return;
	}

	if (skip_depend)
		return;

	zebra_nhg_srv6_update_depend(nhe, nexthop, policy_sid_name,
				     discriminator, is_backup, is_hidden);
	zebra_nhg_srv6_update_dependent(nhe, nexthop, policy_sid_name,
					discriminator, is_backup, is_hidden);
	nhe->uptime = monotime(NULL);
}

/*
 * Dispatcher: walk the new sidlist paths and invoke add or update according
 * to the per-path SRV6_SID_LIST_ADD / SRV6_SID_LIST_UPDATE flags set by
 * zebra_srv6_policy_check_update. Paths carrying neither flag are unchanged.
 */
static void
zebra_nhg_srv6_sidlists_add_and_update(struct nhg_hash_entry *nhe,
				       struct zebra_sr_policy *policy,
				       struct nexthop *nexthop,
				       bool skip_depend)
{
	uint8_t path_num = 0;
	char endpoint[PREFIX_STRLEN];

	prefix2str(&policy->node->p, endpoint, sizeof(endpoint));

	for (path_num = 0; path_num < policy->srv6_segment_list.path_num;
	     path_num++) {
		if (CHECK_FLAG(policy->srv6_segment_list.sidlists[path_num].flags,
			       SRV6_SID_LIST_ADD)) {
			zebra_nhg_srv6_add_sidlist(nhe, policy, path_num,
						    nexthop, skip_depend);
			continue;
		}
		if (CHECK_FLAG(policy->srv6_segment_list.sidlists[path_num].flags,
			       SRV6_SID_LIST_UPDATE)) {
			zebra_nhg_srv6_update_sidlist(nhe, policy, path_num,
						      nexthop, skip_depend);
			continue;
		}
		if (IS_ZEBRA_DEBUG_NHG_DETAIL)
			zlog_debug("%s: nhe id %d endpoint %s color %u sidlist %s not change",
				   __func__, nhe->id, endpoint, policy->color,
				   policy->srv6_segment_list.sidlists[path_num].sidlist_name);
	}
}

/*
 * Add one new sidlist path to a base recursive nexthop and, unless skipped,
 * create/update the per-sidlist dependency NHE in nhg_srv6_depends.
 */
static void zebra_nhg_srv6_add_sidlist(struct nhg_hash_entry *nhe,
				       struct zebra_sr_policy *policy,
				       uint8_t path_num,
				       struct nexthop *nexthop,
				       bool skip_depend)
{
	struct nexthop *add_hop = NULL;
	char *policy_sid_name = NULL;
	bool color_only = false;
	uint32_t discriminator = 0;
	bool is_backup = false;
	bool is_hidden = false;

	if (!nhe || !policy || !nexthop) {
		zlog_err("%s: NULL parameter (nhe=%p, policy=%p, nexthop=%p)",
			 __func__, nhe, policy, nexthop);
		return;
	}

	if (path_num >= policy->srv6_segment_list.path_num) {
		zlog_err("%s: path_num %u out of range (max %u)",
			 __func__, path_num,
			 policy->srv6_segment_list.path_num);
		return;
	}

	policy_sid_name =
		policy->srv6_segment_list.sidlists[path_num].sidlist_name;

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: nhe id %d color %u path %u sidlist %s skip_depend %s",
			   __func__, nhe->id, policy->color, path_num,
			   policy_sid_name,
			   skip_depend ? "true" : "false");
	discriminator =
		policy->srv6_segment_list.sidlists[path_num].my_discriminator;
	if (CHECK_FLAG(policy->srv6_segment_list.sidlists[path_num].flags,
		       SRV6_SID_LIST_BACKUP))
		is_backup = true;
	if (CHECK_FLAG(policy->srv6_segment_list.sidlists[path_num].flags,
		       SRV6_SID_LIST_HIDDEN))
		is_hidden = true;

	add_hop = zebra_nhg_srv6_add_del_nexthop(nexthop, policy_sid_name,
						 discriminator, true,
						 &skip_depend, is_backup,
						 is_hidden);

	if (skip_depend) {
		if (IS_ZEBRA_DEBUG_NHG_DETAIL)
			zlog_debug("%s: nhe id %d add nexthop skip:%s",
				   __func__, nhe->id,
				   skip_depend ? "true" : "false");
		return;
	}

	if (!add_hop) {
		zlog_err("%s: Failed to create nexthop for sidlist %s",
			 __func__, policy_sid_name);
		return;
	}

	if (CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_COLOR_ONLY))
		color_only = true;

	if (add_hop->type == NEXTHOP_TYPE_IPV4)
		handle_recursive_srv6_depend(&nhe->nhg_srv6_depends, add_hop,
					     AFI_IP, nhe->type, true,
					     color_only);
	else
		handle_recursive_srv6_depend(&nhe->nhg_srv6_depends, add_hop,
					     AFI_IP6, nhe->type, true,
					     color_only);

	zebra_nhg_srv6_depends_assign(nhe, &nhe->nhg_srv6_depends);
	nhe->uptime = monotime(NULL);
}

/*
 * Remove all sidlist paths marked SRV6_SID_LIST_DEL from the base recursive
 * nexthop and their associated dependency NHEs.
 */
static void zebra_nhg_srv6_del_sidlist(struct nhg_hash_entry *nhe,
                                       struct zebra_sr_policy *policy,
                                       struct nexthop *nexthop,
                                       bool skip_depend)
{
	uint8_t path_num = 0;

	for (path_num = 0;
	     path_num < policy->srv6_segment_list.path_num_old; path_num++) {
		if (!CHECK_FLAG(
			    policy->srv6_segment_list.sidlists_old[path_num].flags,
			    SRV6_SID_LIST_DEL))
			continue;

		zebra_nhg_srv6_del_sidlist_single(nhe, policy, path_num,
						  nexthop, skip_depend);
	}
	nhe->uptime = monotime(NULL);
}

/*
 * Remove a single sidlist path. If dependency handling is not skipped, drop
 * the reference count of matching dependency NHEs in a two-phase pass so that
 * iterator invalidation from cascading release is avoided.
 */
static void zebra_nhg_srv6_del_sidlist_single(struct nhg_hash_entry *nhe,
                                              struct zebra_sr_policy *policy,
                                              uint8_t path_num,
                                              struct nexthop *nexthop,
                                              bool skip_depend)
{
	struct nexthop *del_hop = NULL;
	struct nhg_connected *rb_node_dep = NULL;
	char *policy_sid_name = NULL;
	char *node_sid_name = NULL;
	uint32_t discriminator = 0;
	uint32_t depends_count = 0;
	uint32_t dec_count = 0;
	struct nhg_hash_entry **to_decrement = NULL;

	policy_sid_name = policy->srv6_segment_list
				  .sidlists_old[path_num]
				  .sidlist_name;
	discriminator = policy->srv6_segment_list.sidlists_old[path_num].my_discriminator;
	del_hop = zebra_nhg_srv6_add_del_nexthop(nexthop, policy_sid_name,
		                                 discriminator, false,
		                                 &skip_depend, false, false);

	if (del_hop == NULL)
		return;

	if (IS_ZEBRA_DEBUG_NHG_DETAIL) {
		if (del_hop->type == NEXTHOP_TYPE_IPV4)
			zlog_debug("%s:nhe id %d delete nexthop %pI4 color %d",
				   __func__, nhe->id,
				   &del_hop->gate.ipv4,
				   nexthop->srte_color);
		else
			zlog_debug("%s:nhe id %d delete nexthop %pI6 color %d",
				   __func__, nhe->id,
				   &del_hop->gate.ipv6,
				   nexthop->srte_color);
	}

	nexthop_free(del_hop);

	if (skip_depend) {
		if (IS_ZEBRA_DEBUG_NHG_DETAIL)
			zlog_debug("%s: nhe id %d del nexthop skip:%s",
				   __func__, nhe->id,
				   skip_depend ? "true" : "false");
		return;
	}

	/*
	 * Two-phase: collect matching NHEs first, then decrement.
	 * Avoids iterator invalidation if decrement triggers
	 * cascading release that modifies nhg_srv6_depends.
	 */
	if (IS_ZEBRA_DEBUG_NHG_DETAIL)
		zlog_debug("%s: nhe %p (%u), sidlist='%s'",
			   __func__, nhe, nhe->id, policy_sid_name);

	frr_each_safe (nhg_connected_tree, &nhe->nhg_srv6_depends, rb_node_dep)
		depends_count++;

	if (IS_ZEBRA_DEBUG_NHG_DETAIL)
		zlog_debug("%s: nhe %u has %u srv6 depends total",
			   __func__, nhe->id, depends_count);

	to_decrement = XCALLOC(MTYPE_TMP,
			       depends_count * sizeof(*to_decrement));

	frr_each_safe (nhg_connected_tree, &nhe->nhg_srv6_depends, rb_node_dep) {
		node_sid_name = rb_node_dep->nhe->nhg.nexthop->sidlist_name;

		if (memcmp(node_sid_name, policy_sid_name,
			   SRTE_SEGMENTLIST_NAME_MAX_LENGTH) == 0) {
			to_decrement[dec_count++] = rb_node_dep->nhe;
			if (IS_ZEBRA_DEBUG_NHG_DETAIL)
				zlog_debug("%s: matched depend %p (%u) "
					   "sidlist='%s'",
					   __func__,
					   rb_node_dep->nhe,
					   rb_node_dep->nhe->id,
					   node_sid_name);
		}
	}

	if (IS_ZEBRA_DEBUG_NHG_DETAIL)
		zlog_debug("%s: collected %u NHEs for decrement",
			   __func__, dec_count);

	for (uint32_t i = 0; i < dec_count; i++) {
		if (IS_ZEBRA_DEBUG_NHG_DETAIL)
			zlog_debug("%s: decrementing ref for nhe %p (%u), "
				   "current srv6_ref=%d",
				   __func__, to_decrement[i],
				   to_decrement[i]->id,
				   to_decrement[i]->srv6_ref);
		zebra_nhg_srv6_decrement_ref(to_decrement[i]);
	}

	XFREE(MTYPE_TMP, to_decrement);
	nhe->uptime = monotime(NULL);
}

/*
 * Check whether a top-level nexthop matches the RNH endpoint and SR color.
 * Family mismatch silently returns false.
 */
static bool srv6_nexthop_matches_rnh(const struct nexthop *nexthop,
				     const struct rnh *rnh, uint32_t color)
{
	const struct prefix *p = &rnh->node->p;

	switch (p->family) {
	case AF_INET:
		if (!IPV4_ADDR_SAME(&nexthop->gate.ipv4, &p->u.prefix4))
			return false;
		break;
	case AF_INET6:
		if (!IPV6_ADDR_SAME(&nexthop->gate.ipv6, &p->u.prefix6))
			return false;
		break;
	default:
		return false;
	}

	if (nexthop->srte_color != color)
		return false;

	return true;
}

/*
 * Apply policy sidlist add/update/delete to one NHE for a given RNH.
 *
 * skip_depend: when true, this NHE is a dependent NHE and must not create
 *              per-sidlist dependency NHEs. Only the main PIC NHE owns
 *              dependency creation, and an NHE holding more than one nexthop
 *              never creates dependencies either.
 */
static void zebra_nhg_srv6_update_nhe(struct nhg_hash_entry *nhe,
				      struct rnh *rnh,
				      struct zebra_sr_policy *policy,
				      bool skip_depend, bool backup)
{
	struct nexthop *nexthop = NULL;
	uint32_t color = backup ? rnh->srte_backup_color : rnh->srte_color;
	bool matched = false;

	if (IS_ZEBRA_DEBUG_SRV6) {
		char rnh_str[PREFIX_STRLEN];

		prefix2str(&rnh->node->p, rnh_str, sizeof(rnh_str));
		zlog_debug("%s: nhe id %d color %u backup %s skip_depend %s rnh %s",
			   __func__, nhe->id, color,
			   backup ? "true" : "false",
			   skip_depend ? "true" : "false", rnh_str);
	}

	for (nexthop = nhe->nhg.nexthop; nexthop; nexthop = nexthop->next) {
		if (!srv6_nexthop_matches_rnh(nexthop, rnh, color))
			continue;

		matched = true;

		/* Set skip_depend if there are multiple nexthops */
		bool local_skip_depend = skip_depend ||
					 (nexthop->next != NULL ||
					  nexthop->prev != NULL);

		if (IS_ZEBRA_DEBUG_NHG_DETAIL) {
			if (rnh->node->p.family == AF_INET)
				zlog_debug("%s: update nhe id:%d gate:%pI4 color:%d backup:%d skip:%s",
					   __func__, nhe->id,
					   &nexthop->gate.ipv4,
					   nexthop->srte_color, backup,
					   local_skip_depend ? "true" : "false");
			else
				zlog_debug("%s: update nhe id:%d gate:%pI6 color:%d backup:%d skip:%s",
					   __func__, nhe->id,
					   &nexthop->gate.ipv6,
					   nexthop->srte_color, backup,
					   local_skip_depend ? "true" : "false");
		}

		zebra_nhg_srv6_sidlists_add_and_update(nhe, policy, nexthop,
						      local_skip_depend);
		zebra_nhg_srv6_del_sidlist(nhe, policy, nexthop,
					   local_skip_depend);
	}

	if (!matched && IS_ZEBRA_DEBUG_SRV6) {
		char rnh_str[PREFIX_STRLEN];

		prefix2str(&rnh->node->p, rnh_str, sizeof(rnh_str));
		zlog_debug("%s: no matching nexthop for nhe id %d rnh %s color %u",
			   __func__, nhe->id, rnh_str, color);
	}
}

/* ------------------------------------------------------------------------- */
/* SRv6 NHE update orchestration                                             */
/*                                                                           */
/* Top-down flow:                                                            */
/*   zebra_nhe_srv6_update      -> for each RNH of the policy                */
/*   zebra_nhg_srv6_update_nhe  -> for each matching top-level nexthop       */
/*   sidlist add/update/delete  -> mutate resolved nexthops                  */
/*   zebra_nhg_install_nhe      -> push the updated NHE to kernel            */
/* ------------------------------------------------------------------------- */

static void zebra_nhg_install_nhe(struct nhg_hash_entry *nhe)
{
	UNSET_FLAG(nhe->flags, NEXTHOP_GROUP_INSTALLED);
	zebra_nhg_srv6_install_kernel(nhe);
}

/*
 * Update and reinstall the PIC NHE and all of its dependent NHEs for one RNH.
 * backup selects between the primary and backup SR color/list.
 */
static void zebra_nhe_srv6_update_for_rnh(struct zebra_sr_policy *policy,
					  struct rnh *rnh, bool backup)
{
	struct nhg_hash_entry *picnhe = zebra_find_pic_nhe(policy, rnh, backup);
	struct nhg_connected *rb_node_dep = NULL;

	if (!picnhe)
		return;

	/* Clear INSTALLED on depends so the reinstall path sees them as dirty. */
	frr_each_safe (nhg_connected_tree, &picnhe->nhg_srv6_depends,
		       rb_node_dep) {
		UNSET_FLAG(rb_node_dep->nhe->flags, NEXTHOP_GROUP_INSTALLED);
	}

	/* Main PIC NHE: allowed to create per-sidlist dependency NHEs. */
	zebra_nhg_srv6_update_nhe(picnhe, rnh, policy, false, backup);
	zebra_nhg_install_nhe(picnhe);

	/* Dependent NHEs: only update existing sidlists, do not create deps. */
	frr_each_safe (nhg_connected_tree, &picnhe->nhg_srv6_dependents,
		       rb_node_dep) {
		zebra_nhg_srv6_update_nhe(rb_node_dep->nhe, rnh, policy, true,
					  backup);
		zebra_nhg_install_nhe(rb_node_dep->nhe);
	}
}

/*
 * React to a policy sidlist change: walk all primary and backup RNHs and
 * refresh the corresponding PIC/dependent NHEs.
 */
static void zebra_nhe_srv6_update(struct zebra_sr_policy *policy)
{
	struct rnh *rnh = NULL;
	int rnh_count = 0;
	int backup_rnh_count = 0;

	if (policy == NULL)
		return;

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: color=%u start", __func__, policy->color);

	frr_each_safe(rnh_srte_list, &policy->nht, rnh) {
		rnh_count++;
		zebra_nhe_srv6_update_for_rnh(policy, rnh, false);
	}

	frr_each_safe(rnh_backup_srte_list, &policy->backup_nht, rnh) {
		backup_rnh_count++;
		zebra_nhe_srv6_update_for_rnh(policy, rnh, true);
	}

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: color=%u primary_rnhs=%d backup_rnhs=%d",
			   __func__, policy->color, rnh_count, backup_rnh_count);
}

static void
zebra_srv6_policy_down_update_pic_nhe(struct zebra_sr_policy *policy)
{
	struct nhg_hash_entry *picnhe = NULL;
	struct nhg_connected *rb_node_dep = NULL;
	struct rnh *rnh = NULL;

	if (policy == NULL)
		return;

	frr_each_safe(rnh_srte_list, &policy->nht, rnh) {
		picnhe = zebra_find_pic_nhe(policy, rnh, false);
		if (!picnhe)
			continue;

		if (IS_ZEBRA_DEBUG_NHG_DETAIL)
			zlog_debug("%s: nhe id=%d flags=0x%x", __func__, picnhe->id,
				   picnhe->flags);

		UNSET_FLAG(picnhe->flags, NEXTHOP_GROUP_VALID);

		frr_each_safe (nhg_connected_tree, &picnhe->nhg_srv6_depends,
			       rb_node_dep) {
			UNSET_FLAG(rb_node_dep->nhe->flags, NEXTHOP_GROUP_VALID);
		}

		frr_each_safe (nhg_connected_tree, &picnhe->nhg_srv6_dependents,
			       rb_node_dep) {
			zebra_nhg_install_nhe(rb_node_dep->nhe);
		}
	}
}

static int zebra_sr_policy_notify_update_client(struct zebra_sr_policy *policy,
						struct zserv *client,
						uint32_t color, bool backup)
{
	const struct zebra_nhlfe *nhlfe;
	struct stream *s;
	uint32_t message = 0;
	unsigned long nump = 0;
	uint8_t num;
	struct zapi_nexthop znh;
	int ret;
	struct nexthop nh = {0};

	/* Get output stream. */
	s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_NEXTHOP_UPDATE, zvrf_id(policy->zvrf));

	/* Message flags. */
	if (color)
		SET_FLAG(message, ZAPI_MESSAGE_SRTE);
	if (policy->type == ZEBRA_SR_POLICY_TYPE_SRV6 &&
	    policy->status == ZEBRA_SR_POLICY_UP)
		SET_FLAG(message, backup ? ZAPI_MESSAGE_SRTE_BACKUP_VALID
					 : ZAPI_MESSAGE_SRTE_PRIMARY_VALID);
	stream_putl(s, message);

	stream_putw(s, SAFI_UNICAST);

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
		goto failure;
	}
	if (color) {
		stream_putl(s, color);
		stream_putc(s, 0);		/* srte_color_flag */
		stream_putl(s, 0);		/* srte_backup_color */
		stream_putc(s, 0);		/* srte_backup_color_flag */
	}

	if (policy->type == ZEBRA_SR_POLICY_TYPE_SRV6) {
		stream_putc(s, ZEBRA_ROUTE_SRTE);
		stream_putw(s, 0);
		stream_putc(s, 0);
		stream_putl(s, 0);
		if (policy->status == ZEBRA_SR_POLICY_UP) {
			stream_putc(s, 1);
			memset(&nh, 0, sizeof(struct nexthop));
			nh.vrf_id = policy->zvrf->vrf->vrf_id;

			switch (policy->endpoint.family) {
			case AF_INET:
				memcpy(&nh.gate.ipv4,
				       &policy->endpoint.u.prefix4,
				       sizeof(struct in_addr));
				nh.type = NEXTHOP_TYPE_IPV4;
				break;
			case AF_INET6:
				memcpy(&nh.gate.ipv6,
				       &policy->endpoint.u.prefix6,
				       sizeof(struct in6_addr));
				nh.type = NEXTHOP_TYPE_IPV6;
				break;
			default:
				flog_warn(EC_LIB_DEVELOPMENT,
					  "%s: unknown policy endpoint af: %u",
					  __func__, policy->endpoint.family);
				goto failure;
			}
			zapi_nexthop_from_nexthop(&znh, &nh);
			ret = zapi_nexthop_encode(s, &znh, 0, message);
			if (ret < 0)
				goto failure;
		} else
			stream_putc(s, 0);

		stream_putw_at(s, 0, stream_get_endp(s));
		client->nh_last_upd_time = monotime(NULL);
		return zserv_send_message(client, s);
	}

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

/*
 * SR-MPLS policy-notify callback used by zebra_rnh_iterate_prefix().
 * Called for each RNH registered at the policy's endpoint prefix.
 */
struct sr_mpls_notify_ctx {
	struct zebra_sr_policy *policy;
	vrf_id_t vrf_id;
};

static int zebra_sr_policy_notify_rnh_cb(struct rnh *rnh, void *arg)
{
	struct sr_mpls_notify_ctx *ctx = arg;
	struct zebra_sr_policy *policy = ctx->policy;
	struct listnode *node;
	struct zserv *client;

	for (ALL_LIST_ELEMENTS_RO(rnh->client_list, node, client)) {
		if (policy->status == ZEBRA_SR_POLICY_UP)
			zebra_sr_policy_notify_update_client(policy, client,
							     rnh->srte_color,
							     false);
		else
			zebra_send_rnh_update(rnh, client, ctx->vrf_id);
	}

	return 0;
}

static void zebra_sr_policy_notify_update(struct zebra_sr_policy *policy)
{
	struct rnh *rnh;
	struct listnode *node;
	struct zserv *client;

	/*
	 * MPLS SR-TE: notify every client tracking the policy endpoint prefix,
	 * regardless of srte_color on the registered RNH.  This matches the
	 * original (pre-SRv6) logic.  BGP registers RNHs with srte_color=0 for
	 * colored nexthops, so walking policy->nht (which only holds
	 * srte_color != 0 entries) would miss them.
	 */
	if (policy->type != ZEBRA_SR_POLICY_TYPE_SRV6) {
		struct sr_mpls_notify_ctx ctx = {
			.policy = policy,
			.vrf_id = zvrf_id(policy->zvrf),
		};

		zebra_rnh_iterate_prefix(&policy->endpoint,
					 zvrf_id(policy->zvrf), SAFI_UNICAST,
					 zebra_sr_policy_notify_rnh_cb, &ctx);
		return;
	}

	/* SRv6: keep the per-policy nht/backup_nht iteration. */
	frr_each (rnh_srte_list, &policy->nht, rnh) {
		for (ALL_LIST_ELEMENTS_RO(rnh->client_list, node, client)) {
			if (policy->status == ZEBRA_SR_POLICY_UP)
				zebra_sr_policy_notify_update_client(policy,
					client, policy->color, false);
			else
				/* Fallback to the IGP shortest path. */
				zebra_send_rnh_update(rnh, client,
						    zvrf_id(policy->zvrf));
		}
	}

	frr_each (rnh_backup_srte_list, &policy->backup_nht, rnh) {
		for (ALL_LIST_ELEMENTS_RO(rnh->client_list, node, client)) {
			if (policy->status == ZEBRA_SR_POLICY_UP)
				zebra_sr_policy_notify_update_client(policy,
					client, policy->color, true);
			else
				/* Fallback to the IGP shortest path. */
				zebra_send_rnh_update(rnh, client,
						    zvrf_id(policy->zvrf));
		}
	}
}

static void zebra_sr_policy_activate(struct zebra_sr_policy *policy,
				     struct zebra_lsp *lsp)
{
	policy->status = ZEBRA_SR_POLICY_UP;
	policy->lsp = lsp;
	policy->type = ZEBRA_SR_POLICY_TYPE_LSP;
	(void)zebra_sr_policy_bsid_install(policy);
	zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
				      policy->name, ZEBRA_SR_POLICY_UP);
	zebra_srte_evaluate_rn_nexthops(policy,
					zebra_router_get_next_sequence(),
					false);
	zebra_sr_policy_notify_update(policy);
}

static void zebra_sr_policy_update(struct zebra_sr_policy *policy,
				   struct zebra_lsp *lsp,
				   struct zapi_srte_tunnel *old_tunnel)
{
	bool bsid_changed;
	bool segment_list_changed;

	policy->lsp = lsp;
	policy->type = ZEBRA_SR_POLICY_TYPE_LSP;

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
	if (segment_list_changed) {
		zebra_srte_evaluate_rn_nexthops(policy,
					zebra_router_get_next_sequence(),
					false);
		zebra_sr_policy_notify_update(policy);
	}
}

static void zebra_sr_policy_deactivate(struct zebra_sr_policy *policy)
{
	/* Legacy instance policies have no route node; use the endpoint,
	 * which is identical to node->p for prefix policies. */
	if (is_default_prefix(&policy->endpoint))
		policy->status = ZEBRA_SR_POLICY_INIT;
	else
		policy->status = ZEBRA_SR_POLICY_DOWN;
	policy->lsp = NULL;
	if (policy->type == ZEBRA_SR_POLICY_TYPE_LSP)
		zebra_sr_policy_bsid_uninstall(policy,
					       policy->segment_list.local_label);

	if (policy->type == ZEBRA_SR_POLICY_TYPE_SRV6)
		zebra_srv6_policy_down_update_pic_nhe(policy);

	zsend_sr_policy_notify_status(policy->color, &policy->endpoint,
				      policy->name, ZEBRA_SR_POLICY_DOWN);
	zebra_srte_evaluate_rn_nexthops(policy,
					zebra_router_get_next_sequence(),
					true);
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

static struct zebra_srv6_sidlist *
zebra_srv6_sidlist_from_zapi(struct zapi_srv6_sidlist *sidlist)
{
	struct zebra_srv6_sidlist *sid_list;

	sid_list = XCALLOC(MTYPE_ZEBRA_SRV6_SIDLIST,
			   sizeof(struct zebra_srv6_sidlist));
	strlcpy(sid_list->sidlist_name_, sidlist->sidlist_name,
		sizeof(sid_list->sidlist_name_));
	sid_list->segment_count_ = sidlist->segment_count;

	for (uint32_t i = 0; i < sidlist->segment_count; i++) {
		sid_list->segments_[i].index_ = sidlist->segments[i].index;
		sid_list->segments_[i].srv6_sid_value_ =
			sidlist->segments[i].srv6_sid_value;
	}

	return sid_list;
}

void zebra_srv6_sidlist_free(struct zebra_srv6_sidlist *sid_list)
{
	XFREE(MTYPE_ZEBRA_SRV6_SIDLIST, sid_list);
}

int zebra_srv6_sidlist_install(struct zapi_srv6_sidlist *sidlist)
{
	struct zebra_srv6_sidlist *sid_list;

	sid_list = zebra_srv6_sidlist_from_zapi(sidlist);
	srv6_sidlist_install(sid_list);

	return 0;
}

void zebra_srv6_sidlist_uninstall(struct zapi_srv6_sidlist *sidlist)
{
	srv6_sidlist_uninstall_by_name(sidlist->sidlist_name);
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

static void
zebra_srv6_policy_set_sidlist_type(struct zapi_srv6te_tunnel *te_tunnel,
				   uint8_t path_num)
{
	uint8_t path_num_old = 0;
	bool find_flag = false;
	char sidlist_name_old[SRTE_SEGMENTLIST_NAME_MAX_LENGTH] = {0};

	for (path_num_old = 0; path_num_old < te_tunnel->path_num_old;
	     path_num_old++) {
		strlcpy(sidlist_name_old,
			te_tunnel->sidlists_old[path_num_old].sidlist_name,
			sizeof(sidlist_name_old));

		if (strcmp(sidlist_name_old,
			   te_tunnel->sidlists[path_num].sidlist_name) != 0)
			continue;

		UNSET_FLAG(te_tunnel->sidlists_old[path_num_old].flags,
			   SRV6_SID_LIST_DEL);

		if (te_tunnel->sidlists_old[path_num_old].weight !=
		    te_tunnel->sidlists[path_num].weight)
			SET_FLAG(te_tunnel->sidlists[path_num].flags,
				 SRV6_SID_LIST_UPDATE);
		else if (te_tunnel->sidlists_old[path_num_old].my_discriminator !=
			 te_tunnel->sidlists[path_num].my_discriminator)
			SET_FLAG(te_tunnel->sidlists[path_num].flags,
				 SRV6_SID_LIST_UPDATE);
		else if (te_tunnel->sidlists_old[path_num_old].flags !=
			 te_tunnel->sidlists[path_num].flags)
			SET_FLAG(te_tunnel->sidlists[path_num].flags,
				 SRV6_SID_LIST_UPDATE);

		find_flag = true;
	}

	if (!find_flag)
		SET_FLAG(te_tunnel->sidlists[path_num].flags, SRV6_SID_LIST_ADD);
}

static bool
zebra_srv6_policy_check_update(struct zapi_srv6te_tunnel *new_tunnel)
{
	uint8_t path_num = 0;
	uint8_t path_num_old = 0;
	bool segment_list_changed = false;

	for (path_num = 0; path_num < new_tunnel->path_num; path_num++) {
		zebra_srv6_policy_set_sidlist_type(new_tunnel, path_num);

		if (CHECK_FLAG(new_tunnel->sidlists[path_num].flags,
			       SRV6_SID_LIST_ADD)
		    || CHECK_FLAG(new_tunnel->sidlists[path_num].flags,
				  SRV6_SID_LIST_UPDATE))
			segment_list_changed = true;
	}

	for (path_num_old = 0; path_num_old < new_tunnel->path_num_old;
	     path_num_old++) {
		if (CHECK_FLAG(new_tunnel->sidlists_old[path_num_old].flags,
			       SRV6_SID_LIST_DEL))
			segment_list_changed = true;
	}

	return segment_list_changed;
}

static void zebra_srv6_clear_old_sidlist(struct zapi_srv6te_tunnel *new_tunnel)
{
	if (new_tunnel == NULL)
		return;

	memset(&new_tunnel->sidlists_old, 0,
	       ZEBRA_SID_LIST_MAX_NUM *
		       sizeof(struct zapi_srv6_active_sidlist));
	new_tunnel->path_num_old = 0;
}

/*
 * Snapshot the current sidlists into the _old array of new_tunnel and mark
 * each entry for deletion. This baseline is used by
 * zebra_srv6_policy_check_update to detect ADD/UPDATE/DEL changes.
 */
static void
zebra_srv6_policy_copy_sidlist(struct zebra_sr_policy *policy,
			       struct zapi_srv6te_tunnel *new_tunnel)
{
	uint8_t path_num = 0;

	if (policy == NULL || new_tunnel == NULL)
		return;

	zebra_srv6_clear_old_sidlist(new_tunnel);

	for (path_num = 0; path_num < policy->srv6_segment_list.path_num;
	     path_num++) {
		strlcpy(new_tunnel->sidlists_old[path_num].sidlist_name,
			policy->srv6_segment_list.sidlists[path_num].sidlist_name,
			sizeof(policy->srv6_segment_list.sidlists[path_num]
				       .sidlist_name));
		new_tunnel->sidlists_old[path_num].weight =
			policy->srv6_segment_list.sidlists[path_num].weight;
		new_tunnel->sidlists_old[path_num].my_discriminator =
			policy->srv6_segment_list.sidlists[path_num]
				.my_discriminator;
		new_tunnel->sidlists_old[path_num].flags =
			policy->srv6_segment_list.sidlists[path_num].flags &
			~(SRV6_SID_LIST_ADD | SRV6_SID_LIST_UPDATE | SRV6_SID_LIST_DEL);
		SET_FLAG(new_tunnel->sidlists_old[path_num].flags,
			 SRV6_SID_LIST_DEL);
	}
	new_tunnel->path_num_old = policy->srv6_segment_list.path_num;
}

static bool
zebra_srv6_binding_sid_equal(const struct zapi_srte_binding_sid *bs1,
			     const struct zapi_srte_binding_sid *bs2)
{
	if (!bs1 || !bs2)
		return false;

	if (bs1 == bs2)
		return true;

	if (bs1->sid_v6.ipa_type != bs2->sid_v6.ipa_type)
		return false;

	switch (bs1->sid_v6.ipa_type) {
	case IPADDR_V4:
		if (memcmp(&bs1->sid_v6.ipaddr_v4, &bs2->sid_v6.ipaddr_v4,
			   sizeof(struct in_addr)))
			return false;
		break;
	case IPADDR_V6:
		if (memcmp(&bs1->sid_v6.ipaddr_v6, &bs2->sid_v6.ipaddr_v6,
			   sizeof(struct in6_addr)))
			return false;
		break;
	case IPADDR_NONE:
	default:
		/* For IPADDR_NONE or unknown types, just check the type */
		break;
	}

	if (bs1->block_bits_length != bs2->block_bits_length)
		return false;
	if (bs1->node_bits_length != bs2->node_bits_length)
		return false;
	if (bs1->function_bits_length != bs2->function_bits_length)
		return false;
	if (bs1->argument_bits_length != bs2->argument_bits_length)
		return false;
	if (bs1->format != bs2->format)
		return false;
	if (bs1->compress != bs2->compress)
		return false;

	return true;
}

static void zebra_bsid_route_add(struct zebra_sr_policy *policy,
				 struct zapi_sr_policy *zp,
				 enum seg6local_action_t act,
				 struct seg6local_context *ctx)
{
	struct route_entry *re;
	struct nexthop_group *ng = NULL;
	int ret = 0;
	struct nhg_hash_entry nhe;
	struct zebra_vrf *zvrf;
	struct vrf *def_vrf = NULL;
	struct prefix p = {};
	struct nexthop *nexthop;
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();

	p.family = AF_INET6;
	p.prefixlen = ctx->block_len + ctx->node_len + ctx->function_len;
	if (p.prefixlen > IPV6_MAX_BITLEN)
		return;

	memcpy(&p.u.prefix6, &zp->bsid.sid_v6.ipaddr_v6,
	       sizeof(struct in6_addr));

	def_vrf = vrf_lookup_by_name(VRF_DEFAULT_NAME);
	zvrf = zebra_vrf_lookup_by_id(def_vrf->vrf_id);
	if (!zvrf)
		return;

	re = XCALLOC(MTYPE_RE, sizeof(struct route_entry));
	re->type = ZEBRA_ROUTE_STATIC;
	re->instance = 0;
	SET_FLAG(re->flags, ZEBRA_FLAG_LOCAL_SID_ROUTE);
	SET_FLAG(re->flags, ZEBRA_FLAG_FIB_BYPASS);
	SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
	re->uptime = monotime(NULL);
	re->vrf_id = VRF_DEFAULT;
	re->table = zvrf->table_id;

	ng = nexthop_group_new();
	if (!ng) {
		XFREE(MTYPE_RE, re);
		return;
	}

	nexthop = nexthop_from_ipv6_segment_list(&zp->endpoint.u.prefix6, 0);
	if (!nexthop) {
		nexthop_group_delete(&ng);
		XFREE(MTYPE_RE, re);
		return;
	}
	nexthop->srte_color = policy->color;
	nexthop->srte_color_flag = 1;
	SET_FLAG(nexthop->flags, NEXTHOP_FLAG_SRV6_BSID);
	nexthop_add_srv6_seg6local(nexthop, act, ctx);
	if (!IPV6_ADDR_SAME(&srv6->encap_src_addr, &in6addr_any))
		nexthop->seg6_src = srv6->encap_src_addr;

	nexthop_group_add_sorted(ng, nexthop);

	zebra_nhe_init(&nhe, AFI_IP6, ng->nexthop);
	nhe.nhg.nexthop = ng->nexthop;
	SET_FLAG(nhe.flags, NEXTHOP_GROUP_BSID);

	struct nhg_hash_entry *nhe_copy = zebra_nhe_copy(&nhe, 0);
	if (!nhe_copy) {
		nexthop_group_delete(&ng);
		XFREE(MTYPE_RE, re);
		return;
	}

	ret = rib_add_multipath_nhe(AFI_IP6, SAFI_UNICAST, &p, NULL, re,
				    nhe_copy, false);
	if (ret == -1) {
		zebra_nhg_free(nhe_copy);
		XFREE(MTYPE_RE, re);
	}
	nexthop_group_delete(&ng);
}

void zebra_binding_sid_route_add(struct zebra_sr_policy *policy,
				 struct zapi_sr_policy *zp)
{
	struct seg6local_context ctx = {};
	struct vrf *vrf;

	if (!zp)
		return;

	if (IN6_IS_ADDR_UNSPECIFIED(&zp->bsid.sid_v6.ipaddr_v6)) {
		if (IS_ZEBRA_DEBUG_SRV6)
			zlog_debug("%s: BSID is :: (unspecified), skip route creation",
				   __func__);
		return;
	}

	vrf = vrf_lookup_by_name(policy->zvrf->vrf->name);
	if (!vrf)
		return;

	ctx.table = vrf->data.l.table_id;
	ctx.node_len = zp->bsid.node_bits_length;
	ctx.function_len = zp->bsid.function_bits_length;
	ctx.block_len = zp->bsid.block_bits_length;
	ctx.argument_len = zp->bsid.argument_bits_length;
	strlcpy(ctx.vrfName, policy->zvrf->vrf->name, sizeof(ctx.vrfName));

	if (IS_ZEBRA_DEBUG_SRV6) {
		char bsid_str[INET6_ADDRSTRLEN];
		inet_ntop(zp->bsid.sid_v6.ipa_type, &zp->bsid.sid_v6.ipaddr_v6,
			  bsid_str, sizeof(bsid_str));
		zlog_debug("%s: BSID %s lengths block=%u node=%u func=%u arg=%u -> prefixlen=%u",
			   __func__, bsid_str, ctx.block_len, ctx.node_len,
			   ctx.function_len, ctx.argument_len,
			   ctx.block_len + ctx.node_len + ctx.function_len);
	}

	if (CHECK_FLAG(vrf->status, VRF_ACTIVE))
		zebra_bsid_route_add(policy, zp,
				     ZEBRA_SEG6_LOCAL_ACTION_END_B6_ENCAP, &ctx);
}

static void zebra_bsid_route_del(struct zebra_sr_policy *policy,
				 struct zapi_sr_policy *zp,
				 enum seg6local_action_t act,
				 struct seg6local_context *ctx)
{
	uint32_t table_id;
	struct zebra_vrf *zvrf;
	struct vrf *def_vrf = NULL;
	uint32_t flags = 0;
	struct prefix p = {};

	p.family = AF_INET6;
	p.prefixlen = ctx->block_len + ctx->node_len + ctx->function_len;
	if (p.prefixlen > IPV6_MAX_BITLEN)
		return;

	memcpy(&p.u.prefix6, &zp->bsid.sid_v6.ipaddr_v6,
	       sizeof(struct in6_addr));

	def_vrf = vrf_lookup_by_name(VRF_DEFAULT_NAME);
	zvrf = zebra_vrf_lookup_by_id(def_vrf->vrf_id);
	if (!zvrf)
		return;

	table_id = zvrf->table_id;
	SET_FLAG(flags, ZEBRA_FLAG_LOCAL_SID_ROUTE);

	rib_delete(AFI_IP6, SAFI_UNICAST, zvrf_id(zvrf), ZEBRA_ROUTE_STATIC, 0,
		   flags, &p, NULL, NULL, 0, table_id, 0, 0, false);
}

void zebra_binding_sid_route_del(struct zebra_sr_policy *policy,
				 struct zapi_sr_policy *zp)
{
	struct seg6local_context ctx = {};
	struct vrf *vrf;

	if (!zp)
		return;

	if (IN6_IS_ADDR_UNSPECIFIED(&zp->bsid.sid_v6.ipaddr_v6))
		return;

	/* Color-only placeholder policies have no zvrf and never had a
	 * binding SID route installed, so there is nothing to remove. */
	if (!policy->zvrf || !policy->zvrf->vrf)
		return;

	vrf = vrf_lookup_by_name(policy->zvrf->vrf->name);
	if (!vrf)
		return;

	ctx.table = vrf->data.l.table_id;
	ctx.node_len = zp->bsid.node_bits_length;
	ctx.function_len = zp->bsid.function_bits_length;
	ctx.block_len = zp->bsid.block_bits_length;
	ctx.argument_len = zp->bsid.argument_bits_length;
	strlcpy(ctx.vrfName, policy->zvrf->vrf->name, sizeof(ctx.vrfName));

	zebra_bsid_route_del(policy, zp, ZEBRA_SEG6_LOCAL_ACTION_END_B6_ENCAP,
			     &ctx);
}

void zebra_srte_evaluate_rn_nexthops(struct zebra_sr_policy *policy,
				     uint32_t seq, bool rt_delete)
{
	struct route_node *rn;
	struct rnh *rnh = NULL;
	struct rnh *backup_rnh = NULL;
	struct zebra_sr_policy *policyNext = policy;

	if (IS_ZEBRA_DEBUG_NHG)
		zlog_debug("%s: color=%u endpoint=%pFX seq=%u rt_delete=%d nht_count=%zu backup_nht_count=%zu",
			   __func__, policy->color, &policy->endpoint, seq,
			   rt_delete,
			   rnh_srte_list_count(&policy->nht),
			   rnh_backup_srte_list_count(&policy->backup_nht));

	rn = policy->node;

	/*
	 * We store the RNHs associated with the tracked nexthop as a list
	 * on the route nodes. Unresolved RNHs are placed at the top of the
	 * tree list (0.0.0.0/0 for IPv4 and ::/0 for IPv6). Walk up the tree
	 * and re-evaluate any RNHs that may now match a more specific route.
	 */
	while (rn) {
		if (!policyNext) {
			rn = rn->parent;
			if (rn)
				policyNext = rn->info;
			continue;
		}

		if (rt_delete &&
		    (!rnh_srte_list_count(&policyNext->nht)) &&
		    (!rnh_backup_srte_list_count(&policyNext->backup_nht))) {
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("%pRN has no tracking NHTs. Bailing",
					   rn);
			break;
		}

		if (rnh_srte_list_count(&policyNext->nht)) {
			frr_each_safe (rnh_srte_list, &policyNext->nht, rnh) {
				if (rnh->seqno == seq) {
					if (IS_ZEBRA_DEBUG_NHT_DETAILED)
						zlog_debug(
							"    Node processed and moved already");
					continue;
				}

				rnh->seqno = seq;
				struct prefix *p = &rnh->node->p;

				zebra_evaluate_rnh_by_srte(family2afi(p->family),
							   rnh);
			}
		}

		if (rnh_backup_srte_list_count(&policyNext->backup_nht)) {
			frr_each_safe (rnh_backup_srte_list, &policyNext->backup_nht,
				       backup_rnh) {
				if (backup_rnh->seqno == seq) {
					if (IS_ZEBRA_DEBUG_NHT_DETAILED)
						zlog_debug(
							"    Node processed and moved already");
					continue;
				}

				backup_rnh->seqno = seq;
				struct prefix *p = &backup_rnh->node->p;

				zebra_evaluate_rnh_by_srte(family2afi(p->family),
							   backup_rnh);
			}
		}

		rn = rn->parent;
		if (rn)
			policyNext = rn->info;
	}
}

/*
 * Apply a validated SRv6 policy update from pathd/bgpd.
 *
 * NEW path: install the tunnel as-is, evaluate affected routes and add the
 *           binding SID route.
 * UPDATE path: diff the new tunnel against the existing sidlists, update the
 *              binding SID route only if necessary, and refresh NHE segment
 *              state when sidlists changed.
 */
void zebra_srv6_policy_validate(struct zebra_sr_policy *policy,
				struct zapi_sr_policy *zp, bool new_flag)
{
	bool segment_list_changed = false;
	bool binding_sid_equal = false;
	struct zapi_sr_policy zp_old = { 0 };

	if (policy == NULL || zp == NULL)
		return;

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: color=%u endpoint=%pFX new_flag=%d path_num=%u",
			   __func__, policy->color, &policy->endpoint,
			   new_flag, zp->srv6_tunnel.path_num);

	if (new_flag) {
		memcpy(&policy->srv6_segment_list, &zp->srv6_tunnel,
			sizeof(struct zapi_srv6te_tunnel));
		policy->type = ZEBRA_SR_POLICY_TYPE_SRV6;

		/* Evaluate next hops and notify related routes */
		zebra_srte_evaluate_rn_nexthops(policy,
				zebra_router_get_next_sequence(), false);

		/* Update binding SID information */
		memcpy(&policy->binding_v6_sid, &zp->bsid,
			sizeof(struct zapi_srte_binding_sid));

		/* Add binding SID route */
		zebra_binding_sid_route_add(policy, zp);
	} else {
		zebra_srv6_policy_copy_sidlist(policy, &zp->srv6_tunnel);

		/* Check if segment list has changed */
		segment_list_changed =
			zebra_srv6_policy_check_update(&zp->srv6_tunnel);
		memcpy(&policy->srv6_segment_list, &zp->srv6_tunnel,
			sizeof(struct zapi_srv6te_tunnel));
		policy->type = ZEBRA_SR_POLICY_TYPE_SRV6;

		/* Check if binding SID has changed */
		binding_sid_equal = zebra_srv6_binding_sid_equal(
			&policy->binding_v6_sid, &zp->bsid);
		/* If binding SID or segment list changed, update binding SID route */
		if (!binding_sid_equal || segment_list_changed) {
			if (!binding_sid_equal) {
				/* Delete old binding SID route */
				memcpy(&zp_old.bsid, &policy->binding_v6_sid,
					sizeof(struct zapi_srte_binding_sid));
				zebra_binding_sid_route_del(policy, &zp_old);
			}
			memcpy(&policy->binding_v6_sid, &zp->bsid,
				sizeof(struct zapi_srte_binding_sid));
			zebra_binding_sid_route_add(policy, zp);
		}

		/* If segment list changed, update NHE segment information */
		if (segment_list_changed)
			zebra_nhe_srv6_update(policy);

		if (IS_ZEBRA_DEBUG_SRV6)
			zlog_debug("%s: UPDATE color=%u seg_changed=%d bsid_changed=%d",
				   __func__, policy->color,
				   segment_list_changed, !binding_sid_equal);
	}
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

	if (!srte_key_table || !srte_key_table->table) {
		zlog_err("%s: failed to allocate srte_table for afi=%d color=%u",
			 __func__, srte_key.afi, color);
		return NULL;
	}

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
	    && rnh_srte_list_count(&policyRoot->nht) == 0
	    && rnh_backup_srte_list_count(&policyRoot->backup_nht) == 0
	    && policyRoot->status == ZEBRA_SR_POLICY_INIT) {
		zebra_sr_policy_detach_rnh(policyRoot);
		rnh_srte_list_fini(&policyRoot->nht);
		rnh_backup_srte_list_fini(&policyRoot->backup_nht);
		rn->info = NULL;
		srte_key.afi = family2afi(rn->p.family);
		srte_key.color = policyRoot->color;
		srte_key_table = hash_release(srte_table_hash, &srte_key);
		/* route_node_get() was called twice in zebra_srte_table_create():
		 * once for route_node_get() and once for route_lock_node().
		 * We need to unlock both references.
		 */
		route_unlock_node(rn);
		route_unlock_node(rn);
		route_table_finish(table);
		XFREE(MTYPE_ZEBRA_SR_POLICY, policyRoot);
		XFREE(MTYPE_ZEBRA_SR_POLICY, srte_key_table);
	} else {
		route_unlock_node(rn);
	}
}

void zebra_sr_policy_delete_by_prefix(struct zebra_sr_policy *policy)
{
	struct route_node *rn;
	struct route_table *table;

	if (policy->status == ZEBRA_SR_POLICY_UP)
		zebra_sr_policy_deactivate(policy);
	table = policy->node->table;

	if (!is_default_prefix(&policy->node->p)) {
		rn = policy->node;
		zebra_sr_policy_detach_rnh(policy);
		rnh_srte_list_fini(&policy->nht);
		rnh_backup_srte_list_fini(&policy->backup_nht);
		rn->info = NULL;
		XFREE(MTYPE_ZEBRA_SR_POLICY, policy);
		route_unlock_node(rn);
	} else {
		policy->type = 0;
		memset(&policy->binding_sid, 0, sizeof(mpls_label_t));
		memset(&policy->binding_v6_sid, 0,
		       sizeof(struct zapi_srte_binding_sid));
		memset(&policy->segment_list, 0,
		       sizeof(struct zapi_srte_tunnel));
		memset(&policy->srv6_segment_list, 0,
		       sizeof(struct zapi_srv6te_tunnel));
	}
	zebra_free_sr_table(table);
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

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: prefix=%pFX afi=%d color=%u color_flag=%u",
			   __func__, p, afi, color, color_flag);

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

	if (IS_ZEBRA_DEBUG_SRV6)
		zlog_debug("%s: result=%s (status=%d)", __func__,
			   policy ? "found" : "not found",
			   policy ? (int)policy->status : -1);

	return policy;
}

/*
 * Find SR policy matching a nexthop's endpoint and color.
 * Used by zebra_nhe_init to determine COLOR_ONLY flag.
 */
struct zebra_sr_policy *
zebra_sr_policy_match_by_nexthop(struct nexthop *nexthop)
{
	struct prefix endpoint = {0};
	afi_t afi = AFI_UNSPEC;

	if (nexthop == NULL)
		return NULL;

	if (!nexthop->srte_color)
		return NULL;

	switch (nexthop->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		endpoint.family = AF_INET;
		endpoint.prefixlen = IPV4_MAX_BITLEN;
		endpoint.u.prefix4 = nexthop->gate.ipv4;
		afi = AFI_IP;
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		endpoint.family = AF_INET6;
		endpoint.prefixlen = IPV6_MAX_BITLEN;
		endpoint.u.prefix6 = nexthop->gate.ipv6;
		afi = AFI_IP6;
		break;
	case NEXTHOP_TYPE_IFINDEX:
	case NEXTHOP_TYPE_BLACKHOLE:
		return NULL;
	}

	/*
	 * MPLS SR-TE policies are stored in the RB-tree only; use exact
	 * (color, endpoint) lookup for them.  SRv6 policies may be color-only
	 * and need the hash-table LPM lookup.
	 */
	if (!CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_SRV6_TUNNEL))
		return zebra_sr_policy_find(nexthop->srte_color, &endpoint);

	return zebra_find_sr_policy_by_flag(&endpoint, afi, nexthop->srte_color,
					     nexthop->srte_color_flag);
}

void zebra_srte_init(void)
{
	srte_table_hash = hash_create(srte_table_hash_key_make,
				      srte_table_hash_same,
				      "SRTE table Hash");
	srte_table_hash->max_size = 1000;

	hook_register(zserv_client_close, zebra_srte_client_close_cleanup);
}

static void srte_table_key_free(void *arg)
{
	struct srte_table_key *key = arg;
	struct zebra_sr_policy *policy;
	struct route_node *rn;

	if (key->table) {
		for (rn = route_top(key->table); rn; rn = route_next(rn)) {
			policy = rn->info;
			if (!policy)
				continue;
			rn->info = NULL;
			if (policy->status == ZEBRA_SR_POLICY_UP)
				zebra_sr_policy_deactivate(policy);
			zebra_sr_policy_detach_rnh(policy);
			rnh_srte_list_fini(&policy->nht);
			rnh_backup_srte_list_fini(&policy->backup_nht);
			XFREE(MTYPE_ZEBRA_SR_POLICY, policy);
		}
		route_table_finish(key->table);
	}
	XFREE(MTYPE_ZEBRA_SR_POLICY, key);
}

void zebra_srte_terminate(void)
{
	struct zebra_sr_policy *policy, *tmp;

	RB_FOREACH_SAFE (policy, zebra_sr_policy_instance_head,
			 &zebra_sr_policy_instances, tmp)
		zebra_sr_policy_del(policy);

	if (srte_table_hash)
		hash_clean_and_free(&srte_table_hash, srte_table_key_free);
}

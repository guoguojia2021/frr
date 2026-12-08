// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra's client header.
 * Copyright (C) 2020 Netdef, Inc.
 */

#ifndef _ZEBRA_SRTE_H
#define _ZEBRA_SRTE_H

#include "zebra/zebra_mpls.h"

#include "lib/zclient.h"
#include "lib/srte.h"
#include "lib/hash.h"
#include "zebra/rib.h"
#include "zebra/zebra_srv6.h"

#ifdef __cplusplus
extern "C" {
#endif

enum zebra_sr_policy_update_label_mode {
	ZEBRA_SR_POLICY_LABEL_CREATED = 1,
	ZEBRA_SR_POLICY_LABEL_UPDATED = 2,
	ZEBRA_SR_POLICY_LABEL_REMOVED = 3,
};

DECLARE_MTYPE(ZEBRA_SR_POLICY);

#define ZEBRA_SR_POLICY_TYPE_LSP      1
#define ZEBRA_SR_POLICY_TYPE_SRV6     2

/* Key for hash-based SRv6 policy table: (afi, color) -> route_table */
struct srte_table_key {
	afi_t afi;
	uint32_t color;
	struct route_table *table;
};

/* Parameter struct for hash walk during label update */
struct zebra_sr_policy_label_para {
	mpls_label_t label;
	enum zebra_sr_policy_update_label_mode mode;
};

struct zebra_sr_policy {
	RB_ENTRY(zebra_sr_policy) entry;
	mpls_label_t binding_sid;
	struct zapi_srte_binding_sid binding_v6_sid;
	uint32_t color;
	struct prefix endpoint;
	struct route_node *node;
	uint8_t type;
	uint8_t flags;
#define ZEBRA_SR_POLICY_FLAG_COLOR_ONLY  (1 << 0)
	char name[SRTE_POLICY_NAME_MAX_LENGTH];
	enum zebra_sr_policy_status status;
	struct zapi_srte_tunnel segment_list;
	struct zapi_srv6te_tunnel srv6_segment_list;
	struct zebra_lsp *lsp;
	struct zebra_vrf *zvrf;
	int sock;

	struct rnh_srte_list_head nht;
	struct rnh_backup_srte_list_head backup_nht;
};
RB_HEAD(zebra_sr_policy_instance_head, zebra_sr_policy);
RB_PROTOTYPE(zebra_sr_policy_instance_head, zebra_sr_policy, entry,
	     zebra_sr_policy_instance_compare)

extern struct zebra_sr_policy_instance_head zebra_sr_policy_instances;

/* Hash table for SRv6 policy LPM lookup: hash(afi, color) -> route_table */
extern struct hash *srte_table_hash;

/* RB-tree based functions (MPLS SR-TE) */
struct zebra_sr_policy *
zebra_sr_policy_add(uint32_t color, struct prefix *endpoint, char *name);
void zebra_sr_policy_del(struct zebra_sr_policy *policy);
struct zebra_sr_policy *zebra_sr_policy_find(uint32_t color,
					     struct prefix *endpoint);
struct zebra_sr_policy *zebra_sr_policy_find_by_name(char *name);
int zebra_sr_policy_validate(struct zebra_sr_policy *policy,
			     struct zapi_srte_tunnel *new_tunnel);
int zebra_sr_policy_bsid_install(struct zebra_sr_policy *policy);
void zebra_sr_policy_bsid_uninstall(struct zebra_sr_policy *policy,
				    mpls_label_t old_bsid);
int zebra_srv6_sidlist_install(struct zapi_srv6_sidlist *sidlist);
void zebra_srv6_sidlist_uninstall(struct zapi_srv6_sidlist *sidlist);
void zebra_srv6_sidlist_free(struct zebra_srv6_sidlist *sid_list);
void zebra_srte_init(void);
void zebra_srte_terminate(void);
int zebra_sr_policy_label_update(mpls_label_t label,
				 enum zebra_sr_policy_update_label_mode mode);

extern void zebra_srv6_policy_validate(struct zebra_sr_policy *policy,
				       struct zapi_sr_policy *zp, bool new_flag);
extern void zebra_sr_policy_delete_by_prefix(struct zebra_sr_policy *policy);

/* Hash+route_table based functions (SRv6 color-only LPM) */
extern struct zebra_sr_policy *zebra_sr_policy_add_by_prefix(struct prefix *p,
							     uint32_t color,
							     char *name);
extern struct zebra_sr_policy *
zebra_sr_policy_lookup_by_prefix(struct prefix *p, uint32_t color);
extern struct zebra_sr_policy *
zebra_sr_policy_match_by_prefix(struct prefix *p, uint32_t color);
extern struct route_table *zebra_srte_table_create(afi_t afi, uint32_t color);
extern void *srte_table_alloc(void *arg);
extern void zebra_free_sr_table(struct route_table *table);
extern struct zebra_sr_policy *
zebra_find_sr_policy_by_flag(struct prefix *p, afi_t afi, uint32_t color,
			     uint8_t color_flag);
extern struct zebra_sr_policy *
zebra_sr_policy_match_by_nexthop(struct nexthop *nexthop);

extern void zebra_binding_sid_route_add(struct zebra_sr_policy *policy,
					struct zapi_sr_policy *zp);
extern void zebra_binding_sid_route_del(struct zebra_sr_policy *policy,
					struct zapi_sr_policy *zp);

extern void zebra_srte_evaluate_rn_nexthops(struct zebra_sr_policy *policy,
					    uint32_t seq,
					    bool rt_delete);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SRTE_H */

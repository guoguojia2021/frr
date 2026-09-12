// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2020  NetDEF, Inc.
 */

#ifndef _FRR_PATH_MPLS_H_
#define _FRR_PATH_MPLS_H_

#include <zebra.h>
#include "pathd/pathd.h"
#include "lib/srv6.h"

bool get_ipv4_router_id(struct in_addr *router_id);
bool get_ipv6_router_id(struct in6_addr *router_id);
void path_zebra_add_sr_policy(struct srte_policy *policy,
			      struct srte_segment_list *segment_list);
void path_zebra_delete_sr_policy(struct srte_policy *policy);
void path_zebra_add_srv6_policy(struct srte_policy *policy);
void path_zebra_delete_srv6_policy(struct srte_policy *policy);
void path_zebra_add_srv6_sidlist(struct srte_segment_list *segment_list);
void path_zebra_delete_srv6_sidlist(struct srte_segment_list *segment_list);
int path_zebra_request_label(mpls_label_t label);
void path_zebra_release_label(mpls_label_t label);
void path_zebra_init(struct event_loop *master);
void path_zebra_stop(void);
bool path_validate_sids_by_locator_name(const char *loc_name, struct ipaddr *sid);
void path_zebra_request_locator(const char *name);
void path_zebra_srv6_locators_walk(void (*func)(struct srv6_locator *, void *),
				   void *arg);

/* pathd zclient, defined in path_zebra.c */
extern struct zclient *zclient;

/* SRv6 encapsulation source address learnt from zebra. */
extern struct ipaddr encap_source_address;

#endif /* _FRR_PATH_MPLS_H_ */

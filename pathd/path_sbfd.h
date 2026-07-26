// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2020  NetDEF, Inc.
 */

#ifndef _FRR_PATHD_SBFD_H_
#define _FRR_PATHD_SBFD_H_

#include "lib/memory.h"
#include "lib/ipaddr.h"
#include "lib/srte.h"
#include "lib/bfd.h"

#include "pathd/pathd.h"

#ifdef __cplusplus
extern "C" {
#endif

enum srte_sbfd_type {
	SRTE_SBFD_ECHO = 1,
	SRTE_SBFD_INITIATOR = 2,
};

/* sbfd cli */
void sr_sbfd_init(void);

struct srte_sbfd_session *
srte_sbfd_session_add(struct srte_segment_list *segment_list,
		      struct srte_policy *policy);
void srte_sbfd_session_del(struct srte_sbfd_session *sbs);
struct srte_sbfd_session *
srte_sbfd_session_find(struct srte_segment_list *segment_list, uint32_t color,
		       struct prefix *endpoint);

void sbfd_seglist_status_update(struct bfd_session_params *bsp,
				const struct bfd_session_status *bss,
				void *arg);

void sbfd_sip_update_by_srv6_config(void);
bool is_exist_seglist_in_policy_exclude_cpath(struct srte_policy *policy,
					      struct srte_segment_list *seglist,
					      struct srte_candidate *ex_cpath);
bool is_exist_seglist_in_policy(struct srte_policy *policy,
				struct srte_segment_list *seglist);

void sr_config_sbfd_apply(struct srte_segment_list *segl,
			  struct srte_policy *policy);
void sr_config_sbfd_remove(struct srte_segment_list *segl,
			   struct srte_policy *policy);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_PATHD_SBFD_H_ */

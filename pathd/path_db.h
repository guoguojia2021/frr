// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2020  NetDEF, Inc.
 */

#ifndef _PATH_DB_H
#define _PATH_DB_H

#include "pathd/pathd.h"

#ifdef HAVE_REDIS

#include <sw/redis++/redis_db.h>

#define PATH_DB_MAX_KEY_LEN      256
#define PATH_DB_MAX_VALUE_LEN    1024

extern void path_db_init(void);

extern void redis_Db_Sid_List_SetEntry(struct srte_segment_list *segl);

extern void redis_Db_Sid_List_DelEntry(struct srte_segment_list *segl);

extern void redis_Db_Policy_SetEntry(struct srte_policy *policy);

extern void redis_Db_Policy_DelEntry(struct srte_policy *policy);

extern void redis_Db_Cpath_SetEntry(struct srte_candidate *candidate);

extern void redis_Db_Cpath_DelEntry(struct srte_candidate *candidate);

#else /* !HAVE_REDIS */

static inline void path_db_init(void) {}
static inline void redis_Db_Sid_List_SetEntry(
	struct srte_segment_list *segl) {}
static inline void redis_Db_Sid_List_DelEntry(
	struct srte_segment_list *segl) {}
static inline void redis_Db_Policy_SetEntry(
	struct srte_policy *policy) {}
static inline void redis_Db_Policy_DelEntry(
	struct srte_policy *policy) {}
static inline void redis_Db_Cpath_SetEntry(
	struct srte_candidate *candidate) {}
static inline void redis_Db_Cpath_DelEntry(
	struct srte_candidate *candidate) {}

#endif /* HAVE_REDIS */

#endif /* _PATH_DB_H */

// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SR-TE definitions
 * Copyright 2020 NetDef Inc.
 *                Sascha Kattelmann
 */

#ifndef _FRR_SRTE_H
#define _FRR_SRTE_H
#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SRTE_POLICY_NAME_MAX_LENGTH 64
#define SRTE_SEGMENTLIST_NAME_MAX_LENGTH 64

enum zebra_sr_policy_status {
	ZEBRA_SR_POLICY_INIT = 0,
	ZEBRA_SR_POLICY_DOWN,
	ZEBRA_SR_POLICY_UP,
};

static inline int sr_policy_compare(const struct prefix *a_endpoint,
				    const struct prefix *b_endpoint,
				    uint32_t a_color, uint32_t b_color)
{
	int ret;

	ret = prefix_cmp(a_endpoint, b_endpoint);
	if (ret < 0)
		return -1;
	if (ret > 0)
		return 1;
	if (a_color > b_color)
		return 1;
	if (a_color < b_color)
		return -1;
	return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* _FRR_SRTE_H */

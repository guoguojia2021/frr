// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP VRF Import Route Target Hash
 *
 * Maps each Route Target value to the list of VRFs importing it,
 * enabling O(1) lookup instead of iterating all VRFs.
 */

#ifndef _BGP_ROUTE_TARGET_H
#define _BGP_ROUTE_TARGET_H

#include <zebra.h>
#include "lib/bitmap.h"
#include "jhash.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"

#define BGP_VRF_RANGE (10 * 1024)

struct bgp_irt_node {
	struct ecommunity_val rt;
	struct list *vrfs;
};

extern unsigned int bgp_import_rt_hash_key_make(const void *p);
extern bool bgp_import_rt_hash_cmp(const void *p1, const void *p2);
extern struct bgp_irt_node *bgp_import_rt_new(struct ecommunity_val *rt);
extern struct bgp_irt_node *bgp_lookup_import_rt(struct ecommunity_val *rt);
extern int bgp_is_vrf_present_in_irt(struct list *vrfs, struct bgp *bgp);
extern void bgp_map_vrf_to_its_rts(struct ecommunity *ecom, struct bgp *bgp);
extern void bgp_import_rt_free(struct bgp_irt_node *irt);
extern void bgp_unmap_vrf_to_its_rts(struct ecommunity *ecom, struct bgp *bgp);
extern void bgp_hash_irt_free(void *irt);

#endif /* _BGP_ROUTE_TARGET_H */

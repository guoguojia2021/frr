// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra SRv6 opcode CLI - manages MySIDs configured via
 *   "opcode WORD <end | end-dt4|end-dt6|end-dt46 vrf VRF>"
 *
 * alibgp extension that ports the 8.2.2 opcode CLI on top of the 10.3
 * SID Manager. Acts as a thin front-end:
 *   1. Calls get_srv6_sid() in EXPLICIT mode to reserve the function
 *      and detect conflicts against bgpd/isisd dynamic allocations.
 *   2. Installs a seg6local route via rib_add() so that the existing
 *      dplane_fpm_sonic provider encodes RTM_NEWSRV6LOCALSID and
 *      forwards it to fpmsyncd downstream.
 *
 * Iteration 1 scope: end / end-dt4 / end-dt6 / end-dt46
 * NOT in scope: End.X, sidmarking, BSID
 */

#ifndef _ZEBRA_SRV6_OPCODE_H
#define _ZEBRA_SRV6_OPCODE_H

#include <netinet/in.h>

#include "lib/srv6.h"
#include "lib/vrf.h"
#include "zebra/zebra_srv6.h"

struct vty;

struct zebra_srv6_opcode_sid {
	struct srv6_locator *locator;	/* parent locator (back-ptr) */
	struct srv6_sid_ctx ctx;	/* behavior + vrf_id (may be VRF_UNKNOWN) */
	char vrfname[VRF_NAMSIZ];	/* VRF name kept for late resolution */
	struct in6_addr value;		/* SID value (locator prefix + func) */
	uint16_t prefixlen;		/* block + node + function bits */
	struct zebra_srv6_sid *sm_sid;	/* handle returned by SID Manager */
	bool installed;			/* true after rib_add succeeded */
};

/* Lifecycle hooks (called from zebra_srv6_init/zebra_srv6_terminate). */
void zebra_srv6_opcode_init(void);
void zebra_srv6_opcode_finish(void);

/* Configuration entry-points called from VTY layer.
 * Both return 0 on success, -1 on failure with err filled in.
 */
int zebra_srv6_opcode_add(struct srv6_locator *locator,
			  const struct in6_addr *sid_value,
			  enum seg6local_action_t behavior, vrf_id_t vrf_id,
			  const char *vrfname, char *err, size_t err_sz);

/* Retry install of all opcode SIDs that name this VRF (called from
 * zebra_vrf_enable when a previously-unknown VRF becomes active).
 */
void zebra_srv6_opcode_vrf_enable(struct vrf *vrf);

int zebra_srv6_opcode_del(struct srv6_locator *locator,
			  const struct in6_addr *sid_value, char *err,
			  size_t err_sz);

/* Cleanup all opcode SIDs that belong to a locator (called from
 * "no locator WORD" path before the locator is freed).
 */
void zebra_srv6_opcode_cleanup_locator(struct srv6_locator *locator);

/* Emit the opcode SID lines into a locator's running-config block. */
void zebra_srv6_opcode_config_write(struct vty *vty,
				    const struct srv6_locator *locator);

#endif /* _ZEBRA_SRV6_OPCODE_H */

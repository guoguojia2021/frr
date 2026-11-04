// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra SRv6 opcode CLI - manages MySIDs configured via
 *   "opcode WORD <end | end-dt4|end-dt6|end-dt46 vrf VRF [service-sid-marking]
 *                | end-x interface IFNAME nexthop A.B.C.D|X:X::X:X>"
 *
 * alibgp extension that ports the 8.2.2 opcode CLI on top of the 10.3
 * SID Manager. Acts as a thin front-end:
 *   1. Calls get_srv6_sid() in EXPLICIT mode to reserve the function
 *      and detect conflicts against bgpd/isisd dynamic allocations.
 *   2. Installs a seg6local route via rib_add() so that the existing
 *      dplane_fpm_sonic provider encodes RTM_NEWSRV6LOCALSID and
 *      forwards it to fpmsyncd downstream.
 *
 * The first argument of the 8.2.2 "opcode WORD ..." CLI is a bare IPv6
 * address that encodes ONLY the function bits (block + node bits are
 * zero). The full SID prefix is computed by OR-ing the WORD into the
 * locator prefix.
 *
 * Supported behaviors: end / end-dt4 / end-dt6 / end-dt46 / end-x.
 * service_sid_marking is carried end-to-end (seg6local_context -> FPM ->
 * APPL_DB sidmarking) for end-dt* SIDs. Tracking-only fields (no datapath
 * effect yet): endx_ifname/endx_nexthop. Uplift to be done in follow-up
 * iterations.
 */

#ifndef _ZEBRA_SRV6_OPCODE_H
#define _ZEBRA_SRV6_OPCODE_H

#include <netinet/in.h>

#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/srv6.h"
#include "lib/vrf.h"
#include "zebra/zebra_srv6.h"

struct vty;
struct zserv;

struct zebra_srv6_opcode_sid {
	struct srv6_locator *locator;	/* parent locator (back-ptr) */
	struct srv6_sid_ctx ctx;	/* behavior + vrf_id (may be VRF_UNKNOWN) */
	char vrfname[VRF_ALIASNAMESIZ];	/* VRF name kept for late resolution */
	char opcode_str[INET6_ADDRSTRLEN]; /* original "opcode WORD" hex form */
	struct in6_addr opcode_value;	/* WORD parsed as IPv6 (function only) */
	struct in6_addr value;		/* full SID = locator prefix OR opcode */
	uint16_t prefixlen;		/* block + node + function bits */
	struct zebra_srv6_sid *sm_sid;	/* handle returned by SID Manager */
	bool installed;			/* true after rib_add succeeded */
	bool automatic;			/* generated from locator state, not CLI */
	bool service_sid_marking;	/* end-dt* service-sid-marking flag */
	char endx_ifname[IFNAMSIZ];	/* end-x outgoing iface */
	struct ipaddr endx_nexthop;	/* end-x nexthop address */
};

/* Lifecycle hooks (called from zebra_srv6_init/zebra_srv6_terminate). */
void zebra_srv6_opcode_init(void);
void zebra_srv6_opcode_finish(void);

/* Configuration entry-points called from VTY layer.
 * All return 0 on success, -1 on failure with err filled in.
 *
 * sid_value : full SID (locator prefix OR opcode WORD)
 * opcode_value : WORD parsed as IPv6 (function-only, used for config_write)
 * opcode_str : original WORD string (for config_write fidelity)
 * vrfname : VRF name for end-dt* behaviors (NULL for end / end-x)
 * service_sid_marking : end-dt* "service-sid-marking" flag
 * endx_ifname / endx_nexthop : end-x outgoing iface + nexthop (NULL/empty
 *   for non-end-x behaviors)
 */
int zebra_srv6_opcode_add(struct srv6_locator *locator,
			  const struct in6_addr *sid_value,
			  const struct in6_addr *opcode_value,
			  const char *opcode_str,
			  enum seg6local_action_t behavior, vrf_id_t vrf_id,
			  const char *vrfname, bool service_sid_marking,
			  const char *endx_ifname,
			  const struct ipaddr *endx_nexthop, char *err,
			  size_t err_sz);

/* Retry install of all opcode SIDs that name this VRF (called from
 * zebra_vrf_enable when a previously-unknown VRF becomes active).
 */
void zebra_srv6_opcode_vrf_enable(struct vrf *vrf);

/* Retry install of end-x SIDs whose outgoing interface just showed up (called
 * from the interface add/up paths).
 */
void zebra_srv6_opcode_ifp_up(struct interface *ifp);

/* Delete a non-end-x SID (matched by full SID value). */
int zebra_srv6_opcode_del(struct srv6_locator *locator,
			  const struct in6_addr *sid_value, char *err,
			  size_t err_sz);

/* Delete a specific end-x SID (matched by SID + iface + nexthop). */
int zebra_srv6_opcode_endx_del(struct srv6_locator *locator,
			       const struct in6_addr *sid_value,
			       const char *ifname,
			       const struct ipaddr *nexthop, char *err,
			       size_t err_sz);

/* Cleanup all opcode SIDs that belong to a locator (called from
 * "no locator WORD" path before the locator is freed).
 */
void zebra_srv6_opcode_cleanup_locator(struct srv6_locator *locator);

/* Maintain the compressed locator's implicit uN/End USP route. */
int zebra_srv6_opcode_locator_end_add(struct srv6_locator *locator);
void zebra_srv6_opcode_locator_end_del(struct srv6_locator *locator);

/*
 * alibgp: publish a locator's static opcode SIDs to zclients, so they can
 * resolve a VRF's service SID locally instead of issuing a GET_SRV6_SID whose
 * SID_NOTIFY reply makes them re-evaluate every VRF.
 *
 * push_del must be called while the entry is still intact, i.e. before the
 * uninstall that clears ->installed.
 */
void zebra_srv6_opcode_push_add(const struct zebra_srv6_opcode_sid *osid);
void zebra_srv6_opcode_push_del(const struct zebra_srv6_opcode_sid *osid);
void zebra_srv6_opcode_sync_client(struct zserv *client,
				   const char *locator_name);

/*
 * alibgp: replay the local compressed End.X table (and the neighbour state of
 * its nexthops) to a client that just connected, e.g. bfdd on zebra
 * reconnect. ADD/DEL are otherwise emitted only on configuration changes.
 */
void zebra_srv6_opcode_endx_replay(struct zserv *client);

/* Emit the opcode SID lines into a locator's running-config block. */
void zebra_srv6_opcode_config_write(struct vty *vty,
				    const struct srv6_locator *locator);

/*
 * alibgp: lookup an opcode SID matching a (locator_name, ctx) request
 * issued by a client (typically bgpd in 8.2.2-style srv6-locator mode).
 *
 * Matching rule:
 *   - locator name matches
 *   - ctx.vrf_id matches (must be a resolved vrf_id; VRF_UNKNOWN never matches)
 *   - behavior: exact match preferred; if ctx.behavior is END_DT4 or
 *     END_DT6 and no exact-match opcode exists, an END_DT46 opcode in
 *     the same vrf is accepted as a fallback (DT46 covers DT4 + DT6).
 *
 * On match, *value receives the full SID value and *func receives the
 * function bits derived from the opcode WORD (right-aligned in the
 * function portion of the SID).
 *
 * Returns 0 on success, -1 if no matching opcode is configured.
 */
int zebra_srv6_opcode_lookup_for_request(const char *locator_name,
					 const struct srv6_sid_ctx *ctx,
					 struct in6_addr *value,
					 uint32_t *func);

/*
 * alibgp: return the SID Manager handle (sm_sid) of the opcode that
 * matches a (locator_name, ctx) request. Uses the same matching rule as
 * zebra_srv6_opcode_lookup_for_request().  Returns NULL if no matching
 * opcode is configured or its SID Manager registration has not happened
 * yet (e.g. the opcode references a VRF that is not enabled).
 */
struct zebra_srv6_sid *
zebra_srv6_opcode_get_sm_sid_for_request(const char *locator_name,
					 const struct srv6_sid_ctx *ctx);

#endif /* _ZEBRA_SRV6_OPCODE_H */

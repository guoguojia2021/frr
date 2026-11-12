// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra SRv6 opcode CLI - implementation
 *
 * See zebra/zebra_srv6_opcode.h for design notes.
 *
 * Implementation status:
 *   - CLI plumbing (add/del/lookup/cleanup/config_write)  ... DONE (iter 1)
 *   - SID Manager hand-off (get_srv6_sid + release)         ... DONE (iter 2)
 *   - RIB install/uninstall (rib_add + dplane fan-out)      ... DONE (iter 3)
 *   - 8.2.2 CLI compatibility (bare WORD opcode, end-x,
 *     service-sid-marking)                                  ... DONE (iter 4)
 */

#include <zebra.h>

#include "lib/log.h"
#include "lib/memory.h"
#include "lib/prefix.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/linklist.h"
#include "lib/srv6.h"

#include "zebra/zebra_vrf.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_srv6.h"
#include "zebra/zebra_srv6_opcode.h"
#include "zebra/rib.h"
#include "zebra/interface.h"
#include "zebra/zserv.h"
#include "zebra/zapi_msg.h"

#ifdef HAVE_NETLINK
#include <linux/neighbour.h>

#include "zebra/rt_netlink.h"
#endif

DEFINE_MTYPE_STATIC(ZEBRA, ZSRV6_OPCODE, "SRv6 opcode SID");

/* Global list of opcode SIDs (owns zebra_srv6_opcode_sid entries). */
static struct list *g_opcode_sids;

/* ------------------------------------------------------------------ */
/* Internal helpers                                                   */
/* ------------------------------------------------------------------ */

static void opcode_sid_free(void *arg)
{
	XFREE(MTYPE_ZSRV6_OPCODE, arg);
}

/* alibgp: release the SID Manager state owned by this osid, without
 * trusting osid->sm_sid as a pointer. The sm_sid pointer can be stale
 * if a sibling code path (locator redefine, vrf disable, etc.) has
 * already freed the underlying zebra_srv6_sid struct without updating
 * osid->sm_sid. Look up the live zctx in srv6->sids by content match
 * (ctx struct + SID value), call release_srv6_sid_internal on the
 * live zctx, and always clear osid->sm_sid afterwards.
 */
static void opcode_sid_release_sm(struct zebra_srv6_opcode_sid *osid)
{
	struct zebra_srv6 *srv6;
	struct listnode *node;
	struct zebra_srv6_sid_ctx *zctx;

	if (!osid)
		return;

	srv6 = zebra_srv6_get_default();
	if (srv6 && srv6->sids) {
		for (ALL_LIST_ELEMENTS_RO(srv6->sids, node, zctx)) {
			if (!zctx->sid)
				continue;
			if (memcmp(&zctx->ctx, &osid->ctx,
				   sizeof(struct srv6_sid_ctx)) != 0)
				continue;
			if (!IPV6_ADDR_SAME(&zctx->sid->value, &osid->value))
				continue;
			release_srv6_sid_internal(zctx);
			break;
		}
	}
	osid->sm_sid = NULL;
}

/* Lookup non-end-x SID by full SID value. */
static struct zebra_srv6_opcode_sid *
opcode_sid_lookup(const struct srv6_locator *locator,
		  const struct in6_addr *sid_value)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator != locator)
			continue;
		if (osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_X)
			continue;
		if (IPV6_ADDR_SAME(&osid->value, sid_value))
			return osid;
	}
	return NULL;
}

/* Lookup end-x SID by full SID value + ifname + nexthop. */
static struct zebra_srv6_opcode_sid *
opcode_sid_endx_lookup(const struct srv6_locator *locator,
		       const struct in6_addr *sid_value, const char *ifname,
		       const struct ipaddr *nexthop)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator != locator)
			continue;
		if (osid->ctx.behavior != ZEBRA_SEG6_LOCAL_ACTION_END_X)
			continue;
		if (!IPV6_ADDR_SAME(&osid->value, sid_value))
			continue;
		if (ifname && strncmp(osid->endx_ifname, ifname,
				      sizeof(osid->endx_ifname)) != 0)
			continue;
		if (memcmp(&osid->endx_nexthop, nexthop, sizeof(*nexthop)) != 0)
			continue;
		return osid;
	}
	return NULL;
}

/*
 * ECMP member conflict check, 8.2.2 semantics: within the same
 * (locator, SID value), a member is rejected when either its interface or its
 * nexthop is already taken by another member. Different SIDs may freely share
 * interfaces.
 */
static struct zebra_srv6_opcode_sid *
opcode_sid_endx_member_conflict(const struct srv6_locator *locator,
				const struct in6_addr *sid_value,
				const char *ifname,
				const struct ipaddr *nexthop)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids || !ifname || !nexthop)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator != locator)
			continue;
		if (osid->ctx.behavior != ZEBRA_SEG6_LOCAL_ACTION_END_X)
			continue;
		if (!IPV6_ADDR_SAME(&osid->value, sid_value))
			continue;
		if (strncmp(osid->endx_ifname, ifname,
			    sizeof(osid->endx_ifname)) == 0 ||
		    !ipaddr_cmp(&osid->endx_nexthop, nexthop))
			return osid;
	}
	return NULL;
}

/* alibgp: pack the opcode WORD's function bytes into a uint32 suitable
 * for the BGP "label/func" field. The opcode WORD is right-aligned in
 * the function portion of the SID; we right-pack the (function_bits_length)
 * bits starting at byte offset (block+node)/8.
 *
 * Note: this packs up to 32 function bits (func_len_bits is capped at 32
 * below), not BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH (20). Nothing is
 * truncated here; when the locator's function length exceeds 20 bits, BGP
 * declines to transpose the func into a label and advertises the full SID
 * instead. For 8.2.2-style opcodes that's acceptable because the receiver
 * will use the full SID (transposition_len=0) directly, not reconstruct from
 * the label.
 */
static uint32_t opcode_func_from_word(const struct zebra_srv6_opcode_sid *osid)
{
	const struct srv6_locator *loc = osid->locator;
	uint16_t func_start_bit, func_len_bits;
	uint32_t func = 0;
	uint16_t i;

	if (!loc)
		return 0;

	func_start_bit = loc->block_bits_length + loc->node_bits_length;
	func_len_bits = loc->function_bits_length;
	if (func_len_bits == 0)
		return 0;
	if (func_len_bits > 32)
		func_len_bits = 32;

	for (i = 0; i < func_len_bits; i++) {
		uint16_t bit_idx = func_start_bit + i;
		uint8_t b = osid->value.s6_addr[bit_idx / 8];

		if (b & (0x80 >> (bit_idx % 8)))
			func |= 1U << (func_len_bits - 1 - i);
	}
	return func;
}

int zebra_srv6_opcode_lookup_for_request(const char *locator_name,
					 const struct srv6_sid_ctx *ctx,
					 struct in6_addr *value, uint32_t *func)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;
	struct zebra_srv6_opcode_sid *fallback = NULL;
	bool want_fuzzy;

	if (!g_opcode_sids || !ctx || !locator_name || !value || !func)
		return -1;
	if (ctx->vrf_id == VRF_UNKNOWN)
		return -1;

	/* DT4/DT6 requests can fall back to a DT46 opcode in the same vrf. */
	want_fuzzy = (ctx->behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
		      ctx->behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6);

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (!osid->locator || !osid->installed)
			continue;
		if (strcmp(osid->locator->name, locator_name) != 0)
			continue;
		if (osid->ctx.vrf_id != ctx->vrf_id)
			continue;
		if (osid->ctx.behavior == ctx->behavior) {
			*value = osid->value;
			*func = opcode_func_from_word(osid);
			return 0;
		}
		if (want_fuzzy && !fallback &&
		    osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)
			fallback = osid;
	}

	if (fallback) {
		*value = fallback->value;
		*func = opcode_func_from_word(fallback);
		return 0;
	}
	return -1;
}

struct zebra_srv6_sid *
zebra_srv6_opcode_get_sm_sid_for_request(const char *locator_name,
					 const struct srv6_sid_ctx *ctx)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;
	struct zebra_srv6_opcode_sid *fallback = NULL;
	bool want_fuzzy;

	if (!g_opcode_sids || !ctx || !locator_name)
		return NULL;
	if (ctx->vrf_id == VRF_UNKNOWN)
		return NULL;

	want_fuzzy = (ctx->behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
		      ctx->behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6);

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (!osid->locator || !osid->installed || !osid->sm_sid)
			continue;
		if (strcmp(osid->locator->name, locator_name) != 0)
			continue;
		if (osid->ctx.vrf_id != ctx->vrf_id)
			continue;
		if (osid->ctx.behavior == ctx->behavior)
			return osid->sm_sid;
		if (want_fuzzy && !fallback &&
		    osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)
			fallback = osid;
	}

	return fallback ? fallback->sm_sid : NULL;
}

/* ------------------------------------------------------------------ */
/* Route install / uninstall                                          */
/* ------------------------------------------------------------------ */

/*
 * Build the seg6local context shared by every SID of a locator.
 */
static void opcode_sid_ctx_format(const struct zebra_srv6_opcode_sid *osid,
				  struct seg6local_context *ctx)
{
	ctx->block_len = osid->locator->block_bits_length;
	ctx->node_len = osid->locator->node_bits_length;
	ctx->function_len = osid->locator->function_bits_length;
	ctx->argument_len = osid->locator->argument_bits_length;
}

/*
 * Compressed (uSID) locators publish every End.X opcode SID as two RIB
 * routes, mirroring the 8.2.2 dual-entry layout: the full SID
 * (/block+node+func) and the compressed uA form with the node bits stripped
 * (/block+func).
 */
static bool
opcode_sid_endx_compressed(const struct srv6_locator *locator,
			   enum seg6local_action_t behavior)
{
	if (!locator || behavior != ZEBRA_SEG6_LOCAL_ACTION_END_X)
		return false;
	if (!CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID))
		return false;
	if (locator->node_bits_length == 0 || locator->block_bits_length % 8 ||
	    locator->node_bits_length % 8)
		return false;
	return true;
}

/* 8.2.2 combine_hide_sid(UA): remove the node bytes, shift the rest left.
 * Block and node lengths are byte-aligned on compress-16 locators, so the
 * hide is byte-granular.
 */
static void opcode_sid_hide_node(const struct srv6_locator *locator,
				 const struct in6_addr *sid,
				 struct in6_addr *out)
{
	uint8_t blk = locator->block_bits_length / 8;
	uint8_t nod = locator->node_bits_length / 8;
	uint8_t i, j = 0;

	memset(out, 0, sizeof(*out));
	for (i = 0; i < blk && i < (uint8_t)sizeof(out->s6_addr); i++)
		out->s6_addr[i] = sid->s6_addr[i];
	for (i = blk + nod; i < (uint8_t)sizeof(sid->s6_addr); i++)
		out->s6_addr[blk + j++] = sid->s6_addr[i];
}

static struct nexthop *
opcode_sid_endx_nexthop_new(const struct zebra_srv6_opcode_sid *osid,
			    struct interface *ifp, struct seg6local_context *ctx)
{
	struct nexthop *nexthop;

	nexthop = nexthop_new();
	nexthop->vrf_id = VRF_DEFAULT;
	nexthop->ifindex = ifp->ifindex;
	SET_FLAG(nexthop->alibgp_flags, NEXTHOP_FLAG_SRV6_LOCAL_SID);
	if (IS_IPADDR_V4(&osid->endx_nexthop)) {
		nexthop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
		nexthop->gate.ipv4 = osid->endx_nexthop.ipaddr_v4;
		ctx->nh4 = osid->endx_nexthop.ipaddr_v4;
	} else {
		nexthop->type = NEXTHOP_TYPE_IPV6_IFINDEX;
		nexthop->gate.ipv6 = osid->endx_nexthop.ipaddr_v6;
		ctx->nh6 = osid->endx_nexthop.ipaddr_v6;
	}
	nexthop_add_srv6_seg6local(nexthop, ZEBRA_SEG6_LOCAL_ACTION_END_X, ctx);
	return nexthop;
}

/*
 * Publish one End.X ECMP path to bfdd.
 *
 * Only compressed (uSID) locators can appear as a sidlist hop, so only those
 * are announced. The SID is normalised to block + function, the same form the
 * End.X replay and bfdd's sidlist comparison use.
 */
static void opcode_sid_endx_notify(const struct zebra_srv6_opcode_sid *osid,
				   int cmd)
{
	struct in6_addr key;

	if (!osid || !osid->locator)
		return;
	if (!opcode_sid_endx_compressed(osid->locator, osid->ctx.behavior))
		return;
	if (osid->endx_ifname[0] == '\0')
		return;

	opcode_sid_hide_node(osid->locator, &osid->value, &key);
	zsend_srv6_endx_sid_notify(cmd, &key, osid->endx_ifname,
				   &osid->endx_nexthop);
}

/*
 * Install (or refresh) the route of an End.X SID.
 *
 * Every configured member of the SID becomes one nexthop of a single route, so
 * that a re-install after a member was added or removed replaces the whole
 * nexthop set at once. Members whose interface is not known yet are skipped;
 * zebra_srv6_opcode_ifp_up() retries once the interface shows up.
 *
 * On a compressed (uSID) locator the compressed uA form (node bits stripped,
 * /block+func) is installed as a second route alongside the full SID.
 */
static int opcode_sid_endx_reinstall(const struct srv6_locator *locator,
				     const struct in6_addr *sid_value,
				     uint16_t prefixlen)
{
	struct nexthop_group *ng;
	struct nexthop_group *ng_ua = NULL;
	struct route_entry *re;
	struct zebra_vrf *zvrf;
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;
	struct prefix p = {};
	struct prefix p_ua = {};
	bool compressed;
	uint32_t members = 0;
	int ret;

	zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	if (!zvrf || !g_opcode_sids)
		return -1;

	compressed = opcode_sid_endx_compressed(
		locator, ZEBRA_SEG6_LOCAL_ACTION_END_X);

	ng = nexthop_group_new();
	if (!ng)
		return -1;

	if (compressed) {
		ng_ua = nexthop_group_new();
		if (!ng_ua) {
			nexthop_group_delete(&ng);
			return -1;
		}
	}

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		struct seg6local_context ctx = {};
		struct interface *ifp;

		if (osid->locator != locator)
			continue;
		if (osid->ctx.behavior != ZEBRA_SEG6_LOCAL_ACTION_END_X)
			continue;
		if (!IPV6_ADDR_SAME(&osid->value, sid_value))
			continue;

		ifp = if_lookup_by_name(osid->endx_ifname, VRF_DEFAULT);
		if (!ifp) {
			osid->installed = false;
			continue;
		}

		opcode_sid_ctx_format(osid, &ctx);
		nexthop_group_add_sorted(ng,
					 opcode_sid_endx_nexthop_new(osid, ifp,
								     &ctx));
		osid->installed = true;
		members++;

		/* Every usable member is one ECMP path on the bfdd side. */
		opcode_sid_endx_notify(osid, ZEBRA_SRV6_ENDX_SID_ADD);

		if (compressed) {
			struct seg6local_context ctx_ua = ctx;

			/* The uA form hides the node bits entirely. */
			ctx_ua.node_len = 0;
			nexthop_group_add_sorted(
				ng_ua, opcode_sid_endx_nexthop_new(osid, ifp,
								    &ctx_ua));
		}
	}

	p.family = AF_INET6;
	p.prefixlen = prefixlen;
	p.u.prefix6 = *sid_value;

	if (compressed) {
		p_ua.family = AF_INET6;
		p_ua.prefixlen = locator->block_bits_length +
				 locator->function_bits_length;
		opcode_sid_hide_node(locator, sid_value, &p_ua.u.prefix6);
	}

	/* No usable member left: withdraw the routes entirely. */
	if (!members) {
		nexthop_group_delete(&ng);
		if (ng_ua)
			nexthop_group_delete(&ng_ua);
		rib_delete(AFI_IP6, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_STATIC,
			   0,
			   ZEBRA_FLAG_ALLOW_RECURSION | ZEBRA_FLAG_LOCAL_SID_ROUTE |
				   ZEBRA_FLAG_FIB_BYPASS,
			   &p, NULL, NULL, 0, zvrf->table_id, 0, 0, false);
		if (compressed)
			rib_delete(AFI_IP6, SAFI_UNICAST, VRF_DEFAULT,
				   ZEBRA_ROUTE_STATIC, 0,
				   ZEBRA_FLAG_ALLOW_RECURSION |
					   ZEBRA_FLAG_LOCAL_SID_ROUTE |
					   ZEBRA_FLAG_FIB_BYPASS,
				   &p_ua, NULL, NULL, 0, zvrf->table_id, 0, 0,
				   false);
		return 0;
	}

	re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 0,
				       ZEBRA_FLAG_ALLOW_RECURSION |
					       ZEBRA_FLAG_LOCAL_SID_ROUTE |
					       ZEBRA_FLAG_FIB_BYPASS,
				       0, zvrf->table_id, 0, 0, 0, 0);
	if (!re) {
		nexthop_group_delete(&ng);
		if (ng_ua)
			nexthop_group_delete(&ng_ua);
		return -1;
	}

	ret = rib_add_multipath(AFI_IP6, SAFI_UNICAST, &p, NULL, re, ng, false);
	nexthop_group_delete(&ng);

	if (compressed) {
		struct route_entry *re_ua;

		re_ua = zebra_rib_route_entry_new(
			VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 0,
			ZEBRA_FLAG_ALLOW_RECURSION |
				ZEBRA_FLAG_LOCAL_SID_ROUTE |
				ZEBRA_FLAG_FIB_BYPASS,
			0, zvrf->table_id, 0, 0, 0, 0);
		if (!re_ua) {
			nexthop_group_delete(&ng_ua);
			return -1;
		}
		if (rib_add_multipath(AFI_IP6, SAFI_UNICAST, &p_ua, NULL, re_ua,
				     ng_ua, false) < 0)
			ret = -1;
		nexthop_group_delete(&ng_ua);
	}

	return (ret < 0) ? -1 : 0;
}

/* With service-sid-marking the last 4 function bits carry the marking
 * value, so the RIB route must cover the whole marked range: install it
 * 4 bits shorter (76 instead of 80). Ported from 8.2.2 (73e874fcf1).
 */
static uint16_t
opcode_sid_route_prefixlen(const struct zebra_srv6_opcode_sid *osid)
{
	if (osid->service_sid_marking)
		return osid->prefixlen - 4;
	return osid->prefixlen;
}

static int opcode_sid_install(struct zebra_srv6_opcode_sid *osid)
{
	struct prefix p = {};
	struct route_entry *re;
	struct nexthop nexthop = {};
	struct nexthop_group ng = {};
	struct seg6local_context ctx = {};
	struct interface *ifp = NULL;
	struct zebra_vrf *zvrf;
	struct vrf *vrf = NULL;
	int ret;

	zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	if (!zvrf)
		return -1;

	p.family = AF_INET6;
	p.prefixlen = opcode_sid_route_prefixlen(osid);
	p.u.prefix6 = osid->value;

	switch (osid->ctx.behavior) {
	case ZEBRA_SEG6_LOCAL_ACTION_END:
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT4:
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT6:
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT46: {
		struct zebra_vrf *vrf_zvrf;

		/* Re-resolve by name every install attempt so that opcode
		 * SIDs configured before their VRF appeared can be installed
		 * later via zebra_srv6_opcode_vrf_enable().
		 */
		vrf = vrf_lookup_by_name(osid->vrfname);
		if (!vrf_is_enabled(vrf))
			return -1;
		vrf_zvrf = zebra_vrf_lookup_by_id(vrf->vrf_id);
		if (!vrf_zvrf)
			return -1;
		osid->ctx.vrf_id = vrf->vrf_id;
		ctx.table = vrf_zvrf->table_id;
		ifp = if_get_vrf_loopback(vrf->vrf_id);
		if (!ifp)
			return -1;
		break;
	}
	case ZEBRA_SEG6_LOCAL_ACTION_END_X:
		/* All members of this SID share one route; rebuild it as a whole. */
		return opcode_sid_endx_reinstall(osid->locator, &osid->value,
						 osid->prefixlen);
	case ZEBRA_SEG6_LOCAL_ACTION_UNSPEC:
	case ZEBRA_SEG6_LOCAL_ACTION_END_T:
	case ZEBRA_SEG6_LOCAL_ACTION_END_DX2:
	case ZEBRA_SEG6_LOCAL_ACTION_END_DX6:
	case ZEBRA_SEG6_LOCAL_ACTION_END_DX4:
	case ZEBRA_SEG6_LOCAL_ACTION_END_B6:
	case ZEBRA_SEG6_LOCAL_ACTION_END_B6_ENCAP:
	case ZEBRA_SEG6_LOCAL_ACTION_END_BM:
	case ZEBRA_SEG6_LOCAL_ACTION_END_S:
	case ZEBRA_SEG6_LOCAL_ACTION_END_AS:
	case ZEBRA_SEG6_LOCAL_ACTION_END_AM:
	case ZEBRA_SEG6_LOCAL_ACTION_END_BPF:
	case ZEBRA_SEG6_LOCAL_ACTION_END_UDX6:
	case ZEBRA_SEG6_LOCAL_ACTION_END_UDX4:
	case ZEBRA_SEG6_LOCAL_ACTION_END_UDT6:
	case ZEBRA_SEG6_LOCAL_ACTION_END_UDT4:
	case ZEBRA_SEG6_LOCAL_ACTION_END_UDT46:
	case ZEBRA_SEG6_LOCAL_ACTION_END_UN:
	case ZEBRA_SEG6_LOCAL_ACTION_END_UA:
		return -1;
	}

	ctx.block_len = osid->locator->block_bits_length;
	ctx.node_len = osid->locator->node_bits_length;
	ctx.function_len = osid->prefixlen - ctx.block_len - ctx.node_len;
	ctx.argument_len = osid->locator->argument_bits_length;
    ctx.service_sid_marking = osid->service_sid_marking;
    if (osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END)
		strlcpy(ctx.vrfName, VRF_DEFAULT_NAME, sizeof(ctx.vrfName));
	else
		strlcpy(ctx.vrfName, vrf->name, sizeof(ctx.vrfName));

	if (osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END) {
		nexthop.type = NEXTHOP_TYPE_IFINDEX;
		nexthop.ifindex = 0;
	} else {
		nexthop.type = NEXTHOP_TYPE_IFINDEX;
		nexthop.ifindex = ifp->ifindex;
	}
	nexthop_add_srv6_seg6local(&nexthop, osid->ctx.behavior, &ctx);
	nexthop_group_add_sorted(&ng, &nexthop);

	/* ZEBRA_FLAG_LOCAL_SID_ROUTE makes zebra_dplane add FIB_BYPASS so
	 * the kernel netlink provider skips the install (SAI owns the
	 * forwarding entry). The route still flows through dplane_fpm_nl,
	 * where the SRv6 branch we added encodes it as RTM_NEWSRV6LOCALSID
	 * for fpmsyncd consumption.
	 */
	re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 0,
				       ZEBRA_FLAG_ALLOW_RECURSION |
					       ZEBRA_FLAG_LOCAL_SID_ROUTE |
					       ZEBRA_FLAG_FIB_BYPASS,
				       0, zvrf->table_id, 0, 0, 0, 0);
	if (!re) {
		nexthop_del_srv6_seg6local(&nexthop);
		return -1;
	}
	ret = rib_add_multipath(AFI_IP6, SAFI_UNICAST, &p, NULL, re, &ng,
				 false);

	nexthop_del_srv6_seg6local(&nexthop);

	if (ret < 0)
		return -1;

	osid->installed = true;
	return 0;
}

static void opcode_sid_uninstall(struct zebra_srv6_opcode_sid *osid)
{
	struct prefix p = {};
	struct zebra_vrf *zvrf;

	if (!osid->installed)
		return;

	zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	if (!zvrf)
		return;

	p.family = AF_INET6;
	p.prefixlen = opcode_sid_route_prefixlen(osid);
	p.u.prefix6 = osid->value;

	/*
	 * Drops the whole route, including the other members when this is an
	 * End.X SID. Callers that only retire one member (see
	 * zebra_srv6_opcode_endx_del) must unlink it first and then rebuild the
	 * route from the remaining members instead of calling this.
	 */
	rib_delete(AFI_IP6, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 0,
		   ZEBRA_FLAG_ALLOW_RECURSION | ZEBRA_FLAG_LOCAL_SID_ROUTE |
			   ZEBRA_FLAG_FIB_BYPASS,
		   &p, NULL, NULL, 0, zvrf->table_id, 0, 0, false);

	/* Withdraw the compressed uA companion route too. */
	if (opcode_sid_endx_compressed(osid->locator, osid->ctx.behavior)) {
		struct prefix p_ua = {};

		p_ua.family = AF_INET6;
		p_ua.prefixlen = osid->locator->block_bits_length +
				 osid->locator->function_bits_length;
		opcode_sid_hide_node(osid->locator, &osid->value,
				     &p_ua.u.prefix6);

		rib_delete(AFI_IP6, SAFI_UNICAST, VRF_DEFAULT,
			   ZEBRA_ROUTE_STATIC, 0,
			   ZEBRA_FLAG_ALLOW_RECURSION |
				   ZEBRA_FLAG_LOCAL_SID_ROUTE |
				   ZEBRA_FLAG_FIB_BYPASS,
			   &p_ua, NULL, NULL, 0, zvrf->table_id, 0, 0, false);
	}

	osid->installed = false;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                          */
/* ------------------------------------------------------------------ */

void zebra_srv6_opcode_init(void)
{
	if (g_opcode_sids)
		return;

	g_opcode_sids = list_new();
	g_opcode_sids->del = opcode_sid_free;
}

void zebra_srv6_opcode_finish(void)
{
	struct listnode *node, *nnode;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids)
		return;

	for (ALL_LIST_ELEMENTS(g_opcode_sids, node, nnode, osid)) {
		opcode_sid_release_sm(osid);
		listnode_delete(g_opcode_sids, osid);
		opcode_sid_free(osid);
	}

	list_delete(&g_opcode_sids);
}

/* ------------------------------------------------------------------ */
/* Per-locator VRF DT action conflict check (8.2.2 compat)            */
/* ------------------------------------------------------------------ */

static bool dt_actions_conflict(enum seg6local_action_t existing,
				enum seg6local_action_t incoming)
{
	if (existing == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)
		return incoming == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
	if (existing == ZEBRA_SEG6_LOCAL_ACTION_END_DT4)
		return incoming == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
	if (existing == ZEBRA_SEG6_LOCAL_ACTION_END_DT6)
		return incoming == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
	if (existing == ZEBRA_SEG6_LOCAL_ACTION_END_UDT46)
		return incoming == ZEBRA_SEG6_LOCAL_ACTION_END_UDT4 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_UDT6 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_UDT46;
	if (existing == ZEBRA_SEG6_LOCAL_ACTION_END_UDT4)
		return incoming == ZEBRA_SEG6_LOCAL_ACTION_END_UDT4 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_UDT46;
	if (existing == ZEBRA_SEG6_LOCAL_ACTION_END_UDT6)
		return incoming == ZEBRA_SEG6_LOCAL_ACTION_END_UDT6 ||
		       incoming == ZEBRA_SEG6_LOCAL_ACTION_END_UDT46;
	return false;
}

static bool opcode_sid_vrf_action_conflict(const struct srv6_locator *locator,
					   const char *vrfname,
					   enum seg6local_action_t behavior)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator == locator && osid->vrfname[0] &&
		    strcmp(osid->vrfname, vrfname) == 0 &&
		    dt_actions_conflict(osid->ctx.behavior, behavior))
			return true;
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* Public API                                                         */
/* ------------------------------------------------------------------ */

/* Push an ALLOCATED notification for this opcode SID to bgpd.
 *
 * The opcode CLI allocates the SID through get_srv6_sid (internal path),
 * not srv6_manager_get_sid (client-facing path), so bgpd is never added to
 * the SID's client_list and never receives a ZAPI_SRV6_SID_ALLOCATED event.
 * On first boot this is fine: bgpd actively requests the SID via
 * ZEBRA_GET_SRV6_SID.  But when an opcode is re-added after deletion, bgpd
 * has already cleaned up its tovpn_sid in response to the prior RELEASED
 * and has no trigger to re-request.  We close the gap by pushing the
 * ALLOCATED notification ourselves and tracking bgpd in client_list so the
 * next deletion will naturally broadcast RELEASED to it.
 */
static void __attribute__((unused))
opcode_sid_notify_allocated(struct zebra_srv6_opcode_sid *osid)
{
	struct zserv *client;

	if (!osid || !osid->sm_sid)
		return;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	if (!client)
		return;

	if (!listnode_lookup(osid->sm_sid->client_list, client))
		listnode_add(osid->sm_sid->client_list, client);

	zsend_srv6_sid_notify(client, &osid->ctx, &osid->sm_sid->value,
			      osid->sm_sid->func, osid->sm_sid->wide_func,
			      osid->locator ? osid->locator->name : NULL,
			      ZAPI_SRV6_SID_ALLOCATED);
}

/*
 * Can this opcode SID be published to zclients?
 *
 * Only the DT family matters to a zclient's per-VRF service SID. End and End.X
 * are datapath-only; End.X in particular shares one SID value across several
 * ECMP members and would emit a redundant push on every member edit.
 *
 * This function checks the locator, vrf_id and behavior. The ->installed gate
 * that zebra_srv6_opcode_lookup_for_request() also applies is enforced by the
 * push_add caller; together the two keep a published SID identical to what
 * that lookup would have returned, so a zclient's local view never diverges
 * from the legacy request path. In particular
 * vrf_id == VRF_UNKNOWN must not be published: zebra_srv6_opcode_add() returns
 * early when the VRF is not yet enabled, and zebra_srv6_opcode_vrf_enable()
 * publishes later under the resolved vrf_id.
 */
static bool opcode_sid_pushable(const struct zebra_srv6_opcode_sid *osid)
{
	if (!osid || !osid->locator)
		return false;

	if (osid->ctx.vrf_id == VRF_UNKNOWN)
		return false;

	return osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
	       osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
	       osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
}

static void opcode_sid_to_zapi(const struct zebra_srv6_opcode_sid *osid,
			       struct srv6_locator_sid *out)
{
	memset(out, 0, sizeof(*out));
	strlcpy(out->locator_name, osid->locator->name,
		sizeof(out->locator_name));
	out->value = osid->value;
	out->behavior = osid->ctx.behavior;
	out->vrf_id = osid->ctx.vrf_id;
	out->func = osid->sm_sid ? osid->sm_sid->func
				 : opcode_func_from_word(osid);
	out->wide_func = osid->sm_sid ? osid->sm_sid->wide_func : 0;
}

static void opcode_sid_push(const struct zebra_srv6_opcode_sid *osid,
			    uint16_t cmd)
{
	struct srv6_locator_sid z;
	struct listnode *node;
	struct zserv *client;

	if (!opcode_sid_pushable(osid))
		return;

	opcode_sid_to_zapi(osid, &z);

	for (ALL_LIST_ELEMENTS_RO(zrouter.client_list, node, client))
		zsend_zebra_srv6_locator_sid(client, cmd, &z);
}

void zebra_srv6_opcode_push_add(const struct zebra_srv6_opcode_sid *osid)
{
	if (!osid || !osid->installed)
		return;

	opcode_sid_push(osid, ZEBRA_SRV6_LOCATOR_SID_ADD);
}

/*
 * Unlike the add path this deliberately ignores ->installed: callers publish
 * the withdrawal while the entry is still intact, and the uninstall that
 * follows clears the flag.
 */
void zebra_srv6_opcode_push_del(const struct zebra_srv6_opcode_sid *osid)
{
	opcode_sid_push(osid, ZEBRA_SRV6_LOCATOR_SID_DEL);
}

/* Send one client the static SIDs a locator already has. */
void zebra_srv6_opcode_sync_client(struct zserv *client,
				   const char *locator_name)
{
	struct srv6_locator_sid z;
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids || !client || !locator_name)
		return;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (!osid->installed || !opcode_sid_pushable(osid))
			continue;
		if (strcmp(osid->locator->name, locator_name) != 0)
			continue;

		opcode_sid_to_zapi(osid, &z);
		zsend_zebra_srv6_locator_sid(client,
					     ZEBRA_SRV6_LOCATOR_SID_ADD, &z);
	}
}

/* Seed bfdd's neighbour cache with the kernel state of one replayed path.
 *
 * The event path learns neighbours through netlink notifications only; a
 * client that connects after the entries were resolved would otherwise have
 * no way to build the Ethernet header of the first probe until the next NUD
 * change. Query exactly the (interface, nexthop) pairs of the End.X table
 * instead of dumping the whole neighbour table.
 */
#ifdef HAVE_NETLINK
static void
opcode_sid_endx_replay_neigh(struct zserv *client,
			     const struct zebra_srv6_opcode_sid *osid)
{
	struct interface *ifp;
	struct ipaddr nexthop = osid->endx_nexthop;
	struct ethaddr mac = {};
	bool has_mac = false;
	int ndm_state = NUD_FAILED;

	ifp = if_lookup_by_name(osid->endx_ifname, VRF_DEFAULT);
	if (!ifp)
		return;

	if (netlink_get_neighbor_mac(&nexthop, ifp, &mac, &has_mac,
				     &ndm_state) < 0)
		return;

	if (!has_mac || is_zero_mac(&mac))
		return;
	/* DELAY/PROBE are reachability-confirmation states: the cached
	 * link-layer address is still valid and the kernel keeps forwarding
	 * through it, so a bfdd that reconnects mid confirmation must still
	 * receive the entry. Live netlink notifications never carry these
	 * states, making the replay snapshot the only carrier.
	 */
	if (!(ndm_state
	      & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE
		 | NUD_PERMANENT)))
		return;

	zsend_bfd_neigh_notify_client(client, ZEBRA_BFD_NEIGH_ADD, ifp,
				      &nexthop, &mac, ndm_state);
}
#endif

/*
 * Replay the End.X ECMP table to a client that just connected.
 *
 * End.X notifications are otherwise emitted only while configuration changes,
 * so a bfdd that connects after the locators were configured has to ask for
 * the current state explicitly.
 */
void zebra_srv6_opcode_endx_replay(struct zserv *client)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids || !client)
		return;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		struct in6_addr key;

		if (!osid->installed)
			continue;
		if (!opcode_sid_endx_compressed(osid->locator,
						osid->ctx.behavior))
			continue;
		if (osid->endx_ifname[0] == '\0')
			continue;

		opcode_sid_hide_node(osid->locator, &osid->value, &key);
		zsend_srv6_endx_sid_notify_client(client,
						  ZEBRA_SRV6_ENDX_SID_ADD, &key,
						  osid->endx_ifname,
						  &osid->endx_nexthop);
#ifdef HAVE_NETLINK
		opcode_sid_endx_replay_neigh(client, osid);
#endif
	}
}

int zebra_srv6_opcode_locator_end_add(struct srv6_locator *locator)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids || !locator ||
	    !CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID) ||
	    IN6_IS_ADDR_UNSPECIFIED(&locator->prefix.prefix) ||
	    locator->block_bits_length + locator->node_bits_length == 0)
		return 0;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator == locator && osid->automatic &&
		    osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END)
			return osid->installed ? 0 : opcode_sid_install(osid);
	}

	osid = XCALLOC(MTYPE_ZSRV6_OPCODE, sizeof(*osid));
	osid->locator = locator;
	osid->ctx.behavior = ZEBRA_SEG6_LOCAL_ACTION_END;
	osid->ctx.vrf_id = VRF_DEFAULT;
	osid->value = locator->prefix.prefix;
	osid->prefixlen = locator->block_bits_length + locator->node_bits_length;
	osid->automatic = true;
	listnode_add(g_opcode_sids, osid);

	if (opcode_sid_install(osid) < 0) {
		listnode_delete(g_opcode_sids, osid);
		opcode_sid_free(osid);
		return -1;
	}

	return 0;
}

void zebra_srv6_opcode_locator_end_del(struct srv6_locator *locator)
{
	struct listnode *node, *nnode;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids || !locator)
		return;

	for (ALL_LIST_ELEMENTS(g_opcode_sids, node, nnode, osid)) {
		if (osid->locator != locator || !osid->automatic)
			continue;

		opcode_sid_uninstall(osid);
		listnode_delete(g_opcode_sids, osid);
		opcode_sid_free(osid);
	}
}

int zebra_srv6_opcode_add(struct srv6_locator *locator,
			  const struct in6_addr *sid_value,
			  const struct in6_addr *opcode_value,
			  const char *opcode_str,
			  enum seg6local_action_t behavior, vrf_id_t vrf_id,
			  const char *vrfname, bool service_sid_marking,
			  const char *endx_ifname,
			  const struct ipaddr *endx_nexthop, char *err,
			  size_t err_sz)
{
	struct zebra_srv6_opcode_sid *osid;
	bool is_endx = (behavior == ZEBRA_SEG6_LOCAL_ACTION_END_X);

	if (!g_opcode_sids) {
		snprintf(err, err_sz, "opcode subsystem not initialized");
		return -1;
	}

	if (is_endx) {
		if (opcode_sid_endx_member_conflict(locator, sid_value,
						    endx_ifname, endx_nexthop)) {
			snprintf(err, err_sz,
				 "endx ifName %s and nexthop is already exist.",
				 endx_ifname);
			return -1;
		}
	} else {
		if (opcode_sid_lookup(locator, sid_value)) {
			snprintf(err, err_sz,
				 "SID already configured under locator %s",
				 locator->name);
			return -1;
		}
	}

	/* Per-locator action conflict check (ported from 8.2.2):
	 * Within one locator, a VRF can only have one DT-family SID.
	 * DT46 conflicts with DT4/DT6/DT46; DT4 conflicts with DT4/DT46;
	 * DT6 conflicts with DT6/DT46. Same rules apply to uSID variants (UDT*).
	 */
	if (vrfname && opcode_sid_vrf_action_conflict(locator, vrfname, behavior)) {
		snprintf(err, err_sz,
			 "VRF %s already has a conflicting DT SID configured, "
			 "please delete it first",
			 vrfname);
		return -1;
	}

	osid = XCALLOC(MTYPE_ZSRV6_OPCODE, sizeof(*osid));
	osid->locator = locator;
	osid->ctx.behavior = behavior;
	osid->ctx.vrf_id = vrf_id;
	if (vrfname)
		strlcpy(osid->vrfname, vrfname, sizeof(osid->vrfname));
	if (opcode_str)
		strlcpy(osid->opcode_str, opcode_str, sizeof(osid->opcode_str));
	if (opcode_value)
		osid->opcode_value = *opcode_value;
	osid->value = *sid_value;
	osid->prefixlen = locator->block_bits_length +
			  locator->node_bits_length +
			  locator->function_bits_length;
	osid->installed = false;
	osid->service_sid_marking = service_sid_marking;
	if (is_endx) {
		if (endx_ifname)
			strlcpy(osid->endx_ifname, endx_ifname,
				sizeof(osid->endx_ifname));
		if (endx_nexthop)
			osid->endx_nexthop = *endx_nexthop;
	}

	listnode_add(g_opcode_sids, osid);

	/* For DT-family SIDs, re-resolve the VRF by name right here: the
	 * vrf_id captured during DEFPY parse may be stale, e.g. when zebra
	 * received the netlink VRF-up event AFTER the DEFPY ran but BEFORE
	 * we reach this point. If the VRF still is not known, defer both the
	 * SID Manager registration AND the RIB install - two entries with
	 * vrf_id = VRF_UNKNOWN would share an identical SID Manager context
	 * and the second registration would be rejected. Resolution is
	 * finished later by zebra_srv6_opcode_vrf_enable().
	 */
	if (behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
	    behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
	    behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
		struct vrf *v = vrf_lookup_by_name(osid->vrfname);

		if (v && vrf_is_enabled(v)) {
			osid->ctx.vrf_id = v->vrf_id;
		} else {
			/* Logged once per configured SID, so pending SIDs stay
			 * enumerable instead of failing silently.
			 */
			zlog_warn("%s: SID %pI6 under locator %s deferred, VRF %s not ready; will retry when the VRF comes up",
				  __func__, &osid->value, locator->name,
				  osid->vrfname);
			return 0;
		}
	}

	/*
	 * End.X keeps out of the SID Manager: all ECMP members of a SID share
	 * one SID value while each carries a distinct srv6_sid_ctx, so an
	 * explicit allocation would fail from the second member on. Install the
	 * route directly instead.
	 */
	if (is_endx) {
		if (opcode_sid_install(osid) < 0)
			zlog_warn("%s: route install failed for SID %pI6 under locator %s",
				  __func__, &osid->value, locator->name);
		return 0;
	}

	/*
	 * DT-family opcode SIDs are locator-scoped static config. The generic SID
	 * Manager context is not: srv6_sid_ctx carries behavior + vrf_id but no
	 * locator, so registering the same VRF/action under a second locator is
	 * rejected even though the opcode CLI allows it per locator.
	 */
	if (!(behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
	      behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
	      behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)) {
		struct zebra_srv6_sid *sm_sid = NULL;
		int ret;

		ret = get_srv6_sid(&sm_sid, &osid->ctx, &osid->value,
				   locator->name);
		if (ret < 0) {
			snprintf(err, err_sz,
				 "SID Manager rejected allocation under locator %s",
				 locator->name);
			listnode_delete(g_opcode_sids, osid);
			opcode_sid_free(osid);
			return -1;
		}
		osid->sm_sid = sm_sid;
		/* alibgp: SID is owned by the opcode CLI; prevent BGP's
		 * release path from freeing it when its client_list drains.
		 */
		sm_sid->config_held = true;
	}

	/* Install seg6local route into RIB */
	if (opcode_sid_install(osid) < 0)
		zlog_warn("%s: route install failed for SID %pI6 under locator %s",
			  __func__, &osid->value, locator->name);

	/* Publish so zclients can resolve their per-VRF service SID locally. */
	zebra_srv6_opcode_push_add(osid);

	return 0;
}

int zebra_srv6_opcode_del(struct srv6_locator *locator,
			  const struct in6_addr *sid_value, char *err,
			  size_t err_sz)
{
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids) {
		snprintf(err, err_sz, "opcode subsystem not initialized");
		return -1;
	}

	osid = opcode_sid_lookup(locator, sid_value);
	if (!osid) {
		struct listnode *node, *nnode;
		struct zebra_srv6_opcode_sid *member;
		bool found = false;
		char buf[INET6_ADDRSTRLEN];

		/*
		 * "no opcode WORD" on an End.X SID drops every ECMP member at
		 * once (opcode_sid_lookup deliberately skips End.X entries).
		 * The first uninstalled member withdraws the shared route.
		 */
		for (ALL_LIST_ELEMENTS(g_opcode_sids, node, nnode, member)) {
			if (member->locator != locator)
				continue;
			if (member->ctx.behavior != ZEBRA_SEG6_LOCAL_ACTION_END_X)
				continue;
			if (!IPV6_ADDR_SAME(&member->value, sid_value))
				continue;

			/* Withdraw the path while member is still complete. */
			opcode_sid_endx_notify(member, ZEBRA_SRV6_ENDX_SID_DEL);

			opcode_sid_uninstall(member);
			listnode_delete(g_opcode_sids, member);
			opcode_sid_free(member);
			found = true;
		}
		if (found)
			return 0;

		inet_ntop(AF_INET6, sid_value, buf, sizeof(buf));
		snprintf(err, err_sz,
			 "SID %s not configured under locator %s", buf,
			 locator->name);
		return -1;
	}

	/* Withdraw before uninstall/release, while osid is still complete. */
	zebra_srv6_opcode_push_del(osid);

	opcode_sid_uninstall(osid);

	/* Release SID Manager state before freeing the local entry. */
	opcode_sid_release_sm(osid);

	listnode_delete(g_opcode_sids, osid);
	opcode_sid_free(osid);
	return 0;
}

int zebra_srv6_opcode_endx_del(struct srv6_locator *locator,
			       const struct in6_addr *sid_value,
			       const char *ifname,
			       const struct ipaddr *nexthop, char *err,
			       size_t err_sz)
{
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids) {
		snprintf(err, err_sz, "opcode subsystem not initialized");
		return -1;
	}

	osid = opcode_sid_endx_lookup(locator, sid_value, ifname, nexthop);
	if (!osid) {
		char buf[INET6_ADDRSTRLEN];

		inet_ntop(AF_INET6, sid_value, buf, sizeof(buf));
		snprintf(err, err_sz,
			 "end-x SID %s with iface %s not configured under locator %s",
			 buf, ifname, locator->name);
		return -1;
	}

	/*
	 * Unlink first, then rebuild the route from the members that are left:
	 * the route is withdrawn only when this was the last one.
	 */
	{
		uint16_t prefixlen = osid->prefixlen;

		/* Withdraw only this ECMP path, before freeing the member. */
		opcode_sid_endx_notify(osid, ZEBRA_SRV6_ENDX_SID_DEL);

		listnode_delete(g_opcode_sids, osid);
		opcode_sid_free(osid);
		opcode_sid_endx_reinstall(locator, sid_value, prefixlen);
	}
	return 0;
}

/*
 * Finish resolving one deferred DT SID against a now-known VRF: pin the vrf_id,
 * register with the SID Manager if that has not happened yet, install the
 * route, and publish it.
 *
 * Shared by the VRF-enable and interface-up retries. Both are needed: the
 * VRF-enable hook can fire before the VRF device appears in zebra's interface
 * table, and the install needs that interface.
 */
static void opcode_sid_resolve_deferred(struct zebra_srv6_opcode_sid *osid,
					vrf_id_t vrf_id, bool warn_on_fail)
{
	/* A VRF that came back with a different id invalidates everything
	 * pinned to the old one: the installed route points at the old VRF's
	 * loopback, and the SID Manager entry is matched on ctx content, which
	 * includes vrf_id. Tear both down before repinning the id.
	 *
	 * Clearing installed is what keeps this recoverable. The install below
	 * routinely fails here because the VRF-enable hook can run before the
	 * VRF netdev is registered in zebra's interface table, and leaving
	 * installed set would then make every later retry guard skip this SID
	 * for good - with its SID Manager registration already released.
	 */
	if (osid->ctx.vrf_id != vrf_id) {
		if (osid->installed) {
			zebra_srv6_opcode_push_del(osid);
			opcode_sid_uninstall(osid);
		}
		if (osid->sm_sid)
			opcode_sid_release_sm(osid);
	}

	/* Pin the now-resolved VRF id into the SID context so that
	 * each opcode SID has a unique ctx for the SID Manager.
	 */
	osid->ctx.vrf_id = vrf_id;

	if (!osid->sm_sid &&
	    !(osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
	      osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
	      osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)) {
		struct zebra_srv6_sid *sm_sid = NULL;

		if (get_srv6_sid(&sm_sid, &osid->ctx, &osid->value,
				 osid->locator->name) < 0) {
			zlog_warn("%s: SID Manager rejected deferred allocation for %pI6 (vrf %s)",
				  __func__, &osid->value, osid->vrfname);
			return;
		}
		osid->sm_sid = sm_sid;
		/* alibgp: opcode CLI owns the SID; protect from BGP
		 * release path freeing it when its client_list drains.
		 */
		sm_sid->config_held = true;
	}

	if (opcode_sid_install(osid) < 0) {
		if (!if_get_vrf_loopback(vrf_id)) {
			if (warn_on_fail)
				zlog_warn("%s: install still failing for SID %pI6 (vrf %s); will retry when the VRF interface comes up",
					  __func__, &osid->value, osid->vrfname);
			return;
		}
		osid->installed = true;
	}

	zebra_srv6_opcode_push_add(osid);
}

static bool opcode_sid_is_dt(const struct zebra_srv6_opcode_sid *osid)
{
	return osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
	       osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
	       osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
}

void zebra_srv6_opcode_vrf_enable(struct vrf *vrf)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids || !vrf)
		return;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		/* Skip only if installed against *this* VRF instance. A stale
		 * ctx.vrf_id means the VRF was deleted and recreated with a new
		 * ifindex, so the SID must be re-resolved onto the new one.
		 */
		if (osid->installed && osid->ctx.vrf_id == vrf->vrf_id)
			continue;
		if (!opcode_sid_is_dt(osid))
			continue;
		/*
		 * osid->vrfname is the configured VRF alias (e.g. PRIVATE_TCF)
		 * while vrf->name is the canonical name (e.g. Vrf10002). Match
		 * through vrf_lookup_by_name() so the alias resolves the same
		 * way the install path does; a bare strncmp on vrf->name would
		 * never match an aliased VRF and the deferred SID would never
		 * be installed.
		 */
		if (vrf_lookup_by_name(osid->vrfname) != vrf) {
			zlog_debug("%s: skip deferred SID %pI6, vrfname %s not vrf %s(alias %s)",
				   __func__, &osid->value, osid->vrfname,
				   vrf->name, vrf->aliasName);
			continue;
		}

		opcode_sid_resolve_deferred(osid, vrf->vrf_id, true);
	}
}

void zebra_srv6_opcode_ifp_up(struct interface *ifp)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids || !ifp)
		return;

	/*
	 * An end-x SID configured before its interface existed could not be
	 * installed; retry now. Members of the same SID share one route, so
	 * rebuilding once per pending member is idempotent.
	 */
	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->installed)
			continue;
		if (osid->ctx.behavior != ZEBRA_SEG6_LOCAL_ACTION_END_X)
			continue;
		if (strncmp(osid->endx_ifname, ifp->name,
			    sizeof(osid->endx_ifname)) != 0)
			continue;

		if (opcode_sid_endx_reinstall(osid->locator, &osid->value,
					      osid->prefixlen) < 0)
			zlog_warn("%s: retry install still failing for end-x SID %pI6 (iface %s)",
				  __func__, &osid->value, osid->endx_ifname);
	}

	/*
	 * A DT SID needs its target VRF's loopback interface, which zebra may
	 * not have registered yet when zebra_srv6_opcode_vrf_enable() ran - the
	 * VRF-enable hook can fire before the VRF device shows up in the
	 * interface table. That attempt fails and is never repeated, so retry
	 * here for the VRF this interface belongs to.
	 */
	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		struct vrf *vrf;

		if (!opcode_sid_is_dt(osid))
			continue;
		/*
		 * Resolve osid->vrfname (a VRF alias) the same alias-aware way
		 * as the install path, then check it is the VRF this interface
		 * belongs to. A bare strncmp on ifp->vrf->name would miss an
		 * aliased VRF and never retry the deferred SID.
		 */
		vrf = vrf_lookup_by_name(osid->vrfname);
		if (!vrf || !vrf_is_enabled(vrf))
			continue;
		if (vrf != ifp->vrf && strncmp(ifp->name, vrf->name, IFNAMSIZ) != 0)
			continue;
		/* Skip only if already installed against this VRF instance;
		 * a stale ctx.vrf_id after VRF recreation must be re-resolved.
		 */
		if (osid->installed && osid->ctx.vrf_id == vrf->vrf_id)
			continue;

		opcode_sid_resolve_deferred(osid, vrf->vrf_id, false);
	}
}

void zebra_srv6_opcode_cleanup_locator(struct srv6_locator *locator)
{
	struct listnode *node, *nnode;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids)
		return;

	for (ALL_LIST_ELEMENTS(g_opcode_sids, node, nnode, osid)) {
		if (osid->locator != locator)
			continue;

		/* Withdraw while osid is still complete. */
		zebra_srv6_opcode_push_del(osid);
		opcode_sid_endx_notify(osid, ZEBRA_SRV6_ENDX_SID_DEL);

		opcode_sid_uninstall(osid);

		/* Release SID Manager state before unlinking the entry. */
		opcode_sid_release_sm(osid);

		listnode_delete(g_opcode_sids, osid);
		opcode_sid_free(osid);
	}
}

/* Format the original 8.2.2-style "opcode WORD" string into a buffer.
 * If the entry was created via the legacy 10.3 prefix-form, opcode_str
 * may be empty; in that case fall back to printing the function bits
 * carved out of the full SID value.
 */
static void opcode_str_format(const struct zebra_srv6_opcode_sid *osid,
			      char *out, size_t out_sz)
{
	struct in6_addr opcode = {};

	if (osid->opcode_str[0] != '\0') {
		strlcpy(out, osid->opcode_str, out_sz);
		return;
	}

	if (!IN6_IS_ADDR_UNSPECIFIED(&osid->opcode_value))
		opcode = osid->opcode_value;
	else {
		uint8_t prefix_bits = osid->locator->block_bits_length +
				      osid->locator->node_bits_length;
		int byte_idx, bit_in_byte;

		/* Re-derive function bits by zeroing the locator-prefix
		 * leading portion of the full SID value.
		 */
		opcode = osid->value;
		for (byte_idx = 0; byte_idx < (prefix_bits / 8); byte_idx++)
			opcode.s6_addr[byte_idx] = 0;
		bit_in_byte = prefix_bits % 8;
		if (bit_in_byte)
			opcode.s6_addr[byte_idx] &=
				(uint8_t)(0xFF >> bit_in_byte);
	}

	inet_ntop(AF_INET6, &opcode, out, out_sz);
}

void zebra_srv6_opcode_config_write(struct vty *vty,
				    const struct srv6_locator *locator)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;
	char op_str[INET6_ADDRSTRLEN];
	char nh_str[INET6_ADDRSTRLEN];
	struct vrf *vrf;

	if (!g_opcode_sids)
		return;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator != locator || osid->automatic)
			continue;

		opcode_str_format(osid, op_str, sizeof(op_str));

		switch (osid->ctx.behavior) {
		case ZEBRA_SEG6_LOCAL_ACTION_END:
			vty_out(vty, "    opcode %s end\n", op_str);
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_END_DT4:
			vrf = vrf_lookup_by_id(osid->ctx.vrf_id);
			vty_out(vty, "    opcode %s end-dt4 vrf %s%s\n",
				op_str,
				vrf ? vrf->aliasName
				    : (osid->vrfname[0] ? osid->vrfname
							 : "default"),
				osid->service_sid_marking
					? " service-sid-marking"
					: "");
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_END_DT6:
			vrf = vrf_lookup_by_id(osid->ctx.vrf_id);
			vty_out(vty, "    opcode %s end-dt6 vrf %s%s\n",
				op_str,
				vrf ? vrf->aliasName
				    : (osid->vrfname[0] ? osid->vrfname
							 : "default"),
				osid->service_sid_marking
					? " service-sid-marking"
					: "");
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_END_DT46:
			vrf = vrf_lookup_by_id(osid->ctx.vrf_id);
			vty_out(vty, "    opcode %s end-dt46 vrf %s%s\n",
				op_str,
				vrf ? vrf->aliasName
				    : (osid->vrfname[0] ? osid->vrfname
							 : "default"),
				osid->service_sid_marking
					? " service-sid-marking"
					: "");
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_END_X:
			if (osid->endx_nexthop.ipa_type == IPADDR_V4)
				inet_ntop(AF_INET,
					  &osid->endx_nexthop.ipaddr_v4,
					  nh_str, sizeof(nh_str));
			else if (osid->endx_nexthop.ipa_type == IPADDR_V6)
				inet_ntop(AF_INET6,
					  &osid->endx_nexthop.ipaddr_v6,
					  nh_str, sizeof(nh_str));
			else
				strlcpy(nh_str, "0.0.0.0", sizeof(nh_str));

			vty_out(vty,
				"    opcode %s end-x interface %s nexthop %s\n",
				op_str, osid->endx_ifname, nh_str);
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_UNSPEC:
		case ZEBRA_SEG6_LOCAL_ACTION_END_T:
		case ZEBRA_SEG6_LOCAL_ACTION_END_DX2:
		case ZEBRA_SEG6_LOCAL_ACTION_END_DX6:
		case ZEBRA_SEG6_LOCAL_ACTION_END_DX4:
		case ZEBRA_SEG6_LOCAL_ACTION_END_B6:
		case ZEBRA_SEG6_LOCAL_ACTION_END_B6_ENCAP:
		case ZEBRA_SEG6_LOCAL_ACTION_END_BM:
		case ZEBRA_SEG6_LOCAL_ACTION_END_S:
		case ZEBRA_SEG6_LOCAL_ACTION_END_AS:
		case ZEBRA_SEG6_LOCAL_ACTION_END_AM:
		case ZEBRA_SEG6_LOCAL_ACTION_END_BPF:
		case ZEBRA_SEG6_LOCAL_ACTION_END_UDX6:
		case ZEBRA_SEG6_LOCAL_ACTION_END_UDX4:
		case ZEBRA_SEG6_LOCAL_ACTION_END_UDT6:
		case ZEBRA_SEG6_LOCAL_ACTION_END_UDT4:
		case ZEBRA_SEG6_LOCAL_ACTION_END_UDT46:
		case ZEBRA_SEG6_LOCAL_ACTION_END_UN:
		case ZEBRA_SEG6_LOCAL_ACTION_END_UA:
			break;
		}
	}
}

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
#include "zebra/zebra_srv6.h"
#include "zebra/zebra_srv6_opcode.h"
#include "zebra/rib.h"
#include "zebra/interface.h"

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

static struct zebra_srv6_opcode_sid *
opcode_sid_lookup(const struct srv6_locator *locator,
		  const struct in6_addr *sid_value)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator == locator &&
		    IPV6_ADDR_SAME(&osid->value, sid_value))
			return osid;
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Route install / uninstall                                          */
/* ------------------------------------------------------------------ */

static int opcode_sid_install(struct zebra_srv6_opcode_sid *osid)
{
	struct prefix_ipv6 p = {};
	struct route_entry *re;
	struct nexthop nexthop = {};
	struct nexthop_group ng = {};
	struct seg6local_context ctx = {};
	struct interface *ifp = NULL;
	struct zebra_vrf *zvrf;
	struct vrf *vrf;
	int ret;

	zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	if (!zvrf)
		return -1;

	p.family = AF_INET6;
	p.prefixlen = osid->prefixlen;
	p.prefix = osid->value;

	switch (osid->ctx.behavior) {
	case ZEBRA_SEG6_LOCAL_ACTION_END:
		ifp = if_lookup_by_name(DEFAULT_SRV6_IFNAME, VRF_DEFAULT);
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
		break;
	}
	case ZEBRA_SEG6_LOCAL_ACTION_UNSPEC:
	case ZEBRA_SEG6_LOCAL_ACTION_END_X:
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
		return -1;
	}

	if (!ifp)
		return -1;

	ctx.block_len = osid->locator->block_bits_length;
	ctx.node_len = osid->locator->node_bits_length;
	ctx.function_len = osid->locator->function_bits_length;

	nexthop.type = NEXTHOP_TYPE_IFINDEX;
	nexthop.ifindex = ifp->ifindex;
	nexthop_add_srv6_seg6local(&nexthop, osid->ctx.behavior, &ctx);
	nexthop_group_add_sorted(&ng, &nexthop);

	re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 0,
				       ZEBRA_FLAG_ALLOW_RECURSION, 0,
				       zvrf->table_id, 0, 0, 0, 0);
	if (!re) {
		nexthop_del_srv6_seg6local(&nexthop);
		return -1;
	}

	ret = rib_add_multipath(AFI_IP6, SAFI_UNICAST, (struct prefix *)&p,
				NULL, re, &ng, false);

	nexthop_del_srv6_seg6local(&nexthop);

	if (ret < 0)
		return -1;

	osid->installed = true;
	return 0;
}

static void opcode_sid_uninstall(struct zebra_srv6_opcode_sid *osid)
{
	struct prefix_ipv6 p = {};
	struct zebra_vrf *zvrf;

	if (!osid->installed)
		return;

	zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	if (!zvrf)
		return;

	p.family = AF_INET6;
	p.prefixlen = osid->prefixlen;
	p.prefix = osid->value;

	rib_delete(AFI_IP6, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 0,
		   0, (const struct prefix *)&p, NULL, NULL, 0,
		   zvrf->table_id, 0, 0, false);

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
	if (!g_opcode_sids)
		return;

	list_delete(&g_opcode_sids);
}

/* ------------------------------------------------------------------ */
/* Public API                                                         */
/* ------------------------------------------------------------------ */

int zebra_srv6_opcode_add(struct srv6_locator *locator,
			  const struct in6_addr *sid_value,
			  enum seg6local_action_t behavior, vrf_id_t vrf_id,
			  const char *vrfname, char *err, size_t err_sz)
{
	struct zebra_srv6_opcode_sid *osid;

	if (!g_opcode_sids) {
		snprintf(err, err_sz, "opcode subsystem not initialized");
		return -1;
	}

	if (opcode_sid_lookup(locator, sid_value)) {
		snprintf(err, err_sz,
			 "SID already configured under locator %s",
			 locator->name);
		return -1;
	}

	osid = XCALLOC(MTYPE_ZSRV6_OPCODE, sizeof(*osid));
	osid->locator = locator;
	osid->ctx.behavior = behavior;
	osid->ctx.vrf_id = vrf_id;
	if (vrfname)
		strlcpy(osid->vrfname, vrfname, sizeof(osid->vrfname));
	osid->value = *sid_value;
	osid->prefixlen = locator->block_bits_length +
			  locator->node_bits_length +
			  locator->function_bits_length;
	osid->installed = false;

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
	if (behavior != ZEBRA_SEG6_LOCAL_ACTION_END) {
		struct vrf *v = vrf_lookup_by_name(osid->vrfname);

		if (v && vrf_is_enabled(v))
			osid->ctx.vrf_id = v->vrf_id;
		else
			return 0;
	}

	/* Register the SID with the SID Manager (explicit allocation). */
	{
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
	}

	/* Install seg6local route into RIB */
	if (opcode_sid_install(osid) < 0)
		zlog_warn("%s: route install failed for SID %pI6 under locator %s",
			  __func__, &osid->value, locator->name);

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
		char buf[INET6_ADDRSTRLEN];

		inet_ntop(AF_INET6, sid_value, buf, sizeof(buf));
		snprintf(err, err_sz,
			 "SID %s not configured under locator %s", buf,
			 locator->name);
		return -1;
	}

	opcode_sid_uninstall(osid);

	/* Release SID Manager state before freeing the local entry. */
	if (osid->sm_sid) {
		release_srv6_sid_internal(osid->sm_sid->ctx);
		osid->sm_sid = NULL;
	}

	listnode_delete(g_opcode_sids, osid);
	opcode_sid_free(osid);
	return 0;
}

void zebra_srv6_opcode_vrf_enable(struct vrf *vrf)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;
	int n_total = 0, n_match = 0;

	if (!g_opcode_sids || !vrf)
		return;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		n_total++;
		if (osid->installed)
			continue;
		if (osid->ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END)
			continue;
		if (strncmp(osid->vrfname, vrf->name, VRF_NAMSIZ) != 0)
			continue;
		n_match++;

		/* Pin the now-resolved VRF id into the SID context so that
		 * each opcode SID has a unique ctx for the SID Manager.
		 */
		osid->ctx.vrf_id = vrf->vrf_id;

		if (!osid->sm_sid) {
			struct zebra_srv6_sid *sm_sid = NULL;

			if (get_srv6_sid(&sm_sid, &osid->ctx, &osid->value,
					 osid->locator->name) < 0) {
				zlog_warn("%s: SID Manager rejected deferred allocation for %pI6 (vrf %s)",
					  __func__, &osid->value,
					  osid->vrfname);
				continue;
			}
			osid->sm_sid = sm_sid;
		}

		if (opcode_sid_install(osid) < 0)
			zlog_warn("%s: retry install still failing for SID %pI6 (vrf %s)",
				  __func__, &osid->value, osid->vrfname);
	}

	(void)n_total;
	(void)n_match;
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

		opcode_sid_uninstall(osid);

		/* Release SID Manager state before unlinking the entry. */
		if (osid->sm_sid) {
			release_srv6_sid_internal(osid->sm_sid->ctx);
			osid->sm_sid = NULL;
		}

		listnode_delete(g_opcode_sids, osid);
		opcode_sid_free(osid);
	}
}

void zebra_srv6_opcode_config_write(struct vty *vty,
				    const struct srv6_locator *locator)
{
	struct listnode *node;
	struct zebra_srv6_opcode_sid *osid;
	struct prefix_ipv6 sid_pfx;
	struct vrf *vrf;

	if (!g_opcode_sids)
		return;

	for (ALL_LIST_ELEMENTS_RO(g_opcode_sids, node, osid)) {
		if (osid->locator != locator)
			continue;

		/* Re-build prefix_ipv6 so we can use the %pFX formatter. */
		memset(&sid_pfx, 0, sizeof(sid_pfx));
		sid_pfx.family = AF_INET6;
		sid_pfx.prefixlen = osid->prefixlen;
		sid_pfx.prefix = osid->value;

		switch (osid->ctx.behavior) {
		case ZEBRA_SEG6_LOCAL_ACTION_END:
			vty_out(vty, "    opcode %pFX end\n", &sid_pfx);
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_END_DT4:
			vrf = vrf_lookup_by_id(osid->ctx.vrf_id);
			vty_out(vty, "    opcode %pFX end-dt4 vrf %s\n",
				&sid_pfx, vrf ? vrf->name : "default");
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_END_DT6:
			vrf = vrf_lookup_by_id(osid->ctx.vrf_id);
			vty_out(vty, "    opcode %pFX end-dt6 vrf %s\n",
				&sid_pfx, vrf ? vrf->name : "default");
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_END_DT46:
			vrf = vrf_lookup_by_id(osid->ctx.vrf_id);
			vty_out(vty, "    opcode %pFX end-dt46 vrf %s\n",
				&sid_pfx, vrf ? vrf->name : "default");
			break;
		case ZEBRA_SEG6_LOCAL_ACTION_UNSPEC:
		case ZEBRA_SEG6_LOCAL_ACTION_END_X:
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
			break;
		}
	}
}

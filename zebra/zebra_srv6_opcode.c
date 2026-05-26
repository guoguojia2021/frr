// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra SRv6 opcode CLI - implementation
 *
 * See zebra/zebra_srv6_opcode.h for design notes.
 *
 * Iteration 1 status:
 *   - CLI plumbing (add/del/lookup/cleanup/config_write)  ... DONE
 *   - SID Manager hand-off (get_srv6_sid + release)         ... TODO
 *   - RIB install/uninstall (rib_add + dplane fan-out)      ... TODO
 *
 * The TODO sections are intentionally left as no-ops so the CLI layer
 * compiles & exercises end-to-end while the backend lands in a follow-up
 * patch (see iter1-backend-detail-design.md).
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
			  char *err, size_t err_sz)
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
	osid->value = *sid_value;
	osid->prefixlen = locator->block_bits_length +
			  locator->node_bits_length +
			  locator->function_bits_length;
	osid->installed = false;

	listnode_add(g_opcode_sids, osid);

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

	/* Release SID Manager state before freeing the local entry. */
	if (osid->sm_sid) {
		release_srv6_sid_internal(osid->sm_sid->ctx);
		osid->sm_sid = NULL;
	}

	listnode_delete(g_opcode_sids, osid);
	opcode_sid_free(osid);
	return 0;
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

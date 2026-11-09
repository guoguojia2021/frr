// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - BFD support
 * Copyright (C) 2018 Christian Franke
 */
#include <zebra.h>

#include "zclient.h"
#include "nexthop.h"
#include "bfd.h"
#include "lib_errors.h"

#include "isisd/isis_bfd.h"
#include "isisd/isis_zebra.h"
#include "isisd/isis_common.h"
#include "isisd/isis_constants.h"
#include "isisd/isis_adjacency.h"
#include "isisd/isis_circuit.h"
#include "isisd/isisd.h"
#include "isisd/fabricd.h"
#include "isisd/isis_pdu.h"

DEFINE_MTYPE_STATIC(ISISD, BFD_SESSION, "ISIS BFD Session");

const char *isis_bfd_mode_str(enum isis_bfd_mode mode)
{
	switch (mode) {
	case ISIS_BFD_MODE_STRICT:
		return "strict";
	case ISIS_BFD_MODE_STANDARD:
		return "standard";
	case ISIS_BFD_MODE_DISABLED:
	default:
		return "disabled";
	}
}

static void adj_bfd_cb(struct bfd_session_params *bsp,
		       const struct bfd_session_status *bss, void *arg)
{
	struct isis_adjacency *adj = arg;
	struct isis_circuit *circuit = adj->circuit;

	if (IS_DEBUG_BFD)
		zlog_debug(
			"ISIS-BFD: BFD changed status for adjacency %s old %s new %s",
			isis_adj_name(adj),
			bfd_get_status_str(bss->previous_state),
			bfd_get_status_str(bss->state));

	bool strict = isis_bfd_strict_applies(adj);
	bool admin_down = bss->state == BFD_STATUS_ADMIN_DOWN;

	/* A peer that administratively shuts BFD down reports ADMIN_DOWN, not
	 * DOWN. Only strict mode acts on it, since strict requires BFD to be
	 * UP for the adjacency to be usable.
	 */
	if (bss->previous_state == BFD_STATUS_UP
	    && (bss->state == BFD_STATUS_DOWN || (admin_down && strict))) {
		adj->circuit->area->bfd_signalled_down = true;

		zlog_warn(
			"ISIS-BFD: BFD session %s for neighbor %s on interface %s, bringing IS-IS adjacency DOWN",
			admin_down ? "ADMIN_DOWN" : "DOWN",
			isis_adj_name(adj),
			circuit->interface->name);

		/* RFC 6213: BFD strict mode handling
		 * If strict mode is configured and the BFD session goes down,
		 * block adjacency from being re-established until BFD
		 * session comes back up.
		 */
		if (strict) {
			adj->bfd_strict_blocked = true;
		}

		isis_adj_state_change(&adj, ISIS_ADJ_DOWN,
				      admin_down ? "bfd session admin down"
						 : "bfd session went down");
	} else if (bss->state == BFD_STATUS_UP) {
		/* Clear BFD strict check block when session comes up */
		if (adj->bfd_strict_blocked) {
			if (IS_DEBUG_BFD)
				zlog_debug(
					"ISIS-BFD: BFD session up, clearing strict mode block for adjacency %s",
					isis_adj_name(adj));
			adj->bfd_strict_blocked = false;
		}

		/* RFC 6213: In strict BFD mode, if the adjacency
		 * is not UP yet, trigger a hello to re-evaluate the
		 * adjacency state. The next hello from the neighbor will
		 * call isis_adj_process_threeway() which will now allow
		 * the adjacency to go UP since BFD is established.
		 */
		if (strict && adj->adj_state != ISIS_ADJ_UP) {
			const char *adj_state_str;
			switch (adj->adj_state) {
			case ISIS_ADJ_INITIALIZING:
				adj_state_str = "Initializing";
				break;
			case ISIS_ADJ_DOWN:
				adj_state_str = "Down";
				break;
			case ISIS_ADJ_UP:
			case ISIS_ADJ_UNKNOWN:
			default:
				adj_state_str = "Unknown";
				break;
			}
			if (IS_DEBUG_BFD)
				zlog_debug(
					"ISIS-BFD: BFD session UP in strict mode for neighbor %s, adjacency is %s, triggering hello to allow adjacency UP",
					isis_adj_name(adj), adj_state_str);
			send_hello_sched(circuit, 0, TRIGGERED_IIH_DELAY);
		}
	}
}

static void bfd_handle_adj_down(struct isis_adjacency *adj)
{
	bfd_sess_free(&adj->bfd_session);
}

static void bfd_handle_adj_up(struct isis_adjacency *adj)
{
	struct isis_circuit *circuit = adj->circuit;
	int family;
	union g_addr dst_ip;
	union g_addr src_ip;
	struct list *local_ips;
	struct prefix *local_ip;

	if (circuit->bfd_config.mode == ISIS_BFD_MODE_DISABLED) {
		if (IS_DEBUG_BFD)
			zlog_debug(
				"ISIS-BFD: skipping BFD initialization on adjacency with %s because BFD is not enabled for the circuit",
				isis_adj_name(adj));
		goto out;
	}

	/* If IS-IS IPv6 is configured wait for IPv6 address to be programmed
	 * before starting up BFD
	 */
	if (circuit->ipv6_router
	    && (listcount(circuit->ipv6_link) == 0
		|| adj->ll_ipv6_count == 0)) {
		if (IS_DEBUG_BFD)
			zlog_debug(
				"ISIS-BFD: skipping BFD initialization on adjacency with %s because IPv6 is enabled but not ready",
				isis_adj_name(adj));
		return;
	}

	/*
	 * If IS-IS is enabled for both IPv4 and IPv6 on the circuit, prefer
	 * creating a BFD session over IPv6.
	 */
	if (circuit->ipv6_router && adj->ll_ipv6_count) {
		family = AF_INET6;
		dst_ip.ipv6 = adj->ll_ipv6_addrs[0];
		local_ips = circuit->ipv6_link;
		if (list_isempty(local_ips)) {
			if (IS_DEBUG_BFD)
				zlog_debug(
					"ISIS-BFD: skipping BFD initialization: IPv6 enabled and no local IPv6 addresses");
			goto out;
		}
		local_ip = listgetdata(listhead(local_ips));
		src_ip.ipv6 = local_ip->u.prefix6;
	} else if (circuit->ip_router && adj->ipv4_address_count) {
		family = AF_INET;
		dst_ip.ipv4 = adj->ipv4_addresses[0];
		local_ips = fabricd_ip_addrs(adj->circuit);
		if (!local_ips || list_isempty(local_ips)) {
			if (IS_DEBUG_BFD)
				zlog_debug(
					"ISIS-BFD: skipping BFD initialization: IPv4 enabled and no local IPv4 addresses");
			goto out;
		}
		local_ip = listgetdata(listhead(local_ips));
		src_ip.ipv4 = local_ip->u.prefix4;
	} else
		goto out;

	if (adj->bfd_session == NULL)
		adj->bfd_session = bfd_sess_new(adj_bfd_cb, adj);

	bfd_sess_set_timers(adj->bfd_session, circuit->bfd_config.detection_multiplier,
			    circuit->bfd_config.min_rx, circuit->bfd_config.min_tx);
	if (family == AF_INET)
		bfd_sess_set_ipv4_addrs(adj->bfd_session, &src_ip.ipv4,
					&dst_ip.ipv4);
	else
		bfd_sess_set_ipv6_addrs(adj->bfd_session, &src_ip.ipv6,
					&dst_ip.ipv6);
	bfd_sess_set_interface(adj->bfd_session, adj->circuit->interface->name);
	bfd_sess_set_vrf(adj->bfd_session,
			 adj->circuit->interface->vrf->vrf_id);
	bfd_sess_set_profile(adj->bfd_session, circuit->bfd_config.profile);
	bfd_sess_install(adj->bfd_session);
	return;
out:
	bfd_handle_adj_down(adj);
}

static int bfd_handle_adj_state_change(struct isis_adjacency *adj)
{
	/* In strict BFD mode, start BFD as early as possible so BFD session
	 * can come UP before the adjacency transitions.
	 */
	if (isis_bfd_strict_applies(adj) && adj->adj_state != ISIS_ADJ_DOWN) {
		bfd_handle_adj_up(adj);
	} else if (adj->adj_state == ISIS_ADJ_UP) {
		bfd_handle_adj_up(adj);
	} else {
		bfd_handle_adj_down(adj);
	}
	return 0;
}

static void bfd_adj_cmd(struct isis_adjacency *adj)
{
	enum isis_bfd_mode mode = adj->circuit->bfd_config.mode;

	if (IS_DEBUG_BFD)
		zlog_debug(
			"ISIS-BFD: BFD mode for neighbor %s is %s, neighbor advertises TLV 148: %s",
			isis_adj_name(adj), isis_bfd_mode_str(mode),
			adj->bfd_enabled_received ? "yes" : "no");

	if (mode == ISIS_BFD_MODE_DISABLED) {
		bfd_handle_adj_down(adj);
		return;
	}

	/* In strict BFD mode, start BFD even before the adjacency is UP.
	 * BFD must establish first so it can gate the adjacency UP transition.
	 */
	if (mode == ISIS_BFD_MODE_STRICT) {
		bfd_handle_adj_up(adj);
	} else if (adj->adj_state == ISIS_ADJ_UP) {
		bfd_handle_adj_up(adj);
	} else {
		bfd_handle_adj_down(adj);
	}
}

void isis_bfd_circuit_cmd(struct isis_circuit *circuit)
{
	switch (circuit->circ_type) {
	case CIRCUIT_T_BROADCAST:
		for (int level = ISIS_LEVEL1; level <= ISIS_LEVEL2; level++) {
			struct list *adjdb = circuit->u.bc.adjdb[level - 1];

			struct listnode *node;
			struct isis_adjacency *adj;

			if (!adjdb)
				continue;
			for (ALL_LIST_ELEMENTS_RO(adjdb, node, adj))
				bfd_adj_cmd(adj);
		}
		break;
	case CIRCUIT_T_P2P:
		if (circuit->u.p2p.neighbor)
			bfd_adj_cmd(circuit->u.p2p.neighbor);
		break;
	default:
		break;
	}
}

static int bfd_handle_adj_ip_enabled(struct isis_adjacency *adj, int family,
				     bool global)
{

	if (family != AF_INET6 || global)
		return 0;

	if (adj->bfd_session)
		return 0;

	/* In strict BFD mode, start BFD even before adjacency is UP. */
	if (adj->adj_state != ISIS_ADJ_UP && !isis_bfd_strict_applies(adj))
		return 0;

	bfd_handle_adj_up(adj);

	return 0;
}

static int bfd_handle_circuit_add_addr(struct isis_circuit *circuit)
{
	struct isis_adjacency *adj;
	struct listnode *node;

	if (circuit->area == NULL)
		return 0;

	for (ALL_LIST_ELEMENTS_RO(circuit->area->adjacency_list, node, adj)) {
		if (adj->bfd_session)
			continue;

		/* In strict BFD mode, start BFD even before adjacency is UP. */
		if (adj->adj_state != ISIS_ADJ_UP && !isis_bfd_strict_applies(adj))
			continue;

		bfd_handle_adj_up(adj);
	}

	return 0;
}

void isis_bfd_init(struct event_loop *tm)
{
	bfd_protocol_integration_init(zclient, tm);

	hook_register(isis_adj_state_change_hook, bfd_handle_adj_state_change);
	hook_register(isis_adj_ip_enabled_hook, bfd_handle_adj_ip_enabled);
	hook_register(isis_circuit_add_addr_hook, bfd_handle_circuit_add_addr);
}

/* RFC 6213: strict BFD helpers
 *
 * In strict BFD mode, the IS-IS adjacency must NOT go UP until the BFD
 * session is UP. BFD must be started as early as possible (when we have
 * neighbor info from TLVs), and the adjacency is blocked from transitioning
 * to UP until BFD confirms reachability.
 *
 * Strict mode is unilateral: it is decided purely by the local circuit
 * configuration and does not depend on what the neighbor advertises. This
 * deviates from the RFC 6213 section 3.1 derivation, which requires BFD
 * support on both sides before ISIS_BFD_REQUIRED becomes TRUE. The intent is
 * that enabling strict mode locally must always make the adjacency depend on
 * BFD, so a neighbor that never advertises TLV 148 - or stops advertising it
 * after shutting its own BFD down - cannot silently disarm the protection.
 *
 * TLV 148 is still only sent in strict mode, so that standard mode has no
 * protocol-visible effect on the neighbor. adj->bfd_enabled_received records
 * what the neighbor advertised; it never gates anything, it only drives a
 * warning about the asymmetry (see isis_bfd_peer_advertised_changed).
 *
 * The mode is read straight off the circuit on every use instead of being
 * cached on the adjacency, so there is no copy left to go stale when the
 * configuration changes. adj->circuit is assigned once in isis_new_adj() and
 * never cleared, so dereferencing it is always safe.
 */
bool isis_bfd_strict_applies(const struct isis_adjacency *adj)
{
	return adj->circuit->bfd_config.mode == ISIS_BFD_MODE_STRICT;
}

/* RFC 6213 section 3 requires the BFD-enabled TLV to be advertised on any
 * BFD-enabled interface, whatever the local adjacency policy is. A neighbor
 * that advertises it while we run standard mode is very likely gating its own
 * adjacency on BFD, so on a BFD failure it goes DOWN and we keep forwarding
 * into a link it has already declared dead. That asymmetry is invisible in our
 * own show output, so complain once, on the transition, rather than gating the
 * adjacency ourselves - doing that would turn standard mode into strict mode
 * against every RFC 6213 compliant neighbor, which advertises the TLV even for
 * plain BFD.
 *
 * Called from isis_tlvs_to_adj() after adj->bfd_enabled_received is updated.
 */
void isis_bfd_peer_advertised_changed(struct isis_adjacency *adj)
{
	if (!adj->bfd_enabled_received)
		return;

	if (adj->circuit->bfd_config.mode != ISIS_BFD_MODE_STANDARD)
		return;

	zlog_warn("ISIS-BFD: neighbor %s advertises BFD-enabled TLV 148 but local mode is standard; adjacency is NOT gated on BFD, consider 'isis bfd strict-mode'",
		  isis_adj_name(adj));
}

/* Start BFD session for strict mode if not already running.
 * Called from isis_adj_process_threeway() before the adjacency
 * UP check, so BFD can begin establishing while the adjacency
 * is still in INITIALIZING state.
 */
void isis_bfd_adj_establish(struct isis_adjacency *adj)
{
	if (!isis_bfd_strict_applies(adj))
		return;

	if (adj->bfd_session)
		return;
	if (IS_DEBUG_BFD)
		zlog_debug(
		"ISIS-BFD: Strict BFD mode enabled for neighbor %s, starting BFD session before adjacency UP",
			isis_adj_name(adj));
	bfd_handle_adj_up(adj);
}

/* Check whether the adjacency is blocked from going UP by strict BFD.
 * Returns true if strict mode applies and the BFD session is not UP.
 *
 * Requirement 1: local strict, neighbor does not advertise TLV 148 ->
 *   still gated, so this returns true until BFD is UP. If the neighbor
 *   runs no BFD at all the session never comes up and the adjacency stays
 *   blocked permanently - that is the intended unilateral behavior, and it
 *   is why strict mode must only be enabled towards a BFD-capable neighbor.
 *
 * Requirement 2: local strict, neighbor advertises TLV 148 ->
 *   gated as well, so this returns true until BFD is UP.
 *
 * Requirement 3: an adjacency that was already UP before strict BFD was
 *   configured is not torn down immediately. Instead the hold timer stops
 *   being refreshed (see isis_bfd_hold_time_suppressed), so it expires on
 *   its own unless BFD comes up in time.
 */
bool isis_bfd_adj_blocked(struct isis_adjacency *adj)
{
	if (!isis_bfd_strict_applies(adj))
		return false;

	/* An already UP adjacency is not blocked; bfd_adj_cmd() has started
	 * the session and isis_bfd_hold_time_suppressed() lets it come up
	 * before the hold timer expires.
	 */
	if (adj->adj_state == ISIS_ADJ_UP)
		return false;

	if (adj->bfd_strict_blocked)
		return true;

	if (!adj->bfd_session)
		return true;

	if (bfd_sess_status(adj->bfd_session) != BSS_UP)
		return true;

	return false;
}

/* Why isis_bfd_adj_blocked() returned true. */
const char *isis_bfd_block_reason(const struct isis_adjacency *adj)
{
	if (!adj->bfd_session)
		return "BFD session not yet created";
	if (bfd_sess_status(adj->bfd_session) != BSS_UP)
		return "BFD session not UP";
	if (adj->bfd_strict_blocked)
		return "BFD strict-blocked after session down";
	return "unknown";
}

/* RFC 6213 section 4: transition to BFD strict mode must not disrupt an
 * adjacency that is already UP. It is achieved by not refreshing the
 * adjacency hold time until BFD is up, so the adjacency survives a BFD
 * session that comes up within one hold time and expires by itself
 * otherwise.
 */
bool isis_bfd_hold_time_suppressed(struct isis_adjacency *adj)
{
	if (!isis_bfd_strict_applies(adj))
		return false;

	if (adj->adj_state != ISIS_ADJ_UP)
		return false;

	if (!adj->bfd_session)
		return true;

	return bfd_sess_status(adj->bfd_session) != BSS_UP;
}

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_peer_group_maximum_prefix.py
# Part of AliNOS Topology Tests
#
# Test peer-group level maximum-prefix monitoring (maximum-prefix-group).
# Verifies that group-level limits are monitoring-only: syslog alerts fire
# but routes are never dropped and sessions stay Established.
#

import os
import sys
import json
import time
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

R2_IP = "192.168.1.2"
R3_IP = "192.168.1.3"


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for i, (rname, router) in enumerate(router_list.items(), 1):
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _get_accepted_prefix(router, peer_ip):
    """Return acceptedPrefixCounter for a given peer, or -1 on parse error."""
    try:
        output = json.loads(router.vtysh_cmd(
            "show ip bgp neighbor {} json".format(peer_ip)
        ))
        return output[peer_ip]["addressFamilyInfo"]["ipv4Unicast"][
            "acceptedPrefixCounter"
        ]
    except (KeyError, TypeError, json.JSONDecodeError):
        return -1


def _get_bgp_state(router, peer_ip):
    """Return bgpState for a given peer, or empty string on parse error."""
    try:
        output = json.loads(router.vtysh_cmd(
            "show ip bgp neighbor {} json".format(peer_ip)
        ))
        return output[peer_ip]["bgpState"]
    except (KeyError, TypeError, json.JSONDecodeError):
        return ""


def _check_total_prefixes(router, expected_total):
    """Check that R2+R3 accepted prefixes sum to expected_total."""
    r2_count = _get_accepted_prefix(router, R2_IP)
    r3_count = _get_accepted_prefix(router, R3_IP)
    if r2_count < 0 or r3_count < 0:
        return "Failed to parse neighbor prefix counters"
    actual = r2_count + r3_count
    if actual != expected_total:
        return "Expected total {} but got {} (R2={}, R3={})".format(
            expected_total, actual, r2_count, r3_count
        )
    return None


def _check_neighbor_state(router, peer_ip, expected_state):
    """Check that a neighbor is in the expected BGP state."""
    state = _get_bgp_state(router, peer_ip)
    if state != expected_state:
        return "Expected {} state {} but got {}".format(
            peer_ip, expected_state, state
        )
    return None


def _check_log_contains(router, pattern):
    """Check if bgpd.log contains the given pattern. Returns None on success."""
    result = router.run('grep "{}" bgpd.log'.format(pattern))
    if not result or len(result.strip()) == 0:
        return 'Pattern "{}" not found in bgpd.log'.format(pattern)
    return None


def _check_log_not_contains(router, pattern, from_line=0):
    """Check that bgpd.log does NOT contain pattern after from_line.
    Returns None on success (pattern absent = good)."""
    if from_line > 0:
        result = router.run(
            'tail -n +{} bgpd.log | grep "{}"'.format(from_line + 1, pattern)
        )
    else:
        result = router.run('grep "{}" bgpd.log'.format(pattern))
    if result and len(result.strip()) > 0:
        return 'Unexpected pattern "{}" found in bgpd.log'.format(pattern)
    return None


def _get_log_line_count(router):
    """Return current line count of bgpd.log."""
    try:
        result = router.run("wc -l bgpd.log")
        return int(result.strip().split()[0])
    except (ValueError, IndexError, AttributeError):
        return 0


# ---------------------------------------------------------------------------
# TC1: Baseline — no group limit, all routes accepted
# ---------------------------------------------------------------------------

def test_tc1_baseline_no_limit():
    """TC1: Verify 8 prefixes accepted without any group limit."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Step 1: Wait for BGP neighbors to establish
    step("TC1: Wait for BGP neighbors Established")

    def _neighbors_established():
        r2_state = _get_bgp_state(r1, R2_IP)
        r3_state = _get_bgp_state(r1, R3_IP)
        if r2_state != "Established" or r3_state != "Established":
            return "Neighbors not established: R2={}, R3={}".format(
                r2_state, r3_state
            )
        return None

    test_func = functools.partial(_neighbors_established)
    _, result = topotest.run_and_expect(test_func, None, count=120, wait=0.5)
    assert result is None, "BGP neighbors failed to establish"

    # Step 2-3: Verify R2 and R3 each have 4 accepted prefixes
    step("TC1: Verify R2 acceptedPrefixCounter = 4")
    test_func = functools.partial(_check_total_prefixes, r1, 4)
    # Only check R2 first via direct helper
    def _r2_prefixes():
        count = _get_accepted_prefix(r1, R2_IP)
        if count != 4:
            return "R2 expected 4 prefixes, got {}".format(count)
        return None

    test_func = functools.partial(_r2_prefixes)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "R2 did not advertise 4 prefixes"

    step("TC1: Verify R3 acceptedPrefixCounter = 4")

    def _r3_prefixes():
        count = _get_accepted_prefix(r1, R3_IP)
        if count != 4:
            return "R3 expected 4 prefixes, got {}".format(count)
        return None

    test_func = functools.partial(_r3_prefixes)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "R3 did not advertise 4 prefixes"

    # Step 4: Total = 8
    step("TC1: Verify total accepted prefixes = 8")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, "Baseline total prefix count mismatch"


# ---------------------------------------------------------------------------
# TC2: Warning-only mode — syslog only, routes not dropped
# ---------------------------------------------------------------------------

def test_tc2_warning_only():
    """TC2: maximum-prefix-group warning-only: syslog alert, no route drop."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Step 1: Configure group limit with warning-only
    step("TC2: Configure maximum-prefix-group PG 5 warning-only")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           neighbor PG maximum-prefix-group 5 warning-only
          exit-address-family
        """
    )

    # Step 2: Verify routes not dropped (total still 8)
    step("TC2: Verify routes not dropped, total = 8")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Routes dropped with warning-only mode"

    # Step 3-4: Verify neighbors stay Established
    step("TC2: Verify R2 neighbor state Established")
    test_func = functools.partial(_check_neighbor_state, r1, R2_IP, "Established")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "R2 neighbor state not Established"

    step("TC2: Verify R3 neighbor state Established")
    test_func = functools.partial(_check_neighbor_state, r1, R3_IP, "Established")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "R3 neighbor state not Established"

    # Step 5: Check MAXPFXEXCEED in bgpd.log
    step("TC2: Check MAXPFXEXCEED syslog present")
    test_func = functools.partial(_check_log_contains, r1, "MAXPFXEXCEED")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "MAXPFXEXCEED not found in bgpd.log"

    # Step 6: Confirm no CEASE Notification
    step("TC2: Confirm no CEASE Notification sent")
    output_r2 = json.loads(r1.vtysh_cmd(
        "show ip bgp neighbor {} json".format(R2_IP)
    ))
    output_r3 = json.loads(r1.vtysh_cmd(
        "show ip bgp neighbor {} json".format(R3_IP)
    ))
    # lastNotificationReason should not exist or not contain "Cease"
    r2_reason = output_r2.get(R2_IP, {}).get("lastNotificationReason", "")
    r3_reason = output_r3.get(R3_IP, {}).get("lastNotificationReason", "")
    assert "Cease" not in r2_reason, \
        "R2 received CEASE Notification: {}".format(r2_reason)
    assert "Cease" not in r3_reason, \
        "R3 received CEASE Notification: {}".format(r3_reason)


# ---------------------------------------------------------------------------
# TC3: Non-warning mode — same monitoring-only behavior
# ---------------------------------------------------------------------------

def test_tc3_non_warning_mode():
    """TC3: maximum-prefix-group (non-warning): same syslog-only behavior."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Step 1: Clear TC2 warning-only config
    step("TC3: Clear warning-only config")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           no neighbor PG maximum-prefix-group 5 warning-only
          exit-address-family
        """
    )

    # Step 2: Wait for routes to stabilize (total still 8)
    step("TC3: Wait for route stabilization, total = 8")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=120, wait=0.5)
    assert result is None, "Routes not stable after config clear"

    # Step 3: Configure non-warning group limit
    step("TC3: Configure maximum-prefix-group PG 5 (non-warning)")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           neighbor PG maximum-prefix-group 5
          exit-address-family
        """
    )

    # Step 4-5: Verify sessions stay Established
    step("TC3: Verify R2 session stays Established")
    test_func = functools.partial(_check_neighbor_state, r1, R2_IP, "Established")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "R2 session not Established after non-warning limit"

    step("TC3: Verify R3 session stays Established")
    test_func = functools.partial(_check_neighbor_state, r1, R3_IP, "Established")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "R3 session not Established after non-warning limit"

    # Step 6: Verify routes not dropped (total still 8)
    step("TC3: Verify routes not dropped, total = 8")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Routes dropped in non-warning mode"

    # Step 7: Confirm no CEASE Notification
    step("TC3: Confirm no CEASE Notification")
    output_r2 = json.loads(r1.vtysh_cmd(
        "show ip bgp neighbor {} json".format(R2_IP)
    ))
    output_r3 = json.loads(r1.vtysh_cmd(
        "show ip bgp neighbor {} json".format(R3_IP)
    ))
    r2_reason = output_r2.get(R2_IP, {}).get("lastNotificationReason", "")
    r3_reason = output_r3.get(R3_IP, {}).get("lastNotificationReason", "")
    assert "Cease" not in r2_reason, \
        "R2 received CEASE Notification: {}".format(r2_reason)
    assert "Cease" not in r3_reason, \
        "R3 received CEASE Notification: {}".format(r3_reason)

    # Step 8: Check MAXPFXEXCEED in log
    step("TC3: Check MAXPFXEXCEED syslog present")
    test_func = functools.partial(_check_log_contains, r1, "MAXPFXEXCEED")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "MAXPFXEXCEED not found in bgpd.log for non-warning mode"


# ---------------------------------------------------------------------------
# TC4: Dynamic limit adjustment — alert threshold flip
# ---------------------------------------------------------------------------

def test_tc4_dynamic_adjustment():
    """TC4: Dynamic limit change: alert triggers and clears correctly."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Step 1: Clear previous non-warning config
    step("TC4: Clear previous group limit")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           no neighbor PG maximum-prefix-group 5
          exit-address-family
        """
    )
    # Wait for stabilization
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=120, wait=0.5)
    assert result is None, "Routes not stable after clearing limit"

    # Step 2: Configure wide limit (no alert expected: 8 < 10)
    step("TC4: Configure wide limit (10), no alert expected")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           neighbor PG maximum-prefix-group 10 warning-only
          exit-address-family
        """
    )

    # Step 3: Verify all routes accepted
    step("TC4: Verify total = 8 with wide limit")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Routes not stable with wide limit"

    # Record log position before tightening
    log_pos_before_tight = _get_log_line_count(r1)

    # Step 4: Tighten limit to 3 (alert expected: 8 > 3)
    step("TC4: Tighten limit to 3, alert expected")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           no neighbor PG maximum-prefix-group 10 warning-only
           neighbor PG maximum-prefix-group 3
          exit-address-family
        """
    )

    # Step 5: Verify alert fires
    step("TC4: Verify MAXPFXEXCEED alert fires")
    test_func = functools.partial(_check_log_contains, r1, "MAXPFXEXCEED")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "MAXPFXEXCEED not found after tightening limit to 3"

    # Step 6: Verify routes still not affected (monitoring-only)
    step("TC4: Verify routes not dropped (total = 8)")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Routes dropped after tightening limit"

    # Step 7: Relax limit to 20 (no new alert: 8 < 20)
    step("TC4: Relax limit to 20, no new alert expected")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           no neighbor PG maximum-prefix-group 3
           neighbor PG maximum-prefix-group 20 warning-only
          exit-address-family
        """
    )

    # Record log position after relaxation
    log_pos_after_relax = _get_log_line_count(r1)

    # Step 8: Verify total still 8 and no NEW MAXPFXEXCEED after relaxation
    step("TC4: Verify total = 8, no new MAXPFXEXCEED after relaxation")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Routes not stable after relaxation"

    # Give a moment for any delayed log entries
    time.sleep(2)

    test_func = functools.partial(
        _check_log_not_contains, r1, "MAXPFXEXCEED", log_pos_after_relax
    )
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "Unexpected MAXPFXEXCEED after relaxing limit to 20"


# ---------------------------------------------------------------------------
# TC5: Delete group limit — no more alerts
# ---------------------------------------------------------------------------

def test_tc5_delete_no_alert():
    """TC5: Delete group limit: no MAXPFXEXCEED after deletion."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Step 1: Configure limit to trigger alert
    step("TC5: Configure limit to trigger alert")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           no neighbor PG maximum-prefix-group 20 warning-only
           neighbor PG maximum-prefix-group 3 warning-only
          exit-address-family
        """
    )

    # Verify alert fires
    test_func = functools.partial(_check_log_contains, r1, "MAXPFXEXCEED")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "MAXPFXEXCEED not found after configuring limit 3"

    # Step 2: Record current log position
    step("TC5: Record log position")
    log_pos_before_delete = _get_log_line_count(r1)

    # Step 3: Delete the group limit
    step("TC5: Delete group limit")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           no neighbor PG maximum-prefix-group 3 warning-only
          exit-address-family
        """
    )

    # Step 4: Verify routes still normal (total = 8)
    step("TC5: Verify routes still normal, total = 8")
    test_func = functools.partial(_check_total_prefixes, r1, 8)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Routes changed after deleting group limit"

    # Step 5: Trigger a route update (add a new loopback on R2)
    step("TC5: Trigger route update on R2")
    r2 = tgen.gears["r2"]
    r2.vtysh_cmd(
        """
        configure terminal
         interface lo
          ip address 10.2.5.1/32
        """
    )

    # Wait for the new route to propagate (R1 should see 9 prefixes now)
    def _check_new_prefix_count():
        count = _get_accepted_prefix(r1, R2_IP)
        if count != 5:
            return "R2 expected 5 prefixes after adding lo, got {}".format(count)
        return None

    test_func = functools.partial(_check_new_prefix_count)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "New loopback route did not propagate to R1"

    # Step 6: Verify no new MAXPFXEXCEED after deletion
    step("TC5: Verify no new MAXPFXEXCEED after limit deletion")

    def _no_new_alert():
        return _check_log_not_contains(
            r1, "MAXPFXEXCEED", log_pos_before_delete
        )

    test_func = functools.partial(_no_new_alert)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, \
        "MAXPFXEXCEED still firing after group limit deleted"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

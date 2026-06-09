#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test BGP advertise-delay feature — blocks outbound BGP UPDATEs while
allowing normal route selection and FIB programming.

Topology:

    r1 (AS 65001) ---- r2 (AS 65002) ---- r3 (AS 65003)
         10.0.1.0/30        10.0.2.0/30

r1: originates 172.16.1.1/32 and 172.16.1.2/32 via redistribute connected
r2: UUT — applies advertise-delay features
r3: downstream receiver — verifies route presence/absence

Tests:
1. bgp advertise-delay <N>                        (per-peer delay)
2. neighbor X advertise-delay-map RMAP            (selective release)
3. bgp advertise-delay-onstartup <N>              (one-shot instance delay)
4. bgp advertise-delay-onstartup prefix-list WORD (selective onstartup release)
5. mutual exclusion between delay types
"""

import os
import sys
import json
import time
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
)

pytestmark = [pytest.mark.bgpd]

ROUTE_1 = "172.16.1.1/32"
ROUTE_2 = "172.16.1.2/32"


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for _, (rname, router) in enumerate(router_list.items(), 1):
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
# Helpers
# ---------------------------------------------------------------------------

def _check_r3_has_route(r3, prefix):
    output = json.loads(r3.vtysh_cmd("show ip bgp json"))
    expected = {"routes": {prefix: [{"valid": True}]}}
    return topotest.json_cmp(output, expected)


def _check_r3_has_both_routes(r3):
    output = json.loads(r3.vtysh_cmd("show ip bgp json"))
    expected = {
        "routes": {
            ROUTE_1: [{"valid": True}],
            ROUTE_2: [{"valid": True}],
        }
    }
    return topotest.json_cmp(output, expected)


def _check_r3_no_bgp_routes(r3):
    """Return None (success) when r3 has no BGP-learned routes for our prefixes."""
    output = json.loads(r3.vtysh_cmd("show ip bgp json"))
    routes = output.get("routes", {})
    if ROUTE_1 in routes or ROUTE_2 in routes:
        return "r3 still has routes: {}".format(
            [r for r in [ROUTE_1, ROUTE_2] if r in routes]
        )
    return None


def _check_r3_has_only_route1(r3):
    """Return None when r3 has ROUTE_1 but NOT ROUTE_2."""
    output = json.loads(r3.vtysh_cmd("show ip bgp json"))
    routes = output.get("routes", {})
    if ROUTE_1 not in routes:
        return "r3 missing {}".format(ROUTE_1)
    if ROUTE_2 in routes:
        return "r3 should not have {} yet".format(ROUTE_2)
    return None


def _check_r2_peer_established(r2, peer_ip):
    output = json.loads(
        r2.vtysh_cmd("show ip bgp neighbor {} json".format(peer_ip))
    )
    expected = {peer_ip: {"bgpState": "Established"}}
    return topotest.json_cmp(output, expected)


def _wait_for_convergence(tgen):
    """Wait until r2↔r1 and r2↔r3 are Established and r3 has both routes."""
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    test_func = functools.partial(_check_r2_peer_established, r2, "10.0.1.1")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2↔r1 session not established"

    test_func = functools.partial(_check_r2_peer_established, r2, "10.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2↔r3 session not established"

    test_func = functools.partial(_check_r3_has_both_routes, r3)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r3 did not receive both routes"


def _flap_r2_to_r3(r2):
    """Shutdown and re-enable r2→r3 neighbor to trigger advertise-delay."""
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          neighbor 10.0.2.2 shutdown
        """
    )
    time.sleep(2)
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          no neighbor 10.0.2.2 shutdown
        """
    )


# ---------------------------------------------------------------------------
# Test 1: bgp advertise-delay <N> — basic per-peer delay
# ---------------------------------------------------------------------------

def test_bgp_advertise_delay_basic():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _wait_for_convergence(tgen)

    # Configure advertise-delay 15s
    r2.vtysh_cmd(
        """
        configure terminal
         bgp advertise-delay 15
        """
    )

    # Verify config
    output = r2.vtysh_cmd("show running-config")
    assert "bgp advertise-delay 15" in output, "advertise-delay not in running-config"

    # Flap r2→r3 session
    _flap_r2_to_r3(r2)

    # Wait for r2↔r3 to re-establish
    test_func = functools.partial(_check_r2_peer_established, r2, "10.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2↔r3 did not re-establish after flap"

    # During delay: r3 should NOT have routes
    result = _check_r3_no_bgp_routes(r3)
    assert result is None, "r3 has routes during advertise-delay: {}".format(result)

    # Check r2 shows "in progress" for r3 peer
    output = r2.vtysh_cmd("show ip bgp neighbor 10.0.2.2")
    assert "in progress" in output, (
        "r2 does not show advertise-delay in progress for r3"
    )

    # Wait for delay to expire and routes to appear
    test_func = functools.partial(_check_r3_has_both_routes, r3)
    _, result = topotest.run_and_expect(test_func, None, count=25, wait=1)
    assert result is None, "r3 did not receive routes after delay expired"

    # Check r2 shows "completed"
    output = r2.vtysh_cmd("show ip bgp neighbor 10.0.2.2")
    assert "Advertise-delay completed" in output, (
        "r2 does not show advertise-delay completed"
    )

    # Clean up
    r2.vtysh_cmd(
        """
        configure terminal
         no bgp advertise-delay
        """
    )


# ---------------------------------------------------------------------------
# Test 2: neighbor X advertise-delay-map RMAP — selective route release
# ---------------------------------------------------------------------------

def test_bgp_advertise_delay_map():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _wait_for_convergence(tgen)

    # Configure route-map that permits only ROUTE_1
    r2.vtysh_cmd(
        """
        configure terminal
         ip prefix-list PL_MGMT permit 172.16.1.1/32
         route-map RM_ADV_DELAY permit 10
          match ip address prefix-list PL_MGMT
        """
    )

    # Configure advertise-delay 20s + advertise-delay-map
    r2.vtysh_cmd(
        """
        configure terminal
        bgp advertise-delay 20
        """
    )
    r2.vtysh_cmd(
        "configure terminal\nrouter bgp 65002\naddress-family ipv4 unicast\nneighbor 10.0.2.2 advertise-delay-map RM_ADV_DELAY"
    )

    # Verify config
    output = r2.vtysh_cmd("show running-config")
    assert "bgp advertise-delay 20" in output
    assert "advertise-delay-map RM_ADV_DELAY" in output

    # Flap r2→r3
    _flap_r2_to_r3(r2)

    # Wait for re-establishment
    test_func = functools.partial(_check_r2_peer_established, r2, "10.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2↔r3 did not re-establish"

    # Wait a moment for selective release
    time.sleep(3)

    test_func = functools.partial(_check_r3_has_only_route1, r3)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, (
        "During delay, r3 route state is wrong: {}".format(result)
    )

    # After delay: r3 should have both routes
    test_func = functools.partial(_check_r3_has_both_routes, r3)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r3 did not receive both routes after delay expired"

    # Clean up
    r2.vtysh_cmd(
        "configure terminal\nrouter bgp 65002\naddress-family ipv4 unicast\nno neighbor 10.0.2.2 advertise-delay-map RM_ADV_DELAY"
    )
    r2.vtysh_cmd(
        """
        configure terminal
        no bgp advertise-delay
        no route-map RM_ADV_DELAY
        no ip prefix-list PL_MGMT
        """
    )

    # Verify convergence after cleanup
    test_func = functools.partial(_check_r3_has_both_routes, r3)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r3 failed to converge after cleanup"


# ---------------------------------------------------------------------------
# Test 3: bgp advertise-delay-onstartup <N> — one-shot instance delay
# ---------------------------------------------------------------------------

def test_bgp_advertise_delay_onstartup():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _wait_for_convergence(tgen)

    # Configure onstartup delay
    r2.vtysh_cmd(
        """
        configure terminal
         bgp advertise-delay-onstartup 15
        """
    )

    # Restart bgpd on r2 (kill_router_daemons saves config via write memory)
    kill_router_daemons(tgen, "r2", ["bgpd"])
    start_router_daemons(tgen, "r2", ["bgpd"])

    # Wait for r2↔r3 to establish (triggers onstartup timer)
    test_func = functools.partial(_check_r2_peer_established, r2, "10.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2↔r3 did not establish after bgpd restart"

    # During onstartup delay: r3 should NOT have routes
    result = _check_r3_no_bgp_routes(r3)
    assert result is None, (
        "r3 has routes during onstartup delay: {}".format(result)
    )

    # Wait for delay to expire
    test_func = functools.partial(_check_r3_has_both_routes, r3)
    _, result = topotest.run_and_expect(test_func, None, count=25, wait=1)
    assert result is None, "r3 did not receive routes after onstartup delay expired"

    # Verify onstartup is one-shot: flap r2→r3, routes should NOT be delayed
    _flap_r2_to_r3(r2)

    test_func = functools.partial(_check_r2_peer_established, r2, "10.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2↔r3 did not re-establish after flap"

    # Routes should appear quickly (no delay this time)
    test_func = functools.partial(_check_r3_has_both_routes, r3)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "r3 did not receive routes quickly after flap (onstartup should be one-shot)"

    # Clean up
    r2.vtysh_cmd(
        """
        configure terminal
         no bgp advertise-delay-onstartup
        """
    )


# ---------------------------------------------------------------------------
# Test 4: bgp advertise-delay-onstartup prefix-list WORD
# ---------------------------------------------------------------------------

def test_bgp_advertise_delay_onstartup_prefix_list():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _wait_for_convergence(tgen)

    # Configure prefix-list + onstartup delay with filter
    r2.vtysh_cmd(
        """
        configure terminal
         ip prefix-list PL_CRITICAL permit 172.16.1.1/32
         bgp advertise-delay-onstartup 20
         bgp advertise-delay-onstartup prefix-list PL_CRITICAL
        """
    )

    # Verify config
    output = r2.vtysh_cmd("show running-config")
    assert "bgp advertise-delay-onstartup 20" in output
    assert "bgp advertise-delay-onstartup prefix-list PL_CRITICAL" in output

    # Restart bgpd
    kill_router_daemons(tgen, "r2", ["bgpd"])
    start_router_daemons(tgen, "r2", ["bgpd"])

    # Wait for establishment
    test_func = functools.partial(_check_r2_peer_established, r2, "10.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2↔r3 did not establish after restart"

    # During onstartup: r3 should have ROUTE_1 (permitted by prefix-list) but NOT ROUTE_2
    test_func = functools.partial(_check_r3_has_only_route1, r3)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, (
        "During onstartup, r3 route state wrong: {}".format(result)
    )

    # After delay: r3 should have both routes
    test_func = functools.partial(_check_r3_has_both_routes, r3)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r3 did not receive both routes after onstartup delay"

    # Clean up
    r2.vtysh_cmd(
        """
        configure terminal
         no bgp advertise-delay-onstartup prefix-list
         no bgp advertise-delay-onstartup
         no ip prefix-list PL_CRITICAL
        """
    )


# ---------------------------------------------------------------------------
# Test 5: mutual exclusion between delay types
# ---------------------------------------------------------------------------

def test_bgp_advertise_delay_mutual_exclusion():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    # Start with clean state
    r2.vtysh_cmd(
        """
        configure terminal
         no bgp advertise-delay
         no bgp advertise-delay-onstartup
        """
    )

    # Configure advertise-delay, then try onstartup → expect error
    r2.vtysh_cmd(
        """
        configure terminal
         bgp advertise-delay 10
        """
    )
    output = r2.vtysh_cmd(
        """
        configure terminal
         bgp advertise-delay-onstartup 10
        """
    )
    assert "mutually exclusive" in output or "%Failed" in output, (
        "Expected mutual exclusion error for onstartup when advertise-delay set"
    )

    # Try update-delay → expect error
    output = r2.vtysh_cmd(
        """
        configure terminal
         bgp update-delay 10
        """
    )
    assert "mutually exclusive" in output or "%Failed" in output, (
        "Expected mutual exclusion error for update-delay when advertise-delay set"
    )

    # Remove advertise-delay, configure onstartup, try advertise-delay → error
    r2.vtysh_cmd(
        """
        configure terminal
         no bgp advertise-delay
         bgp advertise-delay-onstartup 10
        """
    )
    output = r2.vtysh_cmd(
        """
        configure terminal
         bgp advertise-delay 10
        """
    )
    assert "mutually exclusive" in output or "%Failed" in output, (
        "Expected mutual exclusion error for advertise-delay when onstartup set"
    )

    # Clean up
    r2.vtysh_cmd(
        """
        configure terminal
         no bgp advertise-delay-onstartup
        """
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

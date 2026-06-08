#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test BGP redistribute vrf feature.

Topology: r1 (PE1, AS 65001) and r2 (PE2, AS 65002) connected via eBGP VPNv4.
  r1:
    - vrf10: source VRF with static routes (10.10.10.0/24, 10.10.20.0/24, 10.10.30.0/24)
    - vrf20: target VRF for basic redistribute and VPN re-leak
    - vrf30: target VRF for route-map filtered redistribute
    - vrf40: second source VRF with static routes (10.40.1.0/24, 10.40.2.0/24)
  r2:
    - vrf20: imports from VPN (RT 0:20) to verify end-to-end propagation
  Link: r1-eth0 (192.168.1.1/24) <-> r2-eth0 (192.168.1.2/24)

Test cases:
  1. Source VRF has static routes
  2. Basic redistribution
  3. Route-map filtered redistribution
  4. Config persistence (show running-config)
  5-6. Source route dynamics — add/remove static routes while redistribute is active
  7. Multi-VRF importing the same source VRF
  8. Single VRF importing multiple source VRFs
  9. Re-leak to VPN — redistributed routes appear in VPN RIB via export vpn
  10-12. VPN peer verification — routes propagate/add/remove at remote PE (r2)
  13-15. Withdrawal tests
  16. Instance delete with active redistribute+route-map (cleanup callback)
"""

import os
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

VRF10_ROUTES = ["10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24"]
FILTERED_ROUTES = ["10.10.10.0/24", "10.10.20.0/24"]
DENIED_ROUTES = ["10.10.30.0/24"]
VRF40_ROUTES = ["10.40.1.0/24", "10.40.2.0/24"]
NEW_ROUTE = "10.10.99.0/24"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    for vrf_name, table_id in [("vrf10", 10), ("vrf20", 20),
                                ("vrf30", 30), ("vrf40", 40)]:
        r1.run("ip link add {} type vrf table {}".format(vrf_name, table_id))
        r1.run("ip link set {} up".format(vrf_name))

    r2.run("ip link add vrf20 type vrf table 20")
    r2.run("ip link set vrf20 up")

    r1.load_config(
        TopoRouter.RD_ZEBRA, os.path.join(CWD, "r1/zebra.conf")
    )
    r1.load_config(
        TopoRouter.RD_BGP, os.path.join(CWD, "r1/bgpd.conf")
    )
    r2.load_config(
        TopoRouter.RD_ZEBRA, os.path.join(CWD, "r2/zebra.conf")
    )
    r2.load_config(
        TopoRouter.RD_BGP, os.path.join(CWD, "r2/bgpd.conf")
    )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def check_routes_present(router, vrf, prefixes):
    output = json.loads(
        router.vtysh_cmd("show bgp vrf {} ipv4 unicast json".format(vrf))
    )
    expected = {"routes": {p: [{"valid": True}] for p in prefixes}}
    return topotest.json_cmp(output, expected)


def check_routes_absent(router, vrf, prefixes):
    output = json.loads(
        router.vtysh_cmd("show bgp vrf {} ipv4 unicast json".format(vrf))
    )
    for p in prefixes:
        if "routes" in output and p in output.get("routes", {}):
            return "route {} still present in {}".format(p, vrf)
    return None


def check_vpn_routes_present(router, rd, prefixes):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 vpn json")
    )
    for p in prefixes:
        expected = {
            "routes": {
                "routeDistinguishers": {
                    rd: {
                        p: [{"valid": True}]
                    }
                }
            }
        }
        result = topotest.json_cmp(output, expected)
        if result is not None:
            return result
    return None


def check_vpn_routes_absent(router, rd, prefixes):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 vpn json")
    )
    rds = output.get("routes", {}).get("routeDistinguishers", {})
    rd_routes = rds.get(rd, {})
    for p in prefixes:
        if p in rd_routes:
            return "VPN route {} still present under RD {}".format(p, rd)
    return None


# ---------------------------------------------------------------------------
# Test 1: Source VRF baseline
# ---------------------------------------------------------------------------
def test_vrf10_has_static_routes():
    """Verify source VRF vrf10 has all 3 static routes in BGP RIB."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    test_func = functools.partial(check_routes_present, r1, "vrf10", VRF10_ROUTES)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf10 missing static routes: {}".format(result)


# ---------------------------------------------------------------------------
# Test 2: Basic redistribute
# ---------------------------------------------------------------------------
def test_redistribute_vrf_basic():
    """Add 'redistribute vrf vrf10' in vrf20, verify all routes appear."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf20\n"
        "address-family ipv4 unicast\n"
        "redistribute vrf vrf10"
    )

    test_func = functools.partial(check_routes_present, r1, "vrf20", VRF10_ROUTES)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf20 missing redistributed routes: {}".format(result)


# ---------------------------------------------------------------------------
# Test 3: Route-map filtered redistribute
# ---------------------------------------------------------------------------
def test_redistribute_vrf_with_routemap():
    """Add 'redistribute vrf vrf10 route-map RM_FILTER' in vrf30,
    verify only permitted routes appear."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf30\n"
        "address-family ipv4 unicast\n"
        "redistribute vrf vrf10 route-map RM_FILTER"
    )

    test_func = functools.partial(
        check_routes_present, r1, "vrf30", FILTERED_ROUTES
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf30 missing permitted routes: {}".format(result)

    test_func = functools.partial(
        check_routes_absent, r1, "vrf30", DENIED_ROUTES
    )
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "vrf30 has denied route: {}".format(result)


# ---------------------------------------------------------------------------
# Test 4: Config persistence
# ---------------------------------------------------------------------------
def test_redistribute_vrf_config_write():
    """Verify show running-config outputs redistribute vrf commands."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    output = r1.vtysh_cmd("show running-config")

    assert "redistribute vrf vrf10" in output, (
        "'redistribute vrf vrf10' not found in running-config"
    )
    assert "redistribute vrf vrf10 route-map RM_FILTER" in output, (
        "'redistribute vrf vrf10 route-map RM_FILTER' not found in running-config"
    )


# ---------------------------------------------------------------------------
# Test 5: Source route dynamics — routes added/removed while redistribute active
# ---------------------------------------------------------------------------
def test_source_route_add():
    """Add a new static route in vrf10, verify it appears in vrf20
    (which already has redistribute vrf vrf10)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "ip route 10.10.99.0/24 Null0 vrf vrf10"
    )
    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf10\n"
        "address-family ipv4 unicast\n"
        "redistribute static"
    )

    test_func = functools.partial(
        check_routes_present, r1, "vrf10", [NEW_ROUTE]
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf10 missing new route: {}".format(result)

    test_func = functools.partial(
        check_routes_present, r1, "vrf20", VRF10_ROUTES + [NEW_ROUTE]
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf20 missing new redistributed route: {}".format(result)


def test_source_route_remove():
    """Remove the newly added static route from vrf10, verify it disappears
    from vrf20."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "no ip route 10.10.99.0/24 Null0 vrf vrf10"
    )

    test_func = functools.partial(
        check_routes_absent, r1, "vrf20", [NEW_ROUTE]
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf20 still has removed route: {}".format(result)

    test_func = functools.partial(
        check_routes_present, r1, "vrf20", VRF10_ROUTES
    )
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "vrf20 lost original routes: {}".format(result)


# ---------------------------------------------------------------------------
# Test 6: Multi-VRF importing the same source
#   vrf20 already has "redistribute vrf vrf10" from test 2
#   Now add "redistribute vrf vrf10" in vrf30 as well (without route-map)
# ---------------------------------------------------------------------------
def test_multi_vrf_import_same_source():
    """Both vrf20 and vrf30 import from vrf10 simultaneously."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf30\n"
        "address-family ipv4 unicast\n"
        "no redistribute vrf vrf10\n"
        "redistribute vrf vrf10"
    )

    test_func = functools.partial(check_routes_present, r1, "vrf20", VRF10_ROUTES)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf20 lost routes: {}".format(result)

    test_func = functools.partial(check_routes_present, r1, "vrf30", VRF10_ROUTES)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf30 missing routes: {}".format(result)


# ---------------------------------------------------------------------------
# Test 7: Single VRF importing multiple source VRFs
#   vrf20 already imports from vrf10; now also import from vrf40
# ---------------------------------------------------------------------------
def test_single_vrf_import_multi_source():
    """vrf20 imports from both vrf10 and vrf40."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    test_func = functools.partial(check_routes_present, r1, "vrf40", VRF40_ROUTES)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf40 missing static routes: {}".format(result)

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf20\n"
        "address-family ipv4 unicast\n"
        "redistribute vrf vrf40"
    )

    all_expected = VRF10_ROUTES + VRF40_ROUTES
    test_func = functools.partial(check_routes_present, r1, "vrf20", all_expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf20 missing routes from multi-source: {}".format(result)


# ---------------------------------------------------------------------------
# Test 9: Re-leak to VPN
#   Redistributed routes in vrf20 should be able to leak into VPN RIB
#   via "export vpn". This is the key difference from "import vrf".
# ---------------------------------------------------------------------------
def test_redistribute_releak_to_vpn():
    """Enable export vpn on vrf20, verify redistributed routes appear
    in the default VPN RIB."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf20\n"
        "address-family ipv4 unicast\n"
        "rd vpn export 65001:20\n"
        "rt vpn both 0:20\n"
        "export vpn"
    )

    all_expected = VRF10_ROUTES + VRF40_ROUTES
    test_func = functools.partial(
        check_vpn_routes_present, r1, "65001:20", all_expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "VPN RIB missing re-leaked routes from vrf20: {}".format(result)
    )


# ---------------------------------------------------------------------------
# Test 10: VPN peer receives redistributed routes
# ---------------------------------------------------------------------------
def test_vpn_peer_receives_routes():
    """Verify PE2 (r2) receives all redistributed routes via VPNv4 peering
    and imports them into its own vrf20."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    all_expected = VRF10_ROUTES + VRF40_ROUTES
    test_func = functools.partial(check_routes_present, r2, "vrf20", all_expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2 vrf20 missing routes from VPN: {}".format(result)


# ---------------------------------------------------------------------------
# Test 11: VPN peer sees source route addition
# ---------------------------------------------------------------------------
def test_vpn_peer_source_route_add():
    """Add a new static route in r1 vrf10, verify it propagates through the
    full chain: vrf10 -> vrf20 (redistribute vrf) -> VPN (export vpn) ->
    eBGP VPNv4 -> r2 VPN RIB -> r2 vrf20 (import vpn)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.vtysh_cmd(
        "conf t\n"
        "ip route 10.10.99.0/24 Null0 vrf vrf10"
    )

    all_expected = VRF10_ROUTES + VRF40_ROUTES + [NEW_ROUTE]
    test_func = functools.partial(check_routes_present, r2, "vrf20", all_expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "r2 vrf20 missing new route after source add: {}".format(result)
    )


# ---------------------------------------------------------------------------
# Test 12: VPN peer sees source route removal
# ---------------------------------------------------------------------------
def test_vpn_peer_source_route_remove():
    """Remove the new route from r1 vrf10, verify it withdraws from r2."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.vtysh_cmd(
        "conf t\n"
        "no ip route 10.10.99.0/24 Null0 vrf vrf10"
    )

    test_func = functools.partial(check_routes_absent, r2, "vrf20", [NEW_ROUTE])
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "r2 vrf20 still has route after source remove: {}".format(result)
    )

    all_expected = VRF10_ROUTES + VRF40_ROUTES
    test_func = functools.partial(check_routes_present, r2, "vrf20", all_expected)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "r2 vrf20 lost original routes: {}".format(result)


# ---------------------------------------------------------------------------
# Test 13: VPN withdraw
# ---------------------------------------------------------------------------
def test_redistribute_releak_vpn_withdraw():
    """Remove export vpn from vrf20, verify routes disappear from VPN RIB."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf20\n"
        "address-family ipv4 unicast\n"
        "no export vpn"
    )

    all_expected = VRF10_ROUTES + VRF40_ROUTES
    test_func = functools.partial(
        check_vpn_routes_absent, r1, "65001:20", all_expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "VPN RIB still has routes after export vpn removed: {}".format(result)
    )


# ---------------------------------------------------------------------------
# Test 14-15: Withdrawal — clean up all redistribute
# ---------------------------------------------------------------------------
def test_redistribute_vrf_withdraw():
    """Remove all redistribute from vrf20, verify routes withdrawn."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf20\n"
        "address-family ipv4 unicast\n"
        "no redistribute vrf vrf10\n"
        "no redistribute vrf vrf40"
    )

    all_gone = VRF10_ROUTES + VRF40_ROUTES
    test_func = functools.partial(check_routes_absent, r1, "vrf20", all_gone)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf20 still has routes after withdraw: {}".format(result)

    test_func = functools.partial(check_routes_present, r1, "vrf30", VRF10_ROUTES)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "vrf30 routes affected by vrf20 withdraw: {}".format(result)


def test_redistribute_vrf_withdraw_last():
    """Remove redistribute from vrf30, verify all clean."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf30\n"
        "address-family ipv4 unicast\n"
        "no redistribute vrf vrf10"
    )

    test_func = functools.partial(check_routes_absent, r1, "vrf30", VRF10_ROUTES)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf30 still has routes after withdraw: {}".format(result)


# ---------------------------------------------------------------------------
# Test 16: Delete BGP VRF instance while redistribute + route-map still active
#   Exercises the list ->del cleanup callback (bgp_redistribute_import_vrf_delete).
#   Without the callback, rmap.name leaks and route_map counter is never decremented.
# ---------------------------------------------------------------------------
def test_redistribute_vrf_instance_delete_with_rmap():
    """Set up redistribute vrf with route-map on vrf20, then delete the entire
    BGP VRF instance without removing redistribute first. Verifies no crash
    and that the rest of the router stays healthy."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "conf t\n"
        "router bgp 65001 vrf vrf20\n"
        "address-family ipv4 unicast\n"
        "redistribute vrf vrf10 route-map RM_FILTER"
    )

    test_func = functools.partial(
        check_routes_present, r1, "vrf20", FILTERED_ROUTES
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "vrf20 missing routes before delete: {}".format(result)

    r1.vtysh_cmd(
        "conf t\n"
        "no router bgp 65001 vrf vrf20"
    )

    test_func = functools.partial(
        check_routes_present, r1, "vrf10", VRF10_ROUTES
    )
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "vrf10 routes lost after vrf20 delete: {}".format(result)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

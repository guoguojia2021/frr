#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_vrf_leak_same_as.py
#
# Copyright (c) 2026 Alibaba, Inc.
#
# Covers commit d19bbd3f ("bgpd: skip as-path loop check for same-AS
# VPN-to-VRF leak"): leaking between local VRF instances that share the
# router's own ASN must not be dropped by the as-path loop check, on both
# the incremental leak path and the full-table refresh path, while loop
# protection for different-AS sources stays intact.
#

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

LEAK_PREFIX = "10.10.1.0/24"
LOOP_PREFIX = "10.10.4.0/24"


def build_topo(tgen):
    tgen.add_router("r1")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for vrf, table in [("vrf_a", 1001), ("vrf_x", 1002), ("vrf_b", 1003)]:
        r1.run("ip link add {} type vrf table {}".format(vrf, table))
        r1.run("ip link set up dev {}".format(vrf))
    for dummy, vrf in [("dummy_a", "vrf_a"), ("dummy_x", "vrf_x"),
                       ("dummy_b", "vrf_b")]:
        r1.run("ip link add {} type dummy".format(dummy))
        r1.run("ip link set {} master {}".format(dummy, vrf))
        r1.run("ip link set up dev {}".format(dummy))

    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _check_vrf_instances():
    tgen = get_topogen()
    output = json.loads(tgen.gears["r1"].vtysh_cmd("show bgp vrf all json"))
    expected = {
        "Default": {"vrfName": "Default", "localAS": 65000},
        "vrf_a": {"vrfName": "vrf_a", "localAS": 65000},
        "vrf_x": {"vrfName": "vrf_x", "localAS": 65100},
        "vrf_b": {"vrfName": "vrf_b", "localAS": 65000},
    }
    return topotest.json_cmp(output, expected)


def _check_vpn_route():
    tgen = get_topogen()
    output = json.loads(tgen.gears["r1"].vtysh_cmd("show bgp ipv4 vpn json"))
    rds = output.get("routes", {}).get("routeDistinguishers", {})
    for _rd, prefixes in rds.items():
        for pfx, paths in prefixes.items():
            if pfx != LEAK_PREFIX:
                continue
            if not paths:
                return "VPN route {} has empty paths list".format(LEAK_PREFIX)
            p = paths[0]
            if not p.get("valid"):
                return "VPN route {} is not valid".format(LEAK_PREFIX)
            if p.get("path", "").strip() != "65000":
                return "VPN route {} as-path is '{}', expected '65000'".format(
                    LEAK_PREFIX, p.get("path")
                )
            return None
    return "VPN route {} not present in any routeDistinguisher".format(LEAK_PREFIX)


def _check_leaked(vrf, prefix, expect=True):
    tgen = get_topogen()
    if vrf == "default":
        cmd = "show bgp ipv4 unicast json"
    else:
        cmd = "show bgp vrf {} ipv4 unicast json".format(vrf)
    output = json.loads(tgen.gears["r1"].vtysh_cmd(cmd))
    # Accept both {"routes": {...}} and {"vrfName":..., "routes": {...}} shapes.
    routes = output.get("routes", {}) if isinstance(output, dict) else {}
    raw = routes.get(prefix)
    if expect:
        if raw is None:
            return "{} not present in vrf {} BGP table".format(prefix, vrf)
        # vrf unicast: routes[pfx] is a list of path dicts
        # default (no-vrf): routes[pfx] is {"paths": [...]}
        if isinstance(raw, list):
            paths = raw
        else:
            paths = raw.get("paths", [])
        if not paths:
            return "{} in vrf {} has empty paths".format(prefix, vrf)
        if not paths[0].get("valid"):
            return "{} in vrf {} is not valid".format(prefix, vrf)
        return None
    if raw is not None:
        return "{} unexpectedly present in vrf {}".format(prefix, vrf)
    return None


def test_bgp_vrf_leak_same_as_tc1_incremental():
    """TC1: same-AS VRF->VRF incremental leak is not dropped by as-path
    loop check (fix core)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("TC1-1: all BGP instances up with expected ASN")
    test_func = functools.partial(_check_vrf_instances)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "BGP VRF instances not up as expected"

    step("TC1-2: 10.10.1.0/24 with as-path 65000 reaches the VPN table")
    test_func = functools.partial(_check_vpn_route)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.1.0/24 not leaked into VPN table"

    step("TC1-3: same-AS leak installs 10.10.1.0/24 into vrf_b")
    test_func = functools.partial(_check_leaked, "vrf_b", LEAK_PREFIX)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "10.10.1.0/24 not imported into vrf_b: as-path loop check "
        "wrongly discarded the same-AS leak"
    )

    step("TC1-4: same-AS leak installs 10.10.1.0/24 into the default VRF")
    test_func = functools.partial(_check_leaked, "default", LEAK_PREFIX)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.1.0/24 not imported into default VRF"


def test_bgp_vrf_leak_same_as_tc2_full_refresh():
    """TC2: removing and re-adding 'import vrf' forces a full-table refresh
    of the VPN RIB (peer_self path); the same-AS leak must still succeed."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("TC2-1: remove 'import vrf vrf_a' from vrf_b, route withdrawn")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf vrf_b
        address-family ipv4 unicast
        no import vrf vrf_a
        """
    )
    test_func = functools.partial(_check_leaked, "vrf_b", LEAK_PREFIX, False)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.1.0/24 not withdrawn from vrf_b"

    step("TC2-2: route still present in VPN table before refresh")
    test_func = functools.partial(_check_vpn_route)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.1.0/24 vanished from VPN table"

    step("TC2-3: re-add 'import vrf vrf_a', full refresh re-leaks route")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf vrf_b
        address-family ipv4 unicast
        import vrf vrf_a
        """
    )
    test_func = functools.partial(_check_leaked, "vrf_b", LEAK_PREFIX)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "10.10.1.0/24 not imported into vrf_b on full-table refresh: "
        "refresh path (peer_self) still hits the as-path loop check"
    )


def test_bgp_vrf_leak_same_as_tc3_loop_protection():
    """TC3: regression - a route from a different-AS source VRF carrying
    our own ASN in the as-path must still be discarded by the loop check."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("TC3-1: add 'import vrf vrf_x' (AS 65100) to vrf_b")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf vrf_b
        address-family ipv4 unicast
        import vrf vrf_x
        """
    )

    step("TC3-2: same-AS route still present (control assertion)")
    test_func = functools.partial(_check_leaked, "vrf_b", LEAK_PREFIX)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.1.0/24 lost from vrf_b after import change"

    step("TC3-3: different-AS route 10.10.4.0/24 (as-path 65000) is "
         "discarded by as-path loop protection")
    test_func = functools.partial(_check_leaked, "vrf_b", LOOP_PREFIX, False)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, (
        "10.10.4.0/24 imported into vrf_b: as-path loop protection "
        "against different-AS source is broken"
    )


def test_bgp_vrf_leak_same_as_tc4_withdraw():
    """TC4: removing 'import vrf vrf_a' withdraws the leaked route."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("TC4-1: remove 'import vrf vrf_a' from vrf_b")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf vrf_b
        address-family ipv4 unicast
        no import vrf vrf_a
        """
    )
    test_func = functools.partial(_check_leaked, "vrf_b", LEAK_PREFIX, False)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.1.0/24 not withdrawn from vrf_b"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

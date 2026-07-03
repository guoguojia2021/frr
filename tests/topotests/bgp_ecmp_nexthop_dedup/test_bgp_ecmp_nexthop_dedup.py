#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 Alibaba, Inc.
#

"""
Test BGP ECMP duplicate nexthop filtering.

When BGP Add-Path is used, a peer may send multiple paths for the same
prefix, all with the same nexthop (due to eBGP next-hop-self). Without
deduplication, these would create duplicate ECMP entries pointing to
the same nexthop. The fix uses a sorted list (bgp_mp_list) to filter
out paths with duplicate (nexthop, peer) pairs during multipath
selection in bgp_best_selection.

Topology:

    R1 (AS 65001) ---- R2 (AS 65002) ---- R3 (AS 65003)
       192.168.1.0/24     192.168.2.0/24  \
                                           ---- R4 (AS 65004)
                                           192.168.3.0/24

R3 and R4 both originate 10.0.0.0/24.
R2 receives both paths and sends them to R1 via Add-Path (addpath-tx-all-paths).
Both paths arrive at R1 from the same peer (R2) with the same nexthop (192.168.1.2).
With as-path multipath-relax, both paths are "equivalent" for multipath.

Expected: R1 should receive 2 BGP paths but only select 1 for multipath
(the duplicate nexthop+peer combination is filtered).

Test cases:
1. Verify BGP convergence
2. Verify R1 receives 2 paths for 10.0.0.0/24 via Add-Path
3. Verify duplicate nexthop is filtered: no path has "multipath" flag
4. Verify route in FIB has exactly 1 nexthop (not duplicated)
"""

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

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    # R1 - R2
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # R2 - R3
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    # R2 - R4
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r4"])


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


def test_bgp_convergence():
    """Verify all BGP sessions are established."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _bgp_converge():
        output = json.loads(
            tgen.gears["r2"].vtysh_cmd("show ip bgp summary json")
        )
        expected = {
            "ipv4Unicast": {
                "peers": {
                    "192.168.1.1": {"state": "Established"},
                    "192.168.2.3": {"state": "Established"},
                    "192.168.3.4": {"state": "Established"},
                }
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "BGP sessions on R2 did not converge"


def test_bgp_r1_receives_two_paths():
    """
    Verify R1 receives 2 paths for 10.0.0.0/24 from R2 via Add-Path.
    One path has AS path '65002 65003', the other '65002 65004'.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check_two_paths():
        output = json.loads(
            tgen.gears["r1"].vtysh_cmd(
                "show bgp ipv4 unicast 10.0.0.0/24 json"
            )
        )
        paths = output.get("paths", [])
        if len(paths) < 2:
            return "R1 has {} paths for 10.0.0.0/24, expected 2".format(
                len(paths)
            )

        as_paths = set()
        for path in paths:
            as_paths.add(path.get("aspath", {}).get("string", ""))

        if "65002 65003" not in as_paths:
            return "Missing path with AS path '65002 65003'"
        if "65002 65004" not in as_paths:
            return "Missing path with AS path '65002 65004'"

        return None

    test_func = functools.partial(_check_two_paths)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R1 did not receive 2 Add-Path routes for 10.0.0.0/24"


def test_bgp_no_duplicate_multipath():
    """
    Both paths from R2 have the same nexthop (192.168.1.2) and same peer.
    The duplicate nexthop filtering should prevent the second path from
    being selected as multipath. No path should have "multipath" flag.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check_no_multipath():
        output = json.loads(
            tgen.gears["r1"].vtysh_cmd(
                "show bgp ipv4 unicast 10.0.0.0/24 json"
            )
        )
        paths = output.get("paths", [])
        if len(paths) < 2:
            return "R1 has {} paths, expected at least 2".format(len(paths))

        multipath_count = 0
        for path in paths:
            if path.get("multipath"):
                multipath_count += 1

        if multipath_count > 0:
            return (
                "Found {} paths with multipath flag, expected 0 "
                "(duplicate nexthop should be filtered)".format(multipath_count)
            )

        return None

    test_func = functools.partial(_check_no_multipath)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "Duplicate nexthop was not filtered: "
        "non-bestpath has multipath flag despite same nexthop+peer"
    )


def test_route_single_nexthop():
    """
    Verify that the route in the FIB has only 1 nexthop (192.168.1.2),
    not duplicated.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check_single_nexthop():
        output = json.loads(
            tgen.gears["r1"].vtysh_cmd("show ip route 10.0.0.0/24 json")
        )
        route_entries = output.get("10.0.0.0/24", [])
        if not route_entries:
            return "Route 10.0.0.0/24 not found in FIB"

        nexthops = route_entries[0].get("nexthops", [])
        nh_ips = [nh.get("ip") for nh in nexthops if nh.get("ip")]

        if len(nh_ips) != 1:
            return "Expected 1 nexthop, found {}: {}".format(
                len(nh_ips), nh_ips
            )

        if nh_ips[0] != "192.168.1.2":
            return "Expected nexthop 192.168.1.2, found {}".format(nh_ips[0])

        return None

    test_func = functools.partial(_check_single_nexthop)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Route 10.0.0.0/24 has unexpected nexthop count"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

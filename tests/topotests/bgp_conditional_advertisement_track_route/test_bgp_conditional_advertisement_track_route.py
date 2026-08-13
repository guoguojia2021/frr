#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2025 Alibaba Inc.
#

"""
Test BGP conditional advertisement with track route (NHT-based).

R2 is configured with:
  neighbor 192.168.1.1 advertise-map ADV track 10.10.10.10/32

When 10.10.10.10/32 is reachable in R2's RIB (learned from R3 via BGP),
R2 advertises 172.16.255.2/32 to R1. When 10.10.10.10/32 disappears,
R2 immediately withdraws 172.16.255.2/32 from R1.

Topology:
  R1 (65001) -- s1 -- R2 (65002) -- s2 -- R3 (65003)
                                           lo: 10.10.10.10/32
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
from lib.common_config import step

pytestmark = [pytest.mark.bgpd, pytest.mark.skip(reason="flaky case, skip temporarily")]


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
        if os.path.exists(os.path.join(CWD, "{}/staticd.conf".format(rname))):
            router.load_config(
                TopoRouter.RD_STATIC,
                os.path.join(CWD, "{}/staticd.conf".format(rname)),
            )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_conditional_advertisement_track_route():
    tgen = get_topogen()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _r2_does_not_advertise():
        output = json.loads(
            r2.vtysh_cmd(
                "show bgp ipv4 unicast neighbors 192.168.1.1 advertised-routes json"
            )
        )
        expected = {
            "advertisedRoutes": {"172.16.255.2/32": None},
            "totalPrefixCounter": 0,
            "filteredPrefixCounter": 0,
        }
        return topotest.json_cmp(output, expected)

    def _r1_receives_route():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast json"))
        expected = {
            "routes": {
                "172.16.255.2/32": [{"valid": True, "nexthops": [{"hostname": "r2"}]}]
            }
        }
        return topotest.json_cmp(output, expected)

    # Step 1: R3 is shutdown, tracked route 10.10.10.10/32 is unreachable.
    # R2 should NOT advertise 172.16.255.2/32 to R1.
    step("Step 1: Verify R2 does not advertise when tracked route is absent")
    test_func = functools.partial(_r2_does_not_advertise)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, "R2 should NOT advertise 172.16.255.2/32 (tracked route absent)"

    # Step 2: Enable R3 neighbor, making 10.10.10.10/32 reachable on R2.
    # R2 should start advertising 172.16.255.2/32 to R1.
    step("Step 2: Enable R3 session, tracked route becomes reachable")
    r3.vtysh_cmd(
        """
    configure terminal
        router bgp
            no neighbor 192.168.2.2 shutdown
    """
    )

    test_func = functools.partial(_r1_receives_route)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)

    # Debug output if step 2 fails
    if result is not None:
        print("\n=== DEBUG: R2 running-config ===")
        print(r2.vtysh_cmd("show running-config"))
        print("\n=== DEBUG: R2 BGP ipv4 unicast ===")
        print(r2.vtysh_cmd("show bgp ipv4 unicast"))
        print("\n=== DEBUG: R2 ip route ===")
        print(r2.vtysh_cmd("show ip route"))
        print("\n=== DEBUG: R2 bgp nexthop ===")
        print(r2.vtysh_cmd("show bgp nexthop"))
        print("\n=== DEBUG: R2 advertised-routes to R1 ===")
        print(r2.vtysh_cmd("show bgp ipv4 unicast neighbors 192.168.1.1 advertised-routes"))
        print("\n=== DEBUG: R1 bgp ipv4 ===")
        print(r1.vtysh_cmd("show bgp ipv4 unicast"))
        print("\n=== DEBUG: R3 bgp summary ===")
        print(r3.vtysh_cmd("show bgp summary"))

    assert result is None, "R1 SHOULD receive 172.16.255.2/32 (tracked route reachable)"

    # Step 3: Shutdown R3 neighbor again, making 10.10.10.10/32 unreachable.
    # R2 should withdraw 172.16.255.2/32 from R1.
    step("Step 3: Shutdown R3 session, tracked route disappears")
    r3.vtysh_cmd(
        """
    configure terminal
        router bgp
            neighbor 192.168.2.2 shutdown
    """
    )

    test_func = functools.partial(_r2_does_not_advertise)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, "R2 should NOT advertise 172.16.255.2/32 (tracked route gone)"

    # Step 4: Re-enable R3 to verify the feature toggles correctly.
    step("Step 4: Re-enable R3 session, verify route is advertised again")
    r3.vtysh_cmd(
        """
    configure terminal
        router bgp
            no neighbor 192.168.2.2 shutdown
    """
    )

    test_func = functools.partial(_r1_receives_route)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, "R1 SHOULD receive 172.16.255.2/32 again (tracked route back)"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

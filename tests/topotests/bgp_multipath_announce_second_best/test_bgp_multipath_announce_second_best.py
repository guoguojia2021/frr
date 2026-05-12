#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 Alibaba, Inc.
#

"""
Test BGP multipath second-best path advertisement to sender.

When the best path for a prefix is learned from a peer, BGP normally
does not advertise it back. With multipath enabled, if there is a
second-best multipath, it should be advertised back to the sender.

Topology:

    R1 (AS 65001) ---- R2 (AS 65002) ---- R3 (AS 65003)
       192.168.1.0/24      192.168.2.0/24

R1 advertises: 10.0.0.0/24
R3 advertises: 10.0.0.0/24

R2 has maximum-paths 4 enabled. R2 selects R1's path as best
(lower router-id). With the multipath second-best feature, R2
advertises R3's path (second-best) back to R1.

Test cases:
1. Verify BGP convergence
2. R1 receives second-best path (AS 65002 65003) from R2
3. R3 receives best path (AS 65002 65001) from R2 (normal case)
4. R3 withdraws 10.0.0.0/24 -> R1 loses second path
5. R3 re-advertises -> R1 gets second path back
6. Disable multipath on R2 -> R1 loses second path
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


def test_bgp_convergence():
    """Verify BGP sessions are established on R2."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _bgp_converge_r2():
        output = json.loads(
            tgen.gears["r2"].vtysh_cmd("show ip bgp summary json")
        )
        expected = {
            "ipv4Unicast": {
                "peers": {
                    "192.168.1.1": {"state": "Established"},
                    "192.168.2.3": {"state": "Established"},
                }
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_converge_r2)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "BGP sessions on R2 did not converge"


def test_bgp_second_best_to_sender():
    """
    R1 and R3 both advertise 10.0.0.0/24 to R2.
    R2 selects R1's path as best (lower router-id).
    With multipath, R2 should advertise R3's path back to R1.
    R1 should have a path with AS path "65002 65003".
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check_r1_has_second_path():
        output = json.loads(
            tgen.gears["r1"].vtysh_cmd("show bgp ipv4 unicast json")
        )
        routes = output.get("routes", {})
        paths = routes.get("10.0.0.0/24", [])
        for path in paths:
            if path.get("path") == "65002 65003":
                return None
        return "R1 does not have second-best path (65002 65003) for 10.0.0.0/24"

    test_func = functools.partial(_check_r1_has_second_path)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)

    assert result is None, "R2 did not advertise second-best multipath to sender R1"


def test_bgp_normal_to_non_sender():
    """
    R3 is not the sender of the best path, so R2 should
    advertise the best path (from R1) to R3 normally.
    R3 should have a path with AS path "65002 65001".
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check_r3_has_path():
        output = json.loads(
            tgen.gears["r3"].vtysh_cmd("show bgp ipv4 unicast json")
        )
        routes = output.get("routes", {})
        paths = routes.get("10.0.0.0/24", [])
        for path in paths:
            if path.get("path") == "65002 65001":
                return None
        return "R3 does not have path (65002 65001) for 10.0.0.0/24"

    test_func = functools.partial(_check_r3_has_path)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "R3 did not receive best path from R2"


def test_bgp_second_path_withdraw():
    """
    R3 withdraws 10.0.0.0/24. R2 no longer has a second multipath.
    R1 should lose the path with AS path "65002 65003".
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r3"].vtysh_cmd(
        """
configure terminal
router bgp 65003
 address-family ipv4 unicast
  no network 10.0.0.0/24
"""
    )

    def _check_r1_no_second_path():
        output = json.loads(
            tgen.gears["r1"].vtysh_cmd("show bgp ipv4 unicast json")
        )
        routes = output.get("routes", {})
        paths = routes.get("10.0.0.0/24", [])
        for path in paths:
            if path.get("path") == "65002 65003":
                return "R1 still has second-best path (65002 65003)"
        return None

    test_func = functools.partial(_check_r1_no_second_path)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R1 should not have second-best path after R3 withdrawal"


def test_bgp_second_path_restore():
    """
    R3 re-advertises 10.0.0.0/24. R2 has multipath again.
    R1 should receive the second-best path back.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r3"].vtysh_cmd(
        """
configure terminal
router bgp 65003
 address-family ipv4 unicast
  network 10.0.0.0/24
"""
    )

    def _check_r1_has_second_path():
        output = json.loads(
            tgen.gears["r1"].vtysh_cmd("show bgp ipv4 unicast json")
        )
        routes = output.get("routes", {})
        paths = routes.get("10.0.0.0/24", [])
        for path in paths:
            if path.get("path") == "65002 65003":
                return None
        return "R1 does not have restored second-best path (65002 65003)"

    test_func = functools.partial(_check_r1_has_second_path)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R1 should receive second-best path after R3 re-advertisement"


def test_bgp_no_second_best_without_multipath():
    """
    Disable multipath on R2 (maximum-paths 1). Without multipath,
    R2 has no second-best path, so R1 should not receive it.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
router bgp 65002
 address-family ipv4 unicast
  maximum-paths 1
"""
    )

    def _check_r1_no_second_path():
        output = json.loads(
            tgen.gears["r1"].vtysh_cmd("show bgp ipv4 unicast json")
        )
        routes = output.get("routes", {})
        paths = routes.get("10.0.0.0/24", [])
        for path in paths:
            if path.get("path") == "65002 65003":
                return "R1 still has second-best path without multipath"
        return None

    test_func = functools.partial(_check_r1_no_second_path)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R1 should not receive second-best path when multipath is disabled"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

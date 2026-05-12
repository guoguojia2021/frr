#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 Alibaba, Inc.
#

"""
Test BGP global high route-map functionality.

The global high route-map is applied to all BGP neighbors of a given instance
type (default or VRF) before per-neighbor route-maps are evaluated.

Topology:

    R1 (AS 65001) ---- R2 (AS 65002) ---- R3 (AS 65003)
       192.168.1.0/24      192.168.2.0/24

R1 advertises: 10.10.10.1/32, 10.10.20.0/24, 10.10.30.0/24
R3 advertises: 10.10.10.3/32, 10.10.40.0/24

Test cases:
1. Verify baseline: all routes exchanged without high route-map
2. Apply high route-map OUT on default instance to deny 10.10.20.0/24 -> R3 should not receive it
3. Apply high route-map IN on default instance to deny 10.10.40.0/24 -> R2 should not accept it
4. Remove high route-map -> routes should be restored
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
    """Verify BGP sessions are established between all routers."""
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


def test_bgp_baseline_routes():
    """Verify all routes are exchanged without high route-map."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check_r3_receives_all_routes():
        output = json.loads(tgen.gears["r3"].vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "10.10.10.1/32": [{"valid": True}],
                "10.10.20.0/24": [{"valid": True}],
                "10.10.30.0/24": [{"valid": True}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check_r3_receives_all_routes)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "R3 did not receive all routes from R1 at baseline"

    def _check_r2_receives_r3_routes():
        output = json.loads(tgen.gears["r2"].vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "10.10.10.3/32": [{"valid": True}],
                "10.10.40.0/24": [{"valid": True}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check_r2_receives_r3_routes)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "R2 did not receive all routes from R3 at baseline"


def test_bgp_high_routemap_out_default_instance():
    """
    Apply a global high route-map OUT on default instance that denies
    10.10.20.0/24. Verify R3 no longer receives it but still gets other routes.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Create prefix-list and route-map on R2, then apply global high route-map
    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
ip prefix-list PL_DENY_10_10_20 seq 5 permit 10.10.20.0/24
!
route-map RM_HIGH_OUT_DEFAULT deny 10
 match ip address prefix-list PL_DENY_10_10_20
!
route-map RM_HIGH_OUT_DEFAULT permit 20
!
bgp neighbor instance default ipv4 unicast route-map RM_HIGH_OUT_DEFAULT out
"""
    )

    def _check_r3_route_filtered():
        output = json.loads(tgen.gears["r3"].vtysh_cmd("show ip bgp json"))
        # 10.10.20.0/24 should NOT be present
        if "routes" in output and "10.10.20.0/24" in output.get("routes", {}):
            return "10.10.20.0/24 still present in R3 BGP table"
        # 10.10.30.0/24 should still be present
        expected = {
            "routes": {
                "10.10.30.0/24": [{"valid": True}],
                "10.10.10.1/32": [{"valid": True}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check_r3_route_filtered)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "High route-map OUT did not filter 10.10.20.0/24 on R3"


def test_bgp_high_routemap_in_default_instance():
    """
    Apply a global high route-map IN on default instance that denies
    10.10.40.0/24. Verify R2 no longer accepts it from R3.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Create prefix-list and route-map on R2, then apply global high route-map IN
    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
ip prefix-list PL_DENY_10_10_40 seq 5 permit 10.10.40.0/24
!
route-map RM_HIGH_IN_DEFAULT deny 10
 match ip address prefix-list PL_DENY_10_10_40
!
route-map RM_HIGH_IN_DEFAULT permit 20
!
bgp neighbor instance default ipv4 unicast route-map RM_HIGH_IN_DEFAULT in
"""
    )

    def _check_r2_route_filtered():
        output = json.loads(tgen.gears["r2"].vtysh_cmd("show ip bgp json"))
        # 10.10.40.0/24 should NOT be present
        if "routes" in output and "10.10.40.0/24" in output.get("routes", {}):
            return "10.10.40.0/24 still present in R2 BGP table"
        # 10.10.10.3/32 should still be present
        expected = {
            "routes": {
                "10.10.10.3/32": [{"valid": True}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check_r2_route_filtered)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "High route-map IN did not filter 10.10.40.0/24 on R2"


def test_bgp_high_routemap_remove_out():
    """
    Remove the global high route-map OUT. Verify R3 receives 10.10.20.0/24 again.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
no bgp neighbor instance default ipv4 unicast route-map out
"""
    )

    def _check_r3_route_restored():
        output = json.loads(tgen.gears["r3"].vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "10.10.20.0/24": [{"valid": True}],
                "10.10.30.0/24": [{"valid": True}],
                "10.10.10.1/32": [{"valid": True}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check_r3_route_restored)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R3 did not restore 10.10.20.0/24 after removing high route-map OUT"


def test_bgp_high_routemap_remove_in():
    """
    Remove the global high route-map IN. Verify R2 accepts 10.10.40.0/24 again.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
no bgp neighbor instance default ipv4 unicast route-map in
"""
    )

    def _check_r2_route_restored():
        output = json.loads(tgen.gears["r2"].vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "10.10.40.0/24": [{"valid": True}],
                "10.10.10.3/32": [{"valid": True}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check_r2_route_restored)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R2 did not restore 10.10.40.0/24 after removing high route-map IN"


def test_bgp_high_routemap_config_persistence():
    """
    Verify that the high route-map configuration is properly saved in running-config.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Apply a high route-map config
    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
bgp neighbor instance default ipv4 unicast route-map RM_HIGH_OUT_DEFAULT out
"""
    )

    # Check that running-config contains the high route-map command
    output = tgen.gears["r2"].vtysh_cmd("show running-config")
    assert (
        "bgp neighbor instance default ipv4 unicast route-map RM_HIGH_OUT_DEFAULT out"
        in output
    ), "High route-map configuration not found in running-config"

    # Clean up
    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
no bgp neighbor instance default ipv4 unicast route-map out
"""
    )


def test_bgp_high_routemap_with_set_community():
    """
    Verify that the high route-map can modify route attributes (set community)
    and those attributes propagate to downstream neighbors.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Create a route-map that sets community on outbound routes
    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
route-map RM_HIGH_SET_COMM permit 10
 set community 65002:100
!
bgp neighbor instance default ipv4 unicast route-map RM_HIGH_SET_COMM out
"""
    )

    def _check_r3_community():
        output = json.loads(
            tgen.gears["r3"].vtysh_cmd("show ip bgp 10.10.10.1/32 json")
        )
        expected = {
            "paths": [
                {
                    "community": {"string": "65002:100"},
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check_r3_community)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "High route-map did not set community 65002:100 on routes to R3"

    # Clean up
    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
no bgp neighbor instance default ipv4 unicast route-map out
"""
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

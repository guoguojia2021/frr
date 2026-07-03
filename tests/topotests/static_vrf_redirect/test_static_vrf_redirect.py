#!/usr/bin/env python
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Alibaba Inc.
#
# noqa: E501
#
"""
Test VRF redirect static route functionality.

VRF redirect allows static routes to redirect route lookups to another VRF's
routing table by using the VRF device name as the nexthop interface.
For example: `ip route 10.0.0.0/24 Default vrf red` redirects lookups
from VRF red to the default VRF's routing table.
"""

import json

import pytest
from lib.topogen import Topogen
from lib.common_config import retry

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",), "s2": ("r1",)}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for rname, router in router_list.items():
        router.net.add_l3vrf("red", 10)
        router.net.attach_iface_to_l3vrf(rname + "-eth0", "red")
        router.net.add_l3vrf("blue", 20)
        router.net.attach_iface_to_l3vrf(rname + "-eth1", "blue")
        router.load_frr_config("frr.conf")

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=5, initial_wait=0.5)
def check_vrf_redirect_route(r1, prefix, vrf, should_exist=True):
    """Check that a VRF redirect route exists (or not) in FRR RIB via show ip route json."""
    if vrf:
        output = r1.vtysh_cmd(f"show ip route vrf {vrf} {prefix} json")
    else:
        output = r1.vtysh_cmd(f"show ip route {prefix} json")

    routes = json.loads(output)

    if not should_exist:
        assert prefix not in routes, (
            f"Route {prefix} should not exist in vrf {vrf or 'default'}, "
            f"but found: {output:.1920}"
        )
        return True

    assert prefix in routes, (
        f"Route {prefix} not found in vrf {vrf or 'default'}: {output:.1920}"
    )

    route = routes[prefix][0]
    nexthops = route.get("nexthops", [])
    assert len(nexthops) > 0, (
        f"Route {prefix} in vrf {vrf or 'default'} has no nexthops: {output:.1920}"
    )

    nh = nexthops[0]
    assert nh.get("directlyConnected") is True, (
        f"Route {prefix} nexthop should be directlyConnected: {nh}"
    )

    return True


def test_vrf_redirect_initial(tgen):
    """Test initial VRF redirect routes from frr.conf are installed."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # VRF red -> default VRF redirect for 10.0.0.0/24
    check_vrf_redirect_route(r1, "10.0.0.0/24", "red")

    # VRF blue -> VRF red redirect for 192.168.1.0/24
    check_vrf_redirect_route(r1, "192.168.1.0/24", "blue")


def test_vrf_redirect_dynamic_add(tgen):
    """Test dynamically adding VRF redirect routes via vtysh."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Add a new VRF redirect: from default VRF, redirect 192.168.2.0/24 to VRF blue
    r1.vtysh_cmd("configure terminal\nip route 192.168.2.0/24 blue\nexit")

    check_vrf_redirect_route(r1, "192.168.2.0/24", None)


def test_vrf_redirect_dynamic_remove(tgen):
    """Test dynamically removing VRF redirect routes via vtysh."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Remove the dynamically added route
    r1.vtysh_cmd("configure terminal\nno ip route 192.168.2.0/24 blue\nexit")

    check_vrf_redirect_route(r1, "192.168.2.0/24", None, should_exist=False)

    # Verify original routes still intact
    check_vrf_redirect_route(r1, "10.0.0.0/24", "red")
    check_vrf_redirect_route(r1, "192.168.1.0/24", "blue")


def test_vrf_redirect_remove_config(tgen):
    """Test removing the initial VRF redirect routes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Remove the VRF red -> default redirect
    r1.vtysh_cmd("configure terminal\nno ip route 10.0.0.0/24 Default vrf red\nexit")

    check_vrf_redirect_route(r1, "10.0.0.0/24", "red", should_exist=False)

    # VRF blue -> VRF red should still be there
    check_vrf_redirect_route(r1, "192.168.1.0/24", "blue")

    # Re-add it
    r1.vtysh_cmd("configure terminal\nip route 10.0.0.0/24 Default vrf red\nexit")

    check_vrf_redirect_route(r1, "10.0.0.0/24", "red")

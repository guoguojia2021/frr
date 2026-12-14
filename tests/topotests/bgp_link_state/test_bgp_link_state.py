#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2025 by Carmine Scarpitta
#
r"""
Test BGP Link-State (RFC 9552) functionality:
- BGP-LS capability negotiation
- Producer mode: Export IGP topology to BGP-LS
- Consumer mode: Build TED from BGP-LS routes

Topology:

              +-----+
              | rr  | (Consumer)
              +-----+
                 |
                 | BGP-LS
                 |
    +-----+  +-----+  +-----+
    | r1  |--| r2  |--| r3  |
    +-----+  +-----+  +-----+
       \    (Producer)   /
        \               /
         \    ISIS     /
          \           /
           \         /
            \       /
             +-----+
             | r4  |
             +-----+

- r1, r2, r3, r4: Run ISIS L2 IGP
- r2: BGP-LS Producer (collects ISIS topology and exports via BGP-LS)
- rr: BGP-LS Consumer (receives BGP-LS routes and builds TED)
"""

import functools
import ipaddress
import json
import os
import sys
import time

import pytest

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

# Required to instantiate the topology builder class.
pytestmark = [pytest.mark.bgpd, pytest.mark.isisd]


#
# Helper functions for BGP-LS validation
#


def extract_bgp_ls_routes(json_data):
    """
    Extract routes from BGP-LS JSON output.

    The actual output has format: {"routes": {"[key]": [{"nlri": {...}, ...}]}}

    Args:
        json_data: Parsed JSON dictionary from show bgp link-state command

    Returns:
        Array of route objects with nlri and path attributes
    """
    routes_array = []

    if isinstance(json_data, dict) and "routes" in json_data:
        routes_dict = json_data["routes"]
        for nlri_key, paths_list in routes_dict.items():
            if paths_list and isinstance(paths_list, list):
                for path in paths_list:
                    routes_array.append(path)
    elif isinstance(json_data, list):
        routes_array = json_data

    return routes_array


def get_bgp_ls_route_keys(router):
    output = router.vtysh_cmd("show bgp link-state link-state json")
    return sorted(json.loads(output).get("routes", {}).keys())


def apply_frr_config(router, rname):
    """Re-apply the unified frr.conf through vtysh after a daemon restart."""
    with open(os.path.join(CWD, rname, "frr.conf")) as f:
        lines = [
            line
            for line in f.read().splitlines()
            if line.strip() and not line.lstrip().startswith("!")
        ]
    router.vtysh_cmd("configure terminal\n" + "\n".join(lines) + "\nend\n")


def get_bgp_ls_link_attrs(router, local_id, remote_id):
    """Return linkStateAttrs for a Link NLRI, or None if it is absent."""
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)

    for entry in extract_bgp_ls_routes(json_data):
        nlri = entry.get("nlri", {})
        if nlri.get("nlriType") != "link":
            continue
        if (
            nlri.get("localNodeDescriptors", {}).get("igpRouterId") == local_id
            and nlri.get("remoteNodeDescriptors", {}).get("igpRouterId")
            == remote_id
        ):
            return entry.get("linkStateAttrs") or {}

    return None


def get_bgp_ls_node_attrs(router, igp_router_id):
    """Return linkStateAttrs for a Node NLRI, or None if it is absent."""
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)

    for entry in extract_bgp_ls_routes(json_data):
        nlri = entry.get("nlri", {})
        if nlri.get("nlriType") != "node":
            continue
        if nlri.get("localNodeDescriptors", {}).get("igpRouterId") == igp_router_id:
            return entry.get("linkStateAttrs") or {}

    return None


def get_bgp_ls_prefix_attrs(router, prefix, protocol_id=None):
    """Return linkStateAttrs for an IPv4/IPv6 Prefix NLRI, or None."""
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)

    for entry in extract_bgp_ls_routes(json_data):
        nlri = entry.get("nlri", {})
        if nlri.get("nlriType") not in ("ipv4Prefix", "ipv6Prefix"):
            continue
        if protocol_id is not None and nlri.get("protocolId") != protocol_id:
            continue
        descriptors = nlri.get("prefixDescriptors") or {}
        if descriptors.get("ipReachabilityInformation") == prefix:
            return entry.get("linkStateAttrs") or {}

    return None


def _float_close(value, expected, tolerance=1e-3):
    """Compare a JSON numeric value with an expected value allowing for
    link-state float32 wire encoding (e.g. packet-loss precision)."""
    try:
        return abs(float(value) - float(expected)) <= tolerance
    except (TypeError, ValueError):
        return False


def check_bgp_ls_prefix(router, prefix, protocol_id=None, should_exist=True):
    """
    Check if a prefix exists in BGP-LS NLRI

    Args:
        router: Router instance
        prefix: IP prefix to check (e.g., "192.168.100.0/24")
        protocol_id: Optional protocol ID filter (e.g., 5 for static)
        should_exist: True to verify presence, False to verify absence

    Returns:
        None if check passes, error message otherwise
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)

    for entry in data:
        nlri = entry.get("nlri", {})
        # Filter for prefix NLRI types (ipv4Prefix or ipv6Prefix)
        nlri_type = nlri.get("nlriType")
        if nlri_type not in ["ipv4Prefix", "ipv6Prefix"]:
            continue

        if nlri.get("prefixDescriptors", {}).get("ipReachabilityInformation") == prefix:
            if protocol_id is not None and nlri.get("protocolId") != protocol_id:
                continue
            # Found the prefix
            if should_exist:
                return None
            else:
                return f"Prefix {prefix} still present in BGP-LS"

    # Prefix not found
    if should_exist:
        return f"Prefix {prefix} not found in BGP-LS"
    else:
        return None


def check_bgp_ls_link(router, local_id, remote_id, should_exist=True):
    """
    Check if a link exists in BGP-LS NLRI

    Args:
        router: Router instance
        local_id: Local node IGP Router ID (e.g., "0000.0000.0002.00")
        remote_id: Remote node IGP Router ID (e.g., "0000.0000.0001.00")
        should_exist: True to verify presence, False to verify absence

    Returns:
        None if check passes, error message otherwise
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)

    for entry in data:
        nlri = entry.get("nlri", {})
        # Filter for link NLRI type
        if nlri.get("nlriType") != "link":
            continue

        nlri_local_id = nlri.get("localNodeDescriptors", {}).get("igpRouterId")
        nlri_remote_id = nlri.get("remoteNodeDescriptors", {}).get("igpRouterId")
        if nlri_local_id == local_id and nlri_remote_id == remote_id:
            # Found the link
            if should_exist:
                return None
            else:
                return f"Link {local_id}->{remote_id} still present in BGP-LS"

    # Link not found
    if should_exist:
        return f"Link {local_id}->{remote_id} not found in BGP-LS"
    else:
        return None


def check_bgp_ls_node(router, node_id, should_exist=True):
    """
    Check if a node exists in BGP-LS NLRI

    Args:
        router: Router instance
        node_id: Node IGP Router ID (e.g., "0000.0000.0001.00")
        should_exist: True to verify presence, False to verify absence

    Returns:
        None if check passes, error message otherwise
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)

    for entry in data:
        nlri = entry.get("nlri", {})
        # Filter for node NLRI type
        if nlri.get("nlriType") != "node":
            continue

        nlri_node_id = nlri.get("localNodeDescriptors", {}).get("igpRouterId")
        if nlri_node_id == node_id:
            # Found the node
            if should_exist:
                return None
            else:
                return f"Node {node_id} still present in BGP-LS"

    # Node not found
    if should_exist:
        return f"Node {node_id} not found in BGP-LS"
    else:
        return None


def get_bgp_ls_count(router):
    """
    Get the count of BGP-LS NLRIs

    Args:
        router: Router instance

    Returns:
        Count of BGP-LS routes
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)
    return len(data)


def check_bgp_ls_empty(router):
    """
    Check that the BGP-LS routing table is empty.

    Args:
        router: Router instance

    Returns:
        None if table is empty, error message otherwise
    """
    count = get_bgp_ls_count(router)
    if count > 0:
        return f"BGP-LS table not empty: {count} route(s) still present"
    return None


def build_topo(tgen):
    """Build the test topology"""

    # Create routers
    for routern in [1, 2, 3, 4]:
        tgen.add_router("r{}".format(routern))
    tgen.add_router("rr")
    tgen.add_router("r5")

    # Create switches
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["rr"])

    # r4 connections
    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r4"])

    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r4"])

    # IPv6-only BGP-LS consumer behind rr
    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["rr"])
    switch.add_link(tgen.gears["r5"])


def setup_module(mod):
    """Setup module for the tests"""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    # Initialize all routers
    for rname, router in router_list.items():
        router.load_frr_config(os.path.join(CWD, rname, "frr.conf"))

    # Start routers
    tgen.start_router()


def teardown_module(mod):
    """Teardown the pytest environment"""
    tgen = get_topogen()
    tgen.stop_topology()


def test_isis_convergence():
    """Test ISIS convergence"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking ISIS convergence")

    for rname in ["r1", "r2", "r3", "r4"]:
        router = tgen.gears[rname]

        # Check ISIS adjacencies
        reffile = os.path.join(CWD, "{}/isis_adj.json".format(rname))
        expected = json.loads(open(reffile).read())

        test_func = functools.partial(
            topotest.router_json_cmp,
            router,
            "show isis neighbor json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assertmsg = '"{}" JSON output mismatches'.format(rname)
        assert result is None, assertmsg


def test_bgp_convergence():
    """Test BGP convergence between r2 (producer) and rr (consumer)"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP convergence")

    # Check BGP neighbor status on r2 (producer)
    router = tgen.gears["r2"]
    reffile = os.path.join(CWD, "r2/bgp_neighbor.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, '"r2" BGP neighbor not established'

    # Check BGP neighbor status on rr (consumer)
    router = tgen.gears["rr"]
    reffile = os.path.join(CWD, "rr/bgp_neighbor.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, '"rr" BGP neighbor not established'


def test_bgp_ls_capability():
    """Test BGP-LS capability negotiation"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS capability negotiation")

    # Check r2 advertised and received BGP-LS capability
    router = tgen.gears["r2"]
    reffile = os.path.join(CWD, "r2/bgp_capability.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor 10.0.3.4 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS capability not negotiated'

    # Check rr advertised and received BGP-LS capability
    router = tgen.gears["rr"]
    reffile = os.path.join(CWD, "rr/bgp_capability.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor 10.0.3.2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" BGP-LS capability not negotiated'


def test_bgp_ls_routes_producer():
    """Test BGP-LS routes on producer (r2)"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS routes on producer")

    router = tgen.gears["r2"]

    # Check BGP-LS routes are originated
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"r2" BGP-LS routes not originated correctly'
    assert result is None, assertmsg


def test_bgp_ls_routes_consumer():
    """Test BGP-LS routes on consumer (rr)"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS routes on consumer")

    router = tgen.gears["rr"]

    # Check BGP-LS routes are received
    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"rr" BGP-LS routes not received correctly'
    assert result is None, assertmsg


def test_bgp_ls_mixed_family_readvertisement():
    """IPv4-learned BGP-LS routes must re-advertise cleanly over IPv6."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r5 = tgen.gears["r5"]

    def _counts():
        output = r5.vtysh_cmd("show bgp link-state link-state json")
        routes = json.loads(output).get("routes", {})
        counts = {"node": 0, "link": 0, "prefix": 0}
        for _key, paths in routes.items():
            if not paths:
                continue
            nlri = paths[0].get("nlri") or {}
            nlri_type = nlri.get("nlriType")
            if nlri_type == "node":
                counts["node"] += 1
            elif nlri_type == "link":
                counts["link"] += 1
            elif nlri_type in ("ipv4Prefix", "ipv6Prefix"):
                counts["prefix"] += 1
        return counts

    def _check():
        counts = _counts()
        if counts["node"] and counts["link"] and counts["prefix"]:
            return None
        return counts

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, '"r5" did not receive BGP-LS routes over IPv6'

    output = r5.vtysh_cmd("show bgp neighbor fc00:20::1")
    assert "Established" in output, '"r5" IPv6 BGP-LS session is not established'


def test_bgp_ls_attributes_consumer():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS prefix attributes on consumer")

    router = tgen.gears["rr"]

    # Check BGP-LS attributes are received for prefix
    reffile = os.path.join(CWD, "rr/bgp_ls_prefix4.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state [T][L2][I0x0][N[s0000.0000.0004.00]][P[p4.4.4.4/32]] json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"rr" BGP-LS prefix attributes not received correctly'
    assert result is None, assertmsg

    # Check BGP-LS attributes are received for node
    reffile = os.path.join(CWD, "rr/bgp_ls_attrs_node4.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state [V][L2][I0x0][N[s0000.0000.0004.00]] json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"rr" BGP-LS node attributes not received correctly'
    assert result is None, assertmsg


def test_bgp_ls_static_route_add():
    """Test adding a static route and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding static route on r1 and checking BGP-LS update")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get initial route count
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Add static route on r1
    router.vtysh_cmd("configure terminal\nip route 192.168.100.0/24 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix (protocol ID 2 = ISIS)
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "192.168.100.0/24", protocol_id=2, should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static route not advertised'

    # Verify route count increased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 + 1
    ), f'"r2" route count should be {initial_count_r2 + 1}, got {new_count_r2}'

    # Verify consumer rr received the update
    test_func = functools.partial(
        check_bgp_ls_prefix,
        consumer,
        "192.168.100.0/24",
        protocol_id=2,
        should_exist=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static route update'

    # Verify route count increased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr + 1
    ), f'"rr" route count should be {initial_count_rr + 1}, got {new_count_rr}'


def test_bgp_ls_static_route_remove():
    """Test removing static route and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing static route on r1 and checking BGP-LS withdrawal")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get current route count (should have the static route from previous test)
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Remove static route from r1
    router.vtysh_cmd("configure terminal\nno ip route 192.168.100.0/24 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "192.168.100.0/24", protocol_id=2, should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static route not withdrawn'

    # Verify route count decreased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 - 1
    ), f'"r2" route count should be {initial_count_r2 - 1}, got {new_count_r2}'

    # Verify consumer rr received the withdrawal
    test_func = functools.partial(
        check_bgp_ls_prefix,
        consumer,
        "192.168.100.0/24",
        protocol_id=2,
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static route withdrawal'

    # Verify route count decreased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr - 1
    ), f'"rr" route count should be {initial_count_rr - 1}, got {new_count_rr}'

    # Verify r2 routes match original reference file
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"r2" BGP-LS routes do not match expected after route removal'

    # Verify rr routes match original reference file
    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"rr" BGP-LS routes do not match expected after route removal'


def test_bgp_ls_interface_address_add():
    """Test adding interface address and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding interface address on r1 and checking BGP-LS update")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get initial route count
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Add secondary IP address to loopback on r1
    router.vtysh_cmd("configure terminal\ninterface lo\nip address 1.1.1.11/32")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "1.1.1.11/32", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS secondary address not advertised'

    # Verify route count increased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 + 1
    ), f'"r2" route count should be {initial_count_r2 + 1}, got {new_count_r2}'

    # Verify consumer rr received the update
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "1.1.1.11/32", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS secondary address update'

    # Verify route count increased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr + 1
    ), f'"rr" route count should be {initial_count_rr + 1}, got {new_count_rr}'


def test_bgp_ls_interface_address_remove():
    """Test removing interface address and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing interface address on r1 and checking BGP-LS withdrawal")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get current route count
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Remove secondary IP address from r1
    router.vtysh_cmd("configure terminal\ninterface lo\nno ip address 1.1.1.11/32")

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "1.1.1.11/32", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS secondary address not withdrawn'

    # Verify route count decreased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 - 1
    ), f'"r2" route count should be {initial_count_r2 - 1}, got {new_count_r2}'

    # Verify consumer rr received the withdrawal
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "1.1.1.11/32", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS secondary address withdrawal'

    # Verify route count decreased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr - 1
    ), f'"rr" route count should be {initial_count_rr - 1}, got {new_count_rr}'

    # Verify routes match original reference files
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS routes do not match expected'

    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" BGP-LS routes do not match expected'


def test_bgp_ls_ipv6_address_add():
    """Test adding IPv6 interface address and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding IPv6 interface address on r1 and checking BGP-LS update")

    router = tgen.gears["r1"]

    # Add secondary IPv6 address to loopback on r1
    router.vtysh_cmd("configure terminal\ninterface lo\nipv6 address fc00:0:1::11/128")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:0:1::11/128", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS IPv6 secondary address not advertised'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "fc00:0:1::11/128", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS IPv6 secondary address update'


def test_bgp_ls_ipv6_address_remove():
    """Test removing IPv6 interface address and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing IPv6 interface address on r1 and checking BGP-LS withdrawal")

    router = tgen.gears["r1"]

    # Remove secondary IPv6 address from r1
    router.vtysh_cmd(
        "configure terminal\ninterface lo\nno ipv6 address fc00:0:1::11/128"
    )

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:0:1::11/128", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS IPv6 secondary address not withdrawn'

    # Verify consumer rr received the withdrawal
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "fc00:0:1::11/128", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"rr" did not receive BGP-LS IPv6 secondary address withdrawal'


def test_bgp_ls_ipv6_static_route_add():
    """Test adding a static IPv6 route and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding static IPv6 route on r1 and checking BGP-LS update")

    router = tgen.gears["r1"]

    # Add static IPv6 route on r1
    router.vtysh_cmd("configure terminal\nipv6 route fc00:100::/64 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix (protocol ID 2 = ISIS)
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:100::/64", protocol_id=2, should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static IPv6 route not advertised'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "fc00:100::/64", protocol_id=2, should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static IPv6 route update'


def test_bgp_ls_ipv6_static_route_remove():
    """Test removing static IPv6 route and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing static IPv6 route on r1 and checking BGP-LS withdrawal")

    router = tgen.gears["r1"]

    # Remove static IPv6 route from r1
    router.vtysh_cmd("configure terminal\nno ipv6 route fc00:100::/64 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:100::/64", protocol_id=2, should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static IPv6 route not withdrawn'

    # Verify consumer rr received the withdrawal
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix,
        consumer,
        "fc00:100::/64",
        protocol_id=2,
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static IPv6 route withdrawal'


def test_bgp_ls_r4_link_shutdown():
    """Test shutting down r4 link and verifying BGP-LS updates"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Shutting down link r4-eth0 (to r1) and checking BGP-LS update")

    router = tgen.gears["r4"]

    # Shutdown interface r4-eth0 (link to r1)
    router.vtysh_cmd("configure terminal\ninterface r4-eth0\nshutdown")

    # Wait for ISIS to detect the link down and propagate to r2, then BGP-LS to withdraw link NLRI
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_link,
        r2,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS r4 link down not reflected'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_link,
        consumer,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS r4 link down update'


def test_bgp_ls_r4_link_no_shutdown():
    """Test bringing up r4 link and verifying BGP-LS updates"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Bringing up link r4-eth0 and checking BGP-LS update")

    router = tgen.gears["r4"]

    # Bring up interface r4-eth0
    router.vtysh_cmd("configure terminal\ninterface r4-eth0\nno shutdown")

    # Wait for ISIS adjacency to re-establish and propagate to r2, then BGP-LS to advertise link NLRI
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_link,
        r2,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS r4 link up not reflected'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_link,
        consumer,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS r4 link up update'


def test_bgp_ls_peer_deactivate():
    """
    Test that deactivating the last BGP-LS peer:
    - Withdraws all locally originated BGP-LS routes on the producer (r2)
    - Clears all received BGP-LS routes on the consumer (rr)
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info(
        "Deactivating BGP-LS peer on r2 and verifying route withdrawal on r2 and rr"
    )

    r2 = tgen.gears["r2"]

    # Deactivate the only BGP-LS peer on r2 (neighbor 10.0.3.4 = rr).
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state\n"
        "no neighbor 10.0.3.4 activate"
    )

    # r2 must have withdrawn all its locally originated BGP-LS routes
    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS routes not withdrawn after peer deactivation'

    # rr (consumer) must have no BGP-LS routes once r2's session goes down
    consumer = tgen.gears["rr"]
    test_func = functools.partial(check_bgp_ls_empty, consumer)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" BGP-LS routes not cleared after r2 peer deactivation'


def test_bgp_ls_peer_reactivate():
    """
    Test that reactivating a BGP-LS peer after deactivation:
    - Triggers a fresh TED sync from the IGP
    - Re-originates all IGP topology as BGP-LS NLRIs
    - Re-advertises all routes to the consumer (rr)

    The previous test (test_bgp_ls_peer_deactivate) must run first.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info(
        "Reactivating BGP-LS peer on r2 and verifying route re-advertisement on r2 and rr"
    )

    r2 = tgen.gears["r2"]

    # Reactivate the BGP-LS peer.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state\n"
        "neighbor 10.0.3.4 activate"
    )

    # r2 must re-originate all BGP-LS NLRIs for the full ISIS topology
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"r2" did not re-originate BGP-LS routes after peer reactivation'

    # rr (consumer) must receive all BGP-LS routes again
    consumer = tgen.gears["rr"]
    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"rr" did not receive BGP-LS routes after r2 peer reactivation'


def test_bgp_ls_sync_on_isis_producer_registration():
    """Test that BGP syncs its TED when IS-IS export starts later."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS TED sync when IS-IS MPLS-TE export is enabled late")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Drop the existing BGP-LS consumer registration and clear its routes.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state link-state\n"
        "no neighbor 10.0.3.4 activate"
    )
    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"r2" BGP-LS routes not cleared before producer notification test'

    test_func = functools.partial(check_bgp_ls_empty, consumer)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"rr" BGP-LS routes not cleared before producer notification test'

    # Reactivate the consumer while the IS-IS producer is unavailable. BGP
    # should request a sync when Zebra notifies it that IS-IS registers later.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "no mpls-te export\n"
        "router bgp 65000\n"
        "address-family link-state link-state\n"
        "neighbor 10.0.3.4 activate"
    )

    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, '"r2" unexpectedly received TED data without IS-IS export'

    # Give Zebra time to register BGP's producer notification request before
    # enabling the IS-IS producer below.
    time.sleep(7)
    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=5, wait=1)
    assert result is None, '"r2" received TED data before IS-IS export was enabled'

    r2.vtysh_cmd("configure terminal\n" "router isis 1\n" "mpls-te export")

    # The producer-registration notification must trigger a sync of the full
    # pre-existing IS-IS TED, not just later changes to it.
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"r2" did not receive the full IS-IS TED after export was enabled'

    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"rr" did not receive the full IS-IS TED after export was enabled'


def test_bgp_ls_performance_metric_update():
    """Changing link performance metrics must be re-advertised."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    rr = tgen.gears["rr"]
    local_id = "0000.0000.0001.00"
    remote_id = "0000.0000.0002.00"

    def _check_delay(expected):
        attrs = get_bgp_ls_link_attrs(rr, local_id, remote_id)
        if attrs is None:
            return "link NLRI missing"
        if attrs.get("delay") != expected:
            return "delay=%s" % attrs.get("delay")
        return None

    r1.vtysh_cmd(
        "configure terminal\n"
        "interface r1-eth0\n"
        "link-params\n"
        "delay 1000\n"
        "exit\n"
        "exit\n"
    )
    _, result = topotest.run_and_expect(
        functools.partial(_check_delay, 1000), None, count=60, wait=1
    )
    assert result is None, '"rr" did not receive initial link delay'

    r1.vtysh_cmd(
        "configure terminal\n"
        "interface r1-eth0\n"
        "link-params\n"
        "delay 2000\n"
        "exit\n"
        "exit\n"
    )
    _, result = topotest.run_and_expect(
        functools.partial(_check_delay, 2000), None, count=60, wait=1
    )
    assert result is None, '"rr" did not receive the updated link delay'

    r1.vtysh_cmd(
        "configure terminal\n"
        "interface r1-eth0\n"
        "link-params\n"
        "no delay\n"
        "exit\n"
        "exit\n"
    )


def test_bgp_ls_zebra_restart_resync():
    """BGP-LS must resync after zebra restarts and the producer re-registers."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    rr = tgen.gears["rr"]

    kill_router_daemons(tgen, "r2", ["zebra"])
    start_router_daemons(tgen, "r2", ["zebra"])

    # Give zclient consumers time to reconnect and re-register.
    time.sleep(5)

    # Drop the BGP-LS state on r2 and force a fresh registration + full sync.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state\n"
        "no neighbor 10.0.3.4 activate\n"
        "exit-address-family\n"
        "exit\n"
    )
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_empty, r2), None, count=30, wait=1
    )
    assert result is None, '"r2" BGP-LS routes not cleared before resync test'

    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state\n"
        "neighbor 10.0.3.4 activate\n"
        "exit-address-family\n"
        "exit\n"
    )

    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=90, wait=1)
    assert result is None, '"r2" did not resync BGP-LS after zebra restart'

    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        rr,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=90, wait=1)
    assert result is None, '"rr" did not receive BGP-LS routes after zebra restart'


def test_bgp_ls_isisd_restart_stale_cleanup():
    """A producer restart must drop topology objects lost while it was down."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r4 = tgen.gears["r4"]
    rr = tgen.gears["rr"]
    local_id = "0000.0000.0004.00"
    remote_id = "0000.0000.0001.00"

    # Stop the producer and remove a link while it cannot observe the change.
    kill_router_daemons(tgen, "r2", ["isisd"])
    time.sleep(2)
    r4.vtysh_cmd(
        "configure terminal\n"
        "interface r4-eth0\n"
        "shutdown\n"
        "exit\n"
        "exit\n"
    )

    # The stale link is still advertised from the old TED while isisd is down.
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_link, rr, local_id, remote_id, True),
        None,
        count=30,
        wait=1,
    )
    assert result is None, '"rr" unexpectedly lost the link before isisd restart'

    start_router_daemons(tgen, "r2", ["isisd"])
    time.sleep(2)

    # The restarted daemon starts without configuration: keep re-applying it
    # until IS-IS adjacencies are back.
    for _ in range(10):
        apply_frr_config(r2, "r2")
        time.sleep(2)
        try:
            neighbors = json.loads(r2.vtysh_cmd("show isis neighbor json"))
        except ValueError:
            neighbors = {}
        if neighbors:
            break

    # Give the restarted IS-IS time to sync its LSDB/TED, then force a fresh
    # producer registration so the reset+sync happens on the converged TED.
    time.sleep(5)
    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "no mpls-te export\n"
        "exit\n"
        "exit\n"
    )
    time.sleep(2)
    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "mpls-te export\n"
        "exit\n"
        "exit\n"
    )

    # After the producer re-registers, the stale link must be withdrawn.
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_link, rr, local_id, remote_id, False),
        None,
        count=90,
        wait=1,
    )
    assert result is None, '"rr" kept the stale link after isisd restart'

    r4.vtysh_cmd(
        "configure terminal\n"
        "interface r4-eth0\n"
        "no shutdown\n"
        "exit\n"
        "exit\n"
    )
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_link, rr, local_id, remote_id, True),
        None,
        count=60,
        wait=1,
    )
    assert result is None, '"rr" did not get the link back after r4 link restore'


def test_bgp_ls_mpls_te_disable_clears_ted():
    """Objects lost while MPLS-TE is disabled must not reappear on re-enable."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r4 = tgen.gears["r4"]
    rr = tgen.gears["rr"]
    local_id = "0000.0000.0004.00"
    remote_id = "0000.0000.0001.00"

    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "no mpls-te\n"
        "exit\n"
        "exit\n"
    )
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_empty, r2), None, count=60, wait=1
    )
    assert result is None, (
        '"r2" BGP-LS routes not withdrawn after mpls-te disable: %s'
        % get_bgp_ls_route_keys(r2)
    )

    r4.vtysh_cmd(
        "configure terminal\n"
        "interface r4-eth0\n"
        "shutdown\n"
        "exit\n"
        "exit\n"
    )
    time.sleep(2)

    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "mpls-te on\n"
        "mpls-te export\n"
        "exit\n"
        "exit\n"
    )

    # The link removed while MPLS-TE was down must not be resurrected.
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_link, rr, local_id, remote_id, False),
        None,
        count=90,
        wait=1,
    )
    assert result is None, '"rr" resurrected the link after mpls-te re-enable'

    # Sanity check: the rest of the topology was resynced.
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_link, rr, local_id, "0000.0000.0003.00", True),
        None,
        count=60,
        wait=1,
    )
    assert result is None, '"rr" did not resync the remaining topology'

    r4.vtysh_cmd(
        "configure terminal\n"
        "interface r4-eth0\n"
        "no shutdown\n"
        "exit\n"
        "exit\n"
    )
    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_link, rr, local_id, remote_id, True),
        None,
        count=60,
        wait=1,
    )
    assert result is None, '"rr" did not get the link back after r4 link restore'


def test_bgp_ls_vrf_activation_rejected():
    """BGP-LS address-family must not be configurable in a non-default VRF."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rr = tgen.gears["rr"]

    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_prefix, rr, "4.4.4.4/32"),
        None,
        count=90,
        wait=1,
    )
    assert result is None, '"rr" did not converge before VRF test'

    rr.cmd("ip link add vrf-ls type vrf table 1001")
    rr.cmd("ip link set vrf-ls up")
    rr.vtysh_cmd("configure terminal\nvrf vrf-ls\nexit\n")

    try:
        rr.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65001 vrf vrf-ls\n"
            " bgp router-id 6.6.6.6\n"
            " neighbor 192.0.2.1 remote-as 65001\n"
            " address-family link-state\n"
            "  neighbor 192.0.2.1 activate\n"
            " exit-address-family\n"
            "exit\n"
        )

        running = rr.vtysh_cmd("show running-config")
        assert "router bgp 65001 vrf vrf-ls" in running
        assert "neighbor 192.0.2.1 remote-as 65001" in running

        # Extract the VRF BGP block and make sure link-state AF was not accepted.
        def vrf_block():
            running = rr.vtysh_cmd("show running-config")
            block = []
            in_block = False
            for line in running.splitlines():
                if line.startswith("router bgp 65001 vrf vrf-ls"):
                    in_block = True
                    continue
                if in_block:
                    if line and not line.startswith(" ") and not line.startswith("!"):
                        break
                    block.append(line)
            return "\n".join(block)

        assert "address-family link-state" not in vrf_block()

        # Activating a peer-group must be rejected before the group state is
        # marked active; otherwise a retry silently reports success.
        rr.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65001 vrf vrf-ls\n"
            " neighbor PG peer-group\n"
            " neighbor PG remote-as 65001\n"
            " address-family link-state\n"
            "  neighbor PG activate\n"
            " exit-address-family\n"
            "exit\n"
        )
        block = vrf_block()
        assert "neighbor PG peer-group" in block
        assert "neighbor PG activate" not in block

        # The default BGP-LS instance must remain intact.
        _, result = topotest.run_and_expect(
            lambda: None if get_bgp_ls_count(rr) == 45 else get_bgp_ls_count(rr),
            None,
            count=60,
            wait=1,
        )
        assert result is None, '"rr" default BGP-LS table changed during VRF test'
    finally:
        rr.vtysh_cmd(
            "configure terminal\n"
            "no router bgp 65001 vrf vrf-ls\n"
            "no vrf vrf-ls\n"
            "exit\n"
        )
        rr.cmd("ip link del vrf-ls")


def test_bgp_ls_link_remote_as():
    """Remote-AS must participate in Link NLRI identity and be displayed."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    rr = tgen.gears["rr"]
    local_id = "0000.0000.0001.00"
    remote_id = "0000.0000.0002.00"

    r1.vtysh_cmd(
        "configure terminal\n"
        "interface r1-eth0\n"
        "link-params\n"
        "neighbor 10.0.1.2 as 65001\n"
        "exit\n"
        "exit\n"
        "exit\n"
    )

    def _check():
        data = json.loads(rr.vtysh_cmd("show bgp link-state link-state json"))
        for key, paths in data.get("routes", {}).items():
            if not paths:
                continue
            nlri = paths[0].get("nlri") or {}
            if nlri.get("nlriType") != "link":
                continue
            if (
                nlri.get("localNodeDescriptors", {}).get("igpRouterId")
                != local_id
                or nlri.get("remoteNodeDescriptors", {}).get("igpRouterId")
                != remote_id
            ):
                continue
            descriptors = nlri.get("linkDescriptors") or {}
            if descriptors.get("remoteAs") != 65001:
                return "remoteAs=%s" % descriptors.get("remoteAs")
            if "[as65001]" not in key:
                return "NLRI string missing remote AS: %s" % key
            return None
        return "link NLRI missing"

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, result

    r1.vtysh_cmd(
        "configure terminal\n"
        "interface r1-eth0\n"
        "link-params\n"
        "no neighbor 10.0.1.2 as 65001\n"
        "exit\n"
        "exit\n"
        "exit\n"
    )

    def _check_removed():
        data = json.loads(rr.vtysh_cmd("show bgp link-state link-state json"))
        for key, paths in data.get("routes", {}).items():
            if not paths:
                continue
            nlri = paths[0].get("nlri") or {}
            if nlri.get("nlriType") != "link":
                continue
            if (
                nlri.get("localNodeDescriptors", {}).get("igpRouterId")
                == local_id
                and nlri.get("remoteNodeDescriptors", {}).get("igpRouterId")
                == remote_id
            ):
                if "[as65001]" in key:
                    return "remote AS still present: %s" % key
                return None
        return "link NLRI missing"

    _, result = topotest.run_and_expect(_check_removed, None, count=60, wait=1)
    assert result is None, result


def test_bgp_ls_ted_prefix_keys_canonical():
    """TED subnet keys must be canonical (no host bits)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _check():
        output = r2.vtysh_cmd("show isis mpls-te database subnet json")
        subnets = json.loads(output).get("subnets", [])
        if not subnets:
            return "TED has no subnets"
        for subnet in subnets:
            subnet_id = subnet.get("subnet-id")
            if not subnet_id:
                return "subnet without id"
            try:
                ipaddress.ip_network(subnet_id, strict=True)
            except ValueError:
                return "non-canonical subnet key: %s" % subnet_id
        return None

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, result


def test_bgp_ls_multi_area_registration():
    """Disabling one exporting area must not unregister the whole producer."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis dummy\n"
        " net 49.0009.0000.0000.0002.00\n"
        " is-type level-2-only\n"
        " distribute link-state\n"
        "exit\n"
        "exit\n"
    )

    try:
        # Disable the second exporter; the first area still exports.
        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis dummy\n"
            "no distribute link-state\n"
            "exit\n"
            "exit\n"
        )

        # Force a fresh BGP-LS registration + full sync from the producer.
        r2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65000\n"
            "address-family link-state\n"
            "no neighbor 10.0.3.4 activate\n"
            "exit-address-family\n"
            "exit\n"
        )
        _, result = topotest.run_and_expect(
            functools.partial(check_bgp_ls_empty, r2), None, count=30, wait=1
        )
        assert result is None, '"r2" BGP-LS routes not cleared before resync'

        r2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65000\n"
            "address-family link-state\n"
            "neighbor 10.0.3.4 activate\n"
            "exit-address-family\n"
            "exit\n"
        )

        _, result = topotest.run_and_expect(
            lambda: None if get_bgp_ls_count(r2) == 45 else get_bgp_ls_count(r2),
            None,
            count=60,
            wait=1,
        )
        assert result is None, (
            '"r2" did not resync after disabling a second exporting area: %s'
            % get_bgp_ls_route_keys(r2)
        )
    finally:
        r2.vtysh_cmd("configure terminal\nno router isis dummy\nexit\n")


def test_bgp_ls_isis_instance_delete_keeps_own_lsp():
    """
    Removing a second IS-IS instance that shares the System ID must not stop
    the remaining area from refreshing its own LSPs.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def own_lsp_seqnos():
        output = r2.vtysh_cmd("show isis database json", daemon="isisd")
        seqnos = {}
        for area in json.loads(output).get("areas", []):
            for level in area.get("levels", []):
                for entry in level.get("lsps", []):
                    lsp = entry.get("lsp", {})
                    if lsp.get("ownLSP"):
                        seqnos[lsp.get("id")] = entry.get("seqNumber")
        return seqnos

    # Same System ID (0000.0000.0002) as the primary area.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis dummy\n"
        " net 49.0009.0000.0000.0002.00\n"
        " is-type level-2-only\n"
        "exit\n"
        "exit\n"
    )
    r2.vtysh_cmd("configure terminal\nno router isis dummy\nexit\n")

    seqnos_before = own_lsp_seqnos()
    assert seqnos_before, '"r2" lost its own LSPs'

    # The remaining area must keep refreshing its own LSP (interval 10s).
    _, result = topotest.run_and_expect(
        lambda: None
        if own_lsp_seqnos() != seqnos_before
        else "own LSPs are not refreshed",
        None,
        count=40,
        wait=1,
    )
    assert result is None, (
        '"r2" stopped refreshing its own LSPs after removing a second '
        "IS-IS instance with the same System ID"
    )


def test_bgp_ls_prefixes_stable_on_isis_lsp_refresh():
    """
    Re-parsing an unchanged LSP must not withdraw or re-originate its
    prefixes. An IS-IS LSP refresh triggers that re-parse, so the BGP-LS
    producer must stay silent while the topology is stable.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    logfile = os.path.join(tgen.logdir, "r2", "bgpd.log")

    def r1_lsp_seqnos():
        output = r2.vtysh_cmd("show isis database json", daemon="isisd")
        seqnos = {}
        for area in json.loads(output).get("areas", []):
            for level in area.get("levels", []):
                for entry in level.get("lsps", []):
                    lsp = entry.get("lsp", {})
                    lsp_id = lsp.get("id", "")
                    if "0000.0000.0001" in lsp_id or lsp_id.startswith("r1."):
                        seqnos[lsp_id] = entry.get("seqNumber")
        return seqnos

    # Let the initial LS-DB sync dump (producers re-advertise their whole
    # TED on registration) and one LSP refresh cycle finish.
    time.sleep(15)
    assert os.path.exists(logfile), "bgpd log file missing: %s" % logfile

    r2.vtysh_cmd("debug bgp link-state")
    try:
        seqnos_before = r1_lsp_seqnos()
        assert seqnos_before, '"r2" has no LSP from "r1"'
        offset = os.path.getsize(logfile)

        # Wait for r1 to refresh its LSPs (lsp-refresh-interval 10); the
        # re-parse on r2 must not touch unchanged prefixes.
        _, result = topotest.run_and_expect(
            lambda: None
            if r1_lsp_seqnos() != seqnos_before
            else "r1 LSPs not refreshed yet",
            None,
            count=40,
            wait=1,
        )
        assert result is None, '"r2" did not see an "r1" LSP refresh'

        time.sleep(2)

        with open(logfile, "r") as logf:
            logf.seek(offset)
            lines = logf.read().splitlines()

        churn = [
            line
            for line in lines
            if "Withdrawn Prefix NLRI" in line
            or "Originated Prefix NLRI" in line
        ]
        assert not churn, (
            "IS-IS LSP refresh re-advertised unchanged BGP-LS prefixes:\n"
            + "\n".join(churn)
        )
    finally:
        r2.vtysh_cmd("no debug bgp link-state")


#
# P0: Link TE attribute export matrix
#
# Values configured on r1-eth0 ("link-params"). Bandwidths are configured and
# exported as bytes/second; delays are in microseconds.
#
# The local fork disables the export of Maximum Bandwidth, Maximum Reservable
# Bandwidth, Unreserved Bandwidth and TE Default Metric from the IS-IS LSP
# (isisd/isis_te.c:429-467, "#if 0" plus unconditional UNSET_SUBTLV); the
# upstream reference exports all four (.upstream-ref/isisd/isis_te.c:390-413).
# They are therefore asserted in a strict-xfail case that expects the upstream
# behavior and must fail until the export is restored.
LINK_TE_CONFIG = [
    "metric 100",
    "max-bw 1250000",
    "max-rsv-bw 1000000",
    "admin-grp 0xa1",
    "delay 1000 min 900 max 1100",
    "delay-variation 250",
    "packet-loss 1.5",
    "res-bw 500000",
    "ava-bw 400000",
    "use-bw 300000",
] + ["unrsv-bw %d %d" % (i, 900000 + 10000 * i) for i in range(8)]

LINK_TE_EXPORTED_ATTRS = {
    "igpMetric": 10,
    "adminGroup": 0xA1,
    "delay": 1000,
    "minDelay": 900,
    "maxDelay": 1100,
    "jitter": 250,
    "loss": 1.5,
    "residualBandwidth": 500000.0,
    "availableBandwidth": 400000.0,
    "utilizedBandwidth": 300000.0,
}

LINK_TE_DISABLED_ATTRS = {
    "teMetric": 100,
    "maxLinkBandwidth": 1250000.0,
    "maxResvLinkBandwidth": 1000000.0,
    "unreservedBandwidth": [900000.0 + 10000.0 * i for i in range(8)],
}


def _describe_attr(attrs, key):
    value = attrs.get(key)
    return "absent" if value is None else value


def _configure_link_te_params(r1):
    # "mpls-te on" is replayed idempotently: TE link attributes are flooded
    # only while IS-IS MPLS-TE is enabled for r1.
    r1.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "mpls-te on\n"
        "exit\n"
        "interface r1-eth0\n"
        "link-params\n" + "\n".join(LINK_TE_CONFIG) + "\n"
        "exit\n"
        "exit\n"
    )


def _clear_link_te_params(r1):
    # Removes the whole link-params container because max-bw/max-rsv-bw/
    # unrsv-bw have no standalone "no" form. The baseline container was empty,
    # so all TE attributes revert correctly.
    r1.vtysh_cmd(
        "configure terminal\n"
        "interface r1-eth0\n"
        "no link-params\n"
        "exit\n"
        "exit\n"
    )


def _check_link_te_exported_attrs(router):
    """Return None if every TE attribute exported by the fork matches."""
    attrs = get_bgp_ls_link_attrs(
        router, "0000.0000.0001.00", "0000.0000.0002.00"
    )
    if attrs is None:
        return "link NLRI r1 -> r2 missing"

    problems = []

    for key in ("igpMetric", "adminGroup", "delay", "minDelay", "maxDelay", "jitter"):
        got = attrs.get(key)
        if got != LINK_TE_EXPORTED_ATTRS[key]:
            problems.append(
                "%s=%s (expected %s)"
                % (key, _describe_attr(attrs, key), LINK_TE_EXPORTED_ATTRS[key])
            )

    for key in (
        "loss",
        "residualBandwidth",
        "availableBandwidth",
        "utilizedBandwidth",
    ):
        if not _float_close(attrs.get(key), LINK_TE_EXPORTED_ATTRS[key]):
            problems.append(
                "%s=%s (expected %s)"
                % (key, _describe_attr(attrs, key), LINK_TE_EXPORTED_ATTRS[key])
            )

    return "; ".join(problems) if problems else None


def _check_link_te_fork_disabled_attrs(router):
    """
    Return None if the attributes disabled by the fork are exported.

    The expected behavior is the upstream one; the current fork must fail
    this check (strict xfail) until the TE export is restored.
    """
    attrs = get_bgp_ls_link_attrs(
        router, "0000.0000.0001.00", "0000.0000.0002.00"
    )
    if attrs is None:
        return "link NLRI r1 -> r2 missing"

    problems = []

    got = attrs.get("teMetric")
    expected = LINK_TE_DISABLED_ATTRS["teMetric"]
    if got != expected:
        problems.append(
            "teMetric=%s (expected %s)"
            % (_describe_attr(attrs, "teMetric"), expected)
        )

    for key in ("maxLinkBandwidth", "maxResvLinkBandwidth"):
        expected = LINK_TE_DISABLED_ATTRS[key]
        if not _float_close(attrs.get(key), expected):
            problems.append(
                "%s=%s (expected %s)" % (key, _describe_attr(attrs, key), expected)
            )

    unrsv = attrs.get("unreservedBandwidth")
    if not isinstance(unrsv, list) or len(unrsv) != 8:
        problems.append(
            "unreservedBandwidth=%s (expected 8 class types)"
            % _describe_attr(attrs, "unreservedBandwidth")
        )
    else:
        for i, expected in enumerate(LINK_TE_DISABLED_ATTRS["unreservedBandwidth"]):
            got = (unrsv[i] or {}).get("classType%d" % i)
            if not _float_close(got, expected):
                problems.append(
                    "unreservedBandwidth[%d]=%s (expected %s)"
                    % (i, "absent" if got is None else got, expected)
                )

    return "; ".join(problems) if problems else None


def _link_nlri_present(router):
    attrs = get_bgp_ls_link_attrs(
        router, "0000.0000.0001.00", "0000.0000.0002.00"
    )
    return attrs is not None


def test_bgp_ls_link_te_attributes():
    """
    TE link attributes exported by the current fork must reach the producer
    (r2) and the consumer (rr): IGP metric, admin group, delay family,
    packet loss and residual/available/utilized bandwidth.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    _configure_link_te_params(r1)
    try:
        for name in ("r2", "rr"):
            router = tgen.gears[name]
            _, result = topotest.run_and_expect(
                functools.partial(_check_link_te_exported_attrs, router),
                None,
                count=60,
                wait=1,
            )
            assert result is None, '"%s" link TE attributes mismatch: %s' % (
                name,
                result,
            )
    finally:
        _clear_link_te_params(r1)


def test_bgp_ls_prefix_metric_and_prefix_sid_update_withdraw():
    """
    Prefix Metric must be exported for a redistributed prefix, a
    segment-routing prefix index change must update the advertised Prefix-SID,
    and removing the prefix must withdraw its Prefix NLRI (and attributes).

    A Prefix NLRI carries a single prefixSid, so asserting sid == 101 proves
    the old value (1) is no longer advertised.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    routers = [tgen.gears["r2"], tgen.gears["rr"]]

    # "mpls-te on" is replayed idempotently: IS-IS TE prefixes are parsed and
    # exported only while MPLS-TE is enabled for r1.
    r1.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "mpls-te on\n"
        "exit\n"
        "exit\n"
    )
    static_prefix = "192.0.2.0/24"
    sid_prefix = "1.1.1.1/32"

    def _check_prefix_metric(router):
        attrs = get_bgp_ls_prefix_attrs(router, static_prefix, protocol_id=2)
        if attrs is None:
            return "prefix NLRI %s missing" % static_prefix
        if attrs.get("prefixMetric") != 42:
            return "prefixMetric=%s (expected 42)" % attrs.get("prefixMetric")
        return None

    def _check_prefix_sid(router, expected_sid):
        attrs = get_bgp_ls_prefix_attrs(router, sid_prefix, protocol_id=2)
        if attrs is None:
            return "prefix NLRI %s missing" % sid_prefix
        sid = (attrs.get("prefixSid") or {}).get("sid")
        if sid != expected_sid:
            return "prefixSid.sid=%s (expected %s)" % (sid, expected_sid)
        return None

    def _check_prefix_absent(router):
        return check_bgp_ls_prefix(
            router, static_prefix, protocol_id=2, should_exist=False
        )

    def _expect(check, router, msg_prefix, args=()):
        _, result = topotest.run_and_expect(
            functools.partial(check, router, *args), None, count=60, wait=1
        )
        assert result is None, "%s: %s" % (msg_prefix, result)

    try:
        # Deterministic IS-IS external metric for the redistributed prefix.
        r1.vtysh_cmd(
            "configure terminal\n"
            "router isis 1\n"
            "redistribute ipv4 static level-2 metric 42\n"
            "exit\n"
            "exit\n"
        )
        r1.vtysh_cmd("configure terminal\nip route 192.0.2.0/24 Null0\nexit\n")

        for router in routers:
            _expect(
                _check_prefix_metric,
                router,
                '"%s" redistributed prefix metric' % router.name,
            )

        # Baseline Prefix-SID (segment-routing prefix 1.1.1.1/32 index 1).
        for router in routers:
            _expect(
                _check_prefix_sid,
                router,
                '"%s" initial prefix SID' % router.name,
                args=(1,),
            )

        # Re-index the prefix. A Prefix NLRI carries a single prefixSid, so
        # sid == 101 proves the old value is no longer advertised.
        r1.vtysh_cmd(
            "configure terminal\n"
            "router isis 1\n"
            "segment-routing prefix 1.1.1.1/32 index 101\n"
            "exit\n"
            "exit\n"
        )
        for router in routers:
            _expect(
                _check_prefix_sid,
                router,
                '"%s" updated prefix SID' % router.name,
                args=(101,),
            )

        # Withdraw the redistributed prefix: its NLRI and attributes must go.
        r1.vtysh_cmd(
            "configure terminal\nno ip route 192.0.2.0/24 Null0\nexit\n"
        )
        for router in routers:
            _expect(
                _check_prefix_absent,
                router,
                '"%s" withdrawn Prefix NLRI' % router.name,
            )
    finally:
        r1.vtysh_cmd(
            "configure terminal\n"
            "no ip route 192.0.2.0/24 Null0\n"
            "router isis 1\n"
            "segment-routing prefix 1.1.1.1/32 index 1\n"
            "no redistribute ipv4 static level-2\n"
            "redistribute ipv4 static level-2\n"
            "exit\n"
            "exit\n"
        )


def test_bgp_ls_node_te_router_id():
    """
    Node NLRI attributes must expose the TE Router-ID configured with
    "mpls-te router-address" (IPv4) and "mpls-te router-address ipv6"
    (IPv6), identically on the producer (r2) and the consumer (rr).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    # test_bgp_ls_mpls_te_disable_clears_ted runs earlier and only replays
    # "mpls-te on/export", not the router addresses. Re-apply the baseline
    # configuration idempotently so this case does not depend on leftover
    # runtime state from a previous test. These are baseline settings and must
    # not be rolled back.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "mpls-te on\n"
        "mpls-te export\n"
        "mpls-te router-address 2.2.2.2\n"
        "mpls-te router-address ipv6 fc00:0:2::1\n"
        "exit\n"
        "exit\n"
    )

    expected = {
        "routerIdLocal": "2.2.2.2",
        "routerIdLocalV6": "fc00:0:2::1",
    }

    def _check_node_router_id(router):
        attrs = get_bgp_ls_node_attrs(router, "0000.0000.0002.00")
        if attrs is None:
            return "node NLRI for r2 missing"
        for key, value in expected.items():
            if attrs.get(key) != value:
                return "%s=%s" % (key, attrs.get(key))
        return None

    for name in ("r2", "rr"):
        router = tgen.gears[name]
        _, result = topotest.run_and_expect(
            functools.partial(_check_node_router_id, router),
            None,
            count=60,
            wait=1,
        )
        assert result is None, '"%s" node TE router-ID mismatch: %s' % (
            name,
            result,
        )


@pytest.mark.xfail(
    strict=True,
    reason="fork disables max-bw/max-rsv-bw/unrsv-bw/te-metric export: "
    "isisd/isis_te.c:429-467 #if 0; upstream "
    ".upstream-ref/isisd/isis_te.c:390-413 exports them",
)
def test_bgp_ls_link_te_attributes_fork_disabled():
    """
    TE Default Metric and the bandwidth attributes must be exported as in
    upstream (TE metric, max/max-reservable/unreserved bandwidth).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    _configure_link_te_params(r1)
    try:
        for name in ("r2", "rr"):
            router = tgen.gears[name]
            # Do not wait for the disabled attributes: only ensure the Link
            # NLRI exists, then evaluate the assertion immediately.
            _, present = topotest.run_and_expect(
                functools.partial(_link_nlri_present, router),
                True,
                count=30,
                wait=1,
            )
            assert present is True, '"%s" link NLRI r1 -> r2 missing' % name
            result = _check_link_te_fork_disabled_attrs(router)
            assert result is None, (
                '"%s" TE attributes disabled by the fork are not exported: %s'
                % (name, result)
            )
    finally:
        _clear_link_te_params(r1)


def test_memory_leak():
    """Run the memory leak test and report results"""
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))


# Get current working directory
CWD = os.path.dirname(os.path.realpath(__file__))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_network_connected_check.py
#
# Copyright (c) 2018 by Alibaba, Inc.
#

"""
test_bgp_network_connected_check.py

Verify that a prefix configured under BGP "network" statement is only
advertised to neighbors when it is reachable via a connected interface,
and that it is withdrawn / re-advertised dynamically when the underlying
interface goes down / comes up.

Topology:

    +----+            +----+
    | r1 |---- s1 ----| r2 |     eBGP: 65001 <-> 65002
    +----+            +----+
      |
      | r1-eth1 (192.168.100.1/24)
      |
    (stub s2)

    r1 configures:
      network 192.168.100.0/24  (covered by the r1-eth1 connected subnet)
      network 10.99.99.0/24     (no covering connected - must NOT advertise)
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
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    # s1: the r1 <-> r2 link used for BGP peering
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # s2: stub switch attached to r1 only; r1-eth1 carries the
    # connected prefix that backs the "network 192.168.100.0/24"
    # statement and is what we bring up/down during the test.
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _bgp_session_established(r1):
    output = json.loads(r1.vtysh_cmd("show ip bgp summary json"))
    expected = {
        "ipv4Unicast": {
            "peers": {
                "192.168.1.2": {"state": "Established"},
            }
        }
    }
    return topotest.json_cmp(output, expected)


def _r2_has_prefix(r2, prefix):
    output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast json"))
    expected = {"routes": {prefix: [{"valid": True}]}}
    return topotest.json_cmp(output, expected)


def _r2_missing_prefix(r2, prefix):
    """
    json_cmp with a value of None for a key means the key must NOT
    appear in the output - this is the idiom used by other bgp
    topotests (see bgp_conditional_advertisement_track_peer).
    """
    output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast json"))
    expected = {"routes": {prefix: None}}
    return topotest.json_cmp(output, expected)


def test_bgp_converge():
    "Wait for the eBGP session between r1 and r2 to come up."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    test_func = functools.partial(_bgp_session_established, r1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "eBGP session between r1 and r2 did not converge"


def test_bgp_network_with_connected_is_advertised():
    """
    The prefix 192.168.100.0/24 is covered by the r1-eth1 connected
    subnet, so r1 must advertise it and r2 must receive it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    test_func = functools.partial(_r2_has_prefix, r2, "192.168.100.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "r2 did not receive 192.168.100.0/24 even though it is backed "
        "by the r1-eth1 connected subnet"
    )


def test_bgp_network_without_connected_is_not_advertised():
    """
    The prefix 10.99.99.0/24 is configured under "network" on r1 but
    has no covering connected interface, so with this commit r1 must
    NOT advertise it - r2's BGP table must not contain the prefix.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    test_func = functools.partial(_r2_missing_prefix, r2, "10.99.99.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "r2 unexpectedly received 10.99.99.0/24 that has no covering "
        "connected prefix on r1"
    )


def test_bgp_network_withdrawn_on_interface_down():
    """
    Removing the IP address from r1-eth1 via vtysh deletes the covering
    connected prefix in zebra, so r1 must withdraw 192.168.100.0/24
    and r2 must no longer have it.

    Note: we use vtysh "no ip address" rather than "ip link set down"
    because the topotest framework sets ignore_routes_with_linkdown=1
    which suppresses the kernel connected-route deletion notification
    that zebra would normally relay to bgpd.  Removing the address
    through FRR's management plane guarantees the full notification
    path (mgmtd -> zebra ZEBRA_INTERFACE_ADDRESS_DELETE -> bgpd
    bgp_connected_delete) is exercised.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Remove the IP address from r1-eth1 via FRR management plane so that
    # zebra sends ZEBRA_INTERFACE_ADDRESS_DELETE to bgpd, which triggers
    # bgp_connected_delete and ultimately withdraws 192.168.100.0/24.
    r1.vtysh_cmd(
        "configure terminal\ninterface r1-eth1\nno ip address 192.168.100.1/24"
    )

    test_func = functools.partial(_r2_missing_prefix, r2, "192.168.100.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "r2 still has 192.168.100.0/24 after 192.168.100.1/24 was removed "
        "from r1-eth1 - the network statement should have been withdrawn"
    )


def test_bgp_network_readvertised_on_interface_up():
    """
    Re-adding the IP address on r1-eth1 restores the connected prefix in
    zebra, which triggers bgp_connected_add and causes r1 to re-advertise
    192.168.100.0/24 to r2.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Re-add the IP address via FRR management plane so that zebra sends
    # ZEBRA_INTERFACE_ADDRESS_ADD to bgpd, which triggers bgp_connected_add
    # and re-processes the network 192.168.100.0/24 announcement.
    r1.vtysh_cmd(
        "configure terminal\ninterface r1-eth1\nip address 192.168.100.1/24"
    )

    test_func = functools.partial(_r2_has_prefix, r2, "192.168.100.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "r2 did not receive 192.168.100.0/24 again after 192.168.100.1/24 "
        "was re-added to r1-eth1"
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

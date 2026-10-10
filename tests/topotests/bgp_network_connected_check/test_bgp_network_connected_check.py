#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_network_connected_check.py
#
# Copyright (c) 2018 by Alibaba, Inc.
#

"""
test_bgp_network_connected_check.py

Verify BGP network advertisements with import-check enabled and disabled.
With import-check enabled, connected routes in this topology control
advertisement, withdrawal, and re-advertisement; with it disabled, both
configured networks are advertised regardless of connected coverage.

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
      network 10.99.99.0/24     (advertised only with import-check disabled)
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
from lib.common_config import step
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


def _r1_interface_status(r1, status):
    output = json.loads(r1.vtysh_cmd("show interface r1-eth1 json"))
    expected = {"r1-eth1": {"administrativeStatus": status}}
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


@pytest.mark.parametrize("import_check", [False, True], ids=["disabled", "enabled"])
def test_bgp_network_advertisements(import_check):
    "Verify connected and non-connected networks in each import-check mode."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    test_func = functools.partial(_bgp_session_established, r1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "eBGP session between r1 and r2 did not converge"

    step("Disable import-check and verify both network prefixes are received")
    r1.vtysh_cmd("configure terminal\nrouter bgp 65001\nno bgp network import-check")
    for prefix in ("192.168.100.0/24", "10.99.99.0/24"):
        test_func = functools.partial(_r2_has_prefix, r2, prefix)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, (
            "r2 did not receive {} with import-check disabled".format(prefix)
        )

    if import_check:
        step("Enable import-check and verify the non-connected network is withdrawn")
        r1.vtysh_cmd("configure terminal\nrouter bgp 65001\nbgp network import-check")
        test_func = functools.partial(_r2_missing_prefix, r2, "10.99.99.0/24")
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "r2 still has 10.99.99.0/24 with import-check enabled"

        test_func = functools.partial(_r2_has_prefix, r2, "192.168.100.0/24")
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, (
            "r2 did not receive the connected network 192.168.100.0/24 "
            "with import-check enabled"
        )


def test_bgp_network_withdrawn_and_readvertised_with_import_check():
    "Verify interface down/up withdraws and restores the import-checked network."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Enable import-check and verify the connected network is received")
    r1.vtysh_cmd("configure terminal\nrouter bgp 65001\nbgp network import-check")
    test_func = functools.partial(_r2_has_prefix, r2, "192.168.100.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2 did not have 192.168.100.0/24 before interface shutdown"

    test_func = functools.partial(_r2_missing_prefix, r2, "10.99.99.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2 still has 10.99.99.0/24 with import-check enabled"

    step("Bring r1-eth1 down and verify the connected network is withdrawn")
    # Kernel link changes avoid mgmtd runtime interface configuration limitations.
    r1.run("ip link set r1-eth1 down")

    test_func = functools.partial(_r1_interface_status, r1, "down")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1-eth1 did not go down after ip link set down"

    test_func = functools.partial(_r2_missing_prefix, r2, "192.168.100.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "r2 still has 192.168.100.0/24 after r1-eth1 went down "
        "with import-check enabled"
    )

    step("Bring r1-eth1 up and verify the connected network is re-advertised")
    r1.run("ip link set r1-eth1 up")

    test_func = functools.partial(_r1_interface_status, r1, "up")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1-eth1 did not come up after ip link set up"

    test_func = functools.partial(_r2_has_prefix, r2, "192.168.100.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "r2 did not receive 192.168.100.0/24 again after r1-eth1 came up"
    )

    test_func = functools.partial(_r2_missing_prefix, r2, "10.99.99.0/24")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "r2 received 10.99.99.0/24 after interface up with import-check enabled"
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

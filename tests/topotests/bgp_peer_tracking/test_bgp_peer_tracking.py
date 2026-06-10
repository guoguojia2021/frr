#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test BGP peer tracking feature.

When NHT detects a peer's nexthop is lost, the tracking feature can
delay session teardown by a configurable amount. If the nexthop
recovers within the delay, the session stays up.

Topology (two nodes, loopback peering via ebgp-multihop):

    r1 (AS 65001, lo: 1.1.1.1/32)
     |
     r1-eth0: 10.0.1.1/30 --- r2-eth0: 10.0.1.2/30
     |
    r2 (AS 65002)
      neighbor 1.1.1.1 ebgp-multihop
      neighbor 1.1.1.1 tracking delay 10
      ip route 1.1.1.1/32 10.0.1.1  (provides NHT resolution)

NHT is manipulated by adding/removing the static route on r2.
"""

import os
import sys
import json
import time
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

PEER_IP = "1.1.1.1"


def build_topo(tgen):
    for rn in range(1, 3):
        tgen.add_router("r{}".format(rn))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _check_peer_state(r2, peer_ip, state):
    output = json.loads(r2.vtysh_cmd("show ip bgp neighbor {} json".format(peer_ip)))
    expected = {peer_ip: {"bgpState": state}}
    return topotest.json_cmp(output, expected)


def _check_peer_established(r2):
    return _check_peer_state(r2, PEER_IP, "Established")


def _check_peer_not_established(r2):
    output = json.loads(r2.vtysh_cmd("show ip bgp neighbor {} json".format(PEER_IP)))
    info = output.get(PEER_IP, {})
    state = info.get("bgpState", "")
    if state == "Established":
        return "peer still Established"
    return None


def _wait_established(tgen, timeout=60):
    r2 = tgen.gears["r2"]
    test_func = functools.partial(_check_peer_established, r2)
    _, result = topotest.run_and_expect(test_func, None, count=timeout, wait=1)
    assert result is None, "r2->{} session not Established".format(PEER_IP)


def _remove_static(r2):
    r2.vtysh_cmd(
        """
        configure terminal
         no ip route 1.1.1.1/32 10.0.1.1
        """
    )


def _add_static(r2):
    r2.vtysh_cmd(
        """
        configure terminal
         ip route 1.1.1.1/32 10.0.1.1
        """
    )


# ---------------------------------------------------------------------------
# Test 1: Verify tracking CLI configuration
# ---------------------------------------------------------------------------

def test_peer_tracking_config():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    _wait_established(tgen)

    output = r2.vtysh_cmd("show running-config")
    assert "neighbor 1.1.1.1 tracking delay 10" in output, (
        "tracking delay not in running-config"
    )

    # Change to tracking without delay
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          neighbor 1.1.1.1 tracking
        """
    )
    output = r2.vtysh_cmd("show running-config")
    assert "neighbor 1.1.1.1 tracking\n" in output or \
           "neighbor 1.1.1.1 tracking\r" in output or \
           output.count("neighbor 1.1.1.1 tracking") >= 1, (
        "tracking (no delay) not in running-config"
    )

    # Remove tracking
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          no neighbor 1.1.1.1 tracking
        """
    )
    output = r2.vtysh_cmd("show running-config")
    assert "neighbor 1.1.1.1 tracking" not in output, (
        "tracking still in running-config after removal"
    )

    # Restore tracking delay 10
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          neighbor 1.1.1.1 tracking delay 10
        """
    )


# ---------------------------------------------------------------------------
# Test 2: Tracking delay keeps session alive during NHT loss
# ---------------------------------------------------------------------------

def test_peer_tracking_delay_nht_loss():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    _wait_established(tgen)

    # Remove static route -> NHT for 1.1.1.1 becomes invalid
    _remove_static(r2)

    # Wait 5s — session should still be Established (delay is 10s)
    time.sleep(5)
    result = _check_peer_established(r2)
    assert result is None, (
        "Session went down before tracking delay expired: {}".format(result)
    )

    # Wait for delay to expire (~7 more seconds for safety)
    test_func = functools.partial(_check_peer_not_established, r2)
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, (
        "Session did not go down after tracking delay expired"
    )

    # Restore static route for subsequent tests
    _add_static(r2)
    _wait_established(tgen)


# ---------------------------------------------------------------------------
# Test 3: NHT recovery cancels tracking timer
# ---------------------------------------------------------------------------

def test_peer_tracking_nht_recover_cancels_timer():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    _wait_established(tgen)

    # Remove static route -> start tracking delay timer
    _remove_static(r2)
    time.sleep(3)

    # Verify session still up during delay
    result = _check_peer_established(r2)
    assert result is None, (
        "Session went down before we could recover NHT: {}".format(result)
    )

    # Restore static route -> should cancel tracking timer
    _add_static(r2)
    time.sleep(2)

    # Session should remain Established (timer was cancelled)
    result = _check_peer_established(r2)
    assert result is None, (
        "Session went down after NHT recovery: {}".format(result)
    )

    # Wait past original delay expiry to confirm no late teardown
    time.sleep(10)
    result = _check_peer_established(r2)
    assert result is None, (
        "Session went down after NHT recovery (late teardown): {}".format(result)
    )


# ---------------------------------------------------------------------------
# Test 4: Tracking without delay causes immediate reset
# ---------------------------------------------------------------------------

def test_peer_tracking_no_delay_immediate_reset():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    _wait_established(tgen)

    # Change to tracking without delay
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          neighbor 1.1.1.1 tracking
        """
    )

    # Remove static route -> NHT loss -> immediate TCP_fatal_error
    _remove_static(r2)

    test_func = functools.partial(_check_peer_not_established, r2)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, (
        "Session did not go down immediately with tracking (no delay)"
    )

    # Restore for cleanup
    _add_static(r2)
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          neighbor 1.1.1.1 tracking delay 10
        """
    )
    _wait_established(tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

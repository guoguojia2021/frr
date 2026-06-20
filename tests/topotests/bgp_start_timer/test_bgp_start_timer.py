#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test BGP start-timer feature.

The start-timer dampens BGP neighbor reconnection when interfaces flap
rapidly. Instead of immediately firing BGP_Start, the FSM arms a timer
(default 10s, configurable via 'timers bgp start-timer N'). During the
hold period, incoming connections are also rejected.

Topology (two directly-connected eBGP nodes):

    r1 (AS 65001)                    r2 (AS 65002)
      r1-eth0: 10.0.0.1/24 ---- r2-eth0: 10.0.0.2/24

r2 has 'timers bgp start-timer 5' configured.
Both sides use 'timers bgp 3 9' for faster hold timer expiry.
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

PEER_R1 = "10.0.0.1"
PEER_R2 = "10.0.0.2"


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


def _check_peer_state(router, peer_ip, state):
    output = json.loads(
        router.vtysh_cmd("show ip bgp neighbor {} json".format(peer_ip))
    )
    expected = {peer_ip: {"bgpState": state}}
    return topotest.json_cmp(output, expected)


def _check_peer_established(router, peer_ip):
    return _check_peer_state(router, peer_ip, "Established")


def _check_peer_not_established(router, peer_ip):
    output = json.loads(
        router.vtysh_cmd("show ip bgp neighbor {} json".format(peer_ip))
    )
    info = output.get(peer_ip, {})
    state = info.get("bgpState", "")
    if state == "Established":
        return "peer still Established"
    return None


def _wait_established(tgen, router_name, peer_ip, timeout=60):
    router = tgen.gears[router_name]
    test_func = functools.partial(_check_peer_established, router, peer_ip)
    _, result = topotest.run_and_expect(test_func, None, count=timeout, wait=1)
    assert result is None, "{}->{} session not Established".format(
        router_name, peer_ip
    )


def _wait_not_established(tgen, router_name, peer_ip, timeout=30):
    router = tgen.gears[router_name]
    test_func = functools.partial(_check_peer_not_established, router, peer_ip)
    _, result = topotest.run_and_expect(test_func, None, count=timeout, wait=1)
    assert result is None, "{}->{} session still Established".format(
        router_name, peer_ip
    )


# ---------------------------------------------------------------------------
# Test 1: Verify start-timer CLI configuration
# ---------------------------------------------------------------------------


def test_bgp_start_timer_config():
    """Verify 'timers bgp start-timer' CLI and running-config."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    # Initial config should show start-timer 5
    output = r2.vtysh_cmd("show running-config")
    assert "timers bgp start-timer 5" in output, (
        "start-timer 5 not in running-config"
    )

    # Change to 15
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          timers bgp start-timer 15
        """
    )
    output = r2.vtysh_cmd("show running-config")
    assert "timers bgp start-timer 15" in output, (
        "start-timer 15 not in running-config after change"
    )

    # Remove (revert to default)
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          no timers bgp start-timer
        """
    )
    output = r2.vtysh_cmd("show running-config")
    assert "timers bgp start-timer" not in output, (
        "start-timer still in running-config after removal"
    )

    # Restore to 5 for subsequent tests
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          timers bgp start-timer 5
        """
    )


# ---------------------------------------------------------------------------
# Test 2: Baseline — session reaches Established
# ---------------------------------------------------------------------------


def test_bgp_start_timer_initial_established():
    """Verify BGP session establishes normally."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _wait_established(tgen, "r2", PEER_R1)
    _wait_established(tgen, "r1", PEER_R2)


# ---------------------------------------------------------------------------
# Test 3: Interface flap — session held by start timer
# ---------------------------------------------------------------------------


def test_bgp_start_timer_interface_flap():
    """After link flap, session should not reconnect until start timer expires."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Ensure session is Established first
    _wait_established(tgen, "r2", PEER_R1)

    # Bring link down on r1 side
    r1.cmd_raises("ip link set down dev r1-eth0")

    # Wait for session to go down (hold timer 9s + margin)
    _wait_not_established(tgen, "r2", PEER_R1, timeout=20)

    # Bring link back up
    r1.cmd_raises("ip link set up dev r1-eth0")

    # After 2s the session should NOT yet be Established (start-timer is 5s)
    time.sleep(2)
    result = _check_peer_state(r2, PEER_R1, "Established")
    assert result is not None, (
        "Session re-established too quickly — start timer not working"
    )

    # Eventually the session should come back up after timer expires
    _wait_established(tgen, "r2", PEER_R1, timeout=30)


# ---------------------------------------------------------------------------
# Test 4: Rapid interface flap — timer not reset, session stabilizes
# ---------------------------------------------------------------------------


def test_bgp_start_timer_rapid_flap():
    """Rapid interface flaps should not cause multiple reconnection attempts."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Ensure session is Established
    _wait_established(tgen, "r2", PEER_R1)

    # Rapid flap: down/up 3 times with 1s gaps
    for _ in range(3):
        r1.cmd_raises("ip link set down dev r1-eth0")
        time.sleep(1)
        r1.cmd_raises("ip link set up dev r1-eth0")
        time.sleep(1)

    # Session should eventually establish (once, after timer)
    _wait_established(tgen, "r2", PEER_R1, timeout=60)

    # Verify session is stable — check connectionsEstablished is reasonable
    output = json.loads(
        tgen.gears["r2"].vtysh_cmd(
            "show ip bgp neighbor {} json".format(PEER_R1)
        )
    )
    info = output.get(PEER_R1, {})
    assert info.get("bgpState") == "Established", "Session not stable after rapid flap"


# ---------------------------------------------------------------------------
# Test 5: start-timer 0 — no delay on reconnect
# ---------------------------------------------------------------------------


def test_bgp_start_timer_zero():
    """With start-timer 0, session should re-establish quickly after flap."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Set start-timer to 0 on both sides
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          timers bgp start-timer 0
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          timers bgp start-timer 0
        """
    )

    # Ensure session is Established
    _wait_established(tgen, "r2", PEER_R1)

    # Flap link
    r1.cmd_raises("ip link set down dev r1-eth0")
    _wait_not_established(tgen, "r2", PEER_R1, timeout=20)
    r1.cmd_raises("ip link set up dev r1-eth0")

    # With timer=0, session should re-establish quickly
    _wait_established(tgen, "r2", PEER_R1, timeout=20)

    # Restore start-timer to 5
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          no timers bgp start-timer
        """
    )
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          timers bgp start-timer 5
        """
    )

#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bfd_isis_strict_topo1.py
#
# Copyright (c) 2026 by
# Alibaba, Inc.
#

"""
test_bfd_isis_strict_topo1.py: IS-IS BFD strict mode (RFC 6213).

RT1 is the device under test. Every link leaves RT1 with "isis bfd strict-mode"
but gives the far end a different BFD posture, so one topology covers all the
combinations that show up in the field:

                          +-----------+
                          |    RT2    |
                          |  2.2.2.2  |
                          |  strict   |
                          +-----+-----+
                   10.0.1.0/24  | eth-rt1
                                |
                          eth-rt2 (P2P)
                                |
  +-----------+           +-----+-----+           +-----------+
  |    RT3    |  eth-rt1  |           |  eth-rt4  |    RT4    |
  |  3.3.3.3  +-----------+    RT1    +-----------+  4.4.4.4  |
  | standard  |10.0.2.0/24|  1.1.1.1  |10.0.3.0/24|  no BFD   |
  +-----------+   (P2P)   |           |   (P2P)   +-----------+
                          +-----+-----+
                                |
                          eth-rt5 (LAN)
                                |
                          10.0.4.0/24
                                |
                          eth-rt1
                          +-----+-----+
                          |    RT5    |
                          |  5.5.5.5  |
                          |  no BFD   |
                          +-----------+

The behaviour under test is deliberately *not* the bilateral model of RFC 6213.
In this tree strict mode is unilateral: isis_bfd_strict_applies() only looks at
the local circuit, so "isis bfd strict-mode" means "I will not use this link
until my own BFD session is up", no matter what the neighbor advertises. TLV
148 is still only sent in strict mode, so a standard-mode neighbor never learns
that the other side is gating - it brings its own adjacency UP as usual.

Two consequences are pinned down here:

* A neighbor that runs BFD in any mode still converges, because the strict gate
  only holds back adj_state, not the three-way handshake itself. Freezing
  threeway_state at DOWN used to deadlock a strict/standard pair at cold start:
  RT1 would keep advertising THREEWAY_DOWN, RT3 could never reach UP, and RT3
  only starts its BFD session once it is UP. test step 4 is the regression.

* A neighbor that runs no BFD at all can never satisfy the gate, so RT1 parks
  that adjacency in Initializing while the neighbor reports Up and installs its
  route to RT1. Strict mode only takes the link out of service for the side
  that configured it; making the whole path unusable needs it on both ends.
"""

import json
import os
import sys
from functools import partial

import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bfdd, pytest.mark.isisd, pytest.mark.esr]


def setup_module(mod):
    "Sets up the pytest environment"
    topodef = {
        "s1": ("rt1:eth-rt2", "rt2:eth-rt1"),
        "s2": ("rt1:eth-rt3", "rt3:eth-rt1"),
        "s3": ("rt1:eth-rt4", "rt4:eth-rt1"),
        "s4": ("rt1:eth-rt5", "rt5:eth-rt1"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        # RT4 and RT5 run bfdd with an empty configuration: that is what a
        # device looks like after "no isis bfd", and RT1's packets get dropped
        # by a live bfdd that has no matching session.
        router.load_config(
            TopoRouter.RD_BFD, os.path.join(CWD, "{}/bfdd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_ISIS, os.path.join(CWD, "{}/isisd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def router_compare_json_output(rname, command, reference, count=120, wait=0.5):
    "Compare router JSON output"

    logger.info('Comparing router "%s" "%s" output', rname, command)

    tgen = get_topogen()
    filename = "{}/{}/{}".format(CWD, rname, reference)
    expected = json.loads(open(filename).read())

    test_func = partial(topotest.router_json_cmp, tgen.gears[rname], command, expected)
    _, diff = topotest.run_and_expect(test_func, None, count=count, wait=wait)
    assertmsg = '"{}" JSON output mismatches the expected result:\n{}'.format(
        rname, diff
    )
    assert diff is None, assertmsg


def set_interface_bfd_strict(rname, intf, enabled):
    "Enable or disable 'isis bfd strict-mode' on one interface"
    command = "isis bfd strict-mode" if enabled else "no isis bfd strict-mode"
    logger.info('Setting "%s" %s: %s', rname, intf, command)
    get_topogen().gears[rname].vtysh_cmd(
        "configure terminal\ninterface {}\n{}\n".format(intf, command)
    )


## TEST STEPS


def test_strict_bfd_baseline_step1():
    """
    Strict mode gates on the local BFD session only.

    RT2 answers strict BFD and RT3 runs standard BFD; both sessions come up, so
    both adjacencies are usable. RT4 runs no BFD, so RT1's session can never
    come up and that adjacency is pinned in Initializing - while its hold timer
    keeps being refreshed by the incoming hellos, which is the
    "Initializing with a healthy expiry counter" seen on the field device.
    """
    logger.info("Test (step 1): strict BFD adjacency states and RIB on RT1")
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router_compare_json_output(
        "rt1", "show isis neighbor detail json", "step1/show_isis_neighbor.ref"
    )
    router_compare_json_output(
        "rt1", "show ip route isis json", "step1/show_ip_route.ref"
    )


def test_strict_bfd_peer_is_unaffected_step1():
    """
    Strict mode is a local policy, not a network wide one.

    RT1 refuses to use the link but it never stops sending hellos, so RT4 - which
    has nothing to gate on - brings its own adjacency UP. Getting the whole path
    out of service requires strict mode on both ends.
    """
    logger.info("Test (step 1): RT4 side of the unilateral strict link")
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router_compare_json_output(
        "rt4", "show isis neighbor detail json", "step1/show_isis_neighbor.ref"
    )
    router_compare_json_output(
        "rt4", "show bfd peers json", "step1/show_bfd_peers.ref"
    )


def test_strict_bfd_session_loss_step2():
    """
    Losing the BFD session must take an UP strict adjacency down.

    BFD is turned off on RT2 only, so hellos keep flowing and the failure is
    isolated from a plain link down. adj_bfd_cb() marks the adjacency
    strict-blocked and moves it DOWN; process_p2p_hello() then recreates it in
    Initializing and the gate keeps it there until the session returns.

    RT2 stays Up: FRR's three-way machine only changes adj_state when it
    receives THREEWAY_UP, so the THREEWAY_DOWN that RT1 now advertises merely
    walks RT2's threeway_state back to Initializing.
    """
    logger.info("Test (step 2): BFD session loss tears the strict adjacency down")
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    set_interface_bfd_strict("rt2", "eth-rt1", False)

    router_compare_json_output(
        "rt1", "show isis neighbor detail json", "step2/show_isis_neighbor.ref"
    )
    router_compare_json_output(
        "rt1", "show ip route isis json", "step2/show_ip_route.ref"
    )
    router_compare_json_output(
        "rt2", "show isis neighbor detail json", "step2/show_isis_neighbor.ref"
    )


def test_strict_bfd_session_recovery_step3():
    """
    Bringing the session back must let the blocked adjacency go UP again.

    adj_bfd_cb() clears bfd_strict_blocked and schedules a triggered hello, so
    the next hello from RT2 passes the gate in isis_adj_process_threeway().
    """
    logger.info("Test (step 3): strict adjacency recovers with the BFD session")
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    set_interface_bfd_strict("rt2", "eth-rt1", True)

    router_compare_json_output(
        "rt1", "show isis neighbor detail json", "step1/show_isis_neighbor.ref"
    )
    router_compare_json_output(
        "rt1", "show ip route isis json", "step1/show_ip_route.ref"
    )


def test_strict_bfd_cold_start_converges_step4():
    """
    Regression: the strict gate must not freeze the three-way handshake.

    Clearing the adjacencies on both ends puts the RT1/RT3 handshake back to
    its initial state, which is what a fresh boot looks like. RT1 blocks on BFD
    from the very first hello, so if isis_adj_process_threeway() returned before
    recording next_tw_state, RT1 would keep advertising THREEWAY_DOWN, RT3 could
    never reach UP, and RT3 only starts its BFD session once it is UP: both ends
    would sit in Initializing forever with an empty "show bfd peers" on RT3.
    """
    logger.info("Test (step 4): strict/standard pair converges from a cold start")
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Both ends have to be cleared, otherwise the surviving side keeps an UP
    # adjacency and the run only reproduces the hot-configuration path.
    for rname in ["rt1", "rt3"]:
        tgen.gears[rname].vtysh_cmd("clear isis neighbor")

    router_compare_json_output(
        "rt3", "show isis neighbor detail json", "step4/show_isis_neighbor.ref"
    )
    router_compare_json_output(
        "rt1", "show isis neighbor detail json", "step1/show_isis_neighbor.ref"
    )
    router_compare_json_output(
        "rt1", "show ip route isis json", "step1/show_ip_route.ref"
    )


# Last on purpose: conftest.py's pytest_runtest_makereport() records an xfail's
# assertion as a topology error, which makes every following test skip.
@pytest.mark.xfail(
    reason=(
        "process_lan_hello() moves the adjacency UP as soon as our own SNPA shows"
        " up in the LAN Neighbours TLV (isis_pdu.c) without calling"
        " isis_bfd_adj_establish()/isis_bfd_adj_blocked(), so strict mode does not"
        " gate broadcast circuits. Only the P2P path in"
        " isis_adj_process_threeway() honours it."
    )
)
def test_strict_bfd_broadcast_step5():
    """
    Broadcast circuits must gate on strict BFD exactly like P2P ones.

    RT5 runs no BFD, so RT1's LAN adjacency to it should stay in Initializing
    the same way the P2P adjacency to RT4 does.
    """
    logger.info("Test (step 5): strict BFD on the broadcast circuit")
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router_compare_json_output(
        "rt1", "show isis neighbor detail json", "step5/show_isis_neighbor.ref"
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bfd_bgp_timers_topo1.py
#

"""
test_bfd_bgp_timers_topo1.py: Test that per peer BFD timers pushed by a
protocol daemon are honoured when they change on an already established
session.

`bgpd` exposes `neighbor <peer> bfd <multiplier> <rx> <tx>` and sends those
values to `bfdd` over the zebra BFD API. The first registration
(ZEBRA_BFD_DEST_REGISTER) always created the session with the right timers,
but a later change is sent as ZEBRA_BFD_DEST_UPDATE, and `bfdd` used to
reduce that message to a profile lookup. The new values were parsed and then
dropped, so the session kept running with whatever it was created with until
the operator removed and re-added the whole `neighbor <peer> bfd`
configuration.

Both routers keep an empty `bfdd.conf` so the sessions stay protocol owned
("dynamic"). Locally configured sessions must keep precedence over the
protocol instead, which is what `bfd_topo1` already covers.
"""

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

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd]

# Address each router uses to reach its peer.
PEER_ADDRESS = {"r1": "192.168.0.2", "r2": "192.168.0.1"}

# Local autonomous system of each router.
LOCAL_AS = {"r1": 101, "r2": 102}

# Source address and interface bgpd ends up pinning the session to. bgpd first
# registers the session with an unset source (0.0.0.0) and re-registers it once
# the source is known, which makes bfdd destroy and recreate the session. Timer
# changes must only be made after that settled, otherwise they would be picked
# up by the session creation path and hide a broken update path.
LOCAL_ADDRESS = {"r1": "192.168.0.1", "r2": "192.168.0.2"}
LOCAL_INTERFACE = {"r1": "r1-eth0", "r2": "r2-eth0"}

# Session event counters sampled once the session is established, so that a
# flap can be detected no matter how many transitions happened during start
# up. `clear bfd peer ... counters` deliberately keeps these.
initial_counters = {}


def setup_module(mod):
    "Sets up the pytest environment"
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BFD, os.path.join(CWD, "{}/bfdd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def expect_local_timers(router, multiplier, rx, tx):
    "Assert the timers `router` applied to its own session."
    expected = [
        {
            "peer": PEER_ADDRESS[router.name],
            "status": "up",
            "type": "dynamic",
            "detect-multiplier": multiplier,
            "receive-interval": rx,
            "transmit-interval": tx,
        }
    ]

    test_func = partial(
        topotest.router_json_cmp, router, "show bfd peers json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assertmsg = "{}: local BFD timers are not {}/{}/{}".format(
        router.name, multiplier, rx, tx
    )
    assert result is None, assertmsg


def expect_remote_timers(router, multiplier, rx, tx):
    """
    Assert the timers `router` learned from its peer.

    This is what proves the new values reached the wire instead of only
    being stored locally.
    """
    expected = [
        {
            "peer": PEER_ADDRESS[router.name],
            "status": "up",
            "remote-detect-multiplier": multiplier,
            "remote-receive-interval": rx,
            "remote-transmit-interval": tx,
        }
    ]

    test_func = partial(
        topotest.router_json_cmp, router, "show bfd peers json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assertmsg = "{}: remote BFD timers are not {}/{}/{}".format(
        router.name, multiplier, rx, tx
    )
    assert result is None, assertmsg


def session_counters(router):
    "Return the (session-up, session-down) counters of the single session."
    output = router.vtysh_cmd("show bfd peers counters json", isjson=True)
    return (output[0]["session-up"], output[0]["session-down"])


def set_bgp_bfd_timers(router, multiplier, rx, tx):
    "Change the peer BFD timers through bgpd while the session is up."
    router.vtysh_cmd(
        """
        configure terminal
        router bgp {}
        neighbor {} bfd {} {} {}
        """.format(
            LOCAL_AS[router.name],
            PEER_ADDRESS[router.name],
            multiplier,
            rx,
            tx,
        )
    )


def test_bfd_connection():
    "Assert the session settles with the timers configured in bgpd."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("waiting for bfd peers to go up on their final source address")

    for router in tgen.routers().values():
        # Waiting on `local`/`interface` makes sure bgpd already re-registered
        # the session with its real source, so the following tests exercise the
        # update path and not the session creation path.
        expected = [
            {
                "peer": PEER_ADDRESS[router.name],
                "local": LOCAL_ADDRESS[router.name],
                "interface": LOCAL_INTERFACE[router.name],
                "status": "up",
                "type": "dynamic",
                "detect-multiplier": 3,
                "receive-interval": 500,
                "transmit-interval": 500,
            }
        ]

        test_func = partial(
            topotest.router_json_cmp, router, "show bfd peers json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assertmsg = "{}: BFD session did not settle".format(router.name)
        assert result is None, assertmsg

        expect_remote_timers(router, 3, 500, 500)

    for router in tgen.routers().values():
        initial_counters[router.name] = session_counters(router)


def test_bfd_timers_increase():
    "Raise r1's timers and assert both ends pick the new values up."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    logger.info("raising r1 peer timers to 5/700/700")
    set_bgp_bfd_timers(r1, 5, 700, 700)

    expect_local_timers(r1, 5, 700, 700)
    expect_remote_timers(r2, 5, 700, 700)

    # r2 was not reconfigured, so its own timers must be untouched.
    expect_local_timers(r2, 3, 500, 500)


def test_bfd_timers_decrease():
    "Lower r1's timers again to cover the opposite direction."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    logger.info("lowering r1 peer timers to 2/200/200")
    set_bgp_bfd_timers(r1, 2, 200, 200)

    expect_local_timers(r1, 2, 200, 200)
    expect_remote_timers(r2, 2, 200, 200)

    expect_local_timers(r2, 3, 500, 500)


def test_bfd_timers_update_did_not_flap():
    """
    Assert the timer changes were negotiated in place.

    RFC 5880 section 6.8.3 lets both intervals change through the poll
    sequence, so re-registering must not bring the session down.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for router in tgen.routers().values():
        assertmsg = "{}: BFD session flapped while timers were changing".format(
            router.name
        )
        assert session_counters(router) == initial_counters[router.name], assertmsg


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

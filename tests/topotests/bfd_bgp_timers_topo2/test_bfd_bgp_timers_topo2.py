#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bfd_bgp_timers_topo2.py
#

"""
test_bfd_bgp_timers_topo2.py: Test how bgpd merges peer BFD timers with the
timers of the peer group the neighbor belongs to.

`bgp_peer_config_apply()` falls back to the group timers when the neighbor
"configured no specific timers". That test used to be an `||` over the three
values, so a neighbor lost *all* of its explicitly configured timers as soon
as any single one of them happened to match its default. Since the default
detect multiplier is 3, `neighbor <peer> bfd 3 500 500` was enough to silently
get the group timers instead.

r1 drives the interesting side: its neighbor sits in a peer group carrying
`bfd 4 800 800`, and the per neighbor timers are then changed at runtime.

Known limitation, deliberately not asserted here: a neighbor that explicitly
configures exactly the default values (`bfd 3 300 300`) still inherits the
group timers. The decision is value based and cannot tell "explicitly default"
from "unset", and `bgp_bfd_peer_config_write()` always writes the three
parameter form, so that distinction is lost across a configuration reload
anyway.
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

# r1 reaches r2 through a peer group, r2 configures its neighbor directly.
PEER_ADDRESS = "192.168.0.2"
LOCAL_ADDRESS = "192.168.0.1"
LOCAL_INTERFACE = "r1-eth0"

# Timers carried by the peer group r1's neighbor belongs to.
GROUP_TIMERS = (4, 800, 800)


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


def expect_r1_timers(multiplier, rx, tx, why):
    "Assert the timers r1 ends up applying to its peer group member."
    tgen = get_topogen()
    expected = [
        {
            "peer": PEER_ADDRESS,
            "status": "up",
            "detect-multiplier": multiplier,
            "receive-interval": rx,
            "transmit-interval": tx,
        }
    ]

    test_func = partial(
        topotest.router_json_cmp, tgen.gears["r1"], "show bfd peers json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assertmsg = "r1: expected {}/{}/{} ({})".format(multiplier, rx, tx, why)
    assert result is None, assertmsg


def set_r1_peer_timers(multiplier, rx, tx):
    "Change the neighbor BFD timers while it stays in the peer group."
    tgen = get_topogen()
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        router bgp 101
        neighbor {} bfd {} {} {}
        """.format(
            PEER_ADDRESS, multiplier, rx, tx
        )
    )


def test_bfd_connection():
    "The neighbor has no timers of its own, so the group timers must be used."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("waiting for bfd peers to go up on their final source address")

    # Waiting on `local`/`interface` makes sure bgpd already re-registered the
    # session with its real source address, so the timer changes below travel
    # through the session update path instead of the session creation path.
    expected = [
        {
            "peer": PEER_ADDRESS,
            "local": LOCAL_ADDRESS,
            "interface": LOCAL_INTERFACE,
            "status": "up",
            "type": "dynamic",
            "detect-multiplier": GROUP_TIMERS[0],
            "receive-interval": GROUP_TIMERS[1],
            "transmit-interval": GROUP_TIMERS[2],
        }
    ]

    test_func = partial(
        topotest.router_json_cmp, tgen.gears["r1"], "show bfd peers json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "r1: BFD session did not settle on the group timers"


def test_bfd_timers_peer_overrides_group():
    """
    A neighbor whose multiplier matches the default must still keep the
    receive and transmit intervals it configured.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("configuring 3/500/500 on a member of a 4/800/800 peer group")
    set_r1_peer_timers(3, 500, 500)

    expect_r1_timers(3, 500, 500, "peer timers must win over the group")


def test_bfd_timers_peer_overrides_group_default_intervals():
    """
    The mirror case: intervals match the defaults while the multiplier does
    not, so the neighbor must keep its own multiplier.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("configuring 5/300/300 on a member of a 4/800/800 peer group")
    set_r1_peer_timers(5, 300, 300)

    expect_r1_timers(5, 300, 300, "peer timers must win over the group")


def test_bfd_timers_group_still_inherited():
    "Dropping the neighbor timers must hand control back to the peer group."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("removing the neighbor BFD configuration")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        router bgp 101
        no neighbor {} bfd
        """.format(
            PEER_ADDRESS
        )
    )

    expect_r1_timers(*GROUP_TIMERS, why="group timers must be inherited again")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

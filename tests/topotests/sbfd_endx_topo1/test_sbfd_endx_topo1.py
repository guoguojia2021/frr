#!/usr/bin/env python

#
# test_sbfd_endx_topo1.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by
# Network Device Education Foundation, Inc. ("NetDEF")
#
# Permission to use, copy, modify, and/or distribute this software
# for any purpose with or without fee is hereby granted, provided
# that the above copyright notice and this permission notice appear
# in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NETDEF DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NETDEF BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
# DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
# ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
# OF THIS SOFTWARE.
#

"""
test_sbfd_endx_topo1.py: sbfd echo whose first sidlist hop is a *local*
End.X uSID.

 +---------+                  +---------+
 |         | r1-eth0  r2-eth0 |         |
 |   r1    +------------------+   r2    |
 |         | 2001::10 2001::20|         |
 +---------+                  +---------+
  lo 3001::1                   lo 3001::2

r1 owns a compressed locator (uSID 32/16) fd00:20c:50::/48 carrying the
End.X opcode 0:0:0:E110:: bound to r1-eth0 / 2001::20. zebra normalises
that to the block+func uSID fd00:20c:e110:: and hands it to bfdd.

The sbfd echo session on r1 uses a sidlist whose first hop is exactly that
local End.X uSID. bfdd must consume the hop locally: build the ethernet
header of the End.X adjacency and send the probe over AF_PACKET instead of
handing the whole sidlist to the AF_INET6 SRH socket.

For the echo to close the loop the probe also has to come back, which is
what the two sidlist shapes exercised here differ in:

  * multi hop `fd00:20c:e110:371:8b1::` -- after the local hop is dropped
    the outer destination becomes `fd00:20c:371:8b1::`. r2 owns a
    seg6local End.DX6 route for it (installed by setup_module) which
    decapsulates the probe and forwards the inner packet back to r1. The
    route only matches when the uSID shift is byte-exact, so it doubles as
    an assertion on srv6_usid_skip_first_hop().

  * single hop `fd00:20c:e110::` -- nothing is left after the local hop is
    dropped, so no outer IPv6 header is pushed at all and r2 simply routes
    the inner packet (destination 3001::1) back to r1 with a static route.

NOTE: this test needs a Linux kernel with seg6local support and has to run
as root; it cannot run on darwin.
"""

import os
import sys
import pytest
import re
import time
from functools import partial

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

# End.X uSID advertised by zebra: locator block (fd00:20c) + opcode func
# bits (e110). Kept in sync with r1/zebra.conf.
ENDX_SID = "fd00:20c:e110::"
ENDX_IFNAME = "r1-eth0"
ENDX_NEXTHOP = "2001::20"

# Second adjacency used to exercise ECMP member removal.
ENDX_IFNAME_2 = "r1-eth1"
ENDX_NEXTHOP_2 = "2001:1::21"

# IPv4 (ARP) End.X member, configured on the second link at runtime.
ENDX_NEXTHOP_V4 = "10.0.1.2"
ENDX_LOCAL_V4 = "10.0.1.1"

NON_ENDX_OPCODE = "0:0:0:D126::"
NON_ENDX_SID = "fd00:20c:d126::"
ENDX_F_OPCODE = "0:0:0:F126::"
ENDX_F_SID = "fd00:20c:f126::"

# Sidlists under test and what is left of them once the local End.X hop has
# been consumed by bfdd.
MULTI_HOP_SIDLIST = "fd00:20c:e110:371:8b1::"
MULTI_HOP_REMAINDER = "fd00:20c:371:8b1::"
SINGLE_HOP_SIDLIST = "fd00:20c:e110::"

BFD_NAME = "sbfd-endx-test"
BFD_NAME_SINGLE = "sbfd-endx-single"

# A session that has to learn its End.X path and the nexthop MAC first, so
# give it 30s; going down only takes detect_mult x interval.
UP_TRIES = 15
UP_WAIT = 2
DOWN_TRIES = 15
DOWN_WAIT = 1


def build_topo(tgen):
    "Build the r1 --- r2 topology"

    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # Second parallel link, used as the removable ECMP End.X member.
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def _sbfd_echo_peer_cmd(bfdname, sidlist, negate=False):
    "Build the sbfd-echo peer command for the given name and sidlist"

    # sbfd-echo requires peer == local-address, the CLI rejects anything
    # else.
    return "{}peer 3001::1 name {} mode sbfd-echo local-address 3001::1 segment-list {} source-ipv6 3001::1".format(
        "no " if negate else "", bfdname, sidlist
    )


def _peer_status(router, bfdname):
    """
    Return the session state string reported for `bfdname`, or None when the
    session is unknown. `show bfd peer name ... json` answers with an array.
    """
    output = router.vtysh_cmd(
        "show bfd peer name {} json".format(bfdname), isjson=True
    )
    if not isinstance(output, list):
        return None

    for peer in output:
        if peer.get("name") == bfdname:
            return peer.get("status")

    return None


def _endx_path_present(router, sid, ifname, nexthop):
    "True when bfdd knows `sid` reachable through `ifname` / `nexthop`"

    output = router.vtysh_cmd("show bfd sr endx infos")
    pattern = re.compile(
        r"{}\s+{}\s+{}".format(re.escape(sid), re.escape(ifname),
                               re.escape(nexthop))
    )

    return bool(pattern.search(output))


def _resolve_endx_nexthop(router):
    """
    Make the kernel resolve the End.X nexthop.

    bfdd builds the ethernet header on its own and only learns MACs from
    zebra's netlink neighbour notifications, so without a neighbour entry
    the probe is never sent.
    """
    router.run("ping -c 3 -W 1 {}".format(ENDX_NEXTHOP))


def _ping_and_peer_status(router, bfdname):
    """
    Polling helper for the "session must be up" checks.

    The session can only come up once the End.X nexthop is resolved, and a
    single ping may be lost when the interface is not ready yet, so NDP is
    re-triggered on every iteration.
    """
    _resolve_endx_nexthop(router)

    return _peer_status(router, bfdname)


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_STATIC, os.path.join(CWD, "{}/staticd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BFD, os.path.join(CWD, "{}/bfdd.conf".format(rname))
        )

    tgen.start_router()

    # Verify that we are using the proper version and that the BFD
    # daemon exists.
    for router in router_list.values():
        if router.has_version("<", "5.1"):
            tgen.set_error("Unsupported FRR version")
            return

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    for router, ifname in ((r1, ENDX_IFNAME), (r2, "r2-eth0")):
        router.run("sysctl -w net.ipv6.conf.all.seg6_enabled=1")
        router.run("sysctl -w net.ipv6.conf.default.seg6_enabled=1")
        router.run("sysctl -w net.ipv6.conf.{}.seg6_enabled=1".format(ifname))

    # Return path for the multi hop sidlist: decapsulate on r2 and hand the
    # inner packet back to r1.
    r2.run(
        "ip -6 route add {}/128 encap seg6local action End.DX6 nh6 2001::10 dev r2-eth0".format(
            MULTI_HOP_REMAINDER
        )
    )
    logger.info(
        "r2 seg6local routes:\n%s",
        r2.run("ip -6 route show {}/128".format(MULTI_HOP_REMAINDER)),
    )

    _resolve_endx_nexthop(r1)


def teardown_module(mod):
    "Teardown the pytest environment"

    tgen = get_topogen()
    tgen.stop_topology()


def test_sbfd_endx_session_up():
    "The End.X path is learned and the sbfd echo session comes up"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    if MULTI_HOP_REMAINDER not in r2.run(
        "ip -6 route show {}/128".format(MULTI_HOP_REMAINDER)
    ):
        pytest.skip(
            "kernel refused the seg6local End.DX6 route, no probe return path"
        )

    test_func = partial(
        _endx_path_present, r1, ENDX_SID, ENDX_IFNAME, ENDX_NEXTHOP
    )
    result, _ = topotest.run_and_expect(test_func, True, count=UP_TRIES, wait=UP_WAIT)
    assert result, "r1 did not learn End.X SID {}:\n{}".format(
        ENDX_SID, r1.vtysh_cmd("show bfd sr endx infos")
    )

    test_func = partial(_ping_and_peer_status, r1, BFD_NAME)
    result, status = topotest.run_and_expect(
        test_func, "up", count=UP_TRIES, wait=UP_WAIT
    )
    assert result, "sbfd echo session {} is '{}', expected 'up':\n{}".format(
        BFD_NAME, status, r1.vtysh_cmd("show bfd peers detail")
    )


def test_sbfd_endx_ignores_non_ef_opcode():
    "Only E/F first uSIDs count as a local End.X hop for bfdd"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    test_func = partial(
        _endx_path_present, r1, ENDX_SID, ENDX_IFNAME, ENDX_NEXTHOP
    )
    result, _ = topotest.run_and_expect(test_func, True, count=UP_TRIES, wait=UP_WAIT)
    assert result, "r1 did not learn End.X SID {}:\n{}".format(
        ENDX_SID, r1.vtysh_cmd("show bfd sr endx infos")
    )

    opcode_cmd = "opcode {} end-x interface {} nexthop {}".format(
        NON_ENDX_OPCODE, ENDX_IFNAME, ENDX_NEXTHOP
    )
    f_opcode_cmd = "opcode {} end-x interface {} nexthop {}".format(
        ENDX_F_OPCODE, ENDX_IFNAME, ENDX_NEXTHOP
    )

    try:
        r1.vtysh_cmd(
            """
configure terminal
segment-routing
 srv6
  locators
   locator loc1
    {}
    {}
""".format(opcode_cmd, f_opcode_cmd)
        )

        # The uA route covers the 32-bit block and 16-bit function.
        non_endx_route = "{}/48".format(NON_ENDX_SID)

        def _non_endx_routed():
            output = r1.vtysh_cmd("show ipv6 route {}".format(non_endx_route))
            return "Routing entry for {}".format(non_endx_route) in output

        result, _ = topotest.run_and_expect(
            _non_endx_routed, True, count=UP_TRIES, wait=UP_WAIT
        )
        assert result, "zebra did not install non-End.X SID {}:\n{}".format(
            NON_ENDX_SID, r1.vtysh_cmd("show ipv6 route {}".format(non_endx_route))
        )

        # ZAPI ordering makes the later F126 ADD a barrier for D126 processing.
        test_func = partial(
            _endx_path_present, r1, ENDX_F_SID, ENDX_IFNAME, ENDX_NEXTHOP
        )
        result, _ = topotest.run_and_expect(
            test_func, True, count=UP_TRIES, wait=UP_WAIT
        )
        assert result, "r1 did not learn F-prefixed End.X SID {}:\n{}".format(
            ENDX_F_SID, r1.vtysh_cmd("show bfd sr endx infos")
        )

        assert not _endx_path_present(
            r1, NON_ENDX_SID, ENDX_IFNAME, ENDX_NEXTHOP
        ), "bfdd cached non-End.X SID {}:\n{}".format(
            NON_ENDX_SID, r1.vtysh_cmd("show bfd sr endx infos")
        )

        assert _endx_path_present(
            r1, ENDX_SID, ENDX_IFNAME, ENDX_NEXTHOP
        ), "the E/F End.X path {} disappeared:\n{}".format(
            ENDX_SID, r1.vtysh_cmd("show bfd sr endx infos")
        )
    finally:
        r1.vtysh_cmd(
            """
configure terminal
segment-routing
 srv6
  locators
   locator loc1
    no {}
    no {}
""".format(f_opcode_cmd, opcode_cmd)
        )


def test_sbfd_endx_single_hop():
    "A sidlist holding only the local End.X hop still brings the session up"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # segment-list is not modifiable in place, the session has to be
    # recreated to pick up a new sidlist.
    r1.vtysh_cmd(
        """
configure terminal
bfd
 {remove}
 {add}
""".format(
            remove=_sbfd_echo_peer_cmd(BFD_NAME, MULTI_HOP_SIDLIST, negate=True),
            add=_sbfd_echo_peer_cmd(BFD_NAME_SINGLE, SINGLE_HOP_SIDLIST),
        )
    )

    test_func = partial(_ping_and_peer_status, r1, BFD_NAME_SINGLE)
    result, status = topotest.run_and_expect(
        test_func, "up", count=UP_TRIES, wait=UP_WAIT
    )
    assert result, "single hop sbfd echo session {} is '{}', expected 'up':\n{}".format(
        BFD_NAME_SINGLE, status, r1.vtysh_cmd("show bfd peers detail")
    )


def test_sbfd_endx_neighbor_loss():
    "Losing the End.X adjacency takes the session down, restoring it brings it back"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Shutting the End.X outgoing interface both makes it inoperative and
    # flushes its neighbour entries, so bfdd loses the only path of the
    # End.X SID and cannot build a probe any more.
    r1.vtysh_cmd(
        """
configure terminal
interface {}
 shutdown
""".format(
            ENDX_IFNAME
        )
    )

    test_func = partial(_peer_status, r1, BFD_NAME_SINGLE)
    result, status = topotest.run_and_expect(
        test_func, "down", count=DOWN_TRIES, wait=DOWN_WAIT
    )
    assert result, "sbfd echo session {} is '{}', expected 'down':\n{}".format(
        BFD_NAME_SINGLE, status, r1.vtysh_cmd("show bfd peers detail")
    )

    r1.vtysh_cmd(
        """
configure terminal
interface {}
 no shutdown
""".format(
            ENDX_IFNAME
        )
    )

    # The neighbour cache was flushed with the interface, so keep pinging
    # while polling to make the kernel re-run NDP and zebra re-notify the
    # MAC to bfdd.
    test_func = partial(_ping_and_peer_status, r1, BFD_NAME_SINGLE)
    result, status = topotest.run_and_expect(
        test_func, "up", count=UP_TRIES, wait=UP_WAIT
    )
    assert result, "sbfd echo session {} is '{}', expected 'up':\n{}\n{}".format(
        BFD_NAME_SINGLE,
        status,
        r1.vtysh_cmd("show bfd neighbors"),
        r1.vtysh_cmd("show bfd peers detail"),
    )


def test_sbfd_endx_replay_after_bfdd_restart():
    "bfdd re-syncs the End.X table when it reconnects to zebra"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Resolve the neighbour before the restart and then leave it alone: bfdd
    # must be able to send from zebra's replay alone. Polling with a ping
    # here would re-run NDP and could hide a missing neighbour snapshot.
    _resolve_endx_nexthop(r1)

    # zebra already holds the End.X config and will not re-notify it on its
    # own, so a bfdd that comes back has to pull the table itself. The
    # restart also discards the sessions created at runtime and restores the
    # multi hop one from bfdd.conf.
    r1.killDaemons(["bfdd"])
    r1.load_config(TopoRouter.RD_BFD, os.path.join(CWD, "r1/bfdd.conf"))
    r1.startDaemons(["bfdd"])

    test_func = partial(
        _endx_path_present, r1, ENDX_SID, ENDX_IFNAME, ENDX_NEXTHOP
    )
    result, _ = topotest.run_and_expect(test_func, True, count=UP_TRIES, wait=UP_WAIT)
    assert result, "r1 did not re-learn End.X SID {} after bfdd restart:\n{}".format(
        ENDX_SID, r1.vtysh_cmd("show bfd sr endx infos")
    )

    if MULTI_HOP_REMAINDER not in r2.run(
        "ip -6 route show {}/128".format(MULTI_HOP_REMAINDER)
    ):
        pytest.skip(
            "kernel refused the seg6local End.DX6 route, no probe return path"
        )

    test_func = partial(_peer_status, r1, BFD_NAME)
    result, status = topotest.run_and_expect(
        test_func, "up", count=UP_TRIES, wait=UP_WAIT
    )
    assert result, "sbfd echo session {} is '{}' after replay, expected 'up':\n{}\n{}".format(
        BFD_NAME,
        status,
        r1.vtysh_cmd("show bfd neighbors"),
        r1.vtysh_cmd("show bfd peers detail"),
    )


def test_sbfd_endx_replay_during_neighbor_confirm():
    "A neighbour replayed mid-confirmation is usable immediately."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    mac = tgen.gears["r2"].run("cat /sys/class/net/r2-eth0/address").strip()

    def drive_confirm_cycle():
        # STALE -> (traffic) -> DELAY. This kernel does not expose the
        # delay_first_probe_time sysctl, so the ~5s DELAY window cannot be
        # stretched; re-drive the cycle whenever a check needs more time.
        r1.cmd_raises(
            "ip -6 neigh replace {} lladdr {} nud stale dev {}".format(
                ENDX_NEXTHOP, mac, ENDX_IFNAME
            )
        )
        r1.run("ping -c 1 -W 1 {}".format(ENDX_NEXTHOP))

    def kernel_state():
        return r1.run(
            "ip -6 neigh show {} dev {}".format(ENDX_NEXTHOP, ENDX_IFNAME)
        ).strip()

    def replayed_state():
        output = r1.vtysh_cmd("show bfd neighbors")
        match = re.search(
            r"\s{}\s+\S+\s+(0x[0-9a-f]+)\s+(yes|no)".format(re.escape(ENDX_NEXTHOP)),
            output,
        )
        return match.groups() if match else None

    # Drive the kernel neighbour into its reachability-confirmation cycle
    # (STALE -> DELAY -> PROBE -> REACHABLE). Live netlink notifications do
    # not carry the transitional states, so while the entry is confirming
    # the replay snapshot is the only way bfdd can learn the neighbour.
    try:
        r1.killDaemons(["bfdd"])
        r1.load_config(TopoRouter.RD_BFD, os.path.join(CWD, "r1/bfdd.conf"))

        confirming = None
        for attempt in range(3):
            # Every attempt restarts bfdd mid confirmation so the replay
            # snapshot zebra sends on reconnect is taken while the kernel
            # entry sits in DELAY.
            drive_confirm_cycle()
            assert "DELAY" in kernel_state(), (
                "kernel neighbour did not enter DELAY: " + kernel_state()
            )
            r1.startDaemons(["bfdd"])
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                if "DELAY" not in kernel_state():
                    drive_confirm_cycle()
                confirming = replayed_state()
                if confirming is not None:
                    break
                time.sleep(0.5)
            if confirming == ("0x8", "yes"):
                break
            if attempt < 2:
                r1.killDaemons(["bfdd"])

        assert confirming == ("0x8", "yes"), (
            "neighbour was not replayed as a usable DELAY entry (got {}):\n"
            "{}\n{}".format(confirming, kernel_state(), r1.vtysh_cmd("show bfd neighbors"))
        )

        test_func = partial(_peer_status, r1, BFD_NAME)
        result, status = topotest.run_and_expect(
            test_func, "up", count=UP_TRIES, wait=UP_WAIT
        )
        assert result, "session {} is '{}' after replay during confirmation:\n{}".format(
            BFD_NAME, status, r1.vtysh_cmd("show bfd neighbors")
        )
    finally:
        # The DELAY timer may be armed, so a plain resolve would not
        # restore the entry promptly; recreate it through a fresh lookup.
        r1.cmd_raises("ip -6 neigh del {} dev {}".format(ENDX_NEXTHOP, ENDX_IFNAME))
        _resolve_endx_nexthop(r1)


def test_sbfd_endx_ecmp_member_delete():
    "Deleting one ECMP member keeps the other End.X path usable"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Resolve the secondary adjacency before adding it as a member so the
    # path is usable as soon as zebra notifies it.
    r1.run("ping -c 3 -W 1 {}".format(ENDX_NEXTHOP_2))

    r1.vtysh_cmd(
        """
configure terminal
segment-routing
 srv6
  locators
   locator loc1
    opcode 0:0:0:E110:: end-x interface {} nexthop {}
""".format(
            ENDX_IFNAME_2, ENDX_NEXTHOP_2
        )
    )

    test_func = partial(
        _endx_path_present, r1, ENDX_SID, ENDX_IFNAME_2, ENDX_NEXTHOP_2
    )
    result, _ = topotest.run_and_expect(test_func, True, count=UP_TRIES, wait=UP_WAIT)
    assert result, "secondary End.X path was not cached:\n{}".format(
        r1.vtysh_cmd("show bfd sr endx infos")
    )

    assert _endx_path_present(
        r1, ENDX_SID, ENDX_IFNAME, ENDX_NEXTHOP
    ), "primary End.X path disappeared when the ECMP member was added:\n{}".format(
        r1.vtysh_cmd("show bfd sr endx infos")
    )

    result, status = topotest.run_and_expect(
        partial(_peer_status, r1, BFD_NAME), "up", count=UP_TRIES, wait=UP_WAIT
    )
    assert result, "sbfd echo session {} is '{}' with two members, expected 'up':\n{}".format(
        BFD_NAME, status, r1.vtysh_cmd("show bfd peers detail")
    )

    r1.vtysh_cmd(
        """
configure terminal
segment-routing
 srv6
  locators
   locator loc1
    no opcode 0:0:0:E110:: end-x interface {} nexthop {}
""".format(
            ENDX_IFNAME_2, ENDX_NEXTHOP_2
        )
    )

    test_func = partial(
        _endx_path_present, r1, ENDX_SID, ENDX_IFNAME_2, ENDX_NEXTHOP_2
    )
    result, _ = topotest.run_and_expect(test_func, False, count=UP_TRIES, wait=UP_WAIT)
    assert result, "deleted End.X member is still cached:\n{}".format(
        r1.vtysh_cmd("show bfd sr endx infos")
    )

    assert _endx_path_present(
        r1, ENDX_SID, ENDX_IFNAME, ENDX_NEXTHOP
    ), "deleting one member also removed the surviving End.X path:\n{}".format(
        r1.vtysh_cmd("show bfd sr endx infos")
    )

    result, status = topotest.run_and_expect(
        partial(_peer_status, r1, BFD_NAME), "up", count=DOWN_TRIES, wait=DOWN_WAIT
    )
    assert result, "sbfd echo session {} is '{}' after member deletion, expected 'up':\n{}\n{}".format(
        BFD_NAME,
        status,
        r1.vtysh_cmd("show bfd sr endx infos"),
        r1.vtysh_cmd("show bfd peers detail"),
    )


def test_sbfd_endx_ecmp_selected_interface_down():
    "An inoperative selected interface does not block the healthy ECMP path."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    member = "opcode 0:0:0:E110:: end-x interface {} nexthop {}".format(
        ENDX_IFNAME_2, ENDX_NEXTHOP_2
    )
    config = "conf t\nsegment-routing\nsrv6\nlocators\nlocator loc1\n"
    r1.vtysh_cmd(config + member)
    r2.cmd_raises("sysctl -w net.ipv6.conf.r2-eth1.seg6_enabled=1")
    try:
        for ifname, nexthop, remote_ifname in (
            (ENDX_IFNAME, ENDX_NEXTHOP, "r2-eth0"),
            (ENDX_IFNAME_2, ENDX_NEXTHOP_2, "r2-eth1"),
        ):
            mac = r2.run("cat /sys/class/net/{}/address".format(remote_ifname)).strip()
            r1.cmd_raises(
                "ip -6 neigh replace {} lladdr {} nud permanent dev {}".format(
                    nexthop, mac, ifname
                )
            )
        r2.cmd_raises(
            "ip -6 route replace {}/128 encap seg6local action End.DX6 "
            "nh6 2001:1::11 dev r2-eth1".format(MULTI_HOP_REMAINDER)
        )
        result, _ = topotest.run_and_expect(
            partial(_peer_status, r1, BFD_NAME), "up", count=20, wait=1,
        )
        assert result, r1.vtysh_cmd("show bfd peers detail")

        r1.vtysh_cmd("conf t\ninterface {}\nshutdown".format(ENDX_IFNAME))
        started = time.monotonic()

        def survivor_up():
            return time.monotonic() - started >= 8 and _peer_status(r1, BFD_NAME) == "up"

        result, _ = topotest.run_and_expect(survivor_up, True, count=20, wait=1)
        assert result, "nonoperative member blocks healthy ECMP survivor:\n{}\n{}".format(
            r1.vtysh_cmd("show bfd sr endx infos"),
            r1.vtysh_cmd("show bfd peers detail"),
        )
    finally:
        r1.vtysh_cmd("conf t\ninterface {}\nno shutdown".format(ENDX_IFNAME))
        r2.cmd_raises(
            "ip -6 route replace {}/128 encap seg6local action End.DX6 "
            "nh6 2001::10 dev r2-eth0".format(MULTI_HOP_REMAINDER)
        )
        r1.vtysh_cmd(config + "no " + member)
        _resolve_endx_nexthop(r1)


def test_sbfd_endx_permanent_neighbor_delete():
    "Deleting a permanent IPv6 neighbor withdraws the bfdd cache entry."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    mac = tgen.gears["r2"].run("cat /sys/class/net/r2-eth0/address").strip()
    r1.cmd_raises(
        "ip -6 neigh replace {} lladdr {} nud permanent dev {}".format(
            ENDX_NEXTHOP, mac, ENDX_IFNAME
        )
    )

    try:
        def permanent_cached():
            return bool(re.search(
                r"\s{}\s+\S+\s+0x80\s+yes".format(re.escape(ENDX_NEXTHOP)),
                r1.vtysh_cmd("show bfd neighbors"),
            ))

        result, _ = topotest.run_and_expect(permanent_cached, True, count=20, wait=1)
        assert result, r1.vtysh_cmd("show bfd neighbors")

        r1.cmd_raises("ip -6 neigh del {} dev {}".format(ENDX_NEXTHOP, ENDX_IFNAME))
        result, _ = topotest.run_and_expect(
            lambda: ENDX_NEXTHOP in r1.vtysh_cmd("show bfd neighbors"),
            False, count=20, wait=1,
        )
        assert result, "deleted permanent neighbor remains usable:\n{}".format(
            r1.vtysh_cmd("show bfd neighbors")
        )
    finally:
        _resolve_endx_nexthop(r1)


def test_sbfd_endx_neighbor_aging_stays_usable():
    "The End.X nexthop stays usable while NDP reconfirms reachability."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    mac = tgen.gears["r2"].run("cat /sys/class/net/r2-eth0/address").strip()
    try:
        # Marking the entry STALE forces the kernel to reconfirm it on the
        # next outgoing probe: STALE -> DELAY -> PROBE -> REACHABLE. The
        # cached link-layer address is valid throughout, so bfdd must keep
        # sending (the SBFD session relies on it, detect time is <1s).
        r1.cmd_raises(
            "ip -6 neigh replace {} lladdr {} nud stale dev {}".format(
                ENDX_NEXTHOP, mac, ENDX_IFNAME
            )
        )

        unusable = []
        # Scan for a fixed window: the confirmation cycle takes a few
        # seconds and the double duty is giving a fresh module session
        # time to come up before the final status check.
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            # bfdd's End.X probes are raw AF_PACKET frames and do not touch
            # the kernel neighbour table, so ping drives the STALE entry
            # through its DELAY -> PROBE -> REACHABLE confirmation.
            r1.run("ping -c 1 -W 1 {}".format(ENDX_NEXTHOP))
            output = r1.vtysh_cmd("show bfd neighbors")
            match = re.search(
                r"\s{}\s+\S+\s+(0x[0-9a-f]+)\s+(yes|no)".format(
                    re.escape(ENDX_NEXTHOP)
                ),
                output,
            )
            if match and match.group(2) == "no":
                unusable.append(match.group(1))
            time.sleep(1)
        assert not unusable, (
            "nexthop became unusable during reachability confirmation "
            "(states {}):\n{}".format(
                ", ".join(unusable), r1.vtysh_cmd("show bfd neighbors")
            )
        )
        assert _peer_status(r1, BFD_NAME) == "up", (
            "session dropped while the nexthop aged:\n{}".format(
                r1.vtysh_cmd("show bfd neighbors")
            )
        )
    finally:
        _resolve_endx_nexthop(r1)


def _neigh_usable(router, address):
    "Return the USABLE column bfdd reports for `address`, or None if absent"

    match = re.search(
        r"\s{}\s+\S+\s+0x[0-9a-f]+\s+(yes|no)".format(re.escape(address)),
        router.vtysh_cmd("show bfd neighbors"),
    )
    return match.group(1) if match else None


def test_sbfd_endx_ipv4_nexthop():
    "An End.X member with an IPv4 nexthop is resolved through ARP and usable."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    member = "opcode 0:0:0:E110:: end-x interface {} nexthop {}".format(
        ENDX_IFNAME_2, ENDX_NEXTHOP_V4
    )
    config = "conf t\nsegment-routing\nsrv6\nlocators\nlocator loc1\n"

    r1.cmd_raises("ip addr add {}/24 dev {}".format(ENDX_LOCAL_V4, ENDX_IFNAME_2))
    r2.cmd_raises("ip addr add {}/24 dev r2-eth1".format(ENDX_NEXTHOP_V4))
    r2.cmd_raises("sysctl -w net.ipv6.conf.r2-eth1.seg6_enabled=1")
    try:
        # Resolve ARP before the member exists so the path is usable as
        # soon as zebra notifies it.
        r1.run("ping -c 3 -W 1 {}".format(ENDX_NEXTHOP_V4))
        r1.vtysh_cmd(config + member)

        result, _ = topotest.run_and_expect(
            partial(_endx_path_present, r1, ENDX_SID, ENDX_IFNAME_2,
                    ENDX_NEXTHOP_V4),
            True, count=UP_TRIES, wait=UP_WAIT,
        )
        assert result, "IPv4 End.X path was not cached:\n{}".format(
            r1.vtysh_cmd("show bfd sr endx infos")
        )

        result, _ = topotest.run_and_expect(
            partial(_neigh_usable, r1, ENDX_NEXTHOP_V4), "yes",
            count=UP_TRIES, wait=UP_WAIT,
        )
        assert result, "ARP neighbour {} not learned as usable:\n{}".format(
            ENDX_NEXTHOP_V4, r1.vtysh_cmd("show bfd neighbors")
        )

        # Leave the IPv4 member as the only usable path and return the
        # probe over the same link.
        r2.cmd_raises(
            "ip -6 route replace {}/128 encap seg6local action End.DX6 "
            "nh6 2001:1::11 dev r2-eth1".format(MULTI_HOP_REMAINDER)
        )
        r1.vtysh_cmd("conf t\ninterface {}\nshutdown".format(ENDX_IFNAME))
        started = time.monotonic()

        def ipv4_path_up():
            return time.monotonic() - started >= 8 and _peer_status(r1, BFD_NAME) == "up"

        result, _ = topotest.run_and_expect(ipv4_path_up, True, count=20, wait=1)
        assert result, "session is not carried by the IPv4 End.X member:\n{}\n{}".format(
            r1.vtysh_cmd("show bfd neighbors"),
            r1.vtysh_cmd("show bfd peers detail"),
        )

        # No ping from here on: after the restart bfdd must learn the ARP
        # entry from zebra's replay alone.
        r1.killDaemons(["bfdd"])
        r1.load_config(TopoRouter.RD_BFD, os.path.join(CWD, "r1/bfdd.conf"))
        r1.startDaemons(["bfdd"])

        result, _ = topotest.run_and_expect(
            partial(_neigh_usable, r1, ENDX_NEXTHOP_V4), "yes",
            count=UP_TRIES, wait=UP_WAIT,
        )
        assert result, "ARP neighbour {} not replayed after bfdd restart:\n{}".format(
            ENDX_NEXTHOP_V4, r1.vtysh_cmd("show bfd neighbors")
        )

        result, status = topotest.run_and_expect(
            partial(_peer_status, r1, BFD_NAME), "up", count=UP_TRIES, wait=UP_WAIT
        )
        assert result, "session {} is '{}' over the replayed IPv4 path:\n{}\n{}".format(
            BFD_NAME,
            status,
            r1.vtysh_cmd("show bfd sr endx infos"),
            r1.vtysh_cmd("show bfd peers detail"),
        )

        r1.vtysh_cmd(config + "no " + member)
        result, _ = topotest.run_and_expect(
            partial(_endx_path_present, r1, ENDX_SID, ENDX_IFNAME_2,
                    ENDX_NEXTHOP_V4),
            False, count=UP_TRIES, wait=UP_WAIT,
        )
        assert result, "deleted IPv4 End.X member is still cached:\n{}".format(
            r1.vtysh_cmd("show bfd sr endx infos")
        )

        r1.cmd_raises("ip -4 neigh del {} dev {}".format(ENDX_NEXTHOP_V4, ENDX_IFNAME_2))
        result, _ = topotest.run_and_expect(
            partial(_neigh_usable, r1, ENDX_NEXTHOP_V4), None, count=20, wait=1,
        )
        assert result, "deleted ARP neighbour remains in bfdd:\n{}".format(
            r1.vtysh_cmd("show bfd neighbors")
        )
    finally:
        r1.vtysh_cmd("conf t\ninterface {}\nno shutdown".format(ENDX_IFNAME))
        r2.cmd_raises(
            "ip -6 route replace {}/128 encap seg6local action End.DX6 "
            "nh6 2001::10 dev r2-eth0".format(MULTI_HOP_REMAINDER)
        )
        r1.vtysh_cmd(config + "no " + member)
        r1.run("ip addr del {}/24 dev {}".format(ENDX_LOCAL_V4, ENDX_IFNAME_2))
        r2.run("ip addr del {}/24 dev r2-eth1".format(ENDX_NEXTHOP_V4))
        _resolve_endx_nexthop(r1)


def test_memory_leak():
    "Run the memory leak test and report results."

    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

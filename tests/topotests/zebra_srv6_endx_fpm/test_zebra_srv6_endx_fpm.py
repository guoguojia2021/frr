#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_srv6_endx_fpm.py
#
# Verify that SRv6 End.X opcode SIDs (single member, ECMP members and the
# compressed-locator uA form) are encoded into RTM_NEWSRV6LOCALSID FPM
# messages, observed through fpm_listener. On compressed locators the
# node-hidden uA form is a real RIB route published as its own message.
#

import os
import re
import sys
import pytest
from functools import partial

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.fpm]


def build_topo(tgen):
    tgen.add_router("r1")

    switch = tgen.add_switch("sw1")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("sw2")
    switch.add_link(tgen.gears["r1"])


def setup_module(module):
    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for rname, router in router_list.items():
        # END SIDs are anchored on the sr0 dummy interface
        router.run("ip link add sr0 type dummy")
        router.run("ip link set sr0 up")
        router.load_config(
            TopoRouter.RD_ZEBRA,
            os.path.join(CWD, "{}/zebra.conf".format(rname)),
            "-M dplane_fpm_sonic",
        )
        router.load_config(
            TopoRouter.RD_FPM_LISTENER,
            os.path.join(CWD, "{}/fpm_stub.conf".format(rname)),
        )

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def listener_lines(tgen):
    "Return the LOCALSID lines fpm_listener printed so far."
    fname = os.path.join(tgen.logdir, "r1", "fpm_listener.out")
    try:
        with open(fname) as f:
            return [l.strip() for l in f if l.startswith("LOCALSID")]
    except IOError:
        return []


def expect_line(tgen, regex, count=1):
    "Poll until `regex` matched at least `count` times in listener output."

    def _check():
        lines = listener_lines(tgen)
        hits = [l for l in lines if re.search(regex, l)]
        if len(hits) >= count:
            return None
        return "want /{}/ x{}, got {} in {} lines".format(
            regex, count, len(hits), len(lines)
        )

    ok, result = topotest.run_and_expect(_check, None, 30, 1)
    assert ok, "fpm_listener assertion failed: {}".format(result)


def locator_cfg(router, locator, *cmds):
    body = ["conf t", "segment-routing", "srv6", "locators", "locator " + locator]
    body.extend(cmds)
    return router.vtysh_cmd("\n".join(body))


def test_baseline_end_sid():
    "The preconfigured End SID proves the FPM localsid channel works at all."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expect_line(
        tgen, r"op=NEW dst_len=64 sid=fc00:0:1:1:: format=32/16/16/64 action=1"
    )


def test_endx_single_member():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    locator_cfg(
        r1, "loc1", "opcode 0:0:0:2:: end-x interface r1-eth0 nexthop 2001:db8::2"
    )

    expect_line(
        tgen,
        r"op=NEW dst_len=64 sid=fc00:0:1:2:: format=32/16/16/64 action=2 "
        r"vrf=\S+ nh=2001:db8::2 oif=r1-eth0",
    )

    # RIB view
    out = r1.vtysh_cmd("show ipv6 route fc00:0:1:2::/64")
    assert "End.X" in out and "r1-eth0" in out

    # kernel must stay clean (FIB_BYPASS still guards the kernel provider)
    out = r1.run("ip -6 route show table all")
    assert "fc00:0:1:2::" not in out


def test_endx_ecmp_members():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    locator_cfg(
        r1, "loc1", "opcode 0:0:0:2:: end-x interface r1-eth1 nexthop 10.0.0.2"
    )

    # one message carrying both (nh, oif) pairs, order = sorted nexthops
    expect_line(
        tgen,
        r"op=NEW dst_len=64 sid=fc00:0:1:2::.*action=2.*"
        r"nh=10\.0\.0\.2 oif=r1-eth1.*nh=2001:db8::2 oif=r1-eth0",
    )

    # duplicate iface within the SID must be rejected
    out = locator_cfg(
        r1, "loc1", "opcode 0:0:0:2:: end-x interface r1-eth0 nexthop 2001:db8::99"
    )
    assert "exist" in out


def test_endx_member_delete_then_wipe():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    # drop one member: a single NEW rewrite with the survivor only
    locator_cfg(
        r1, "loc1", "no opcode 0:0:0:2:: end-x interface r1-eth1 nexthop 10.0.0.2"
    )
    expect_line(
        tgen,
        r"op=NEW dst_len=64 sid=fc00:0:1:2::.*action=2.*nh=2001:db8::2 oif=r1-eth0$",
        count=2,  # initial single-member NEW + this rewrite
    )

    # wipe the SID: DEL must show up
    locator_cfg(r1, "loc1", "no opcode 0:0:0:2::")
    expect_line(tgen, r"op=DEL dst_len=64 sid=fc00:0:1:2::")

    out = r1.vtysh_cmd("show ipv6 route fc00:0:1:2::/64")
    assert "fc00:0:1:2::" not in out


def test_endx_compressed_dual_entry():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "\n".join(
            [
                "conf t",
                "segment-routing",
                "srv6",
                "locators",
                "locator loc2 prefix 2001:db8:1::/48 compress-16 next"
                " block-len 32 node-len 16 func-bits 16",
                "opcode 0:0:0:fff1:: end-x interface r1-eth0 nexthop 2001:db8::8",
            ]
        )
    )

    # the locator's own uN entry (/48, action=14 UN), plus the uN+uA (/64)
    # and the node-hidden uA form (/48) of the opcode SID, both action=15
    # (UA); each is its own RIB route and thus its own message
    expect_line(
        tgen,
        r"op=NEW dst_len=48 sid=2001:db8:1:: format=32/16/0/64 action=14",
    )
    expect_line(
        tgen,
        r"op=NEW dst_len=64 sid=2001:db8:1:fff1:: format=32/16/16/64 action=15",
    )
    expect_line(
        tgen,
        r"op=NEW dst_len=48 sid=2001:db8:fff1:: format=32/0/16/64 action=15",
    )

    # all three prefixes live in the RIB
    out = r1.vtysh_cmd("show ipv6 route static")
    assert "2001:db8:1::/48" in out
    assert "2001:db8:1:fff1::/64" in out
    assert "2001:db8:fff1::/48" in out

    # deleting drops both entries
    locator_cfg(
        r1,
        "loc2 prefix 2001:db8:1::/48 compress-16 next"
        " block-len 32 node-len 16 func-bits 16",
        "no opcode 0:0:0:fff1::",
    )
    expect_line(tgen, r"op=DEL dst_len=64 sid=2001:db8:1:fff1::")
    expect_line(tgen, r"op=DEL dst_len=48 sid=2001:db8:fff1::")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

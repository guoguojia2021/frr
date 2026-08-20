#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_set_aspath_overwrite_in_out.py
#
# Test interaction of inbound and outbound `set as-path` route-maps:
#
#   r2 (AS65002) --192.168.1.0/24-- r1 (AS65001) --192.168.2.0/24-- r3 (AS65003)
#
# r1 applies `set as-path overwrite-standard 65500` inbound from r2 and a
# configurable route-map RM_OUT outbound towards r3.
#
# The egress AS_PATH must always be governed by the OUTBOUND route-map:
#  - no outbound set:        "65001 65500" (inbound replacement + standard prepend)
#  - outbound overwrite:     "65099"       (exact value, no local AS prepend)
#  - outbound overwrite-std: "65001 65088" (outbound value + local AS prepend)
#

import os
import sys
import json
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen, TopoRouter
from lib.topolog import logger
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.10.10.2/32"


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    r3 = tgen.add_router("r3")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)

    switch = tgen.add_switch("s2")
    switch.add_link(r1)
    switch.add_link(r3)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for _, (rname, router) in enumerate(tgen.routers().items(), 1):
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_MGMTD, None),
                (TopoRouter.RD_BGP, None),
            ],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _get_path(router, prefix):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    routes = output.get("routes", {}).get(prefix)
    if not routes:
        return None
    return routes[0].get("path", "")


def _expect_path(router, prefix, expected_path):
    def _check():
        actual = _get_path(router, prefix)
        if actual != expected_path:
            return "expected path '{}', got '{}'".format(expected_path, actual)
        return None

    return _check


def _expect_established(router, peer):
    def _check():
        output = json.loads(router.vtysh_cmd("show bgp summary json"))
        state = (
            output.get("ipv4Unicast", {}).get("peers", {}).get(peer, {}).get("state")
        )
        if state != "Established":
            return "peer {} state '{}'".format(peer, state)
        return None

    return _check


def _poll(check, msg, count=60, wait=1):
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, msg


# TC1: inbound overwrite-standard stores the replaced AS_PATH; with an empty
# outbound route-map the egress processing prepends the local AS.
def test_baseline_inbound_overwrite_standard():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    step("TC1.1: both eBGP sessions of r1 must reach Established")
    _poll(_expect_established(r1, "192.168.1.2"), "BGP session r1-r2 not Established")
    _poll(_expect_established(r1, "192.168.2.3"), "BGP session r1-r3 not Established")

    step("TC1.2: r1 stores the route with the inbound-replaced AS_PATH '65500'")
    _poll(
        _expect_path(r1, PREFIX, "65500"),
        "inbound overwrite-standard did not replace the stored AS_PATH",
    )

    step("TC1.3: r3 sees '65001 65500' - inbound value plus standard local AS prepend")
    _poll(
        _expect_path(r3, PREFIX, "65001 65500"),
        "baseline egress AS_PATH wrong (expected '65001 65500')",
    )


# TC2: outbound `set as-path overwrite` must govern the egress AS_PATH:
# exact configured value, no local AS, no inbound-injected AS.
def test_outbound_overwrite_wins():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    step("TC2.1: configure set as-path overwrite 65099 on the outbound route-map")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OUT permit 10
 set as-path overwrite 65099
"""
    )

    step("TC2.2: r3 must see exactly '65099' - outbound overwrite wins over inbound")
    _poll(
        _expect_path(r3, PREFIX, "65099"),
        "egress did not follow the outbound overwrite route-map (expected '65099')",
    )

    step("TC2.3: r1 stored path stays '65500' - outbound processing must not corrupt it")
    _poll(
        _expect_path(r1, PREFIX, "65500"),
        "stored AS_PATH on r1 was disturbed by the outbound route-map",
    )


# TC3: contrast - outbound overwrite-standard keeps the local AS prepend but
# still fully replaces the inbound-injected AS_PATH.
def test_outbound_overwrite_standard_wins():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    step("TC3.1: switch outbound route-map to set as-path overwrite-standard 65088")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OUT permit 10
 no set as-path overwrite
 set as-path overwrite-standard 65088
"""
    )

    step("TC3.2: r3 must see '65001 65088' - outbound value replaces inbound '65500'")
    _poll(
        _expect_path(r3, PREFIX, "65001 65088"),
        "egress did not follow the outbound overwrite-standard route-map",
    )


# TC4: removing the outbound set statement returns to the baseline behaviour
# driven solely by the inbound overwrite-standard.
def test_no_outbound_set_restores_baseline():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    step("TC4.1: remove the outbound set statement")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OUT permit 10
 no set as-path overwrite-standard
"""
    )

    step("TC4.2: r3 must see '65001 65500' again")
    _poll(
        _expect_path(r3, PREFIX, "65001 65500"),
        "egress AS_PATH not restored after removing the outbound set statement",
    )

    step("TC4.3: sessions must stay Established throughout all route-map updates")
    _poll(_expect_established(r1, "192.168.1.2"), "session r1-r2 flapped during updates")
    _poll(_expect_established(r1, "192.168.2.3"), "session r1-r3 flapped during updates")


if __name__ == "__main__":
    args = ["-s", os.path.basename(__file__)] + sys.argv[1:]
    sys.exit(pytest.main(args))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_set_aspath_overwrite_standard.py
#
# Test `set as-path overwrite-standard` route-map action:
# the outgoing AS_PATH is replaced by the configured one, but the standard
# eBGP advertisement processing still applies, i.e. the local AS (or the
# neighbor local-as) is prepended.
#
# See DESIGN.md in this directory for the full test plan (TC1..TC8).
#

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen, TopoRouter
from lib.topolog import logger
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.10.10.1/32"
PREFIX2 = "10.10.20.1/32"


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)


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


def _expect_no_route(router, prefix):
    def _check():
        if _get_path(router, prefix) is not None:
            return "route {} still present".format(prefix)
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


# TC1: baseline convergence without any set statement.
def test_bgp_baseline():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("TC1.1: r1/r2 eBGP session must reach Established")
    _poll(_expect_established(r2, "192.168.1.1"), "BGP session r1-r2 not Established")

    step("TC1.2: r2 receives 10.10.10.1/32 with plain eBGP AS_PATH")
    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "baseline AS_PATH mismatch (expected '65001')",
    )


# TC2: overwrite-standard replaces the AS_PATH but still prepends local AS.
def test_overwrite_standard_basic():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC2.1: configure set as-path overwrite-standard 100 200 on r1")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 set as-path overwrite-standard 100 200
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "65001 100 200"),
        "overwrite-standard did not keep local AS prepended",
    )


# TC3: contrast with `set as-path overwrite` (no prepend at all).
def test_overwrite_vs_overwrite_standard():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC3.1: switch to set as-path overwrite 100 200")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 no set as-path overwrite-standard
 set as-path overwrite 100 200
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "100 200"),
        "overwrite did not strip the local AS prepend",
    )

    step("TC3.2: switch back to overwrite-standard 100 200")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 no set as-path overwrite
 set as-path overwrite-standard 100 200
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "65001 100 200"),
        "overwrite-standard prepend not restored",
    )


# TC4: overwrite-standard honours neighbor local-as no-prepend replace-as.
def test_overwrite_standard_with_local_as():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC4.1: configure neighbor local-as 65100 no-prepend replace-as on r1")
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 neighbor 192.168.1.2 local-as 65100 no-prepend replace-as
"""
    )
    # replace-as makes r1 present AS 65100 in OPEN; r2 must match it.
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 neighbor 192.168.1.1 remote-as 65100
"""
    )

    _poll(_expect_established(r2, "192.168.1.1"), "session not re-established with local-as")

    step("TC4.2: prepend must use the local-as instead of the global AS")
    _poll(
        _expect_path(r2, PREFIX, "65100 100 200"),
        "overwrite-standard did not honour neighbor local-as",
    )

    step("TC4.3: contrast - plain overwrite skips local-as processing entirely")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 no set as-path overwrite-standard
 set as-path overwrite 100 200
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "100 200"),
        "overwrite under local-as did not produce the configured AS_PATH",
    )


# TC5: no-form removal restores the standard AS_PATH.
def test_no_form_removal():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC5.1: remove local-as and the set statement")
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 no neighbor 192.168.1.2 local-as
route-map RM_OVERWRITE permit 10
 no set as-path overwrite
"""
    )
    # r1 presents its global AS 65001 again; r2 must match it.
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 neighbor 192.168.1.1 remote-as 65001
"""
    )

    _poll(_expect_established(r2, "192.168.1.1"), "session not re-established without local-as")
    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "AS_PATH not restored after removing the set statement",
    )


# TC6: boundary AS numbers (4-byte ASN and ASN equal to the local AS).
def test_boundary_asns():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC6.1: overwrite-standard with the max 4-byte ASN")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 set as-path overwrite-standard 4294967295
"""
    )

    def _check_4byte():
        actual = _get_path(r2, PREFIX)
        # Accept plain and asdot rendering of 4294967295.
        if actual not in ("65001 4294967295", "65001 65535:65535"):
            return "expected 4-byte ASN path, got '{}'".format(actual)
        return None

    _poll(_check_4byte, "4-byte ASN boundary not advertised as expected")

    step("TC6.2: overwrite-standard with a single ASN equal to the local AS")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 no set as-path overwrite-standard
 set as-path overwrite-standard 65001
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "65001 65001"),
        "single ASN equal to local AS not handled",
    )


# TC7: dynamic value change while the route already exists.
def test_dynamic_value_change_existing_route():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC7.1: change the configured AS_PATH value on the existing route")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 no set as-path overwrite-standard
 set as-path overwrite-standard 300 400
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "65001 300 400"),
        "existing route AS_PATH not refreshed after value change",
    )

    step("TC7.2: change the value again")
    r1.vtysh_cmd(
        """
configure terminal
route-map RM_OVERWRITE permit 10
 no set as-path overwrite-standard
 set as-path overwrite-standard 500
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "65001 500"),
        "existing route AS_PATH not refreshed after second value change",
    )

    step("TC7.3: session must stay Established throughout route-map updates")
    _poll(_expect_established(r2, "192.168.1.1"), "session flapped during route-map updates")


# TC8: route advertised after the route-map is already in place.
def test_route_added_after_routemap():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC8.1: overwrite-standard 500 stays configured (end state of TC7)")

    step("TC8.2: advertise a new prefix through the same route-map")
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 address-family ipv4 unicast
  network 10.10.20.1/32
"""
    )

    _poll(
        _expect_path(r2, PREFIX2, "65001 500"),
        "late-arriving route did not hit the pre-configured overwrite-standard",
    )

    step("TC8.3: withdraw the new prefix, existing route must be unaffected")
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 address-family ipv4 unicast
  no network 10.10.20.1/32
"""
    )

    _poll(_expect_no_route(r2, PREFIX2), "withdrawn prefix still present on r2")
    _poll(
        _expect_path(r2, PREFIX, "65001 500"),
        "existing route disturbed by adding/removing the second prefix",
    )


if __name__ == "__main__":
    args = ["-s", os.path.basename(__file__)] + sys.argv[1:]
    sys.exit(pytest.main(args))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_aspath_overwrite_in_vrf_import.py
#
# Test `set as-path overwrite[-standard]` applied in the neighbor IN
# direction and in the VRF import (`import vrf route-map`) direction.
# The aspath_overwrite flag survives attribute interning and is only
# consumed on a later outbound advertisement, so every case asserts both
# the local RIB AS_PATH and the path re-advertised toward a third peer.
#
# See DESIGN.md in this directory for the full test plan (TC1..TC14).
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
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.10.10.1/32"  # advertised by r1 over eBGP (in-direction cases)
PREFIX_LEAK = "10.20.10.1/32"  # leaked from r2 local vrf_src into r2 default
PREFIX_SAME = "10.30.10.1/32"  # leaked from r2 local vrf_same (same AS 65002)

# TC10-TC13 inbound x outbound interaction matrix set values.
IN_SET_PATH = "100 200"  # RM_IN (r1 -> r2 inbound)
OUT_SET_PATH = "700 800"  # RM_OUT (r2 -> r3 outbound)

# Locked by TC1.4, used as the restore target in TC6/TC7.
LEAK_BASELINE_PATH = None


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    r3 = tgen.add_router("r3")
    r4 = tgen.add_router("r4")
    r5 = tgen.add_router("r5")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)

    switch = tgen.add_switch("s2")
    switch.add_link(r2)
    switch.add_link(r3)

    switch = tgen.add_switch("s3")
    switch.add_link(r2)
    switch.add_link(r4)

    switch = tgen.add_switch("s4")
    switch.add_link(r2)
    switch.add_link(r5)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # FRR attaches its VRF/interface config to existing kernel objects;
    # create them first (same pattern as bgp_vrf_leak_same_as).
    r2 = tgen.gears["r2"]
    r2.run("ip link add vrf_src type vrf table 1001")
    r2.run("ip link set up dev vrf_src")
    r2.run("ip link add dummy_a type dummy")
    r2.run("ip link set dummy_a master vrf_src")
    r2.run("ip link set up dev dummy_a")
    r2.run("ip link add vrf_same type vrf table 1002")
    r2.run("ip link set up dev vrf_same")
    r2.run("ip link add dummy_b type dummy")
    r2.run("ip link set dummy_b master vrf_same")
    r2.run("ip link set up dev dummy_b")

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


def _expect_route_present(router, prefix):
    def _check():
        if _get_path(router, prefix) is None:
            return "route {} not present yet".format(prefix)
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
def test_baseline():
    global LEAK_BASELINE_PATH

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC1.1: r1-r2 and r2-r3 eBGP sessions must reach Established")
    _poll(_expect_established(r2, "192.168.1.1"), "BGP session r1-r2 not Established")
    _poll(_expect_established(r2, "192.168.2.2"), "BGP session r2-r3 not Established")

    step("TC1.2: r2 receives 10.10.10.1/32 with plain eBGP AS_PATH")
    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "baseline AS_PATH on r2 mismatch (expected '65001')",
    )

    step("TC1.3: r3 receives the route with the standard r2 prepend")
    _poll(
        _expect_path(r3, PREFIX, "65002 65001"),
        "baseline AS_PATH on r3 mismatch (expected '65002 65001')",
    )

    step("TC1.4: leaked prefix present on r2; lock its baseline path")
    _poll(
        _expect_route_present(r2, PREFIX_LEAK),
        "vrf-leaked route {} not present on r2".format(PREFIX_LEAK),
        count=90,
        wait=1,
    )
    LEAK_BASELINE_PATH = _get_path(r2, PREFIX_LEAK)
    assert LEAK_BASELINE_PATH in ("65100", "65100 65100"), (
        "unexpected leak baseline path '{}'".format(LEAK_BASELINE_PATH)
    )


# TC2: in-direction overwrite-standard rewrites the stored AS_PATH.
def test_in_direction_overwrite_standard_local():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("TC2.1: apply set as-path overwrite-standard on the r1 inbound route-map")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_IN permit 10
 set as-path overwrite-standard 100 200
router bgp 65002
 neighbor 192.168.1.1 route-map RM_IN in
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "100 200"),
        "in-direction overwrite-standard did not rewrite the stored AS_PATH",
    )


# TC3: in-direction overwrite-standard keeps standard re-advertisement prepend.
def test_in_direction_overwrite_standard_readvert():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    step("TC3.1: r3 must see r2's AS prepended to the rewritten path")
    _poll(
        _expect_path(r3, PREFIX, "65002 100 200"),
        "overwrite-standard stored attr lost the standard outbound prepend",
    )


# TC4: contrast - in-direction `overwrite` sets the flag, which then
# suppresses the local-AS prepend on re-advertisement; then no-form removal.
def test_in_direction_overwrite_and_removal():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC4.1: switch the inbound route-map to plain overwrite")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_IN permit 10
 no set as-path overwrite-standard
 set as-path overwrite 100 200
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "100 200"),
        "in-direction overwrite did not rewrite the stored AS_PATH",
    )

    step("TC4.2: the interned flag must suppress r2's prepend toward r3")
    _poll(
        _expect_path(r3, PREFIX, "100 200"),
        "in-direction overwrite flag not honoured on re-advertisement",
    )

    step("TC4.3: remove the inbound route-map")
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 no neighbor 192.168.1.1 route-map RM_IN in
route-map RM_IN permit 10
 no set as-path overwrite
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "r2 AS_PATH not restored after removing the inbound route-map",
    )

    step("TC4.4: r3 sees the restored baseline path")
    _poll(
        _expect_path(r3, PREFIX, "65002 65001"),
        "r3 AS_PATH not restored after removing the inbound route-map",
    )


# TC5: import vrf-map overwrite-standard rewrites the leaked route.
def test_vrf_import_overwrite_standard():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("TC5.1: apply set as-path overwrite-standard on the import vrf route-map")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_VRF_IMPORT permit 10
 set as-path overwrite-standard 300 400
router bgp 65002
 address-family ipv4 unicast
  import vrf route-map RM_VRF_IMPORT
"""
    )

    step("TC5.2: route-map rewrite then source-VRF AS prepended leftmost (bgp_mplsvpn.c)")
    _poll(
        _expect_path(r2, PREFIX_LEAK, "65100 300 400"),
        "vrf import overwrite-standard did not produce '65100 300 400'",
    )


# TC6: no-form removal of the import vrf route-map restores the baseline.
def test_vrf_import_removal():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("TC6.1: detach the import vrf route-map")
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 address-family ipv4 unicast
  no import vrf route-map
"""
    )

    _poll(
        _expect_path(r2, PREFIX_LEAK, LEAK_BASELINE_PATH),
        "leaked route path not restored to the TC1 baseline '{}'".format(
            LEAK_BASELINE_PATH
        ),
    )


# TC7: import vrf-map `overwrite` flag propagated into re-advertisement.
def test_vrf_import_overwrite_and_removal():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC7.1: switch the import vrf route-map to plain overwrite")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_VRF_IMPORT permit 10
 no set as-path overwrite-standard
 set as-path overwrite 300 400
router bgp 65002
 address-family ipv4 unicast
  import vrf route-map RM_VRF_IMPORT
"""
    )

    _poll(
        _expect_path(r2, PREFIX_LEAK, "65100 300 400"),
        "vrf import overwrite did not produce '65100 300 400'",
    )

    step("TC7.2: interned flag must suppress r2's prepend toward r3")
    _poll(
        _expect_path(r3, PREFIX_LEAK, "65100 300 400"),
        "vrf import overwrite flag not honoured on re-advertisement",
    )

    step("TC7.3: detach the route-map; baseline readvertisement restored")
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 address-family ipv4 unicast
  no import vrf route-map
route-map RM_VRF_IMPORT permit 10
 no set as-path overwrite
"""
    )

    _poll(
        _expect_path(r3, PREFIX_LEAK, "65002 " + LEAK_BASELINE_PATH),
        "r3 leaked route path not restored to baseline",
    )


# TC8: same-AS source VRF leak - no source-AS prepend at leak time, and
# overwrite-standard keeps the standard outbound prepend toward r3.
def test_vrf_import_same_as_overwrite_standard():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC8.1: same-AS leak baseline has an empty AS_PATH (no source prepend)")
    _poll(
        _expect_path(r2, PREFIX_SAME, ""),
        "same-AS leak baseline is not an empty AS_PATH",
        count=90,
        wait=1,
    )

    step("TC8.2: overwrite-standard rewrites the same-AS leak with no prepend")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_VRF_IMPORT permit 10
 set as-path overwrite-standard 300 400
router bgp 65002
 address-family ipv4 unicast
  import vrf route-map RM_VRF_IMPORT
"""
    )

    _poll(
        _expect_path(r2, PREFIX_SAME, "300 400"),
        "same-AS leak did not get '300 400': a source AS was wrongly prepended",
    )

    step("TC8.3: r3 sees the standard eBGP prepend on the rewritten same-AS leak")
    _poll(
        _expect_path(r3, PREFIX_SAME, "65002 300 400"),
        "overwrite-standard on same-AS leak lost the standard outbound prepend",
    )


# TC9: same-AS leak with plain `overwrite` - the interned flag suppresses
# r2's prepend toward r3; detaching the route-map restores the baseline.
def test_vrf_import_same_as_overwrite_and_removal():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC9.1: switch the import vrf route-map to plain overwrite")
    # Modifying route-map contents while attached does not re-trigger the
    # FROMVPN leak (no postchange hook in bgp_routemap.c), so detach and
    # re-attach to force a re-leak, same pattern as TC7.1.
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 address-family ipv4 unicast
  no import vrf route-map
route-map RM_VRF_IMPORT permit 10
 no set as-path overwrite-standard
 set as-path overwrite 300 400
router bgp 65002
 address-family ipv4 unicast
  import vrf route-map RM_VRF_IMPORT
"""
    )

    _poll(
        _expect_path(r2, PREFIX_SAME, "300 400"),
        "same-AS leak did not get '300 400' after switching to overwrite",
    )

    step("TC9.2: interned flag must suppress r2's prepend toward r3")
    _poll(
        _expect_path(r3, PREFIX_SAME, "300 400"),
        "same-AS leak overwrite flag not honoured on re-advertisement",
    )

    step("TC9.3: detach the route-map; both sides restore to the empty baseline")
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 address-family ipv4 unicast
  no import vrf route-map
route-map RM_VRF_IMPORT permit 10
 no set as-path overwrite
"""
    )

    _poll(
        _expect_path(r2, PREFIX_SAME, ""),
        "same-AS leak path not restored to empty baseline on r2",
    )
    _poll(
        _expect_path(r3, PREFIX_SAME, "65002"),
        "same-AS leak path not restored to baseline re-advertisement on r3",
    )


def _attach_in_out(r2, in_kind, out_kind):
    """Attach RM_IN inbound from r1 and RM_OUT outbound toward r3, each
    carrying the given set flavour ('overwrite' / 'overwrite-standard')."""
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_IN permit 10
 set as-path {} {}
route-map RM_OUT permit 10
 set as-path {} {}
router bgp 65002
 neighbor 192.168.1.1 route-map RM_IN in
 neighbor 192.168.2.2 route-map RM_OUT out
""".format(
            in_kind, IN_SET_PATH, out_kind, OUT_SET_PATH
        )
    )


def _restore_in_out(r2):
    """Detach both direction route-maps and clear every set statement so
    prefix A falls back to the plain eBGP baseline."""
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 no neighbor 192.168.1.1 route-map RM_IN in
 no neighbor 192.168.2.2 route-map RM_OUT out
route-map RM_IN permit 10
 no set as-path overwrite-standard
 no set as-path overwrite
route-map RM_OUT permit 10
 no set as-path overwrite-standard
 no set as-path overwrite
"""
    )


# TC10: in overwrite-standard x out overwrite-standard - the egress follows
# the outbound route-map and keeps the standard local-AS prepend.
def test_in_out_both_overwrite_standard():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC10.1: overwrite-standard on both directions; local RIB keeps the inbound rewrite")
    _attach_in_out(r2, "overwrite-standard", "overwrite-standard")

    _poll(
        _expect_path(r2, PREFIX, IN_SET_PATH),
        "local RIB must reflect the inbound rewrite only",
    )

    step("TC10.2: egress follows the outbound route-map with standard prepend")
    _poll(
        _expect_path(r3, PREFIX, "65002 " + OUT_SET_PATH),
        "outbound overwrite-standard must win on egress and keep the prepend",
    )

    step("TC10.3: detach both route-maps; baselines restored")
    _restore_in_out(r2)

    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "r2 AS_PATH not restored after removing both route-maps",
    )
    _poll(
        _expect_path(r3, PREFIX, "65002 65001"),
        "r3 AS_PATH not restored after removing both route-maps",
    )


# TC11: in overwrite-standard x out overwrite - outbound overwrite replaces
# the path and suppresses the local-AS prepend on egress.
def test_in_overwrite_standard_out_overwrite():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC11.1: inbound overwrite-standard, outbound overwrite")
    _attach_in_out(r2, "overwrite-standard", "overwrite")

    _poll(
        _expect_path(r2, PREFIX, IN_SET_PATH),
        "local RIB must reflect the inbound rewrite only",
    )

    step("TC11.2: egress follows the outbound overwrite, no local-AS prepend")
    _poll(
        _expect_path(r3, PREFIX, OUT_SET_PATH),
        "outbound overwrite must win on egress and suppress the prepend",
    )

    step("TC11.3: detach both route-maps; baselines restored")
    _restore_in_out(r2)

    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "r2 AS_PATH not restored after removing both route-maps",
    )
    _poll(
        _expect_path(r3, PREFIX, "65002 65001"),
        "r3 AS_PATH not restored after removing both route-maps",
    )


# TC12: in overwrite x out overwrite - interned inbound flag does not change
# the outcome; egress is fully decided by the outbound route-map.
def test_in_out_both_overwrite():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC12.1: overwrite on both directions (inbound sets the interned flag)")
    _attach_in_out(r2, "overwrite", "overwrite")

    _poll(
        _expect_path(r2, PREFIX, IN_SET_PATH),
        "local RIB must reflect the inbound rewrite only",
    )

    step("TC12.2: egress identical to TC11.2 - outbound decides")
    _poll(
        _expect_path(r3, PREFIX, OUT_SET_PATH),
        "inbound flag must not alter the outbound-driven egress path",
    )

    step("TC12.3: detach both route-maps; baselines restored")
    _restore_in_out(r2)

    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "r2 AS_PATH not restored after removing both route-maps",
    )
    _poll(
        _expect_path(r3, PREFIX, "65002 65001"),
        "r3 AS_PATH not restored after removing both route-maps",
    )


# TC13: in overwrite x out overwrite-standard - the design semantics say the
# egress must follow the outbound route-map, so overwrite-standard keeps the
# standard prepend despite the flag interned by the inbound overwrite.
def test_in_overwrite_out_overwrite_standard():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC13.1: inbound overwrite (flags the interned attr), outbound overwrite-standard")
    _attach_in_out(r2, "overwrite", "overwrite-standard")

    _poll(
        _expect_path(r2, PREFIX, IN_SET_PATH),
        "local RIB must reflect the inbound rewrite only",
    )

    step("TC13.2: egress follows the outbound overwrite-standard with standard prepend")
    # Design expectation (egress follows the outbound route-map). Note the
    # current implementation leaks the inbound-set aspath_overwrite flag into
    # the announce copy (overwrite-standard never clears it), which would
    # yield OUT_SET_PATH without the prepend; a failure here is classified as
    # a functional-code issue per DESIGN.md TC13.
    _poll(
        _expect_path(r3, PREFIX, "65002 " + OUT_SET_PATH),
        "outbound overwrite-standard must win on egress and keep the prepend",
    )

    step("TC13.3: detach both route-maps; baselines restored")
    _restore_in_out(r2)

    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "r2 AS_PATH not restored after removing both route-maps",
    )
    _poll(
        _expect_path(r3, PREFIX, "65002 65001"),
        "r3 AS_PATH not restored after removing both route-maps",
    )


# TC14: inbound overwrite plus a three-peer egress fan-out - the second peer
# (r4) carries outbound overwrite-standard, the other two (r3, r5) have no
# outbound policy. The rewrite must stay confined to the r4 update group.
def test_in_overwrite_three_egress_peers():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]
    r4 = tgen.gears["r4"]
    r5 = tgen.gears["r5"]

    step("TC14.1: r2-r4 and r2-r5 eBGP sessions must reach Established")
    _poll(_expect_established(r2, "192.168.3.2"), "BGP session r2-r4 not Established")
    _poll(_expect_established(r2, "192.168.4.2"), "BGP session r2-r5 not Established")

    step("TC14.2: inbound overwrite rewrites the stored AS_PATH on r2")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_IN permit 10
 set as-path overwrite {}
router bgp 65002
 neighbor 192.168.1.1 route-map RM_IN in
""".format(
            IN_SET_PATH
        )
    )

    _poll(
        _expect_path(r2, PREFIX, IN_SET_PATH),
        "inbound overwrite did not rewrite the stored AS_PATH on r2",
    )

    step("TC14.3: peers without outbound policy keep the interned flag (no prepend)")
    _poll(
        _expect_path(r3, PREFIX, IN_SET_PATH),
        "r3 egress must keep the interned overwrite flag (no prepend)",
    )
    _poll(
        _expect_path(r5, PREFIX, IN_SET_PATH),
        "r5 egress must keep the interned overwrite flag (no prepend)",
    )

    step("TC14.4: outbound overwrite-standard on r4 only restores the standard prepend")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_OUT permit 10
 set as-path overwrite-standard {}
router bgp 65002
 neighbor 192.168.3.2 route-map RM_OUT out
""".format(
            OUT_SET_PATH
        )
    )

    _poll(
        _expect_path(r4, PREFIX, "65002 " + OUT_SET_PATH),
        "outbound overwrite-standard must clear the inherited flag on r4 egress",
    )

    step("TC14.5: the r4-only outbound rewrite must not leak to the other peers")
    _poll(
        _expect_path(r3, PREFIX, IN_SET_PATH),
        "r3 path changed after attaching the r4-only outbound route-map",
    )
    _poll(
        _expect_path(r5, PREFIX, IN_SET_PATH),
        "r5 path changed after attaching the r4-only outbound route-map",
    )

    step("TC14.6: detach everything; all three peers restore to the eBGP baseline")
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65002
 no neighbor 192.168.1.1 route-map RM_IN in
 no neighbor 192.168.3.2 route-map RM_OUT out
route-map RM_IN permit 10
 no set as-path overwrite
route-map RM_OUT permit 10
 no set as-path overwrite-standard
"""
    )

    _poll(
        _expect_path(r2, PREFIX, "65001"),
        "r2 AS_PATH not restored after TC14",
    )
    for peer, name in ((r3, "r3"), (r4, "r4"), (r5, "r5")):
        _poll(
            _expect_path(peer, PREFIX, "65002 65001"),
            "{} AS_PATH not restored after TC14".format(name),
        )

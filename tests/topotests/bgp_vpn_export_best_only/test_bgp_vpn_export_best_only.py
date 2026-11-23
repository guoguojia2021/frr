#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_vpn_export_best_only.py
#
# Copyright (c) 2026
#

"""
Test "bgp vpn export best-only".

Topology:

    r1 (CE, AS65100) --- r2 (PE1, AS65000) --- r3 (PE2, AS65000)
                          VRF CUST                VRF CUST

r1 advertises 10.10.10.0/24 (IPv4) and 2001:db8:10::/64 (IPv6) towards r2
from its own dummy0.  r3 originates the very same prefixes locally from a
dummy0 in its VRF CUST and exports them to the VPN with RT 65000:200/400,
which r2 imports.  Because the imported path has an empty AS path while the
path learned from r1 carries AS 65100, the imported path wins best-path
selection in r2's VRF.

With "bgp vpn export best-only" enabled on r2, r2 must stop
exporting those prefixes to the VPN even though it still holds a locally
learned path for them.  Export resumes as soon as the best path switches back
to a locally sourced path, and disabling best-only restores the old behaviour.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PREFIX4 = "10.10.10.0/24"
PREFIX6 = "2001:db8:10::/64"

# RD used by r2 (PE1) when exporting into the VPN RIB.
RD4_PE1 = "10.0.0.2:100"
RD6_PE1 = "10.0.0.2:200"
# RD used by r3 (PE2) for the same prefixes.
RD4_PE2 = "10.0.0.3:100"
RD6_PE2 = "10.0.0.3:200"

RT4_PE1 = "RT:65000:100"
RT6_PE1 = "RT:65000:300"


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    r3 = tgen.add_router("r3")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)

    switch = tgen.add_switch("s2")
    switch.add_link(r2)
    switch.add_link(r3)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    # VRF CUST on both PEs.
    for router in (r2, r3):
        router.run("ip link add CUST type vrf table 1001")
        router.run("ip link set up dev CUST")

    # r2's CE facing interface lives in the VRF.
    r2.run("ip link set r2-eth0 master CUST")

    # CE prefix on r1, in the global table.
    r1.run("ip link add dummy0 type dummy")
    r1.run("ip link set up dev dummy0")
    r1.run("ip addr add 10.10.10.1/24 dev dummy0")
    r1.run("ip -6 addr add 2001:db8:10::1/64 dev dummy0")

    # The same prefix originated locally inside r3's VRF.
    r3.run("ip link add dummy0 type dummy")
    r3.run("ip link set dummy0 master CUST")
    r3.run("ip link set up dev dummy0")
    r3.run("ip addr add 10.10.10.1/24 dev dummy0")
    r3.run("ip -6 addr add 2001:db8:10::1/64 dev dummy0")

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, rname, "frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _run_json(router, command):
    output = router.vtysh_cmd(command)
    try:
        return json.loads(output)
    except ValueError:
        return {}


def _vrf_paths(router, afi, prefix):
    """Paths of a prefix in vrf CUST, as seen by the given router."""
    output = _run_json(router, "show bgp vrf CUST {} unicast {} json".format(afi, prefix))
    return output.get("paths", [])


def _best_path(paths):
    for path in paths:
        bestpath = path.get("bestpath")
        if bestpath is True or (
            isinstance(bestpath, dict) and bestpath.get("overall")
        ):
            return path
    return None


def _vpn_paths(router, afi, prefix, rd):
    """Paths of prefix under one RD in the VPN RIB."""
    output = _run_json(router, "show bgp {} vpn {} json".format(afi, prefix))
    entry = output.get(rd)
    if not entry:
        return []
    return entry.get("paths", [])


def _extcomm_string(paths):
    if not paths:
        return ""
    return paths[0].get("extendedCommunity", {}).get("string", "")


def _wait(condition, message, count=60, wait=1):
    success, result = topotest.run_and_expect(condition, True, count=count, wait=wait)
    assert success, "{}\nlast result: {}".format(message, result)


def _imported_best(router, afi, prefix, rd):
    best = _best_path(_vrf_paths(router, afi, prefix))
    return best is not None and best.get("importedFrom") == rd


def _local_best(router, afi, prefix, aspath):
    best = _best_path(_vrf_paths(router, afi, prefix))
    if best is None:
        return False
    if "importedFrom" in best:
        return False
    return best.get("aspath", {}).get("string") == aspath


def test_01_baseline():
    "Both paths are present, the imported one is best, and export happens."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    def _converged():
        if not _imported_best(r2, "ipv4", PREFIX4, RD4_PE2):
            return False
        if not _imported_best(r2, "ipv6", PREFIX6, RD6_PE2):
            return False
        if len(_vrf_paths(r2, "ipv4", PREFIX4)) != 2:
            return False
        if len(_vrf_paths(r2, "ipv6", PREFIX6)) != 2:
            return False
        # r2 exports its local paths into the VPN and r3 receives them.
        return bool(
            _vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1)
            and _vpn_paths(r3, "ipv4", PREFIX4, RD4_PE1)
            and _vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1)
            and _vpn_paths(r3, "ipv6", PREFIX6, RD6_PE1)
        )

    _wait(_converged, "r2 should hold two paths per prefix and export them to VPN")

    assert RT4_PE1 in _extcomm_string(_vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1)), (
        "exported IPv4 route is missing its export RT"
    )
    assert RT6_PE1 in _extcomm_string(_vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1)), (
        "exported IPv6 route is missing its export RT"
    )


def test_02_enable_best_only():
    "Enabling best-only withdraws the prefixes whose best path came from VPN."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf CUST
         bgp vpn export best-only
        """
    )

    def _held_back():
        return (
            not _vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1)
            and not _vpn_paths(r3, "ipv4", PREFIX4, RD4_PE1)
            and not _vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1)
            and not _vpn_paths(r3, "ipv6", PREFIX6, RD6_PE1)
        )

    _wait(_held_back, "r2 must stop exporting the prefixes to VPN")

    # The local paths are still in the VRF, and the best path is still the
    # imported one.  Only the export got held back.
    assert len(_vrf_paths(r2, "ipv4", PREFIX4)) == 2
    assert len(_vrf_paths(r2, "ipv6", PREFIX6)) == 2
    assert _imported_best(r2, "ipv4", PREFIX4, RD4_PE2)
    assert _imported_best(r2, "ipv6", PREFIX6, RD6_PE2)

    running = r2.vtysh_cmd("show running-config")
    assert "bgp vpn export best-only" in running


def test_03_imported_best_withdrawn_reexports():
    "When the imported best path goes away the local path is exported again."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    # Withdraw r3's locally originated prefixes, both address families.
    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf CUST
         address-family ipv4 unicast
          no network 10.10.10.0/24
         exit-address-family
         address-family ipv6 unicast
          no network 2001:db8:10::/64
         exit-address-family
        """
    )

    def _reexported():
        if not _local_best(r2, "ipv4", PREFIX4, "65100"):
            return False
        if not _local_best(r2, "ipv6", PREFIX6, "65100"):
            return False
        return bool(
            _vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1)
            and _vpn_paths(r3, "ipv4", PREFIX4, RD4_PE1)
            and _vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1)
            and _vpn_paths(r3, "ipv6", PREFIX6, RD6_PE1)
        )

    _wait(
        _reexported,
        "local paths must become best and be leaked to VPN without any clear",
    )

    assert RT4_PE1 in _extcomm_string(_vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1))
    assert RT6_PE1 in _extcomm_string(_vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1))


def test_04_readd_local_path_stays_held_back():
    "Adding a local path back while an imported path is best creates no VPN route."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    # Restore the imported best paths, which re-arms the export hold-back.
    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf CUST
         address-family ipv4 unicast
          network 10.10.10.0/24
         exit-address-family
         address-family ipv6 unicast
          network 2001:db8:10::/64
         exit-address-family
        """
    )

    def _imported_again():
        return (
            _imported_best(r2, "ipv4", PREFIX4, RD4_PE2)
            and _imported_best(r2, "ipv6", PREFIX6, RD6_PE2)
            and not _vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1)
            and not _vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1)
        )

    _wait(_imported_again, "imported best paths should return and hold back export")

    # Withdraw the paths learned from the CE, leaving only the imported ones.
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65100
         address-family ipv4 unicast
          no network 10.10.10.0/24
         exit-address-family
         address-family ipv6 unicast
          no network 2001:db8:10::/64
         exit-address-family
        """
    )

    def _only_imported():
        return (
            len(_vrf_paths(r2, "ipv4", PREFIX4)) == 1
            and _imported_best(r2, "ipv4", PREFIX4, RD4_PE2)
            and len(_vrf_paths(r2, "ipv6", PREFIX6)) == 1
            and _imported_best(r2, "ipv6", PREFIX6, RD6_PE2)
        )

    _wait(_only_imported, "r2 should only keep the imported paths")

    # Re-advertise the prefixes from r1.  The receive-time gate must drop them
    # before they reach the VPN RIB.
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65100
         address-family ipv4 unicast
          network 10.10.10.0/24
         exit-address-family
         address-family ipv6 unicast
          network 2001:db8:10::/64
         exit-address-family
        """
    )

    def _readded():
        return (
            len(_vrf_paths(r2, "ipv4", PREFIX4)) == 2
            and _imported_best(r2, "ipv4", PREFIX4, RD4_PE2)
            and len(_vrf_paths(r2, "ipv6", PREFIX6)) == 2
            and _imported_best(r2, "ipv6", PREFIX6, RD6_PE2)
        )

    _wait(_readded, "local paths should be back in the VRF")

    def _no_vpn_route():
        return (
            not _vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1)
            and not _vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1)
        )

    _wait(
        _no_vpn_route,
        "re-added local paths must not be exported while the imported path is best",
        count=10,
        wait=0.5,
    )


def test_05_disable_restores_export():
    "Disabling best-only leaks the held-back prefixes again."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65000 vrf CUST
         no bgp vpn export best-only
        """
    )

    def _exported_again():
        return bool(
            _vpn_paths(r2, "ipv4", PREFIX4, RD4_PE1)
            and _vpn_paths(r3, "ipv4", PREFIX4, RD4_PE1)
            and _vpn_paths(r2, "ipv6", PREFIX6, RD6_PE1)
            and _vpn_paths(r3, "ipv6", PREFIX6, RD6_PE1)
        )

    _wait(_exported_again, "disabling best-only must restore the VPN exports")

    # The imported path is still best; only the export policy changed.
    assert _imported_best(r2, "ipv4", PREFIX4, RD4_PE2)
    assert _imported_best(r2, "ipv6", PREFIX6, RD6_PE2)

    running = r2.vtysh_cmd("show running-config")
    assert "bgp vpn export best-only" not in running


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

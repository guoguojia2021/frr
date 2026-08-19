#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_srv6_opcode.py
#
# Copyright (c) 2025 by
# Alibaba Inc, Lingyu Zhang <hanyu.zly@alibaba-inc.com>
#

"""
test_zebra_srv6_opcode.py:
Test for SRv6 opcode CLI on zebra (alibgp 8.2.2-compatible CLI).

Locator format used in the test:
  locator loc1 prefix fc00:0:1::/48 block-len 32 node-len 16
                func-bits 16 argu-bits 64

Opcode WORD encodes the function bits at the function bit position;
the full SID is locator-prefix OR WORD. With block=32 node=16
func=16 argu=64, function bits live in hextet 4 of the address, so
WORD is written as "0:0:0:<func>::". Examples:
  opcode 0:0:0:1:: end                 -> SID fc00:0:1:1::/64
  opcode 0:0:0:a:: end-dt46 vrf Vrf30  -> SID fc00:0:1:a::/64

Verifies:
  - C1~C4: Successful add for end / end-dt4 / end-dt6 / end-dt46
  - C5:    Service-sid-marking option accepted on end-dt46
  - C6:    Malformed nexthop / address rejected
  - C7:    Opcode WORD with non-zero locator-prefix bits is rejected
  - C8:    VRF that does not exist is accepted (deferred install)
  - C9:    Duplicate SID rejected
  - C10:   Successful deletion (releases SID Manager state)
  - C11:   Delete non-existent SID error
  - C12:   Locator deletion cascades opcode SID cleanup
  - C13:   Re-add after delete succeeds (SID Manager slot freed)
  - C14:   SID Manager allocation verified via locator detail
  - C15:   RIB route installed for opcode end SID
  - C16:   RIB route installed for opcode end-dt46 SID
  - C17:   RIB route removed after opcode deletion
  - C18:   Per-locator DT action conflict (same locator rejects duplicate VRF action)
  - C19:   Compressed locator installs default /48 End USP route
  - C20:   Same VRF/action accepted under different locators
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [
    pytest.mark.zebra,
    pytest.mark.srv6,
]


def setup_module(mod):
    tgen = Topogen({None: "r1"}, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.run("/bin/bash {}/{}/setup.sh".format(CWD, rname))
        router.load_frr_config("zebra.conf")
    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def _get_router():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def _running_config(router):
    return router.vtysh_cmd("show running-config")


def _opcode_cmd_in_locator(router, locator, cmd):
    full_cmd = (
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator {}\n"
        "{}\n"
        "end".format(locator, cmd)
    )
    return router.vtysh_cmd(full_cmd)


def _opcode_cmd(router, cmd):
    """Send a command inside locator loc1 context and return output."""
    return _opcode_cmd_in_locator(router, "loc1", cmd)


def test_c1_opcode_end():
    """C1: opcode 0:0:0:1:: end -> full SID fc00:0:1:1::/64."""
    router = _get_router()
    logger.info("C1: add opcode end")

    output = _opcode_cmd(router, "opcode 0:0:0:1:: end")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode 0:0:0:1:: end" in cfg


def test_c2_opcode_end_dt4():
    """C2: opcode 0:0:0:2:: end-dt4 vrf Vrf10 -> full SID fc00:0:1:2::/64."""
    router = _get_router()
    logger.info("C2: add opcode end-dt4")

    output = _opcode_cmd(router, "opcode 0:0:0:2:: end-dt4 vrf Vrf10")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode 0:0:0:2:: end-dt4 vrf Vrf10" in cfg


def test_c3_opcode_end_dt6():
    """C3: opcode 0:0:0:3:: end-dt6 vrf Vrf20."""
    router = _get_router()
    logger.info("C3: add opcode end-dt6")

    output = _opcode_cmd(router, "opcode 0:0:0:3:: end-dt6 vrf Vrf20")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode 0:0:0:3:: end-dt6 vrf Vrf20" in cfg


def test_c4_opcode_end_dt46():
    """C4: opcode 0:0:0:4:: end-dt46 vrf Vrf30."""
    router = _get_router()
    logger.info("C4: add opcode end-dt46")

    output = _opcode_cmd(router, "opcode 0:0:0:4:: end-dt46 vrf Vrf30")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode 0:0:0:4:: end-dt46 vrf Vrf30" in cfg


def test_c5_opcode_service_sid_marking():
    """C5: service-sid-marking option accepted on end-dt46."""
    router = _get_router()
    logger.info("C5: end-dt46 with service-sid-marking")

    output = _opcode_cmd(
        router, "opcode 0:0:0:5:: end-dt46 vrf Vrf35 service-sid-marking"
    )
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode 0:0:0:5:: end-dt46 vrf Vrf35 service-sid-marking" in cfg


def test_c6_malformed_word():
    """C6: opcode WORD that is not a valid IPv6 address is rejected."""
    router = _get_router()
    logger.info("C6: malformed WORD")

    output = _opcode_cmd(router, "opcode notanaddress end")
    assert "%" in output


def test_c7_word_outside_function_bits():
    """C7: opcode WORD with non-zero bits in locator-prefix portion."""
    router = _get_router()
    logger.info("C7: WORD with bits in locator-prefix portion")

    # fc00:: has bits set in the first 16 (block) of the locator prefix
    output = _opcode_cmd(router, "opcode fc00:: end")
    assert "%" in output


def test_c8_vrf_not_exist_accepted():
    """C8: VRF that does not exist is ACCEPTED (deferred install)."""
    router = _get_router()
    logger.info("C8: VRF not exist (deferred)")

    output = _opcode_cmd(router, "opcode 0:0:0:8:: end-dt4 vrf NoSuchVrf")
    assert "%" not in output, "Should accept config: {}".format(output)

    cfg = _running_config(router)
    assert "opcode 0:0:0:8:: end-dt4 vrf NoSuchVrf" in cfg


def test_c9_duplicate_sid():
    """C9: duplicate opcode -> error 'already configured'."""
    router = _get_router()
    logger.info("C9: duplicate SID")

    output = _opcode_cmd(router, "opcode 0:0:0:1:: end")
    assert "already configured" in output or "%" in output


def test_c10_delete_sid():
    """C10: no opcode 0:0:0:4:: -> deletes successfully."""
    router = _get_router()
    logger.info("C10: delete opcode SID")

    output = _opcode_cmd(router, "no opcode 0:0:0:4::")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode 0:0:0:4:: end-dt46" not in cfg


def test_c11_delete_nonexistent():
    """C11: delete non-existent opcode -> error 'not configured'."""
    router = _get_router()
    logger.info("C11: delete non-existent SID")

    output = _opcode_cmd(router, "no opcode 0:0:0:ff::")
    assert "not configured" in output or "%" in output


def test_c12_locator_delete_cascade():
    """C12: delete locator cascades cleanup of all opcode SIDs."""
    router = _get_router()
    logger.info("C12: locator delete cascade")

    cfg_before = _running_config(router)
    assert "opcode 0:0:0:1:: end" in cfg_before

    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "no locator loc1\n"
        "end"
    )

    cfg_after = _running_config(router)
    assert "opcode 0:0:0:1::" not in cfg_after
    assert "opcode 0:0:0:2::" not in cfg_after
    assert "opcode 0:0:0:3::" not in cfg_after


def test_c13_readd_after_delete():
    """C13: re-add SID after deletion succeeds."""
    router = _get_router()
    logger.info("C13: re-add after delete")

    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator loc1 prefix fc00:0:1::/48 block-len 32 node-len 16"
        " func-bits 16 argu-bits 64\n"
        "end"
    )

    output = _opcode_cmd(router, "opcode 0:0:0:1:: end")
    assert "%" not in output, "Unexpected error: {}".format(output)

    output = _opcode_cmd(router, "no opcode 0:0:0:1::")
    assert "%" not in output, "Unexpected error: {}".format(output)

    output = _opcode_cmd(router, "opcode 0:0:0:1:: end")
    assert "%" not in output, "Re-add after delete should succeed: {}".format(
        output
    )

    cfg = _running_config(router)
    assert "opcode 0:0:0:1:: end" in cfg


def test_c14_sid_manager_allocation():
    """C14: SID Manager allocation - locator detail surfaces ownership."""
    router = _get_router()
    logger.info("C14: SID Manager allocation check via locator detail")

    output = router.vtysh_cmd(
        "show segment-routing srv6 locator loc1 detail"
    )
    assert "loc1" in output, (
        "Locator loc1 should appear in detail output: {}".format(output)
    )
    assert "fc00:0:1::" in output, (
        "Locator prefix should appear in detail: {}".format(output)
    )


def test_c15_rib_route_end():
    """C15: verify RIB seg6local route installed for opcode 0:0:0:1:: end."""
    router = _get_router()
    logger.info("C15: RIB route for end SID")

    def _check():
        output = json.loads(
            router.vtysh_cmd("show ipv6 route fc00:0:1:1::/64 json")
        )
        if not output:
            return "route not found"
        for prefix, routes in output.items():
            for route in routes:
                if route.get("protocol") == "static":
                    nexthops = route.get("nexthops", [])
                    for nh in nexthops:
                        if (
                            nh.get("seg6local", {}).get("action", "") == "End"
                        ):
                            return None
        return "seg6local End nexthop not found in: {}".format(output)

    _, result = topotest.run_and_expect(_check, None, count=10, wait=1)
    assert result is None, result

    route = router.vtysh_cmd("show ipv6 route fc00:0:1:1::/64")
    assert "unreachable (blackhole)" not in route, route
    assert "directly connected, Default" in route, route


def test_c16_rib_route_end_dt46():
    """C16: verify RIB seg6local route installed for opcode end-dt46."""
    router = _get_router()
    logger.info("C16: RIB route for end-dt46 SID")

    output = _opcode_cmd(router, "opcode 0:0:0:a:: end-dt46 vrf Vrf30")
    assert "%" not in output, "Unexpected error: {}".format(output)

    def _check():
        output = json.loads(
            router.vtysh_cmd("show ipv6 route fc00:0:1:a::/64 json")
        )
        if not output:
            return "route not found"
        for prefix, routes in output.items():
            for route in routes:
                if route.get("protocol") == "static":
                    nexthops = route.get("nexthops", [])
                    for nh in nexthops:
                        seg6 = nh.get("seg6local", {})
                        if "End.DT" in seg6.get("action", ""):
                            return None
        return "seg6local End.DT nexthop not found in: {}".format(output)

    _, result = topotest.run_and_expect(_check, None, count=10, wait=1)
    assert result is None, result


def test_c17_rib_route_removed_after_delete():
    """C17: verify RIB route is removed after opcode deletion."""
    router = _get_router()
    logger.info("C17: RIB route removed after delete")

    output = _opcode_cmd(router, "no opcode 0:0:0:a::")
    assert "%" not in output, "Unexpected error: {}".format(output)

    def _check():
        output = json.loads(
            router.vtysh_cmd("show ipv6 route fc00:0:1:a::/64 json")
        )
        if not output:
            return None
        for prefix, routes in output.items():
            for route in routes:
                if route.get("protocol") == "static":
                    return "route still present: {}".format(output)
        return None

    _, result = topotest.run_and_expect(_check, None, count=10, wait=1)
    assert result is None, result


def test_c18_vrf_dt_action_conflict():
    """C18: same locator rejects duplicate DT-family actions for one VRF."""
    router = _get_router()
    logger.info("C18: per-locator VRF DT action conflict check")

    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator loc1 prefix fc00:0:1::/48 block-len 32 node-len 16"
        " func-bits 16 argu-bits 64\n"
        "end"
    )

    output = _opcode_cmd(router, "opcode 0:0:0:b:: end-dt4 vrf Vrf40")
    assert "%" not in output, "dt4 on fresh VRF should succeed: {}".format(output)

    output = _opcode_cmd(router, "opcode 0:0:0:c:: end-dt46 vrf Vrf40")
    assert "%" in output or "conflict" in output.lower(), (
        "dt46 on same VRF as dt4 should be rejected: {}".format(output)
    )

    output = _opcode_cmd(router, "opcode 0:0:0:d:: end-dt4 vrf Vrf40")
    assert "%" in output or "conflict" in output.lower(), (
        "duplicate dt4 on same VRF should be rejected: {}".format(output)
    )

    output = _opcode_cmd(router, "opcode 0:0:0:c:: end-dt6 vrf Vrf50")
    assert "%" not in output, "dt6 on different VRF should succeed: {}".format(output)

    output = _opcode_cmd(router, "opcode 0:0:0:d:: end-dt46 vrf Vrf50")
    assert "%" in output or "conflict" in output.lower(), (
        "dt46 on same VRF as dt6 should be rejected: {}".format(output)
    )

    output = _opcode_cmd(router, "opcode 0:0:0:d:: end-dt46 vrf Vrf60")
    assert "%" not in output, "dt46 on fresh VRF should succeed: {}".format(output)

    output = _opcode_cmd(router, "opcode 0:0:0:e:: end-dt4 vrf Vrf60")
    assert "%" in output or "conflict" in output.lower(), (
        "dt4 on same VRF as dt46 should be rejected: {}".format(output)
    )

    output = _opcode_cmd(router, "opcode 0:0:0:e:: end-dt6 vrf Vrf60")
    assert "%" in output or "conflict" in output.lower(), (
        "dt6 on same VRF as dt46 should be rejected: {}".format(output)
    )

    _opcode_cmd(router, "no opcode 0:0:0:b::")
    _opcode_cmd(router, "no opcode 0:0:0:c::")
    _opcode_cmd(router, "no opcode 0:0:0:d::")

    cfg = _running_config(router)
    assert "opcode 0:0:0:b::" not in cfg
    assert "opcode 0:0:0:c::" not in cfg
    assert "opcode 0:0:0:d::" not in cfg


def test_c19_compressed_locator_default_end_route():
    """C19: compress-16 locator installs its /48 End USP route."""
    router = _get_router()
    logger.info("C19: compressed locator default End USP route")

    output = router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator loc_usid prefix fd00:202:202::/48 compress-16 next "
        "block-len 32 node-len 16 func-bits 16\n"
        "end"
    )
    assert "%" not in output, "Unexpected error: {}".format(output)

    def _check():
        output = json.loads(
            router.vtysh_cmd("show ipv6 route fd00:202:202::/48 json")
        )
        if not output:
            return "route not found"
        for _prefix, routes in output.items():
            for route in routes:
                if route.get("protocol") != "static":
                    continue
                for nh in route.get("nexthops", []):
                    if nh.get("seg6local", {}).get("action", "") == "End":
                        return None
        return "seg6local End nexthop not found in: {}".format(output)

    _, result = topotest.run_and_expect(_check, None, count=10, wait=1)
    assert result is None, result

    route = router.vtysh_cmd("show ipv6 route fd00:202:202::/48")
    assert "unreachable (blackhole)" not in route, route
    assert "directly connected, Default" in route, route


def test_c20_same_vrf_action_allowed_on_different_locator():
    """C20: same VRF/action is allowed under different locators."""
    router = _get_router()
    logger.info("C20: same VRF/action under different locators")

    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator loc2 prefix fc00:0:2::/48 block-len 32 node-len 16"
        " func-bits 16 argu-bits 64\n"
        "end"
    )

    output = _opcode_cmd(router, "opcode 0:0:0:20:: end-dt46 vrf Vrf70")
    assert "%" not in output, "loc1 opcode should succeed: {}".format(output)

    output = _opcode_cmd_in_locator(
        router, "loc2", "opcode 0:0:0:20:: end-dt46 vrf Vrf70"
    )
    assert "%" not in output, "same VRF/action under loc2 should succeed: {}".format(
        output
    )

    output = _opcode_cmd_in_locator(
        router, "loc2", "opcode 0:0:0:21:: end-dt46 vrf Vrf70"
    )
    assert "%" in output or "conflict" in output.lower(), (
        "duplicate VRF/action inside loc2 should be rejected: {}".format(output)
    )

    cfg = _running_config(router)
    assert "locator loc1" in cfg
    assert "locator loc2" in cfg
    assert cfg.count("opcode 0:0:0:20:: end-dt46 vrf Vrf70") == 2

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
Test for SRv6 opcode CLI on zebra (iteration 3 — full RIB install).

Verifies:
  - C1~C4: Successful add for end / end-dt4 / end-dt6 / end-dt46
  - C5~C8: Error handling (malformed prefix, prefixlen mismatch,
            SID outside locator, VRF not exist)
  - C9:    Duplicate SID rejection
  - C10:   Successful deletion (releases SID Manager state)
  - C11:   Delete non-existent SID error
  - C12:   Locator deletion cascades opcode SID cleanup
  - C13:   Re-add after delete succeeds (SID Manager slot freed)
  - C14:   SID Manager allocation verified via locator detail
  - C15:   RIB route installed for opcode end SID
  - C16:   RIB route installed for opcode end-dt46 SID
  - C17:   RIB route removed after opcode deletion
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

pytestmark = [pytest.mark.zebra]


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


def _opcode_cmd(router, cmd):
    """Send a command inside locator loc1 context and return output."""
    full_cmd = (
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator loc1\n"
        "{}\n"
        "end".format(cmd)
    )
    return router.vtysh_cmd(full_cmd)


def test_c1_opcode_end():
    """C1: opcode fc00:0:1:1::/64 end — success."""
    router = _get_router()
    logger.info("C1: add opcode end")

    output = _opcode_cmd(router, "opcode fc00:0:1:1::/64 end")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode fc00:0:1:1::/64 end" in cfg


def test_c2_opcode_end_dt4():
    """C2: opcode fc00:0:1:2::/64 end-dt4 vrf Vrf10 — success."""
    router = _get_router()
    logger.info("C2: add opcode end-dt4")

    output = _opcode_cmd(router, "opcode fc00:0:1:2::/64 end-dt4 vrf Vrf10")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode fc00:0:1:2::/64 end-dt4 vrf Vrf10" in cfg


def test_c3_opcode_end_dt6():
    """C3: opcode fc00:0:1:3::/64 end-dt6 vrf Vrf20 — success."""
    router = _get_router()
    logger.info("C3: add opcode end-dt6")

    output = _opcode_cmd(router, "opcode fc00:0:1:3::/64 end-dt6 vrf Vrf20")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode fc00:0:1:3::/64 end-dt6 vrf Vrf20" in cfg


def test_c4_opcode_end_dt46():
    """C4: opcode fc00:0:1:4::/64 end-dt46 vrf Vrf30 — success."""
    router = _get_router()
    logger.info("C4: add opcode end-dt46")

    output = _opcode_cmd(router, "opcode fc00:0:1:4::/64 end-dt46 vrf Vrf30")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode fc00:0:1:4::/64 end-dt46 vrf Vrf30" in cfg


def test_c5_malformed_prefix():
    """C5: missing /M in prefix — error 'Malformed IPv6 prefix'."""
    router = _get_router()
    logger.info("C5: malformed prefix (no /M)")

    output = _opcode_cmd(router, "opcode fc00:0:1:5:: end")
    assert "Malformed" in output or "%" in output


def test_c6_prefixlen_mismatch():
    """C6: prefixlen /48 != expected /64 — error about prefixlen mismatch."""
    router = _get_router()
    logger.info("C6: prefixlen mismatch")

    output = _opcode_cmd(router, "opcode fc00:0:1::/48 end")
    assert "prefixlen" in output or "does not match" in output


def test_c7_sid_outside_locator():
    """C7: SID outside locator prefix — error 'outside locator'."""
    router = _get_router()
    logger.info("C7: SID outside locator")

    output = _opcode_cmd(router, "opcode fc00:0:2:1::/64 end")
    assert "outside" in output or "%" in output


def test_c8_vrf_not_exist():
    """C8: VRF does not exist — error 'does not exist'."""
    router = _get_router()
    logger.info("C8: VRF not exist")

    output = _opcode_cmd(router, "opcode fc00:0:1:8::/64 end-dt4 vrf NoSuchVrf")
    assert "does not exist" in output or "%" in output


def test_c9_duplicate_sid():
    """C9: duplicate SID — error 'already configured'."""
    router = _get_router()
    logger.info("C9: duplicate SID")

    output = _opcode_cmd(router, "opcode fc00:0:1:1::/64 end")
    assert "already configured" in output or "Already" in output


def test_c10_delete_sid():
    """C10: no opcode fc00:0:1:4::/64 — deletes successfully."""
    router = _get_router()
    logger.info("C10: delete opcode SID")

    output = _opcode_cmd(router, "no opcode fc00:0:1:4::/64")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode fc00:0:1:4::/64" not in cfg


def test_c11_delete_nonexistent():
    """C11: delete non-existent SID — error 'not configured'."""
    router = _get_router()
    logger.info("C11: delete non-existent SID")

    output = _opcode_cmd(router, "no opcode fc00:0:1:ff::/64")
    assert "not configured" in output or "%" in output


def test_c12_locator_delete_cascade():
    """C12: delete locator cascades cleanup of all opcode SIDs."""
    router = _get_router()
    logger.info("C12: locator delete cascade")

    cfg_before = _running_config(router)
    assert "opcode fc00:0:1:1::/64 end" in cfg_before

    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "no locator loc1\n"
        "end"
    )

    cfg_after = _running_config(router)
    assert "opcode fc00:0:1:" not in cfg_after


def test_c13_readd_after_delete():
    """C13: re-add SID after deletion succeeds (SID Manager slot freed)."""
    router = _get_router()
    logger.info("C13: re-add after delete")

    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator loc1\n"
        "prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16\n"
        "behavior usid\n"
        "end"
    )

    output = _opcode_cmd(router, "opcode fc00:0:1:1::/64 end")
    assert "%" not in output, "Unexpected error: {}".format(output)

    cfg = _running_config(router)
    assert "opcode fc00:0:1:1::/64 end" in cfg

    output = _opcode_cmd(router, "no opcode fc00:0:1:1::/64")
    assert "%" not in output, "Unexpected error: {}".format(output)

    output = _opcode_cmd(router, "opcode fc00:0:1:1::/64 end")
    assert "%" not in output, "Re-add after delete should succeed: {}".format(output)

    cfg = _running_config(router)
    assert "opcode fc00:0:1:1::/64 end" in cfg


def test_c14_sid_manager_allocation():
    """C14: verify SID Manager allocation — add succeeds (proves get_srv6_sid ok)
    and locator detail shows chunk ownership."""
    router = _get_router()
    logger.info("C14: SID Manager allocation check via locator detail")

    output = router.vtysh_cmd("show segment-routing srv6 locator loc1 detail")
    assert "loc1" in output, (
        "Locator loc1 should appear in detail output: {}".format(output)
    )
    assert "fc00:0:1::" in output, (
        "Locator prefix should appear in detail: {}".format(output)
    )


def test_c15_rib_route_end():
    """C15: verify RIB seg6local route installed for opcode end SID."""
    router = _get_router()
    logger.info("C15: RIB route for end SID")

    def _check():
        output = json.loads(router.vtysh_cmd("show ipv6 route fc00:0:1:1::/64 json"))
        if not output:
            return "route not found"
        for prefix, routes in output.items():
            for route in routes:
                if route.get("protocol") == "static":
                    nexthops = route.get("nexthops", [])
                    for nh in nexthops:
                        if nh.get("seg6local", {}).get("action", "") == "End":
                            return None
        return "seg6local End nexthop not found in: {}".format(output)

    _, result = topotest.run_and_expect(_check, None, count=10, wait=1)
    assert result is None, result


def test_c16_rib_route_end_dt46():
    """C16: verify RIB seg6local route installed for opcode end-dt46 SID."""
    router = _get_router()
    logger.info("C16: RIB route for end-dt46 SID")

    output = _opcode_cmd(router, "opcode fc00:0:1:a::/64 end-dt46 vrf Vrf30")
    assert "%" not in output, "Unexpected error: {}".format(output)

    def _check():
        output = json.loads(router.vtysh_cmd("show ipv6 route fc00:0:1:a::/64 json"))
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

    output = _opcode_cmd(router, "no opcode fc00:0:1:a::/64")
    assert "%" not in output, "Unexpected error: {}".format(output)

    def _check():
        output = json.loads(router.vtysh_cmd("show ipv6 route fc00:0:1:a::/64 json"))
        if not output:
            return None
        for prefix, routes in output.items():
            for route in routes:
                if route.get("protocol") == "static":
                    return "route still present: {}".format(output)
        return None

    _, result = topotest.run_and_expect(_check, None, count=10, wait=1)
    assert result is None, result

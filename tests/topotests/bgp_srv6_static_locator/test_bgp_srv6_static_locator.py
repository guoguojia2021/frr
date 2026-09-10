#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_srv6_static_locator.py
#
# Copyright (c) 2025 by
# Alibaba Inc, Lingyu Zhang <hanyu.zly@alibaba-inc.com>
#

"""
test_bgp_srv6_static_locator.py:

bgpd resolves the per-VRF SRv6 service SID of an alibgp "srv6-locator WORD"
binding LOCALLY, from the static opcode SIDs zebra pushes down over
ZEBRA_SRV6_LOCATOR_SID_ADD/DEL.

It used to ask zebra with ZEBRA_SRV6_MANAGER_GET_SRV6_SID instead. That was a
self-exciting loop: the SID_NOTIFY reply landed in a handler that re-evaluated
every VRF, and each VRF without a SID re-issued a request. At ~2000 VRFs it
drove zebra to 21.87 GB RSS and hung vtysh. These tests pin the new behaviour
and, importantly, assert that the old ZAPI exchange no longer happens.

Setup (r1): locator loc1 = fc00:0:1::/48, block 32 / node 16 / func 16,
so the opcode WORD's 4th hextet is the function value:
  opcode 0:0:0:a::  end-dt46 vrf Vrf10 -> SID fc00:0:1:a::
  opcode 0:0:0:14:: end-dt46 vrf Vrf20 -> SID fc00:0:1:14::
  Vrf30 is bound to loc1 but has NO opcode -> must resolve to nothing, quietly.
locator loc2 = fc00:0:2::/48 has the same Vrf10/action opcode but no VRF is
initially bound to it, so rebinding Vrf10 to loc2 covers locator-scoped static
SID resolution.

Cases:
  - T1: SIDs for Vrf10/Vrf20 resolve at boot; Vrf30 resolves to nothing
  - T2: no GET_SRV6_SID / SID_NOTIFY is exchanged for static-locator VRFs
  - T3: adding an opcode at runtime resolves that VRF's SID incrementally
  - T4: removing an opcode withdraws the SID; re-adding restores it
  - T5: a VRF created only after config load still gets its SID (reboot race)
  - T6: rebinding to a cached locator resyncs static opcode SIDs
  - T7: zebra's own localsid route is not duplicated by a bgpd /128 route
  - T8: a VRF interface flap does not resurrect the bgpd /128 route
  - T9: deleting the locator withdraws every static SID
"""

import os
import sys
import re
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.zebra,
    pytest.mark.srv6,
]

SID_VRF10 = "fc00:0:1:a::"
SID_VRF10_LOC2 = "fc00:0:2:a::"
SID_VRF20 = "fc00:0:1:14::"
SID_VRF30 = "fc00:0:1:1e::"
SID_VRF40 = "fc00:0:1:28::"

# The ZAPI exchange this change is meant to eliminate for static-locator VRFs.
FORBIDDEN_ZAPI = ("ZEBRA_SRV6_MANAGER_GET_SRV6_SID", "ZEBRA_SRV6_SID_NOTIFY")


def setup_module(mod):
    tgen = Topogen({None: "r1"}, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.run("/bin/bash {}/{}/setup.sh".format(CWD, rname))
        router.load_frr_config("frr.conf")
    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def _get_router():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def _registered_sids(router):
    """SIDs bgpd has registered, from 'show bgp segment-routing srv6'."""
    output = router.vtysh_cmd("show bgp segment-routing srv6")
    return set(re.findall(r"^- sid: (\S+)", output, re.MULTILINE))


def _expect_sids(router, present=(), absent=(), count=20):
    def _check():
        sids = _registered_sids(router)
        for sid in present:
            if sid not in sids:
                return "missing {} (have {})".format(sid, sorted(sids))
        for sid in absent:
            if sid in sids:
                return "unexpected {} (have {})".format(sid, sorted(sids))
        return None

    _, result = topotest.run_and_expect(_check, None, count=count, wait=1)
    assert result is None, result


def _opcode_cmd_in_locator(router, locator, cmd):
    return router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "locator {}\n"
        "{}\n"
        "end".format(locator, cmd)
    )


def _opcode_cmd(router, cmd):
    """Run a command in the 'locator loc1' context."""
    return _opcode_cmd_in_locator(router, "loc1", cmd)


def _bgp_client_zapi_cmds(router):
    """Last Rcvd/Sent ZAPI command names for zebra's bgp client(s)."""
    output = router.vtysh_cmd("show zebra client")
    cmds = set()
    in_bgp = False
    for line in output.splitlines():
        if line.startswith("Client:"):
            in_bgp = "bgp" in line
            continue
        if not in_bgp:
            continue
        m = re.match(r"Last (?:Rcvd|Sent) Cmd:\s*(\S+)", line)
        if m:
            cmds.add(m.group(1))
    return cmds


def test_t1_static_sids_resolved_at_boot():
    """T1: Vrf10/Vrf20 resolve locally; Vrf30 has no opcode so resolves to nothing."""
    router = _get_router()
    logger.info("T1: static SIDs resolved from zebra-pushed opcode SIDs")
    _expect_sids(router, present=[SID_VRF10, SID_VRF20], absent=[SID_VRF30])


def test_t2_no_sid_request_or_notify():
    """T2: the GET_SRV6_SID / SID_NOTIFY round-trip must be gone.

    Sampled repeatedly: the storm we are fixing kept these two commands as the
    most recent ZAPI messages indefinitely, so if the old path were still in
    use a short poll would catch it.
    """
    router = _get_router()
    logger.info("T2: no GET_SRV6_SID / SID_NOTIFY for static-locator VRFs")

    seen = set()
    for _ in range(10):
        seen |= _bgp_client_zapi_cmds(router)
        topotest.sleep(0.5)

    offenders = seen & set(FORBIDDEN_ZAPI)
    assert not offenders, (
        "bgpd still uses the SID request/notify path for static-locator "
        "VRFs: {} (all seen: {})".format(sorted(offenders), sorted(seen))
    )


def test_t3_runtime_opcode_add_resolves_vrf():
    """T3: an opcode added at runtime is pushed and resolved incrementally."""
    router = _get_router()
    logger.info("T3: runtime opcode add resolves Vrf30")

    output = _opcode_cmd(router, "opcode 0:0:0:1e:: end-dt46 vrf Vrf30")
    assert "%" not in output, "opcode add rejected: {}".format(output)

    _expect_sids(router, present=[SID_VRF10, SID_VRF20, SID_VRF30])


def test_t4_opcode_delete_and_readd():
    """T4: withdrawing an opcode drops the SID; re-adding brings it back."""
    router = _get_router()
    logger.info("T4: opcode delete withdraws, re-add restores")

    _opcode_cmd(router, "no opcode 0:0:0:a::")
    _expect_sids(router, present=[SID_VRF20], absent=[SID_VRF10])

    output = _opcode_cmd(router, "opcode 0:0:0:a:: end-dt46 vrf Vrf10")
    assert "%" not in output, "opcode re-add rejected: {}".format(output)
    _expect_sids(router, present=[SID_VRF10, SID_VRF20])


def _zebra_locator_sids(router):
    """Full SIDs zebra has installed under loc1."""
    output = router.vtysh_cmd("show segment-routing srv6 locator loc1 detail")
    return set(re.findall(r"^- sid: (\S+?),", output, re.MULTILINE))


def test_t5_vrf_created_after_config_resolves_sid():
    """T5: a VRF that appears only after config load must still get its SID.

    This is the field failure at reboot: FRR parses frr.conf while the VRF
    devices do not exist yet, so zebra_srv6_opcode_add() defers every DT46
    opcode. Nothing in the config changes afterwards, so the only thing that can
    install the SID is the VRF-up retry, and the only thing that can hand it to
    bgpd is the push from that retry.
    """
    router = _get_router()
    logger.info("T5: Vrf40 is configured at boot but created afterwards")

    # Vrf40 has no device yet, so bgpd must not learn its opcode SID.
    _expect_sids(router, absent=[SID_VRF40], count=5)

    router.run("ip link add Vrf40 type vrf table 40")
    router.run("ip link set Vrf40 up")

    # bgpd must learn it, which only happens via the VRF-up push.
    _expect_sids(router, present=[SID_VRF40], count=30)


def test_t6_rebind_to_cached_locator_resyncs_static_sids():
    """T6: cache-hit locator binding still asks zebra to replay static SIDs."""
    router = _get_router()
    logger.info("T6: rebind to cached locator resyncs static SIDs")

    router.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65001 vrf Vrf10\n"
        "no srv6-locator loc1\n"
        "srv6-locator loc2\n"
        "end"
    )

    _expect_sids(router, present=[SID_VRF10_LOC2], absent=[SID_VRF10], count=30)

    router.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65001 vrf Vrf10\n"
        "no srv6-locator loc2\n"
        "srv6-locator loc1\n"
        "end"
    )
    _expect_sids(router, present=[SID_VRF10], absent=[SID_VRF10_LOC2], count=30)


def test_t7_static_sid_not_duplicated_by_bgp_localsid():
    """T7: zebra owns the mySID route; bgpd must not add its own /128 copy.

    vpn_leak_zebra_vrf_sid_update() used to hand the resolved SID back to zebra
    through zclient_send_localsid(), which hardcodes a /128 prefix and omits
    ZEBRA_FLAG_LOCAL_SID_ROUTE. zebra had already installed that SID at the
    format-derived length (/64 here: block 32 + node 16 + func 16), so the
    result was a second, non-FIB-bypassed BGP route that failed to install,
    plus a later delete for a dataplane key that had never been created.
    """
    router = _get_router()
    logger.info("T7: no bgpd /128 localsid route next to zebra's static SID")

    def _check():
        owned = router.vtysh_cmd("show ipv6 route {}/64".format(SID_VRF10))
        if "seg6local" not in owned:
            return "zebra's own localsid route is missing:\n{}".format(owned)

        dup = router.vtysh_cmd("show ipv6 route {}/128".format(SID_VRF10))
        if dup.strip() and "Network not in table" not in dup:
            return "bgpd still installs a /128 localsid route:\n{}".format(dup)

        return None

    _, result = topotest.run_and_expect(_check, None, count=20, wait=1)
    assert result is None, result


def test_t8_vrf_ifp_flap_does_not_resurrect_bgp_localsid():
    """T8: a VRF interface flap must not make bgpd re-announce the /128 localsid.

    bgp_ifp_down() withdrew the SID, which cleared tovpn_zebra_vrf_sid_last_sent
    but left tovpn_sid set. The postchange triggered by the interface coming
    back up therefore saw sid_diff() as true and re-announced the /128, so every
    flap cost one ADD/DEL round-trip. The same path also called
    bgp_zebra_release_srv6_sid() for a SID owned by zebra's opcode config, which
    zebra rejects with EC_ZEBRA_SM_DAEMON_MISMATCH because bgpd never issued the
    GET_SRV6_SID that would have put it in the SID's client_list.
    """
    router = _get_router()
    logger.info("T8: flapping Vrf10 must not resurrect the /128 localsid")

    router.run("ip link set Vrf10 down")
    topotest.sleep(2)
    router.run("ip link set Vrf10 up")

    def _check():
        owned = router.vtysh_cmd("show ipv6 route {}/64".format(SID_VRF10))
        if "seg6local" not in owned:
            return "zebra's own localsid route did not come back:\n{}".format(owned)

        dup = router.vtysh_cmd("show ipv6 route {}/128".format(SID_VRF10))
        if dup.strip() and "Network not in table" not in dup:
            return "the flap resurrected a bgpd /128 localsid route:\n{}".format(dup)

        return None

    _, result = topotest.run_and_expect(_check, None, count=30, wait=1)
    assert result is None, result

    sids = _registered_sids(router)
    assert SID_VRF10 in sids, "bgpd lost the static SID across the flap: {}".format(
        sorted(sids)
    )


def test_t9_locator_delete_withdraws_all():
    """T9: deleting the locator withdraws every static SID under it."""
    router = _get_router()
    logger.info("T9: locator delete withdraws all static SIDs")

    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        "srv6\n"
        "locators\n"
        "no locator loc1\n"
        "end"
    )

    _expect_sids(router, absent=[SID_VRF10, SID_VRF10_LOC2, SID_VRF20,
                                 SID_VRF30, SID_VRF40])

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
test_bgp_nht_srv6_service_route_count_changed.py

A nexthop-count change (BGP_NEXTHOP_COUNT_CHANGED) must not re-iterate an SRv6
service route. Such a route is steered by an SR-TE policy or carries an SRv6
SID, so which underlay members the nexthop resolved over does not decide its
bestpath outcome; re-running bgp_process() on it only churns a re-install into
zebra. Plain routes on the very same nexthop are the opposite case and must
still be re-iterated.

Both exemptions live in evaluate_paths():
  - bgp_nht.c gate 1 skips bgp_process() for paths with srv6_l3vpn/srv6_vpn
  - bgp_nht.c gate 2 skips BGP_PATH_IGP_CHANGED when the bnc tracks a service
    route (BGP_NEXTHOP_SRV6TE_VALID, or any path carrying an SRv6 attr)

r3 is the DUT. It learns three routes from r2, via r1, all of which land on the
same underlay nexthop 2001:db8:12::2:

  192.168.2.0/24    VPNv4 out of r2's vrf10, SRv6 SID + "extcommunity color
                    00:2". r1 does not next-hop-self, so on r3 it sits on
                    bnc(2001:db8:12::2/128, srte_color=2), which also gets
                    ZAPI_MESSAGE_SRTE from r3's color-2 policy. Service route.

  192.168.4.0/24    VPNv4 out of r2's vrf20. Same nexthop, same SAFI, but no
                    SRv6 locator and no color, so on r3 it sits on
                    bnc(2001:db8:12::2/128, srte_color=0). A VPN route that is
                    not a service route: it must still be re-iterated.

  2001:db8:100::1/128
                    IPv6 unicast off r2's loopback, reflected unchanged, so also
                    on bnc(2001:db8:12::2/128, srte_color=0). Plain control.

r3 reaches 2001:db8:12::2 through a 2-way ECMP static route. Deleting one of
the two members takes the resolved count 2 -> 1: both ends non-zero, which is
exactly what raises COUNT_CHANGED instead of CHANGED (bgp_nht.c).

Assertions, all on r3's bgpd.log past a watermark taken after convergence:

  A  anti-vacuity: the color-2 bnc really did receive COUNT_CHANGED. Without
     this the rest proves nothing.
  B  under test: 192.168.2.0/24 is NOT queued for bestpath -- the SRv6 service
     route was not re-iterated. One flap exercises both gates: the bnc is
     SRV6TE_VALID (gate 2) and the path carries srv6_l3vpn (gate 1).
  C  controls: 192.168.4.0/24 and 2001:db8:100::1/128 ARE both queued. They
     share the nexthop that moved, so B is not passing because nothing happened
     at all; and 192.168.4.0/24 shares the SAFI too, so B is not passing
     because the exemption was written too broadly.
  D  non-regression: all three routes stay valid and bestpath-selected, before
     the flap, across it, and after the ECMP member is restored.
"""

import os
import sys
import json
import time
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import required_linux_kernel_version
from lib.topolog import logger

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.esr,
    pytest.mark.srv6,
]

# The SRv6 service route: r2's vrf10 connected prefix, exported with an SRv6 SID
# and "extcommunity color 00:2".
VPN_PREFIX = "192.168.2.0/24"
VPN_RD = "65002:10"
# A VPN route that is not a service route: r2's vrf20 connected prefix, exported
# with no SRv6 locator and no color. Same nexthop and same SAFI as VPN_PREFIX.
VPN2_PREFIX = "192.168.4.0/24"
VPN2_RD = "65002:20"
# The control route: plain IPv6 unicast off r2's loopback, no SRv6, no color.
CTL_PREFIX = "2001:db8:100::1/128"
# Nexthop all three routes share on r3, and the ECMP member used to move its
# resolved count.
SHARED_NH = "2001:db8:12::2"
ECMP_MEMBER = "2001:db8:13::11"
# "NH update for %pFX(%d)(%u)(%u)(%s)" -> (ifindex)(srte_color)(backup_color).
# Matching on the color field is what pins assertion A to the service bnc.
COLOR2_BNC = "NH update for %s/128(0)(2)(0)" % SHARED_NH


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")

    tgen.add_router("c11")
    tgen.add_router("c12")
    tgen.add_router("c21")
    tgen.add_router("c22")
    tgen.add_router("c31")
    tgen.add_router("c32")

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "eth10", "eth10")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r3"], "eth1", "eth10")
    tgen.add_link(tgen.gears["r1"], tgen.gears["c11"], "eth2", "eth10")
    tgen.add_link(tgen.gears["r1"], tgen.gears["c12"], "eth3", "eth10")
    tgen.add_link(tgen.gears["r2"], tgen.gears["c21"], "eth1", "eth10")
    tgen.add_link(tgen.gears["r2"], tgen.gears["c22"], "eth2", "eth10")
    tgen.add_link(tgen.gears["r3"], tgen.gears["c31"], "eth1", "eth10")
    tgen.add_link(tgen.gears["r3"], tgen.gears["c32"], "eth2", "eth10")


def setup_module(mod):
    result = required_linux_kernel_version("5.15")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = Topogen(build_topo, mod.__name__)

    frrdir = tgen.config.get(tgen.CONFIG_SECTION, "frrdir")
    if not os.path.isfile(os.path.join(frrdir, "pathd")):
        pytest.skip("pathd daemon wasn't built in:" + frrdir)

    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_STATIC, os.path.join(CWD, "{}/staticd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_PATH, os.path.join(CWD, "{}/pathd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    for rname in ("r1", "r2", "r3"):
        gear = tgen.gears[rname]
        gear.run("sysctl net.vrf.strict_mode=1")
        gear.run("ip link add vrf10 type vrf table 10")
        gear.run("ip link set vrf10 up")
        gear.run("ip link add vrf20 type vrf table 20")
        gear.run("ip link set vrf20 up")

    tgen.gears["r1"].run("ip link set eth2 master vrf10")
    tgen.gears["r1"].run("ip link set eth3 master vrf20")
    tgen.gears["r2"].run("ip link set eth1 master vrf10")
    tgen.gears["r2"].run("ip link set eth2 master vrf20")
    tgen.gears["r3"].run("ip link set eth1 master vrf10")
    tgen.gears["r3"].run("ip link set eth2 master vrf20")

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _log_lines(router):
    return int(router.run("wc -l < bgpd.log").strip() or 0)


def _log_after(router, pattern, from_line):
    """grep bgpd.log from line `from_line` on; empty string means no match."""
    return router.run(
        'tail -n +{} bgpd.log | grep -- "{}"'.format(from_line, pattern)
    ).strip()


def _queued_pattern(prefix):
    """bgp_route.c logs "<prefix> queued into sub-queue <name>" from
    early_route_meta_queue_add()/other_route_meta_queue_add(), i.e. on every
    bgp_process() that actually schedules the node."""
    return "{} queued into sub-queue".format(prefix)


def _vpn_path(router, prefix, rd):
    """The path r2's `rd vpn export <rd>` produced. Selecting by RD matters:
    two VRFs can export the same prefix, and only one of them is SRv6 steered."""
    out = json.loads(router.vtysh_cmd("show bgp ipv4 vpn {} json".format(prefix)))
    paths = (out.get(rd) or {}).get("paths") or []
    return paths[0] if paths else {}


def _ctl_path(router):
    out = json.loads(router.vtysh_cmd("show bgp ipv6 unicast {} json".format(CTL_PREFIX)))
    for paths in out.values():
        if isinstance(paths, list) and paths:
            return paths[0]
    return {}


def _ecmp_width(router):
    out = json.loads(router.vtysh_cmd("show ipv6 route 2001:db8:12::/64 json"))
    for entries in out.values():
        if entries:
            return len(entries[0].get("nexthops", []))
    return 0


def _routes_best(router):
    """None when all three routes are valid and bestpath-selected, else why not.
    Shared by the baseline check and the post-flap non-regression check so the
    two cannot drift apart."""
    for label, path in (
        (VPN_PREFIX, _vpn_path(router, VPN_PREFIX, VPN_RD)),
        (VPN2_PREFIX, _vpn_path(router, VPN2_PREFIX, VPN2_RD)),
        (CTL_PREFIX, _ctl_path(router)),
    ):
        if not path.get("valid") or not path.get("bestpath", {}).get("overall"):
            return "{} not best/valid: {}".format(label, path)
    return None


def _diagnose(router, from_line):
    logger.info("---- diagnostics: bgpd.log from line %d ----", from_line)
    logger.info(router.run("tail -n +{} bgpd.log | grep -c .".format(from_line)))
    logger.info(router.run("tail -n +{} bgpd.log | grep -- 'NH update for'".format(from_line)))
    logger.info(router.run("tail -n +{} bgpd.log | grep -- 'eval path'".format(from_line)))
    logger.info(router.run("tail -n +{} bgpd.log | grep -- 'queued into sub-queue'".format(from_line)))
    logger.info("---- show bgp nexthop ----")
    logger.info(router.vtysh_cmd("show bgp nexthop"))
    for prefix in (VPN_PREFIX, VPN2_PREFIX):
        logger.info("---- show bgp ipv4 vpn %s ----", prefix)
        logger.info(router.vtysh_cmd("show bgp ipv4 vpn {}".format(prefix)))
    logger.info("---- show bgp ipv6 unicast %s ----", CTL_PREFIX)
    logger.info(router.vtysh_cmd("show bgp ipv6 unicast {}".format(CTL_PREFIX)))
    logger.info("---- show ipv6 route 2001:db8:12::/64 ----")
    logger.info(router.vtysh_cmd("show ipv6 route 2001:db8:12::/64"))


def test_bgp_nht_srv6_service_route_count_changed():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]

    # ---- baseline: all three routes converged, ECMP is 2 wide --------------
    def _baseline():
        why = _routes_best(router)
        if why:
            return why
        width = _ecmp_width(router)
        if width != 2:
            return "expected 2-way ECMP to 2001:db8:12::/64, got {}".format(width)
        return None

    logger.info("waiting for baseline convergence on r3")
    _, result = topotest.run_and_expect(_baseline, None, count=40, wait=1)
    if result is not None:
        _diagnose(router, 1)
        pytest.fail("baseline not reached: {}".format(result))

    # Prove the bestpath debug filters really match all three dests, otherwise
    # assertion B below would pass no matter what the code did.
    for prefix in (VPN_PREFIX, VPN2_PREFIX, CTL_PREFIX):
        assert _log_after(router, _queued_pattern(prefix), 1), (
            "'debug bgp bestpath {}' never logged a queue-add during "
            "convergence; the assertions below would be vacuous".format(prefix)
        )

    # bgp_process_internal() early-returns when BGP_NODE_PROCESS_SCHEDULED is
    # already set, so the watermark is only meaningful once r3 has quiesced.
    time.sleep(2)
    watermark = _log_lines(router) + 1
    logger.info("baseline converged, log watermark at line %d", watermark)

    # ---- flap: drop one ECMP member, 2 -> 1 --------------------------------
    logger.info("removing ECMP member %s on r3", ECMP_MEMBER)
    router.vtysh_cmd(
        """
        configure terminal
         no ipv6 route 2001:db8:12::/64 {}
        """.format(
            ECMP_MEMBER
        )
    )

    def _width_one():
        width = _ecmp_width(router)
        return None if width == 1 else "ECMP width is {}, want 1".format(width)

    _, result = topotest.run_and_expect(_width_one, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, watermark)
        pytest.fail("ECMP flap did not take effect: {}".format(result))

    # A: the color-2 (service) bnc got COUNT_CHANGED -- the trigger fired.
    def _count_changed_on_color2():
        hit = _log_after(router, COLOR2_BNC, watermark)
        for line in hit.splitlines():
            if "CountChanged" in line:
                logger.info("assertion A hit: %s", line.strip())
                return None
        return "no COUNT_CHANGED on {} yet".format(COLOR2_BNC)

    _, result = topotest.run_and_expect(_count_changed_on_color2, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, watermark)
        pytest.fail(
            "the color-2 nexthop cache never saw BGP_NEXTHOP_COUNT_CHANGED, so "
            "nothing below tests the exemption: {}".format(result)
        )

    # C: both controls on the same nexthop ARE re-iterated. VPN2_PREFIX is the
    # stronger one -- same nexthop and same SAFI as the exempt route, so if it
    # goes quiet too then the exemption was written too broadly rather than
    # correctly.
    def _controls_requeued():
        missing = []
        for prefix in (VPN2_PREFIX, CTL_PREFIX):
            hit = _log_after(router, _queued_pattern(prefix), watermark)
            if hit:
                logger.info("assertion C hit (%s): %s", prefix, hit.splitlines()[0].strip())
            else:
                missing.append(prefix)
        if missing:
            return "not queued for bestpath: {}".format(", ".join(missing))
        return None

    _, result = topotest.run_and_expect(_controls_requeued, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, watermark)
        pytest.fail(
            "a control route was not re-iterated either, so the exemption is not "
            "what kept the service route quiet: {}".format(result)
        )

    # evaluate_paths() logs its header before walking the paths and
    # bgp_process() queues synchronously, so by the time A and C have landed the
    # verdict for the service route is already in the log.
    time.sleep(1)

    # B: the SRv6 service route was NOT re-iterated.
    vpn_queued = _log_after(router, _queued_pattern(VPN_PREFIX), watermark)
    if vpn_queued:
        _diagnose(router, watermark)
        pytest.fail(
            "nexthop count moved 2->1 and the SRv6 service route was "
            "re-iterated anyway:\n{}".format(vpn_queued)
        )
    logger.info("assertion B holds: %s was not re-queued", VPN_PREFIX)

    # D: nothing about any route's outcome changed.
    def _still_best():
        return _routes_best(router)

    _, result = topotest.run_and_expect(_still_best, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, watermark)
        pytest.fail("flap changed route selection: {}".format(result))

    # ---- restore -----------------------------------------------------------
    logger.info("restoring ECMP member %s on r3", ECMP_MEMBER)
    router.vtysh_cmd(
        """
        configure terminal
         ipv6 route 2001:db8:12::/64 {}
        """.format(
            ECMP_MEMBER
        )
    )

    def _restored():
        width = _ecmp_width(router)
        if width != 2:
            return "ECMP width is {}, want 2".format(width)
        return _still_best()

    _, result = topotest.run_and_expect(_restored, None, count=30, wait=1)
    if result is not None:
        _diagnose(router, watermark)
        pytest.fail("restore did not converge: {}".format(result))
    logger.info("restored to 2-way ECMP, both routes still best/valid")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
test_bgp_nht_srv6_service_route_refresh_triggers.py

A VPN route steered by SR-TE / carrying an SRv6 SID must be re-iterated only
when something that can actually change its bestpath outcome changed. What the
underlay resolved over is not one of those things; whether the policy is valid,
and whether the nexthop is reachable at all, are.

bgp_process_nexthop_update() classifies a zebra nexthop update into four bits
(bgp_nexthop.h): CHANGED 0x1, METRIC_CHANGED 0x2, MACIP_CHANGED 0x4,
COUNT_CHANGED 0x8. evaluate_paths() then re-queues a path on a validity flip, on
METRIC_CHANGED, on CHANGED, or on COUNT_CHANGED -- and the last one is exempted
for service routes, twice over:

  gate 1, bgp_nht.c:1817-1818
                          per-path, the COUNT_CHANGED term of the bgp_process()
                          condition; skipped when the path carries
                          srv6_l3vpn / srv6_vpn
  gate 2, bgp_nht.c:1748  per-bnc, skips BGP_PATH_IGP_CHANGED when
                          bgp_bnc_tracks_service_route() -- the bnc is
                          SRV6TE_VALID / SRV6_BACKUPTE_VALID, or any path on it
                          carries an SRv6 attribute

There is also a third guard, bgp_nht.c:890: the nexthop identity loop escalates
COUNT_CHANGED to CHANGED when an incoming nexthop has no match in the cached
list. That loop only walks the incoming list, so it fires when a member is
*added* and never when one is removed -- which is why the grow direction below
is a separate case from the shrink direction, and the only one that reaches the
guard at all.

r3 is the DUT. Both of its BGP sessions are loopback-based, and r1 reflects
without next-hop-self, so all three routes r2 exports arrive on r3 with the same
nexthop: r2's loopback 2001:db8:2:2::1. r3 recurses that over a four-way ECMP
static, one member per data-plane link to r1:

  192.168.2.0/24    r2 vrf10, SRv6 SID + "extcommunity color 00:1 00:2".
                    On r3 it sits on bnc(2001:db8:2:2::1/128, srte_color=2,
                    srte_backup_color=1). The service route.
  192.168.4.0/24    r2 vrf20, no locator, no color. Same nexthop, same SAFI,
                    bnc(2001:db8:2:2::1/128, srte_color=0). A VPN route that is
                    not a service route: it must keep being re-iterated.
  2001:db8:100::1/128
                    r2's other loopback, carried by plain BGP IPv6 unicast. Same
                    colorless bnc.

Peering over loopbacks is what makes the trigger an interface shutdown rather
than a static-route edit, and r3's links are split into two groups so that the
shutdown only ever moves the recursion:

  eth0       control plane, carries the r1<->r3 session, never touched. r3's
             route to r1's loopback is a static over this link alone.
  eth1..eth4 four parallel data planes, each one an ECMP member of the static to
             2001:db8:2:2::1/128.

Shutting one data plane therefore deactivates exactly one nexthop member while
every session stays up: the routes under test are re-resolved, not withdrawn.
Shutting all four takes the resolved count to zero with the session still alive,
which is the reachability flip -- on a single-link topology that same flip could
only be produced by tearing the session down with it.

Observation. bnc->change_flags is zeroed again at the end of evaluate_paths()
(bgp_nht.c:1852) and a skipped bgp_process() leaves no trace, so no show command
can answer "was this route re-iterated". Two log points are used instead, behind
a watermark taken after r3 has quiesced:

  bgp_nht.c:1588    "NH update for %pFX(%d)(%u)(%u)(%s) - flags 0x%x(%s)
                     chgflags 0x%x(%s)- evaluate paths"
  bgp_route.c:4713  "<prefix> queued into sub-queue <name>", gated by
                     "debug bgp bestpath <prefix>"

The chgflags are parsed as hex, never as the decoded words: the decoder emits
"CountChanged ", which contains "Changed " as a substring.

Cases, in the order pytest runs them:

  1/2  policy color 2 / color 1 installed      CHANGED, service route refreshed
  3    shut eth2, eth3, eth4 (4 -> 3 -> 2 -> 1)
                                               COUNT_CHANGED only, not refreshed
  4    no shutdown, back (1 -> 2 -> 3 -> 4)    COUNT_CHANGED only, not refreshed
  5    all four planes shut, then back         CHANGED, refreshed, validity flips
  6    policy color 2 removed                  CHANGED, service route refreshed

The policies are installed by the test rather than being in r3/frr.conf, and
are never re-added once removed. zebra links a colored RNH to a policy only
while that policy object lives: zebra_sr_policy_delete_by_prefix() fini()s the
policy's nht list and frees it, zebra_free_sr_table() then drops the whole
per-color table, and the RNH is left on no list. A recreated policy starts with
an empty nht list and its fresh root's is empty too, so
zebra_srte_evaluate_rn_nexthops() finds nothing to notify and bgpd never hears
that the policy came back. Starting with the policies absent and tearing them
down last is what lets one run observe both directions of the flip.

Only color 2 gets removed, for a second reason: freeing the policy object leaves
rnh->policy and rnh->backup_policy pointing at it, and nothing clears them, so a
second delete in the same run reaches zebra_rnh_remove_from_srte_table() ->
rnh_srte_list_del(&rnh->policy->nht, rnh) and reads freed memory. That costs no
coverage: BACKUP_VALID going down takes the same comparison branch case 2
already takes going up.

r3 keeps no VRF instance on purpose. Importing the VPN routes locally would put
a second dest for 192.168.2.0/24 behind the same "debug bgp bestpath" filter,
and a queue-add from that dest would satisfy the "was refreshed" assertions for
the wrong reason.
"""

import json
import os
import re
import sys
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
    pytest.mark.staticd,
    pytest.mark.esr,
    pytest.mark.srv6,
]

# The SRv6 + color service route, out of r2's vrf10.
VPN_PREFIX = "192.168.2.0/24"
VPN_RD = "65002:10"
# A VPN route that is not a service route, out of r2's vrf20: same nexthop and
# same SAFI as VPN_PREFIX, no SRv6 locator and no color.
VPN2_PREFIX = "192.168.4.0/24"
VPN2_RD = "65002:20"
# Plain IPv6 unicast off r2's loopback.
CTL_PREFIX = "2001:db8:100::1/128"

# Nexthop all three routes share on r3: r2's loopback, which r3 recurses over a
# four-way ECMP static, one member per data plane.
NH = "2001:db8:2:2::1"
# eth0 is the control plane and is deliberately not here: shutting it would
# reset the very session the routes under test arrive on.
DATA_PLANES = ["eth1", "eth2", "eth3", "eth4"]
# (resolved width after the step, plane to shut or un-shut). eth1 stays up
# through both walks, so the count only crosses zero in the flip case -- the one
# case that is supposed to cross it.
SHRINK_STEPS = [(3, "eth2"), (2, "eth3"), (1, "eth4")]
GROW_STEPS = [(2, "eth4"), (3, "eth3"), (4, "eth2")]

PRIMARY_COLOR = 2
BACKUP_COLOR = 1
# color -> (segment-list name, candidate-path preference)
POLICIES = {PRIMARY_COLOR: ("c", 300), BACKUP_COLOR: ("b", 200)}

# "NH update for %pFX(%d)(%u)(%u)(%s)" -> (ifindex)(srte_color)(backup_color).
SERVICE_BNC = "NH update for %s/128(0)(%d)(%d)" % (NH, PRIMARY_COLOR, BACKUP_COLOR)

CHG_CHANGED = 0x1
CHG_COUNT = 0x8

# Emitted purely off BGP_NEXTHOP_SRV6TE_VALID / _SRV6_BACKUPTE_VALID on the
# path's bnc (bgp_route.c:12379) and not gated on "bgp bestpath
# nexthop-resolved tunnel", so they read the ZAPI_MESSAGE_SRTE bits directly.
TUNNEL_KEY = "Relay-Nexthop(tunnel)"
BACKUP_TUNNEL_KEY = "Relay-Nexthop(backup-tunnel)"

_CHGFLAGS_RE = re.compile(r"chgflags 0x([0-9a-fA-F]+)\(")


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")

    # c21/c22 only exist so r2's vrf10/vrf20 interfaces have a peer: without one
    # the interfaces do not come up and "redistribute connected" never produces
    # 192.168.2.0/24 / 192.168.4.0/24.
    tgen.add_router("c21")
    tgen.add_router("c22")

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "eth10", "eth10")
    tgen.add_link(tgen.gears["r2"], tgen.gears["c21"], "eth1", "eth10")
    tgen.add_link(tgen.gears["r2"], tgen.gears["c22"], "eth2", "eth10")

    # Control plane: the r1<->r3 session, and the only link the test never
    # touches.
    tgen.add_link(tgen.gears["r1"], tgen.gears["r3"], "eth0", "eth0")
    # Four parallel data planes, each one an ECMP member of r3's static to
    # 2001:db8:2:2::1/128.
    for plane in DATA_PLANES:
        tgen.add_link(tgen.gears["r1"], tgen.gears["r3"], plane, plane)


# Every router gets one unified frr.conf. The per-daemon <daemon>.conf files are
# read by each daemon at startup, and the "ipv6 route" lines this test cannot do
# without are YANG commands owned by mgmtd (static_vty.c installs them only under
# INCLUDE_MGMTD_CMDDEFS_ONLY, i.e. in mgmtd's copy of static_vty.c, not in
# staticd's). mgmtd reads those files from an event that waits on its front-end
# connection coming up (mgmt_vty.c mgmt_config_read_in), so whether a given line
# is accepted depends on startup ordering. Applying the config through vtysh
# after every daemon is up removes that dependency.
DAEMONS = {
    "r1": [TopoRouter.RD_ZEBRA, TopoRouter.RD_STATIC, TopoRouter.RD_BGP],
    "r2": [TopoRouter.RD_ZEBRA, TopoRouter.RD_STATIC, TopoRouter.RD_BGP],
    "r3": [
        TopoRouter.RD_ZEBRA,
        TopoRouter.RD_STATIC,
        TopoRouter.RD_BGP,
        TopoRouter.RD_PATH,
    ],
    "c21": [TopoRouter.RD_ZEBRA],
    "c22": [TopoRouter.RD_ZEBRA],
}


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
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            daemons=[(daemon, None) for daemon in DAEMONS[rname]],
        )

    # Only r2 runs VRFs. They must exist before the daemons start, otherwise
    # zebra binds eth1/eth2 to the default VRF and the VPN export has no
    # connected prefix to pick up.
    r2 = tgen.gears["r2"]
    r2.run("sysctl net.vrf.strict_mode=1")
    r2.run("ip link add vrf10 type vrf table 10")
    r2.run("ip link set vrf10 up")
    r2.run("ip link add vrf20 type vrf table 20")
    r2.run("ip link set vrf20 up")
    r2.run("ip link set eth1 master vrf10")
    r2.run("ip link set eth2 master vrf20")

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


# ---------------------------------------------------------------------------
# observation helpers
# ---------------------------------------------------------------------------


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


def _bnc_chgflags(router, bnc_key, from_line):
    """Every chgflags value `bnc_key` logged since `from_line`, oldest first.

    Parsed as hex rather than matched against the decoded words because
    bgp_nexthop_dump_bnc_change_flags() renders COUNT_CHANGED as "CountChanged",
    which contains "Changed".
    """
    values = []
    for line in _log_after(router, bnc_key, from_line).splitlines():
        match = _CHGFLAGS_RE.search(line)
        if match:
            values.append(int(match.group(1), 16))
    return values


def _hexes(values):
    return "[" + ", ".join("0x%x" % v for v in values) + "]"


def _json(router, command):
    out = router.vtysh_cmd(command).strip()
    return json.loads(out) if out else {}


def _vpn_path(router, prefix, rd):
    """The path r2's `rd vpn export <rd>` produced. Selecting by RD matters:
    two VRFs can export the same prefix, and only one of them is SRv6 steered."""
    rd_map = _json(router, "show bgp ipv4 vpn {} json".format(prefix))
    paths = (rd_map.get(rd) or {}).get("paths") or []
    return paths[0] if paths else {}


def _ctl_path(router):
    for paths in _json(
        router, "show bgp ipv6 unicast {} json".format(CTL_PREFIX)
    ).values():
        if isinstance(paths, list) and paths:
            return paths[0]
    return {}


def _service_path(router):
    return _vpn_path(router, VPN_PREFIX, VPN_RD)


def _ecmp_width(router):
    """How many data planes NH currently resolves over.

    internalNextHopActiveNum, not len(nexthops): an admin-shut plane leaves its
    member in the array with only NEXTHOP_FLAG_ACTIVE cleared -- zebra's
    nexthop_active_check() deactivates in place rather than unlinking -- so the
    array stays four entries long however many planes are down.
    """
    for entries in _json(router, "show ipv6 route {}/128 json".format(NH)).values():
        if entries:
            return entries[0].get("internalNextHopActiveNum", 0)
    return 0


def _tunnel_flags(router):
    """(primary TE valid, backup TE valid) as bgpd reports them."""
    path = _service_path(router)
    return TUNNEL_KEY in path, BACKUP_TUNNEL_KEY in path


def _watermark(router):
    """A log position taken after r3 has quiesced.

    bgp_process_internal() returns early when BGP_NODE_PROCESS_SCHEDULED is
    already set, so a watermark taken mid-churn would let a queue-add caused by
    convergence be attributed to the trigger under test.
    """
    time.sleep(2)
    line = _log_lines(router) + 1
    logger.info("log watermark at line %d", line)
    return line


# ---------------------------------------------------------------------------
# state helpers
# ---------------------------------------------------------------------------


def _set_plane(router, plane, up):
    """Admin-shut or un-shut one of r3's data planes.

    Issued on r3, where the recursion lives, so one shutdown deactivates exactly
    one nexthop member of the static to NH/128. It cannot disturb anything else:
    the r1<->r3 session rides eth0, and r2 is reached through r1.
    """
    router.vtysh_cmd(
        "configure terminal\ninterface {}\n{}shutdown\nexit\nexit\n".format(
            plane, "no " if up else ""
        )
    )


def _set_policy(router, color, up):
    """Install or remove the SR-TE policy at `color`, endpoint NH.

    Removal is final: see the module docstring for why a deleted policy cannot
    usefully be created again.
    """
    name, preference = POLICIES[color]
    if up:
        router.vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               policy color {} endpoint {}
                candidate-path preference {} name {} explicit segment-list {} weight 1
               exit
              exit
             exit
            exit
            """.format(
                color, NH, preference, name, name
            )
        )
    else:
        router.vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               no policy color {} endpoint {}
              exit
             exit
            exit
            """.format(
                color, NH
            )
        )


def _routes_best(router):
    """None when all three routes are valid and bestpath-selected, else why not.
    Shared by every non-regression check so they cannot drift apart."""
    for label, path in (
        (VPN_PREFIX, _service_path(router)),
        (VPN2_PREFIX, _vpn_path(router, VPN2_PREFIX, VPN2_RD)),
        (CTL_PREFIX, _ctl_path(router)),
    ):
        if not path.get("valid") or not path.get("bestpath", {}).get("overall"):
            return "{} not best/valid: {}".format(label, path)
    return None


def _converge(router, ctx, width=4, primary=False, backup=False):
    """Wait for the state the next step starts from, or fail with diagnostics."""

    def _ready():
        why = _routes_best(router)
        if why:
            return why
        got = _ecmp_width(router)
        if got != width:
            return "{}/128 resolves over {} nexthop(s), want {}".format(
                NH, got, width
            )
        got_primary, got_backup = _tunnel_flags(router)
        if got_primary != primary:
            return "{} is {}, want {}".format(TUNNEL_KEY, got_primary, primary)
        if got_backup != backup:
            return "{} is {}, want {}".format(BACKUP_TUNNEL_KEY, got_backup, backup)
        return None

    _, result = topotest.run_and_expect(_ready, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, 1)
        pytest.fail("{}: state not reached: {}".format(ctx, result))


def _expect_width(router, width, watermark, step):
    """Wait for the trigger to have taken effect before asserting anything about
    it. Every walk step needs this, and the assertions that follow are only
    meaningful once the resolved count has actually settled on `width`."""

    def _settled():
        got = _ecmp_width(router)
        if got != width:
            return "{}/128 resolves over {} nexthop(s), want {}".format(NH, got, width)
        return None

    _, result = topotest.run_and_expect(_settled, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, watermark)
        pytest.fail("{}: {}".format(step, result))


def _diagnose(router, from_line):
    logger.info("---- diagnostics: bgpd.log from line %d ----", from_line)
    logger.info(
        router.run(
            "tail -n +{} bgpd.log | grep -- 'NH update for'".format(from_line)
        )
    )
    logger.info(
        router.run(
            "tail -n +{} bgpd.log | grep -- 'queued into sub-queue'".format(from_line)
        )
    )
    logger.info("---- show bgp nexthop ----")
    logger.info(router.vtysh_cmd("show bgp nexthop"))
    logger.info("---- show sr-te policy ----")
    logger.info(router.vtysh_cmd("show sr-te policy"))
    for prefix in (VPN_PREFIX, VPN2_PREFIX):
        logger.info("---- show bgp ipv4 vpn %s ----", prefix)
        logger.info(router.vtysh_cmd("show bgp ipv4 vpn {}".format(prefix)))
    logger.info("---- show bgp ipv6 unicast %s ----", CTL_PREFIX)
    logger.info(router.vtysh_cmd("show bgp ipv6 unicast {}".format(CTL_PREFIX)))
    logger.info("---- data plane state ----")
    logger.info(router.run("ip -br link"))
    logger.info("---- show ipv6 route %s/128 ----", NH)
    logger.info(router.vtysh_cmd("show ipv6 route {}/128".format(NH)))


# ---------------------------------------------------------------------------
# assertions
# ---------------------------------------------------------------------------


def _assert_refreshed(router, prefix, from_line, ctx):
    def _queued():
        hit = _log_after(router, _queued_pattern(prefix), from_line)
        if hit:
            logger.info(
                "%s: %s re-queued: %s", ctx, prefix, hit.splitlines()[0].strip()
            )
            return None
        return "{} was not queued for bestpath".format(prefix)

    _, result = topotest.run_and_expect(_queued, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, from_line)
        pytest.fail("{}: {}".format(ctx, result))


def _assert_not_refreshed(router, prefix, from_line, ctx):
    # evaluate_paths() logs its header before walking the paths and
    # bgp_process() queues synchronously, so once the trigger itself has been
    # observed the verdict for this prefix is already in the log.
    time.sleep(1)
    hit = _log_after(router, _queued_pattern(prefix), from_line)
    if hit:
        _diagnose(router, from_line)
        pytest.fail("{}: {} was re-iterated:\n{}".format(ctx, prefix, hit))
    logger.info("%s: %s was not re-queued", ctx, prefix)


def _assert_changed(router, from_line, ctx):
    """The service bnc saw BGP_NEXTHOP_CHANGED -- the refresh trigger fired."""

    def _changed():
        seen = _bnc_chgflags(router, SERVICE_BNC, from_line)
        for value in seen:
            if value & CHG_CHANGED:
                logger.info("%s: service bnc chgflags 0x%x", ctx, value)
                return None
        return "no CHANGED on {} yet (saw {})".format(SERVICE_BNC, _hexes(seen))

    _, result = topotest.run_and_expect(_changed, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, from_line)
        pytest.fail(
            "{}: the service nexthop cache never saw BGP_NEXTHOP_CHANGED, so "
            "nothing below tests the refresh: {}".format(ctx, result)
        )


def _assert_count_changed_only(router, from_line, ctx):
    """The service bnc saw COUNT_CHANGED and never CHANGED.

    Without the second half this would not pin the exemption down: CHANGED also
    re-queues a service route (bgp_nht.c:1816 has no service-route exemption),
    so a step that silently escalated to CHANGED would still show a refresh and
    the "not refreshed" assertion below would be testing nothing.
    """

    def _count_only():
        seen = _bnc_chgflags(router, SERVICE_BNC, from_line)
        if not seen:
            return "no nexthop update on {} yet".format(SERVICE_BNC)
        escalated = [v for v in seen if v & CHG_CHANGED]
        if escalated:
            return "BGP_NEXTHOP_CHANGED on {}: {}".format(
                SERVICE_BNC, _hexes(escalated)
            )
        if not any(v & CHG_COUNT for v in seen):
            return "no COUNT_CHANGED on {} yet (saw {})".format(
                SERVICE_BNC, _hexes(seen)
            )
        logger.info("%s: service bnc chgflags %s", ctx, _hexes(seen))
        return None

    _, result = topotest.run_and_expect(_count_only, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, from_line)
        pytest.fail("{}: {}".format(ctx, result))


def _assert_tunnel(router, primary, backup, from_line, ctx):
    def _flags():
        got_primary, got_backup = _tunnel_flags(router)
        if got_primary != primary:
            return "{} is {}, want {}".format(TUNNEL_KEY, got_primary, primary)
        if got_backup != backup:
            return "{} is {}, want {}".format(BACKUP_TUNNEL_KEY, got_backup, backup)
        return None

    _, result = topotest.run_and_expect(_flags, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, from_line)
        pytest.fail("{}: {}".format(ctx, result))


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------


def test_service_route_refreshed_on_primary_te_up():
    """bgp_nht.c:785 -- PRIMARY_VALID going up is a change, so refresh."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]
    ctx = "primary TE up"

    _converge(router, "baseline", width=4, primary=False, backup=False)

    # Pin the bnc key before relying on it: if the color ecommunity order in
    # r2/bgpd.conf were reversed, backup color would be 0, SERVICE_BNC would
    # never appear in the log, and every assertion below would be vacuous.
    assert _log_after(router, SERVICE_BNC, 1), (
        "{} never appeared in bgpd.log, so the service route is not on the "
        "colored nexthop cache the assertions read".format(SERVICE_BNC)
    )

    # Prove the bestpath debug filters really match all three dests, otherwise
    # the "was not refreshed" assertions would pass no matter what the code did.
    for prefix in (VPN_PREFIX, VPN2_PREFIX, CTL_PREFIX):
        assert _log_after(router, _queued_pattern(prefix), 1), (
            "'debug bgp bestpath {}' never logged a queue-add during "
            "convergence; the assertions below would be vacuous".format(prefix)
        )

    watermark = _watermark(router)
    _set_policy(router, PRIMARY_COLOR, True)

    _assert_changed(router, watermark, ctx)
    _assert_refreshed(router, VPN_PREFIX, watermark, ctx)
    _assert_tunnel(router, True, False, watermark, ctx)
    _converge(router, ctx, width=4, primary=True, backup=False)


def test_service_route_refreshed_on_backup_te_up():
    """bgp_nht.c:783-785 -- BACKUP_VALID going up is a change too.

    The backup bit is driven by a separate policy at the backup color:
    zebra_evaluate_rnh_by_srte() looks up rnh->srte_backup_color on its own and
    zebra_rnh_store_in_srte_table() hangs the RNH off that policy's backup_nht
    list. "backup hot-standby" is not involved -- it only injects a hidden
    preference-0 candidate into one policy and changes the encoded segment list,
    not the bit bgpd sees.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]
    ctx = "backup TE up"

    _converge(router, ctx, width=4, primary=True, backup=False)

    watermark = _watermark(router)
    _set_policy(router, BACKUP_COLOR, True)

    _assert_changed(router, watermark, ctx)
    _assert_refreshed(router, VPN_PREFIX, watermark, ctx)
    _assert_tunnel(router, True, True, watermark, ctx)
    _converge(router, ctx, width=4, primary=True, backup=True)


def test_service_route_not_refreshed_on_ecmp_shrink():
    """4 -> 3 -> 2 -> 1: COUNT_CHANGED at every step, service route untouched."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]

    _converge(router, "shrink", width=4, primary=True, backup=True)

    for width, plane in SHRINK_STEPS:
        step = "shrink 4->{}".format(width)
        logger.info("%s: shutting data plane %s", step, plane)
        watermark = _watermark(router)
        _set_plane(router, plane, False)
        _expect_width(router, width, watermark, step)

        _assert_count_changed_only(router, watermark, step)
        # Both controls share the nexthop that moved, so a quiet log would mean
        # nothing happened at all rather than the exemption working; VPN2_PREFIX
        # shares the SAFI too, so it going quiet as well would mean the
        # exemption was written too broadly rather than correctly.
        _assert_refreshed(router, VPN2_PREFIX, watermark, step)
        _assert_refreshed(router, CTL_PREFIX, watermark, step)
        _assert_not_refreshed(router, VPN_PREFIX, watermark, step)
        _converge(router, step, width=width, primary=True, backup=True)


def test_service_route_not_refreshed_on_ecmp_grow():
    """1 -> 2 -> 3 -> 4: the direction that reaches the bgp_nht.c:890 guard.

    The nexthop identity loop at bgp_nht.c:893 walks the incoming list against
    the cached one and raises CHANGED for anything unmatched. A removed member
    produces no unmatched incoming nexthop, so the shrink direction never gets
    there; an added member always does. Without the service_count_moved guard at
    bgp_nht.c:890 every grow step would escalate COUNT_CHANGED to CHANGED, which
    bgp_nht.c:1816 honours unconditionally, and the service route would be
    re-iterated on interface up but not on the matching down.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]

    _converge(router, "grow", width=1, primary=True, backup=True)

    for width, plane in GROW_STEPS:
        step = "grow 1->{}".format(width)
        logger.info("%s: un-shutting data plane %s", step, plane)
        watermark = _watermark(router)
        _set_plane(router, plane, True)
        _expect_width(router, width, watermark, step)

        _assert_count_changed_only(router, watermark, step)
        _assert_refreshed(router, VPN2_PREFIX, watermark, step)
        _assert_refreshed(router, CTL_PREFIX, watermark, step)
        _assert_not_refreshed(router, VPN_PREFIX, watermark, step)
        _converge(router, step, width=width, primary=True, backup=True)


def test_service_route_refreshed_on_nexthop_valid_flip():
    """bgp_nht.c:763 -- the resolved count crossing zero is a change, so refresh.

    Both ends of the comparison have to be non-zero for COUNT_CHANGED; taking
    the nexthop from 4 to 0 and back is the reachability flip the exemption is
    explicitly not supposed to swallow.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]

    _converge(router, "valid flip", width=4, primary=True, backup=True)

    for up, width in ((False, 0), (True, 4)):
        step = "valid flip -> {}".format(width)
        logger.info(
            "%s: %s all four data planes", step, "un-shutting" if up else "shutting"
        )
        watermark = _watermark(router)
        for plane in DATA_PLANES:
            _set_plane(router, plane, up)
        _expect_width(router, width, watermark, step)

        _assert_changed(router, watermark, step)
        _assert_refreshed(router, VPN_PREFIX, watermark, step)
        # The controls sit on the colorless bnc over the same nexthop, so they
        # crossing zero too is what proves the nexthop really went away rather
        # than the service route being re-queued for some unrelated reason.
        _assert_refreshed(router, VPN2_PREFIX, watermark, step)
        _assert_refreshed(router, CTL_PREFIX, watermark, step)

        def _validity():
            valid = _service_path(router).get("valid")
            want = bool(width)
            if valid != want:
                return "{} valid is {}, want {}".format(VPN_PREFIX, valid, want)
            return _routes_best(router) if width else None

        _, result = topotest.run_and_expect(_validity, None, count=20, wait=1)
        if result is not None:
            _diagnose(router, watermark)
            pytest.fail("{}: {}".format(step, result))


def test_service_route_refreshed_on_primary_te_down():
    """bgp_nht.c:785 -- PRIMARY_VALID going down is a change, so refresh.

    Removing color 1 as well would dereference the policy object this just
    freed, so this is the last teardown of the run.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]
    ctx = "primary TE down"

    _converge(router, ctx, width=4, primary=True, backup=True)

    watermark = _watermark(router)
    _set_policy(router, PRIMARY_COLOR, False)

    _assert_changed(router, watermark, ctx)
    _assert_refreshed(router, VPN_PREFIX, watermark, ctx)
    _assert_tunnel(router, False, True, watermark, ctx)

    # What the run tore down is gone by design; what must still hold is that no
    # step along the way changed any route's outcome.
    _converge(router, "final", width=4, primary=False, backup=True)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
test_bgp_nht_srv6_two_nexthops.py

The sibling module in this directory covers when a single SRv6 service route is
re-iterated on a nexthop update. It does so with one MP nexthop, and with an
SR-TE policy installed on it -- which means bgp_bnc_tracks_service_route()
(bgp_nht.c:697) only ever matched on its first clause, the
BGP_NEXTHOP_SRV6TE_VALID / _SRV6_BACKUPTE_VALID test. Its second clause, the
walk over bnc->paths looking for srv6_l3vpn / srv6_vpn, was never reached, even
though the comment right above the function says exactly why it has to be there:

    the paths have to be walked because a colorless bnc can still carry SRv6
    service routes

This module builds that bnc. Two exporters, r2 and r4, both put 192.168.2.0/24
into the VPN table under the same RD 65002:10, each stamped with its own MP
nexthop and its own SRv6 SID. r1 reflects without next-hop-self, so r3 ends up
with two paths for one dest:

  path A   MP nexthop 2001:db8:2:2::1   SID fd00:201:2021:fff3:fff::
           recursed over a four-way ECMP static, out eth1..eth4
  path B   MP nexthop 2001:db8:4:4::1   SID fd00:201:2022:fff3:fff::
           recursed over a two-way ECMP static, out eth5, eth6

No TE policy is installed anywhere and r3 does not even run pathd, so neither
nexthop cache can ever become SRV6TE_VALID. When the test moves eth5/eth6 and
bgpd has to decide whether the resulting COUNT_CHANGED may re-iterate path B,
the only thing that can answer "this cache tracks a service route" is the path
walk at bgp_nht.c:705.

Two control routes keep the negative assertions honest. Both are exported by r2
alone, so both sit on the *other* cache, over 2001:db8:2:2::1:

  192.168.4.0/24        r2 vrf20, same SAFI, no SRv6 locator, no SID
  2001:db8:100::1/128   r2's second loopback, plain IPv6 unicast

That cache is colorless too, and it carries path A -- so it is itself a
service-route cache by the same clause. It is nonetheless a different cache,
recursing over a disjoint set of interfaces, and moving eth5/eth6 has to leave
it with no zebra update at all. The sibling module is the exact mirror image:
there, COUNT_CHANGED lands on the cache the controls share, and the controls
*are* re-queued while only the service route is exempted. Together the two
pin the exemption down as per-cache rather than as a global bestpath shutdown.

Three properties of the code decide the shape of the topology, and each one is
something the test would silently get wrong without:

1. bgp_path_info_srv6_cmp_compatible() (bgp_route.c:826, called at :951 with
   "if (ret >= 0) return ret;") settles the comparison from the TE flags on the
   two caches before AS-path length is ever consulted. A policy on one nexthop
   and not the other would make path A unconditionally best and multipath
   unreachable. Hence: no policies.

2. bgp_attr_is_srv6() differing between the two paths sets cannot_multipath
   (bgp_route.c:955), and stage 11 then refuses to call them equal -- "one is
   srv6 while the other is not" (:1601). Hence r4 needs a locator of its own;
   a SID-less second exporter could never multipath.

3. A reflector announces only its selected path: subgroup_announce_action()
   calls subgroup_announce_check() once, for BGP_PATH_SELECTED (bgp_route.c:3889).
   Hence "neighbor 2001:db8:3:3::1 addpath-tx-all-paths" under r1's
   address-family ipv4 vpn, which makes subgrp_announce_addpath_best_selected()
   (bgp_updgrp_adv.c:138) walk every path in the dest instead. Addpath RX is
   advertised for every activated AFI/SAFI unless "neighbor disable-addpath-rx"
   is set (bgp_open.c:1921), so r3 needs no configuration for it.

Bestpath arithmetic. Both paths are locally originated, so each leaves its
exporter with an empty AS-path and picks up r4's/r2's 65002 once when r1
receives it over eBGP; the iBGP reflection to r3 changes nothing. Both arrive as
"65002", stage 4 ties, and stage 11 (bgp_route.c:1627, peer sort IBGP) calls
aspath_cmp() -- an equality predicate, bgp_aspath.c:2273 -- which returns 1, so
paths_eq is set. bgp_mp_list_add() dedups by nexthop (:3839), and the two
nexthops differ, so both paths land on the multipath list. iBGP multipath is on
by default for every AFI/SAFI (bgpd.c:3691) and "maximum-paths ibgp" is not even
installable in the VPN AF.

Adding "set as-path prepend 65002" to r4's export route-map makes path B
"65002 65002". Stage 4 then returns a winner (:1347), paths_eq stays 0, and the
two paths become primary/backup. That is the forced-bestpath phase, and it needs
no TE policy to produce it. Editing a route-map that "route-map vpn export"
already references does re-export: route_map_event_hook -> bgp_route_map_event
-> bgp_route_map_mark_update starts bm->rmap_update_timer at
RMAP_DEFAULT_UPDATE_TIMER = 5 s (bgpd.h:161), which fires
bgp_route_map_process_update_cb -> vpn_policy_routemap_event (bgp_routemap.c:4987)
-> vpn_policy_routemap_update (bgp_mplsvpn.c:3380), withdrawing everything and
re-exporting it. Every wait below covers those five seconds.

Neither exporter configures "import vpn". RT 0:10 matches both ways, and
vpn_leak_from_vrf_update() exports whatever sits in the VRF's BGP RIB -- so with
import enabled each router would pull in the other's copy of 192.168.2.0/24 and
re-export it under its own SID.

Observation is the same as in the sibling module: bnc->change_flags is zeroed at
the end of evaluate_paths() (bgp_nht.c:1852) and a skipped bgp_process() leaves
no trace, so no show command can answer "was this route re-iterated". Two log
points are read instead, from behind a watermark taken after r3 quiesced:

  bgp_nht.c:1588    "NH update for %pFX(%d)(%u)(%u)(%s) - flags 0x%x(%s)
                     chgflags 0x%x(%s)- evaluate paths"
  bgp_route.c:4713  "<prefix> queued into sub-queue <name>", gated by
                     "debug bgp bestpath <prefix>"

Both caches here are colorless, so their keys differ only in the prefix:
(0)(0)(0) is (ifindex)(srte_color)(backup_color) in both cases. The chgflags are
parsed as hex, never as the decoded words: the decoder renders COUNT_CHANGED as
"CountChanged", which contains "Changed".

Path selection in JSON also has to change. The sibling module reads paths[0],
which with two paths would pick one of them arbitrarily. bgp_route.c:12589 sets
"multipath" on every BGP_PATH_MULTIPATH *and* on a BGP_PATH_SELECTED path whose
dest has more than one multipath member, and :12614 sets "bestpath"/"overall" on
exactly one, so:

  multipath phase      both paths carry "multipath", one carries "overall"
  primary/backup phase neither carries "multipath", one carries "overall"

Which of the two nexthops a path sits on cannot be read from the JSON at all.
bgp_route.c:11991-11996 branches on the dest prefix family, and for AF_INET +
SAFI_MPLS_VPN it prints attr->mp_nexthop_global_in as %pI4 unconditionally, so
a VPNv4 route whose MP nexthop is IPv6 reports nexthops[0].ip as 0.0.0.0; the
%pI6 branch at :12054 belongs to the IPv6 SAFIs. "remoteSid" (:12800) is
printed correctly, and each exporter has its own locator, so the SID's locator
prefix identifies the exporter -- and the exporter's loopback is exactly the
nexthop r1 reflected, since r1 runs no next-hop-self on any SAFI.

Cases, in the order pytest runs them:

  1  baseline                       two paths, disjoint interfaces, multipath
  2  prepend on r4                  primary/backup, A best
  3  prepend off                    back to multipath
  4  shut eth6        (B 2 -> 1)    COUNT_CHANGED only, nothing re-iterated
  5  no shut eth6     (B 1 -> 2)    COUNT_CHANGED only -- the guard case
  6  shut eth5+eth6   (B 2 -> 0)    CHANGED, service route re-iterated, controls not
  7  shut eth1..eth4  (A 4 -> 0)    CHANGED, service route *and* both controls

Case 5 is the one that would break if bgp_nht.c:890 went away. The nexthop
identity loop at :893 walks the incoming list against the cached one and raises
CHANGED for anything unmatched; a removed member produces no unmatched incoming
nexthop, so the shrink direction of case 4 never gets there, but an added member
always does. service_count_moved (:799) short-circuits that loop for caches that
track a service route, and here it can only be true through the path walk.

Cases 6 and 7 re-iterate but do not invalidate the VPN routes, and that is not
an oversight in the test. evaluate_paths() branches on the SAFI at :1675: a
SAFI_MPLS_VPN path only follows its cache when the cache carries an srte_color
or srte_backup_color, and otherwise gets bnc_is_valid_nexthop = true outright
(:1687, "avoid not redistributing mpls vpn routes"). The colour comes from the
Color extended community on the received route (:410-415,
ecommunity_select_color_ex) and becomes part of the cache key, which is why
every key in this module reads (0)(0)(0) -- no exporter attaches a colour, so
both caches are colourless and both service routes are on the BE side of that
branch. 2001:db8:100::1/128 is SAFI_UNICAST, takes the else at :1688, and is
the one route that really does flip. Case 7 leans on that: it is the proof the
CHANGED update did work rather than merely being queued.

r3 keeps no VRF instance, for the same reason as the sibling module: importing
the VPN routes locally would put a second dest for 192.168.2.0/24 behind the
same "debug bgp bestpath" filter, and a queue-add from that dest would satisfy
the "was refreshed" assertions for the wrong reason.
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

# Both exporters put this prefix into the VPN table under this RD, so r3 sees
# two paths for one dest.
VPN_PREFIX = "192.168.2.0/24"
VPN_RD = "65002:10"
# Exported by r2 alone: same SAFI as VPN_PREFIX, no SID, and on the other
# nexthop cache.
VPN2_PREFIX = "192.168.4.0/24"
VPN2_RD = "65002:20"
# Plain IPv6 unicast off r2's second loopback. Also r2-only, also on the other
# cache.
CTL_PREFIX = "2001:db8:100::1/128"

# The two MP nexthops. Each is recursed over its own ECMP static on r3, and the
# two member sets do not overlap, so moving one cache leaves the other with no
# zebra update at all.
NH_A = "2001:db8:2:2::1"
NH_B = "2001:db8:4:4::1"

PLANES_A = ["eth1", "eth2", "eth3", "eth4"]
PLANES_B = ["eth5", "eth6"]
IFACES_A = set(PLANES_A)
IFACES_B = set(PLANES_B)

# Locator prefix of each exporter, fd00:201:202N::/48. Different by
# construction: two paths carrying the same locator would not prove they came
# from two different routers.
#
# This is what identifies a path, because the JSON of "show bgp ipv4 vpn"
# cannot report an IPv6 MP nexthop: bgp_route.c:11991-11996 branches on the
# dest prefix family, and for AF_INET + SAFI_MPLS_VPN it prints
# attr->mp_nexthop_global_in as %pI4 unconditionally -- 0.0.0.0 whenever the
# real nexthop is IPv6. The %pI6 branch at :12054 is unreachable from this
# SAFI. The SID is printed correctly (:12800), so it stands in for the
# nexthop. Matching on the locator prefix rather than the whole SID keeps the
# test independent of where the opcode's function bits land.
LOC_A = "fd00:201:2021"
LOC_B = "fd00:201:2022"

# AS prepended onto path B to force the primary/backup phase.
PREPEND_AS = "65002"

# "NH update for %pFX(%d)(%u)(%u)(%s)" -> (ifindex)(srte_color)(backup_color).
# Neither cache has a color here, so the prefix is all that tells them apart.
BNC_A = "NH update for {}/128(0)(0)(0)".format(NH_A)
BNC_B = "NH update for {}/128(0)(0)(0)".format(NH_B)

CHG_CHANGED = 0x1
CHG_COUNT = 0x8

_CHGFLAGS_RE = re.compile(r"chgflags 0x([0-9a-fA-F]+)\(")

# Router name -> config directory. The directories are prefixed so that this
# module and the sibling one can live in the same topotest directory without
# either of them touching the other's files.
CONF_DIRS = {
    "r1": "nh2-r1",
    "r2": "nh2-r2",
    "r3": "nh2-r3",
    "r4": "nh2-r4",
    "c21": "nh2-c21",
    "c22": "nh2-c22",
    "c41": "nh2-c41",
}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")
    tgen.add_router("r4")

    # c21/c22/c41 only exist so the exporters' VRF interfaces have a peer:
    # without one the interfaces do not come up and "redistribute connected"
    # never produces the prefixes under test.
    tgen.add_router("c21")
    tgen.add_router("c22")
    tgen.add_router("c41")

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "eth10", "eth10")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r4"], "eth11", "eth10")
    tgen.add_link(tgen.gears["r2"], tgen.gears["c21"], "eth1", "eth10")
    tgen.add_link(tgen.gears["r2"], tgen.gears["c22"], "eth2", "eth10")
    tgen.add_link(tgen.gears["r4"], tgen.gears["c41"], "eth1", "eth10")

    # Control plane: the r1<->r3 session, and the only link the test never
    # touches.
    tgen.add_link(tgen.gears["r1"], tgen.gears["r3"], "eth0", "eth0")
    for plane in PLANES_A + PLANES_B:
        tgen.add_link(tgen.gears["r1"], tgen.gears["r3"], plane, plane)


# Every router gets one unified frr.conf, for the same reason as the sibling
# module: the "ipv6 route" lines this test cannot do without are YANG commands
# owned by mgmtd (static_vty.c installs them only under
# INCLUDE_MGMTD_CMDDEFS_ONLY), and mgmtd reads per-daemon config files from an
# event that waits on its front-end connection coming up (mgmt_vty.c
# mgmt_config_read_in), so whether a given line is accepted depends on startup
# ordering. Applying the config through vtysh after every daemon is up removes
# that dependency.
#
# No pathd anywhere: a TE policy would let bgp_route.c:826 decide the comparison
# before AS-path length, and the whole point here is a colorless cache.
DAEMONS = {
    "r1": [TopoRouter.RD_ZEBRA, TopoRouter.RD_STATIC, TopoRouter.RD_BGP],
    "r2": [TopoRouter.RD_ZEBRA, TopoRouter.RD_STATIC, TopoRouter.RD_BGP],
    "r3": [TopoRouter.RD_ZEBRA, TopoRouter.RD_STATIC, TopoRouter.RD_BGP],
    "r4": [TopoRouter.RD_ZEBRA, TopoRouter.RD_STATIC, TopoRouter.RD_BGP],
    "c21": [TopoRouter.RD_ZEBRA],
    "c22": [TopoRouter.RD_ZEBRA],
    "c41": [TopoRouter.RD_ZEBRA],
}


def setup_module(mod):
    result = required_linux_kernel_version("5.15")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(CONF_DIRS[rname])),
            daemons=[(daemon, None) for daemon in DAEMONS[rname]],
        )

    # The VRFs must exist before the daemons start, otherwise zebra binds
    # eth1/eth2 to the default VRF and the VPN export has no connected prefix to
    # pick up.
    r2 = tgen.gears["r2"]
    r2.run("sysctl net.vrf.strict_mode=1")
    r2.run("ip link add vrf10 type vrf table 10")
    r2.run("ip link set vrf10 up")
    r2.run("ip link add vrf20 type vrf table 20")
    r2.run("ip link set vrf20 up")
    r2.run("ip link set eth1 master vrf10")
    r2.run("ip link set eth2 master vrf20")

    r4 = tgen.gears["r4"]
    r4.run("sysctl net.vrf.strict_mode=1")
    r4.run("ip link add vrf10 type vrf table 10")
    r4.run("ip link set vrf10 up")
    r4.run("ip link set eth1 master vrf10")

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


def _vpn_paths(router, prefix, rd):
    """Every path for `prefix` under `rd`, in RIB order.

    Both paths of VPN_PREFIX share one dest -- the RD is part of the dest prefix,
    and bgp_show_path_info() appends every path of that dest to a single "paths"
    array -- so this returns two entries, not one per exporter.
    """
    rd_map = _json(router, "show bgp ipv4 vpn {} json".format(prefix))
    return (rd_map.get(rd) or {}).get("paths") or []


def _service_paths(router):
    return _vpn_paths(router, VPN_PREFIX, VPN_RD)


def _ctl_paths(router):
    for paths in _json(
        router, "show bgp ipv6 unicast {} json".format(CTL_PREFIX)
    ).values():
        if isinstance(paths, list):
            return paths
    return []


def _path_sid(path):
    """The SRv6 SID this path was exported with, or None if it carries none.

    bgp_route.c:12800 emits "remoteSid" for any path whose attr has srv6_l3vpn
    or srv6_vpn, which both of these do -- each exporter stamps its own
    locator's End.DT46 SID at export time (bgp_mplsvpn.c:2122).
    """
    return path.get("remoteSid")


def _path_nexthop(path):
    """Which of the two nexthops under test `path` sits on.

    Derived from the SID's locator, not read from the JSON "nexthops" array:
    for AF_INET + SAFI_MPLS_VPN bgp_route.c:11991-11996 prints
    attr->mp_nexthop_global_in as %pI4 unconditionally, which is 0.0.0.0
    whenever the MP nexthop is IPv6. Each exporter has its own locator, so the
    locator prefix identifies the exporter, and the exporter's loopback is the
    nexthop r1 reflected without next-hop-self.
    """
    sid = _path_sid(path) or ""
    for prefix, nexthop in ((LOC_A, NH_A), (LOC_B, NH_B)):
        if sid.startswith(prefix + ":"):
            return nexthop
    return None


def _is_selected(path):
    """Selected for forwarding, i.e. on the multipath list or the overall best.

    bgp_route.c:12589 sets "multipath" on BGP_PATH_MULTIPATH *and* on a
    BGP_PATH_SELECTED path whose dest has more than one multipath member, so in
    the multipath phase both paths report it and in the primary/backup phase
    neither does.
    """
    return bool(path.get("multipath")) or bool(
        path.get("bestpath", {}).get("overall")
    )


def _best_nexthop(router):
    for path in _service_paths(router):
        if path.get("bestpath", {}).get("overall"):
            return _path_nexthop(path)
    return None


def _selected_nexthops(router):
    return {_path_nexthop(p) for p in _service_paths(router) if _is_selected(p)}


def _multipath_count(router):
    return len([p for p in _service_paths(router) if p.get("multipath")])


def _ecmp_width(router, nexthop):
    """How many planes `nexthop` currently resolves over.

    internalNextHopActiveNum, not len(nexthops): an admin-shut plane leaves its
    member in the array with only NEXTHOP_FLAG_ACTIVE cleared -- zebra's
    nexthop_active_check() deactivates in place rather than unlinking -- so the
    array stays full length however many planes are down.
    """
    for entries in _json(router, "show ipv6 route {}/128 json".format(nexthop)).values():
        if entries:
            return entries[0].get("internalNextHopActiveNum", 0)
    return 0


def _active_interfaces(router, nexthop):
    """Outgoing interface names `nexthop` currently resolves over.

    "interfaceName" comes from lib/nexthop.c:1337/1351 and "active" from :1397,
    which only emits it when NEXTHOP_FLAG_ACTIVE is set.
    """
    for entries in _json(router, "show ipv6 route {}/128 json".format(nexthop)).values():
        if entries:
            return {
                nh.get("interfaceName")
                for nh in (entries[0].get("nexthops") or [])
                if nh.get("active")
            }
    return set()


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
    one nexthop member of one of the two statics. It cannot disturb anything
    else: the r1<->r3 session rides eth0, and both exporters are reached through
    r1.
    """
    router.vtysh_cmd(
        "configure terminal\ninterface {}\n{}shutdown\nexit\nexit\n".format(
            plane, "no " if up else ""
        )
    )


def _set_prepend(router, on):
    """Add or remove "set as-path prepend 65002" under r4's export route-map.

    Editing a route-map that "route-map vpn export" already references re-exports
    the VRF, but not immediately: the detour goes through bm->rmap_update_timer,
    which bgp_route_map_mark_update() sets to RMAP_DEFAULT_UPDATE_TIMER = 5 s
    (bgpd.h:161) before bgp_route_map_process_update_cb() reaches
    vpn_policy_routemap_event(). The _converge() that follows has to cover those
    five seconds, which is why it waits longer than the sibling module's.
    """
    router.vtysh_cmd(
        "configure terminal\nroute-map sr4 permit 10\n{}set as-path prepend {}\nexit\nexit\n".format(
            "" if on else "no ", PREPEND_AS
        )
    )


def _routes_best_for(router, valid):
    """None when every route named in `valid` has exactly one valid best path.

    Written over the whole path list rather than paths[0] because VPN_PREFIX has
    two of them and only one may carry "overall".
    """
    for label, paths in (
        (VPN_PREFIX, _service_paths(router)),
        (VPN2_PREFIX, _vpn_paths(router, VPN2_PREFIX, VPN2_RD)),
        (CTL_PREFIX, _ctl_paths(router)),
    ):
        if label not in valid:
            continue
        if not paths:
            return "{} has no path at all".format(label)
        best = [p for p in paths if p.get("bestpath", {}).get("overall")]
        if len(best) != 1:
            return "{} has {} bestpath(s), want exactly 1".format(label, len(best))
        if not best[0].get("valid"):
            return "{} best is not valid: {}".format(label, best[0])
    return None


ALL_ROUTES = (VPN_PREFIX, VPN2_PREFIX, CTL_PREFIX)


def _routes_best(router):
    """None when all three routes have exactly one valid best path, else why not.
    Shared by every non-regression check so they cannot drift apart."""
    return _routes_best_for(router, ALL_ROUTES)


def _all_service_paths_valid(router):
    """None when VPN_PREFIX has both of its paths and both are valid, else why not.

    _routes_best_for() only looks at the one path carrying "overall", so it would
    pass just as happily with the other path invalid. On a colorless bnc that
    cannot happen -- evaluate_paths() forces bnc_is_valid_nexthop = true for every
    SAFI_MPLS_VPN path whose bnc carries no srte_color and no srte_backup_color
    (bgp_nht.c:1675-1687) -- which is precisely the claim worth asserting.
    """
    paths = _service_paths(router)
    if len(paths) != 2:
        return "{} has {} path(s), want 2".format(VPN_PREFIX, len(paths))
    invalid = sorted(str(_path_nexthop(p)) for p in paths if not p.get("valid"))
    if invalid:
        return "{} has an invalid path on {}".format(VPN_PREFIX, invalid)
    return None


def _converge(router, ctx, width_a=4, width_b=2, multipath=2, selected=None,
              all_valid=False):
    """Wait for the state the next step starts from, or fail with diagnostics."""

    def _ready():
        why = _routes_best(router)
        if why:
            return why
        for nexthop, width in ((NH_A, width_a), (NH_B, width_b)):
            got = _ecmp_width(router, nexthop)
            if got != width:
                return "{}/128 resolves over {} nexthop(s), want {}".format(
                    nexthop, got, width
                )
        got = _multipath_count(router)
        if got != multipath:
            return "{} path(s) carry the multipath flag, want {}".format(got, multipath)
        if selected is not None:
            got = _selected_nexthops(router)
            if got != selected:
                return "selected nexthops are {}, want {}".format(got, selected)
        if all_valid:
            why = _all_service_paths_valid(router)
            if why:
                return why
        return None

    _, result = topotest.run_and_expect(_ready, None, count=30, wait=1)
    if result is not None:
        _diagnose(router, 1)
        pytest.fail("{}: state not reached: {}".format(ctx, result))


def _expect_width(router, nexthop, width, watermark, step):
    """Wait for the trigger to have taken effect before asserting anything about
    it. The assertions that follow are only meaningful once the resolved count
    has actually settled on `width`."""

    def _settled():
        got = _ecmp_width(router, nexthop)
        if got != width:
            return "{}/128 resolves over {} nexthop(s), want {}".format(
                nexthop, got, width
            )
        return None

    _, result = topotest.run_and_expect(_settled, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, watermark)
        pytest.fail("{}: {}".format(step, result))


def _diagnose(router, from_line):
    logger.info("---- diagnostics: bgpd.log from line %d ----", from_line)
    logger.info(
        router.run("tail -n +{} bgpd.log | grep -- 'NH update for'".format(from_line))
    )
    logger.info(
        router.run(
            "tail -n +{} bgpd.log | grep -- 'queued into sub-queue'".format(from_line)
        )
    )
    logger.info("---- show bgp nexthop ----")
    logger.info(router.vtysh_cmd("show bgp nexthop"))
    for prefix in (VPN_PREFIX, VPN2_PREFIX):
        logger.info("---- show bgp ipv4 vpn %s ----", prefix)
        logger.info(router.vtysh_cmd("show bgp ipv4 vpn {}".format(prefix)))
    logger.info("---- show bgp ipv6 unicast %s ----", CTL_PREFIX)
    logger.info(router.vtysh_cmd("show bgp ipv6 unicast {}".format(CTL_PREFIX)))
    logger.info("---- addpath negotiation with r1 ----")
    logger.info(router.vtysh_cmd("show bgp neighbor 2001:db8:1:1::1"))
    logger.info("---- data plane state ----")
    logger.info(router.run("ip -br link"))
    for nexthop in (NH_A, NH_B):
        logger.info("---- show ipv6 route %s/128 ----", nexthop)
        logger.info(router.vtysh_cmd("show ipv6 route {}/128".format(nexthop)))


# ---------------------------------------------------------------------------
# assertions
# ---------------------------------------------------------------------------


def _assert_refreshed(router, prefix, from_line, ctx):
    def _queued():
        hit = _log_after(router, _queued_pattern(prefix), from_line)
        if hit:
            logger.info("%s: %s re-queued: %s", ctx, prefix, hit.splitlines()[0].strip())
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


def _assert_changed(router, bnc_key, from_line, ctx):
    """The cache saw BGP_NEXTHOP_CHANGED -- the refresh trigger fired."""

    def _changed():
        seen = _bnc_chgflags(router, bnc_key, from_line)
        for value in seen:
            if value & CHG_CHANGED:
                logger.info("%s: %s chgflags 0x%x", ctx, bnc_key, value)
                return None
        return "no CHANGED on {} yet (saw {})".format(bnc_key, _hexes(seen))

    _, result = topotest.run_and_expect(_changed, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, from_line)
        pytest.fail(
            "{}: {} never saw BGP_NEXTHOP_CHANGED, so nothing below tests the "
            "refresh: {}".format(ctx, bnc_key, result)
        )


def _assert_count_changed_only(router, bnc_key, from_line, ctx):
    """The cache saw COUNT_CHANGED and never CHANGED.

    Without the second half this would not pin the exemption down: CHANGED also
    re-queues a service route (bgp_nht.c:1816 has no service-route exemption),
    so a step that silently escalated to CHANGED would still show a refresh and
    the "not refreshed" assertions below would be testing nothing.
    """

    def _count_only():
        seen = _bnc_chgflags(router, bnc_key, from_line)
        if not seen:
            return "no nexthop update on {} yet".format(bnc_key)
        escalated = [v for v in seen if v & CHG_CHANGED]
        if escalated:
            return "BGP_NEXTHOP_CHANGED on {}: {}".format(bnc_key, _hexes(escalated))
        if not any(v & CHG_COUNT for v in seen):
            return "no COUNT_CHANGED on {} yet (saw {})".format(bnc_key, _hexes(seen))
        logger.info("%s: %s chgflags %s", ctx, bnc_key, _hexes(seen))
        return None

    _, result = topotest.run_and_expect(_count_only, None, count=20, wait=1)
    if result is not None:
        _diagnose(router, from_line)
        pytest.fail("{}: {}".format(ctx, result))


def _assert_bnc_silent(router, bnc_key, from_line, ctx):
    """No nexthop update at all on `bnc_key` since the watermark.

    This is what makes the COUNT_CHANGED cases mean something. The two caches
    recurse over disjoint interfaces, so moving one of them has to leave the
    other with no zebra update whatsoever -- and if it did get one, the "was not
    re-queued" assertions on the routes sitting there would be passing for the
    wrong reason.
    """
    time.sleep(1)
    hit = _log_after(router, bnc_key, from_line)
    if hit:
        _diagnose(router, from_line)
        pytest.fail(
            "{}: {} logged a nexthop update it should not have:\n{}".format(
                ctx, bnc_key, hit
            )
        )
    logger.info("%s: %s stayed silent", ctx, bnc_key)


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------


def test_two_nexthops_installed_and_disjoint():
    """Baseline, and the anti-vacuity gate for every case below.

    Nothing further down is worth reading unless two paths for one dest really
    are installed here, on two nexthops that resolve over disjoint interfaces.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]

    _converge(router, "baseline", width_a=4, width_b=2, multipath=2)

    paths = _service_paths(router)
    assert len(paths) == 2, (
        "{} / {} has {} path(s), want 2: r1 is only reflecting its selected "
        "path, so addpath-tx-all-paths is not in effect".format(
            VPN_PREFIX, VPN_RD, len(paths)
        )
    )
    assert {_path_nexthop(p) for p in paths} == {NH_A, NH_B}, (
        "the two paths do not carry the two nexthops under test: {}".format(
            [_path_nexthop(p) for p in paths]
        )
    )
    assert all(p.get("valid") for p in paths), "a path is not valid: {}".format(paths)
    assert _multipath_count(router) == 2, (
        "only {} path(s) carry the multipath flag; the two paths are being "
        "compared apart instead of being called equal".format(
            _multipath_count(router)
        )
    )
    assert _selected_nexthops(router) == {NH_A, NH_B}

    # Both paths carry a SID, and one from each exporter's locator. A SID on
    # only one of them would set cannot_multipath (bgp_route.c:1601); the same
    # locator on both would not prove they came from two different exporters.
    sids = sorted(_path_sid(p) for p in paths)
    assert sids and all(s for s in sids), (
        "a path carries no SID at all, so srv6_l3vpn did not survive the "
        "export: {}".format(paths)
    )
    assert {_path_sid(p)[: len(LOC_A)] for p in paths} == {LOC_A, LOC_B}, (
        "the paths do not carry one SID from each exporter locator {} / {}: "
        "{}".format(LOC_A, LOC_B, sids)
    )

    # Addpath really is what delivered them: bgp_route.c:12821 reports the
    # received addpath ID per path, and it is 0 on a path that arrived without
    # one.
    for path in paths:
        assert path.get("addpathRxId", 0) > 0, (
            "{} arrived without an addpath RX id, so it is not the second path "
            "r1 sent: {}".format(_path_nexthop(path), path)
        )

    # The property the whole module rests on: the two recursions leave r3 over
    # different interfaces. Asserted as equality against the wiring, not as an
    # empty intersection -- an empty set intersected with an empty set is also
    # empty, and that would pass for exactly the reason it must not.
    for nexthop, ifaces in ((NH_A, IFACES_A), (NH_B, IFACES_B)):
        assert _active_interfaces(router, nexthop) == ifaces, (
            "{}/128 resolves over {}, want {}".format(
                nexthop, _active_interfaces(router, nexthop), ifaces
            )
        )
    assert not (IFACES_A & IFACES_B)

    nexthops = router.vtysh_cmd("show bgp nexthop")
    for nexthop in (NH_A, NH_B):
        assert nexthop in nexthops, "{} has no nexthop cache on r3".format(nexthop)

    # Both cache keys and all three bestpath filters have to have produced
    # output during convergence, otherwise the negative assertions below would
    # pass no matter what the code did.
    for bnc_key in (BNC_A, BNC_B):
        assert _log_after(router, bnc_key, 1), (
            "{} never appeared in bgpd.log, so the assertions reading that cache "
            "are vacuous".format(bnc_key)
        )
    for prefix in (VPN_PREFIX, VPN2_PREFIX, CTL_PREFIX):
        assert _log_after(router, _queued_pattern(prefix), 1), (
            "'debug bgp bestpath {}' never logged a queue-add during "
            "convergence; the assertions below would be vacuous".format(prefix)
        )


def test_prepend_makes_nexthop_a_sole_best():
    """The forced primary/backup phase, produced without any TE policy.

    "set as-path prepend 65002" on r4's export makes path B "65002 65002"
    against path A's "65002", so stage 4 (bgp_route.c:1305) returns a winner and
    paths_eq is never set. Stage 0 (:951) is not what decides this -- with no
    policy anywhere both caches are TE-invalid and it returns -1.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]
    r4 = tgen.gears["r4"]
    ctx = "prepend on"

    _converge(router, ctx, width_a=4, width_b=2, multipath=2)

    logger.info("%s: adding set as-path prepend %s to r4's export", ctx, PREPEND_AS)
    _set_prepend(r4, True)

    # Both paths stay installed and valid; only their relationship changes. If
    # the re-export had withdrawn one of them instead, _routes_best() inside
    # _converge() would have caught it.
    _converge(router, ctx, width_a=4, width_b=2, multipath=0, selected={NH_A})
    assert _best_nexthop(router) == NH_A, (
        "{}: best nexthop is {}, want {}".format(ctx, _best_nexthop(router), NH_A)
    )
    assert len(_service_paths(router)) == 2, (
        "{}: the prepend dropped a path instead of demoting it".format(ctx)
    )


def test_prepend_removed_restores_multipath():
    """Back to the multipath phase, which every remaining case starts from.

    Also the other direction of the re-export path: removing a set clause fires
    the same route_map_event_hook -> vpn_policy_routemap_update chain as adding
    one, so this is not a no-op that happens to leave the previous state in
    place.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]
    r4 = tgen.gears["r4"]
    ctx = "prepend off"

    _converge(router, ctx, width_a=4, width_b=2, multipath=0, selected={NH_A})

    logger.info("%s: removing set as-path prepend from r4's export", ctx)
    _set_prepend(r4, False)

    _converge(
        router, ctx, width_a=4, width_b=2, multipath=2, selected={NH_A, NH_B}
    )


def test_shrink_nexthop_b_not_refreshed():
    """2 -> 1 on the second cache: COUNT_CHANGED, and nothing is re-iterated.

    The two controls are asserted here even though they sit on the other cache,
    which _assert_bnc_silent() already shows got no update at all. The sibling
    module is the mirror image -- there the same COUNT_CHANGED lands on the
    cache the controls share, and they *are* re-queued while only the service
    route is exempted. Reading the two together is what makes "not re-queued"
    here a statement about the exemption being per-cache rather than about
    bestpath having stopped running.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]
    step = "shrink B 2->1"

    _converge(
        router, step, width_a=4, width_b=2, multipath=2, selected={NH_A, NH_B}
    )

    logger.info("%s: shutting data plane eth6", step)
    watermark = _watermark(router)
    _set_plane(router, "eth6", False)
    _expect_width(router, NH_B, 1, watermark, step)

    _assert_count_changed_only(router, BNC_B, watermark, step)
    _assert_bnc_silent(router, BNC_A, watermark, step)
    _assert_not_refreshed(router, VPN_PREFIX, watermark, step)
    _assert_not_refreshed(router, VPN2_PREFIX, watermark, step)
    _assert_not_refreshed(router, CTL_PREFIX, watermark, step)

    # Losing one ECMP member below a nexthop must not change any bestpath
    # outcome: both paths are still selected.
    _converge(
        router, step, width_a=4, width_b=1, multipath=2, selected={NH_A, NH_B}
    )


def test_grow_nexthop_b_not_refreshed():
    """1 -> 2 on the second cache: the case the service_count_moved guard exists for.

    The nexthop identity loop at bgp_nht.c:893 walks the incoming list against
    the cached one and raises CHANGED for anything unmatched. A removed member
    produces no unmatched incoming nexthop, so the shrink direction above never
    reaches it; an added member always does. Without service_count_moved
    (:799) short-circuiting that loop at :890, this step would escalate
    COUNT_CHANGED to CHANGED, which :1816 honours unconditionally, and the
    service route would be re-iterated on interface up but not on the matching
    down.

    And service_count_moved can only be true here through the second clause of
    bgp_bnc_tracks_service_route(): the cache at 2001:db8:4:4::1 has no policy
    and never will, so it is not SRV6TE_VALID, and the only way it counts as
    tracking a service route is the walk over bnc->paths at :705 finding path B's
    srv6_l3vpn.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]
    step = "grow B 1->2"

    _converge(
        router, step, width_a=4, width_b=1, multipath=2, selected={NH_A, NH_B}
    )

    logger.info("%s: un-shutting data plane eth6", step)
    watermark = _watermark(router)
    _set_plane(router, "eth6", True)
    _expect_width(router, NH_B, 2, watermark, step)

    _assert_count_changed_only(router, BNC_B, watermark, step)
    _assert_bnc_silent(router, BNC_A, watermark, step)
    _assert_not_refreshed(router, VPN_PREFIX, watermark, step)
    _assert_not_refreshed(router, VPN2_PREFIX, watermark, step)
    _assert_not_refreshed(router, CTL_PREFIX, watermark, step)

    _converge(
        router, step, width_a=4, width_b=2, multipath=2, selected={NH_A, NH_B}
    )


def test_nexthop_b_zero_refreshes_service_route_only():
    """2 -> 0 on the second cache: the validity flip the exemption must not swallow.

    Both ends of the comparison have to be non-zero for COUNT_CHANGED; taking
    the nexthop to zero is BGP_NEXTHOP_CHANGED, which bgp_nht.c:1816 honours for
    a service route exactly as for anything else. "Only" is about which cache
    moved, not about the route's fate: the two controls sit on the other cache
    and are not re-iterated at all.

    What the route ends up looking like is the surprising half. It does not lose
    path B and does not fall over to path A, because evaluate_paths() forces
    bnc_is_valid_nexthop = true for every SAFI_MPLS_VPN path on a bnc that
    carries neither srte_color nor srte_backup_color (bgp_nht.c:1675-1687,
    "avoid not redistributing mpls vpn routes") -- and this module installs no
    TE policy anywhere, so both caches are colorless. Losing the validity flip
    also means losing the only thing that would take path B off the multipath
    set, so the dest keeps both nexthops selected while one of them resolves
    over nothing.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]

    _converge(
        router, "B to zero", width_a=4, width_b=2, multipath=2, selected={NH_A, NH_B}
    )

    for up, width in ((False, 0), (True, 2)):
        step = "B valid flip -> {}".format(width)
        logger.info(
            "%s: %s eth5 and eth6", step, "un-shutting" if up else "shutting"
        )
        watermark = _watermark(router)
        for plane in PLANES_B:
            _set_plane(router, plane, up)
        _expect_width(router, NH_B, width, watermark, step)

        _assert_changed(router, BNC_B, watermark, step)
        _assert_refreshed(router, VPN_PREFIX, watermark, step)
        # The controls are on the cache that did not move. Them staying quiet is
        # what shows the refresh above came from 2001:db8:4:4::1 going away and
        # not from some bestpath run that happened to touch everything.
        _assert_bnc_silent(router, BNC_A, watermark, step)
        _assert_not_refreshed(router, VPN2_PREFIX, watermark, step)
        _assert_not_refreshed(router, CTL_PREFIX, watermark, step)

        # Same selection in both directions: only the resolved width of NH_B
        # moves. all_valid is what makes that a real assertion rather than a
        # tautology -- it is the half _routes_best() does not look at.
        _converge(
            router,
            step,
            width_a=4,
            width_b=width,
            multipath=2,
            selected={NH_A, NH_B},
            all_valid=True,
        )


def test_nexthop_a_zero_refreshes_service_route_and_controls():
    """4 -> 0 on the first cache: everything on it is re-iterated, but only the
    unicast route actually loses validity.

    The cache at 2001:db8:2:2::1 carries path A *and* both control routes, so
    its CHANGED re-iterates all three. What they do with that re-iteration is
    where the two SAFIs part company, and it is the sharpest thing this module
    has to say:

      192.168.2.0/24 and 192.168.4.0/24 are SAFI_MPLS_VPN on a colorless cache,
      so evaluate_paths() forces bnc_is_valid_nexthop = true for them
      (bgp_nht.c:1675-1687, "avoid not redistributing mpls vpn routes"). They
      stay valid, and 192.168.2.0/24 keeps both nexthops on its multipath set
      even though one of them now resolves over nothing.

      2001:db8:100::1/128 is SAFI_UNICAST, so it takes the else branch at
      :1688 and follows the cache: bgp_isvalid_nexthop_for_path() says no, and
      :1771 clears BGP_PATH_VALID.

    That asymmetry is also what keeps this case honest. The re-iteration
    asserted above is only demonstrably real work because the unicast control
    ends up invalid -- a refresh that changed nothing would be indistinguishable
    from no refresh at all if every route on the cache were immune to it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r3"]

    _converge(
        router, "A to zero", width_a=4, width_b=2, multipath=2, selected={NH_A, NH_B}
    )

    for up, width in ((False, 0), (True, 4)):
        step = "A valid flip -> {}".format(width)
        logger.info("%s: %s eth1..eth4", step, "un-shutting" if up else "shutting")
        watermark = _watermark(router)
        for plane in PLANES_A:
            _set_plane(router, plane, up)
        _expect_width(router, NH_A, width, watermark, step)

        _assert_changed(router, BNC_A, watermark, step)
        _assert_refreshed(router, VPN_PREFIX, watermark, step)
        # Both controls share the cache that moved, so they are re-iterated
        # alongside the service route -- the exemption is per change class and
        # per cache, not a blanket "VPN routes are never touched".
        _assert_refreshed(router, VPN2_PREFIX, watermark, step)
        _assert_refreshed(router, CTL_PREFIX, watermark, step)
        _assert_bnc_silent(router, BNC_B, watermark, step)

        if width:
            _converge(
                router,
                step,
                width_a=width,
                width_b=2,
                multipath=2,
                selected={NH_A, NH_B},
                all_valid=True,
            )
        else:

            def _split_by_safi():
                # CTL_PREFIX is excluded from _routes_best_for() here on purpose:
                # it is the one route expected to have no valid best path.
                why = _routes_best_for(router, valid=(VPN_PREFIX, VPN2_PREFIX))
                if why:
                    return why
                why = _all_service_paths_valid(router)
                if why:
                    return why
                got = _selected_nexthops(router)
                if got != {NH_A, NH_B}:
                    return "selected nexthops are {}, want both".format(got)
                got = _multipath_count(router)
                if got != 2:
                    return "{} path(s) carry the multipath flag, want 2".format(got)
                ctl = _ctl_paths(router)
                if not ctl:
                    return "{} has no path at all".format(CTL_PREFIX)
                if any(path.get("valid") for path in ctl):
                    return "{} is still valid, want it invalid".format(CTL_PREFIX)
                return None

            _, result = topotest.run_and_expect(_split_by_safi, None, count=20, wait=1)
            if result is not None:
                _diagnose(router, watermark)
                pytest.fail("{}: {}".format(step, result))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

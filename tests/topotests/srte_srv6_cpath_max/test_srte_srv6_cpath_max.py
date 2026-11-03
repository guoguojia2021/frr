#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_srte_srv6_cpath_max.py
#
# Copyright (c) 2026 by
# Alibaba Inc, Zhongfeng Guo <guozhongfeng.gzf@alibaba-inc.com>
#

"""
test_srte_srv6_cpath_max.py:
Verify the SRv6 SR-TE candidate-path (cpath) capacity of 64 explicit cpaths plus
one implicit one, and that the cpaths track their sbfd sessions.

The zapi srv6 tunnel carries a fixed-size sidlist array:

    lib/zclient.h   #define ZEBRA_SID_LIST_MAX_NUM (64 + 1)

pathd encodes one sidlist entry per cpath of the selected candidate group and
must stop at that limit. path_zebra_encode_srv6_policy() reserves the last slot
for the implicit candidate path, so an explicit group is capped at
ZEBRA_SID_LIST_MAX_NUM - 1 == 64 and the hidden group contributes the 65th.
Before that guard, configuring more cpaths than the array holds overflowed it
and crashed pathd/zebra.

The implicit cpath only exists under "backup hot-standby", which pathd reads in
pathd_srte_policy_create() -- hence r1/frr.conf turns it on before the tests
create the policy. Its candidate group is preference 0, so
srte_policy_select_candidate_group() (descending preference) always visits it
last and hands it the BACKUP slot while any explicit group is up.

Topology: sbfd echo packets have to physically traverse the segment list and
come back, which a single router cannot do, so the headend gets a transit and a
tail:

    r1 (headend) -- s1/2001::/64 -- r2 (transit) -- s2/2002::/64 -- r3 (tail)

Every segment-list holds the single segment 2002::30, r3's tail-side address,
and the policy endpoint is r3's End.DT46 SID fcbb:cccc:3:fff3:fff::. The route
under test is a colored static to 2001:db8::/64 next-hopped at that SID, so it
iterates onto the policy while the policy lives.

r1's routes to the endpoint, to r3's loopback and to 2002::/64 are all
next-hopped at 2001::20, which stays on-link over r1-eth0. Shutting r2-eth1
therefore blackholes the echo path -- every sbfd session times out -- while the
DT46 nexthop of the route under test stays perfectly resolvable. That is what
lets the last scenario attribute the route being withdrawn to the policy going
away rather than to the endpoint becoming unreachable.

Scenarios, in pytest order:
 1. 64 explicit cpaths + the implicit one are all delivered: "show sr-te tunnel"
    lists 65 sidlist records and neither daemon crashes.
 2. Growing the group past 64 (70 configured) still delivers 65 -- the surplus
    is skipped, not written past the array -- and nothing crashes.
 3. A colored static route iterates onto the policy and zebra expands one
    resolver nexthop per delivered sidlist, so the route carries all 65.
 4. "sbfd echo" binds one bfdd session per segment-list: 64 sessions, one per
    explicit cpath (the implicit one is skipped by srv6_policy_apply_changes),
    all up, and the tunnel is unchanged.
 5. Shutting r2-eth1 takes all 64 sessions down. pathd withdraws the policy
    from zebra outright and staticd withdraws the colored static route with it.

Note on scenario 5: srv6_choose_best_cpath_group() clears best_candidate_group
as soon as the hidden group is the only one left up (pathd/pathd.c:1064-1066)
and goes straight to path_zebra_delete_srv6_policy() (pathd/pathd.c:1086-1087).
FRR never delivers a hidden-only tunnel -- consuming the implicit cpath is
orchagent's job -- so the assertions below are on the withdrawn state.
"""

import functools
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [
    pytest.mark.pathd,
    pytest.mark.srv6,
    pytest.mark.staticd,
    pytest.mark.bfdd,
    pytest.mark.esr,
]

POLICY_COLOR = 1
# r3's End.DT46 SID: locator fcbb:cccc:3::/48 (block-len 32, node-len 16) with
# func-bits 32 and opcode ::fff3:fff:0:0:0.
POLICY_ENDPOINT = "fcbb:cccc:3:fff3:fff::"
POLICY_NAME = "POLICY01"
POLICY_PREFERENCE = 100

# The single segment of every segment-list: r3's address on the transit link.
SEGMENT = "2002::30"
# sbfd echo binds the session source and destination to this address, r1's
# loopback, and the tail routes the reflected inner packet back to it.
SBFD_SOURCE = "3001::1"

# Colored static route used to exercise route -> policy iteration. Its nexthop is
# the policy endpoint, so zebra resolves it onto the policy and expands one
# nexthop per delivered cpath.
STATIC_ROUTE_PREFIX = "2001:db8::/64"
# The same route as staticd configures it, i.e. what "show running-config" must
# keep listing after zebra has withdrawn it from the rib.
CONFIGURED_ROUTE = "ipv6 route {} {} color {}".format(
    STATIC_ROUTE_PREFIX, POLICY_ENDPOINT, POLICY_COLOR
)

# Shutting this link on r2 breaks the echo path for all 64 sessions at once.
TRANSIT_TAIL_IF = "r2-eth1"

# lib/zclient.h: #define ZEBRA_SID_LIST_MAX_NUM (64 + 1)
CPATH_MAX = 64
SID_LIST_MAX = CPATH_MAX + 1
# Deliberately larger than the limit to exercise the overflow guard.
CPATH_OVERFLOW_TOTAL = 70

# pathd/path_nb_config.c: pathd_create_one_hidden_candidate()
HIDDEN_SEGMENT_LIST = "hidden-segment"

# Matches one "(<sidlist-name>-<discriminator>-<type>)" record inside the
# SegmentList column of "show sr-te tunnel".
RECORD_RE = re.compile(r"\([^()]*\)")
# "show bfd peers" prints one header per session; the SR-TE-created ones carry
# the segment-list name in a trailing parenthesised tuple, and the state a few
# lines below it.
SIDLIST_RE = re.compile(r"sidlist (\S+)\)")
STATUS_RE = re.compile(r"Status: (\w+)")

DAEMONS = {
    "r1": [
        (TopoRouter.RD_ZEBRA, None),
        (TopoRouter.RD_PATH, None),
        (TopoRouter.RD_STATIC, None),
        (TopoRouter.RD_BFD, None),
    ],
    "r2": [
        (TopoRouter.RD_ZEBRA, None),
        (TopoRouter.RD_STATIC, None),
        (TopoRouter.RD_BFD, None),
    ],
    "r3": [
        (TopoRouter.RD_ZEBRA, None),
        (TopoRouter.RD_STATIC, None),
        (TopoRouter.RD_BFD, None),
    ],
}


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        # setup.sh turns on seg6 and brings up ip6tnl0, the ip6-in-ip6 fallback
        # decap device the sbfd echo return path needs. Both have to be in place
        # before the daemons load their configuration.
        router.run("/bin/bash {}/{}/setup.sh".format(CWD, rname))
        router.load_frr_config("frr.conf", daemons=DAEMONS[rname])
    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def assert_daemons_alive(tgen):
    """check_router_running() returns "" only while every started daemon lives."""
    for rname, router in tgen.routers().items():
        result = router.check_router_running()
        assert result == "", "{}: daemon(s) crashed: {}".format(rname, result)


def _segment_list_names(count):
    return ["s{}".format(i) for i in range(1, count + 1)]


# ---------------------------------------------------------------------------
# config helpers
# ---------------------------------------------------------------------------


def _cpath_config_block(first, last, with_policy_name):
    """Build a vtysh config block adding segment-lists and candidate-paths
    numbered [first, last], all under the same policy/preference so they land in
    one candidate group."""
    lines = ["configure terminal", "segment-routing", " traffic-eng"]
    for i in range(first, last + 1):
        lines.append("  segment-list s{}".format(i))
        lines.append("   index 1 ipv6-address {}".format(SEGMENT))
        lines.append("  exit")
    lines.append(
        "  policy color {} endpoint {}".format(POLICY_COLOR, POLICY_ENDPOINT)
    )
    if with_policy_name:
        lines.append("   name {}".format(POLICY_NAME))
    for i in range(first, last + 1):
        lines.append(
            "   candidate-path preference {} name c{} explicit segment-list s{} weight 1".format(
                POLICY_PREFERENCE, i, i
            )
        )
    lines.append("  exit")
    lines.append(" exit")
    lines.append("exit")
    return "\n".join(lines)


def add_candidate_paths(router, first, last):
    router.vtysh_cmd(_cpath_config_block(first, last, first == 1))


def _cpath_remove_block(first, last):
    """Build a vtysh config block removing candidate-paths numbered [first, last]
    from the policy. The segment-lists are left in place; resolution is driven by
    the candidate-paths of the selected group."""
    lines = [
        "configure terminal",
        "segment-routing",
        " traffic-eng",
        "  policy color {} endpoint {}".format(POLICY_COLOR, POLICY_ENDPOINT),
    ]
    for i in range(first, last + 1):
        lines.append(
            "   no candidate-path preference {} name c{}".format(
                POLICY_PREFERENCE, i
            )
        )
    lines.append("  exit")
    lines.append(" exit")
    lines.append("exit")
    return "\n".join(lines)


def remove_candidate_paths(router, first, last):
    router.vtysh_cmd(_cpath_remove_block(first, last))


def add_static_color_route(router):
    router.vtysh_cmd("configure terminal\n{}\n".format(CONFIGURED_ROUTE))


def enable_sbfd(router):
    router.vtysh_cmd(
        "configure terminal\n"
        "segment-routing\n"
        " traffic-eng\n"
        "  policy color {} endpoint {}\n"
        "   sbfd echo source-address {}\n"
        "  exit\n"
        " exit\n"
        "exit\n".format(POLICY_COLOR, POLICY_ENDPOINT, SBFD_SOURCE)
    )


def set_transit_tail_link(router, up):
    router.vtysh_cmd(
        "configure terminal\ninterface {}\n{}shutdown\nexit\nexit\n".format(
            TRANSIT_TAIL_IF, "no " if up else ""
        )
    )


# ---------------------------------------------------------------------------
# state helpers
# ---------------------------------------------------------------------------


def _tunnel_record_count(router):
    """Return the number of sidlist records in the current SegmentList column of
    the policy row in "show sr-te tunnel", or None if the row is absent.

    The row layout is:
      Endpoint  Color  Name  BSID  Status  SegmentList_old  SegmentList
    Both SegmentList columns are bracketed lists of "(name-disc-type)" records;
    the trailing bracket is the current (delivered) list.
    """
    output = router.vtysh_cmd("show sr-te tunnel")
    for line in output.splitlines():
        if POLICY_ENDPOINT not in line:
            continue
        end = line.rfind("]")
        start = line.rfind("[", 0, end)
        if start == -1 or end == -1 or end <= start:
            continue
        return len(RECORD_RE.findall(line[start + 1 : end]))
    return None


def _expect_tunnel_records(router, expected):
    count = _tunnel_record_count(router)
    if count is None:
        return "policy {} absent from 'show sr-te tunnel':\n{}".format(
            POLICY_ENDPOINT, router.vtysh_cmd("show sr-te tunnel")
        )
    if count != expected:
        return "expected {} sidlist records, got {}".format(expected, count)
    return None


def check_tunnel_records(router, expected):
    func = functools.partial(_expect_tunnel_records, router, expected)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def _expect_policy_withdrawn(router):
    count = _tunnel_record_count(router)
    if count is not None:
        return "policy still delivered to zebra with {} sidlist records".format(
            count
        )
    return None


def check_policy_withdrawn(router):
    func = functools.partial(_expect_policy_withdrawn, router)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def _static_route(router):
    """Return the colored static route entry from "show ipv6 route.json", or None
    when the route is not (yet) present."""
    output = json.loads(
        router.vtysh_cmd("show ipv6 route {} json".format(STATIC_ROUTE_PREFIX))
    )
    routes = output.get(STATIC_ROUTE_PREFIX)
    if not routes:
        return None
    return routes[0]


def _check_route_iterates(router):
    """The route must be bound to the policy: it holds an active recursive parent
    nexthop pointing at the policy endpoint with the policy color."""
    route = _static_route(router)
    if route is None:
        return "route {} not found".format(STATIC_ROUTE_PREFIX)
    for nh in route.get("nexthops", []):
        if (
            nh.get("ip") == POLICY_ENDPOINT
            and nh.get("srteColor") == POLICY_COLOR
            and nh.get("recursive")
        ):
            if not nh.get("active"):
                return "parent nexthop not active: {}".format(nh)
            return None
    return "no recursive colored parent nexthop onto the policy: {}".format(route)


def check_route_iterates(router):
    func = functools.partial(_check_route_iterates, router)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def _resolver_segment_lists(router):
    """Collect the segment-list names of the route's resolver nexthops (one per
    cpath zebra expanded from the policy), or None if the route is absent. The
    recursive parent carries an empty segment-list and is therefore excluded."""
    route = _static_route(router)
    if route is None:
        return None
    names = []
    for nh in route.get("nexthops", []):
        if nh.get("resolver") and nh.get("segment-list"):
            names.append(nh["segment-list"])
    return sorted(names)


def _expect_route_cpaths(router, expected):
    names = _resolver_segment_lists(router)
    if names is None:
        return "route {} not resolving onto the policy".format(
            STATIC_ROUTE_PREFIX
        )
    want = sorted(expected)
    if names != want:
        return "expected {} resolved segment-lists, got {}: {}".format(
            len(want), len(names), names
        )
    return None


def check_route_cpaths(router, expected):
    func = functools.partial(_expect_route_cpaths, router, expected)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def _link_state(router, ifname):
    return router.run("ip -br link show {}".format(ifname)).split()[1]


def check_link_state(router, ifname, state):
    """The kernel is the authority on whether the echo path is really broken; a
    mis-issued vtysh command would otherwise show up much later as sessions that
    refuse to go down."""
    func = functools.partial(_link_state, router, ifname)
    _, result = topotest.run_and_expect(func, state, count=30, wait=1)
    assert result == state, "{} {} is {}, expected {}".format(
        router.name, ifname, result, state
    )


def _sbfd_states(router):
    """{segment-list name: bfd state} for every SR-TE-created sbfd session."""
    states = {}
    name = None
    for line in router.vtysh_cmd("show bfd peers").splitlines():
        match = SIDLIST_RE.search(line)
        if match:
            name = match.group(1)
            continue
        match = STATUS_RE.search(line)
        if match and name is not None:
            states[name] = match.group(1)
            name = None
    return states


def _expect_sbfd_states(router, names, state):
    states = _sbfd_states(router)
    missing = [n for n in names if n not in states]
    if missing:
        return "no sbfd session for segment-lists {} (sessions: {})".format(
            missing, sorted(states)
        )
    wrong = {n: states[n] for n in names if states[n] != state}
    if wrong:
        return "expected {} sbfd sessions {}, got {}".format(
            len(names), state, wrong
        )
    extra = sorted(set(states) - set(names))
    if extra:
        return "unexpected sbfd sessions: {}".format(extra)
    return None


def check_sbfd_states(router, names, state):
    func = functools.partial(_expect_sbfd_states, router, names, state)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def _expect_route_withdrawn(router):
    """Once the policy is gone the colored static route is withdrawn from zebra,
    not merely marked inactive, and it never falls back to a best-effort nexthop.

    zebra stops advertising ZAPI_MESSAGE_SRTE_PRIMARY_VALID for the tracked
    endpoint (zebra/zebra_rnh.c:1524-1525), so staticd forces nh_num to 0
    (staticd/static_zebra.c:254-259), clears nh_valid, and re-sends the path;
    every nexthop is then skipped and static_zebra_route_add() turns the install
    into a ZEBRA_ROUTE_DELETE (staticd/static_zebra.c:638-647).
    """
    running = router.vtysh_cmd("show running-config")
    if CONFIGURED_ROUTE not in running:
        return "staticd lost the configured route {!r}".format(CONFIGURED_ROUTE)

    rib = router.vtysh_cmd(
        "show ipv6 route {} json".format(STATIC_ROUTE_PREFIX)
    )
    try:
        parsed = json.loads(rib)
    except ValueError:
        return "unparsable json for {}: {}".format(STATIC_ROUTE_PREFIX, rib)

    if parsed:
        return "route {} is still in zebra's rib: {}".format(
            STATIC_ROUTE_PREFIX, parsed
        )
    return None


def check_route_withdrawn(router):
    func = functools.partial(_expect_route_withdrawn, router)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


# ---------------------------------------------------------------------------
# scenarios
# ---------------------------------------------------------------------------


def test_cpath_up_to_max():
    """
    Scenario 1: a candidate group with CPATH_MAX explicit cpaths plus the
    implicit one fills the zapi sidlist array exactly. "show sr-te tunnel" lists
    all SID_LIST_MAX records and no daemon crashes.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Configure policy with %d explicit cpaths (+1 implicit = %d slots)",
        CPATH_MAX,
        SID_LIST_MAX,
    )
    add_candidate_paths(router, 1, CPATH_MAX)

    check_tunnel_records(router, SID_LIST_MAX)
    assert_daemons_alive(tgen)


def test_cpath_exceeds_max_no_crash():
    """
    Scenario 2: growing the same candidate group past CPATH_MAX must not overflow
    the fixed zapi sidlist array. pathd and zebra stay up and "show sr-te tunnel"
    still reports exactly SID_LIST_MAX records.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Add candidate-paths %d..%d (total %d > %d)",
        CPATH_MAX + 1,
        CPATH_OVERFLOW_TOTAL,
        CPATH_OVERFLOW_TOTAL,
        CPATH_MAX,
    )
    add_candidate_paths(router, CPATH_MAX + 1, CPATH_OVERFLOW_TOTAL)

    # The overflow must not take down pathd or zebra.
    assert_daemons_alive(tgen)

    # The delivered tunnel is capped at the array size, not grown past it: the
    # surplus explicit cpaths are skipped and the implicit one keeps its slot.
    check_tunnel_records(router, SID_LIST_MAX)

    # Re-check liveness after convergence: a late crash would surface here.
    assert_daemons_alive(tgen)


def test_route_iterates_to_policy_max_cpaths():
    """
    Scenario 3: a colored static route iterates onto the policy and its nexthop
    set carries every delivered cpath. Trim the group back to CPATH_MAX first, so
    the configured policy and the delivered tunnel agree.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Trim candidate-paths %d..%d so exactly %d remain",
        CPATH_MAX + 1,
        CPATH_OVERFLOW_TOTAL,
        CPATH_MAX,
    )
    remove_candidate_paths(router, CPATH_MAX + 1, CPATH_OVERFLOW_TOTAL)
    check_tunnel_records(router, SID_LIST_MAX)

    logger.info(
        "Add colored static route %s via %s color %d",
        STATIC_ROUTE_PREFIX,
        POLICY_ENDPOINT,
        POLICY_COLOR,
    )
    add_static_color_route(router)

    # The route must resolve onto the policy ...
    check_route_iterates(router)

    # ... and expand one nexthop per delivered cpath: the 64 explicit ones plus
    # the implicit "hidden-segment", which nexthop_srv6_active() only skips for a
    # binding-SID nexthop.
    check_route_cpaths(
        router, _segment_list_names(CPATH_MAX) + [HIDDEN_SEGMENT_LIST]
    )
    assert_daemons_alive(tgen)


def test_sbfd_binds_every_cpath():
    """
    Scenario 4: "sbfd echo" binds one bfdd session per segment-list, so the 64
    explicit cpaths get 64 sessions and the implicit one gets none
    (srv6_policy_apply_changes() skips F_CANDIDATE_HIDDEN). All 64 must come up
    over the transit path, and the delivered tunnel must be unchanged.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Enable sbfd echo on the policy, source %s", SBFD_SOURCE)
    enable_sbfd(router)

    names = _segment_list_names(CPATH_MAX)
    check_sbfd_states(router, names, "up")

    # A cpath whose session is up stays delivered, so the tunnel is still full.
    check_tunnel_records(router, SID_LIST_MAX)
    check_route_cpaths(router, names + [HIDDEN_SEGMENT_LIST])
    assert_daemons_alive(tgen)


def test_all_sbfd_down_withdraws_policy():
    """
    Scenario 5: with every sbfd session down, pathd marks every explicit cpath
    SRTE_DETECT_DOWN and the hidden group becomes the only one left up.
    srv6_choose_best_cpath_group() clears best_candidate_group as soon as the
    hidden group is best (pathd/pathd.c:1064-1066) and withdraws the policy
    outright (pathd/pathd.c:1086-1087) -- there is no hidden-only intermediate
    delivery, the hidden cpath is handled downstream by orchagent.

    The colored static route then has nothing left to iterate onto. staticd sees
    the endpoint's NHT update without ZAPI_MESSAGE_SRTE_PRIMARY_VALID, drops the
    nexthop's validity and withdraws the route from zebra -- it does not fall back
    to best-effort, and it stays configured in staticd.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    logger.info(
        "Shut %s on r2 to blackhole every sbfd echo path", TRANSIT_TAIL_IF
    )
    set_transit_tail_link(r2, up=False)
    check_link_state(r2, TRANSIT_TAIL_IF, "DOWN")

    # The cpaths are driven by their sbfd sessions: all 64 go down.
    check_sbfd_states(r1, _segment_list_names(CPATH_MAX), "down")

    # ... which withdraws the whole policy from zebra.
    check_policy_withdrawn(r1)

    # ... and takes the colored static route with it.
    check_route_withdrawn(r1)
    assert_daemons_alive(tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

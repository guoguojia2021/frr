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
Verify SRv6 SR-TE policy candidate-path (cpath) count capping.

The zapi srv6 tunnel carries a fixed-size sidlist array
(ZEBRA_SID_LIST_MAX_NUM == 16, see lib/zclient.h). pathd encodes one
sidlist entry per candidate-path of the selected candidate group and
must stop at that limit (path_zebra_encode_srv6_policy() breaks when
idx >= ZEBRA_SID_LIST_MAX_NUM). Before that guard, configuring more
than 16 candidate-paths overflowed the array and crashed pathd/zebra.

Scenarios covered:
 1. A policy whose candidate group holds exactly 16 candidate-paths is
    delivered to zebra and "show sr-te tunnel" lists all 16 records.
 2. Growing the same candidate group beyond the limit (20 > 16) does
    not crash pathd or zebra; "show sr-te tunnel" still lists exactly
    16 records (the surplus is skipped, not written past the array).
 3. A colored static route (nexthop = policy endpoint) iterates onto
    the policy and its nexthop set carries all 16 candidate-paths: zebra
    expands one resolver nexthop per delivered srv6 sidlist
    (nexthop_srv6_set_resolved() loops over srv6_segment_list.path_num),
    each tagged with its segment-list name.
 4. Updating the candidate group (removing then re-adding a
    candidate-path) is reflected in the resolved route: the matching
    segment-list disappears from, then reappears in, the route nexthops.

All candidate-paths share one preference so they land in a single
candidate group (pathd groups candidate-paths by preference), which is
the group pathd encodes into the srv6 tunnel.
"""

import os
import re
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.pathd, pytest.mark.srv6, pytest.mark.staticd]

POLICY_COLOR = 1
POLICY_ENDPOINT = "1000::1"
POLICY_PREFERENCE = 100

# Colored static route used to exercise route -> policy iteration. Its
# nexthop is the policy endpoint, so zebra resolves it onto the policy
# and expands one nexthop per delivered candidate-path (segment-list).
STATIC_ROUTE_PREFIX = "2001:db8::/64"

# lib/zclient.h: #define ZEBRA_SID_LIST_MAX_NUM 16
SID_LIST_MAX = 16
# Deliberately larger than the limit to exercise the overflow guard.
CPATH_OVERFLOW_TOTAL = 20

# Matches one "(<sidlist-name>-<discriminator>-<type>)" record inside the
# SegmentList column of "show sr-te tunnel".
RECORD_RE = re.compile(r"\([^()]*\)")


def setup_module(mod):
    tgen = Topogen({None: "r1"}, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.run("/bin/bash {}/{}/setup.sh".format(CWD, rname))
        router.load_frr_config(
            "frr.conf",
            daemons=[
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_PATH, None),
                (TopoRouter.RD_STATIC, None),
            ],
        )
    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def assert_daemons_alive(router):
    """check_router_running() returns "" only while every started daemon lives."""
    result = router.check_router_running()
    assert result == "", "daemon(s) crashed: {}".format(result)


def _cpath_config_block(first, last):
    """Build a vtysh config block adding segment-lists and candidate-paths
    numbered [first, last], all under the same policy/preference."""
    lines = [
        "configure terminal",
        "segment-routing",
        " traffic-eng",
    ]
    for i in range(first, last + 1):
        lines.append("  segment-list s{}".format(i))
        lines.append(
            "   index 10 ipv6-address fcbb:bbbb:1:fe{:02x}::1".format(i)
        )
        lines.append("  exit")
    lines.append(
        "  policy color {} endpoint {}".format(POLICY_COLOR, POLICY_ENDPOINT)
    )
    for i in range(first, last + 1):
        lines.append(
            "   candidate-path preference {} name c{} explicit segment-list s{}".format(
                POLICY_PREFERENCE, i, i
            )
        )
    lines.append("  exit")
    lines.append(" exit")
    lines.append("exit")
    return "\n".join(lines)


def add_candidate_paths(router, first, last):
    router.vtysh_cmd(_cpath_config_block(first, last))


def _cpath_remove_block(first, last):
    """Build a vtysh config block removing candidate-paths numbered
    [first, last] from the policy. The segment-lists are left in place;
    resolution is driven by the candidate-paths of the selected group."""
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


def _tunnel_record_count(router):
    """Return the number of sidlist records in the current SegmentList column
    of the policy row in "show sr-te tunnel", or None if the row is absent.

    The row layout is:
      Endpoint  Color  Name  BSID  Status  SegmentList_old  SegmentList
    Both SegmentList columns are bracketed lists of "(name-disc-type)"
    records; the trailing bracket is the current (delivered) list.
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
        return "policy {} not present in 'show sr-te tunnel'".format(
            POLICY_ENDPOINT
        )
    if count != expected:
        return "expected {} sidlist records, got {}".format(expected, count)
    return None


def check_tunnel_records(router, expected):
    func = functools.partial(_expect_tunnel_records, router, expected)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _static_route(router):
    """Return the colored static route entry from "show ipv6 route json",
    or None when the route is not (yet) present."""
    output = json.loads(
        router.vtysh_cmd("show ipv6 route {} json".format(STATIC_ROUTE_PREFIX))
    )
    routes = output.get(STATIC_ROUTE_PREFIX)
    if not routes:
        return None
    return routes[0]


def add_static_color_route(router):
    router.vtysh_cmd(
        "configure terminal\n ipv6 route {} {} color {}\n".format(
            STATIC_ROUTE_PREFIX, POLICY_ENDPOINT, POLICY_COLOR
        )
    )


def _check_route_iterates(router):
    """The route must be bound to the policy: it owns a nexthop group and
    holds an active recursive parent nexthop pointing at the policy
    endpoint with the policy color."""
    route = _static_route(router)
    if route is None:
        return "route {} not found".format(STATIC_ROUTE_PREFIX)
    if not route.get("nexthopGroupId"):
        return "route has no nexthopGroupId: {}".format(route)
    for nh in route.get("nexthops", []):
        if (
            nh.get("ip") == POLICY_ENDPOINT
            and nh.get("srteColor") == POLICY_COLOR
            and nh.get("recursive")
        ):
            if not nh.get("active"):
                return "parent nexthop not active: {}".format(nh)
            return None
    return "no recursive colored parent nexthop onto the policy: {}".format(
        route
    )


def check_route_iterates(router):
    func = functools.partial(_check_route_iterates, router)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _resolver_segment_lists(router):
    """Collect the segment-list names of the route's resolver nexthops
    (one per candidate-path zebra expanded from the policy), or None if
    the route is absent. The recursive parent carries an empty
    segment-list and is therefore excluded."""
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
        return "expected resolved segment-lists {}, got {}".format(want, names)
    return None


def check_route_cpaths(router, expected):
    func = functools.partial(_expect_route_cpaths, router, expected)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _segment_list_names(count):
    return ["s{}".format(i) for i in range(1, count + 1)]


def test_cpath_up_to_max():
    """
    Scenario 1: a candidate group with exactly SID_LIST_MAX candidate-paths
    is fully delivered; "show sr-te tunnel" lists all of them and neither
    daemon crashes.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Configure policy with exactly %d candidate-paths", SID_LIST_MAX)
    add_candidate_paths(router, 1, SID_LIST_MAX)

    check_tunnel_records(router, SID_LIST_MAX)
    assert_daemons_alive(router)


def test_cpath_exceeds_max_no_crash():
    """
    Scenario 2: growing the same candidate group past SID_LIST_MAX must not
    overflow the fixed zapi sidlist array. pathd and zebra stay up and
    "show sr-te tunnel" still reports exactly SID_LIST_MAX records.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Add candidate-paths %d..%d (total %d > %d)",
        SID_LIST_MAX + 1,
        CPATH_OVERFLOW_TOTAL,
        CPATH_OVERFLOW_TOTAL,
        SID_LIST_MAX,
    )
    add_candidate_paths(router, SID_LIST_MAX + 1, CPATH_OVERFLOW_TOTAL)

    # The overflow must not take down pathd or zebra.
    assert_daemons_alive(router)

    # The delivered tunnel is capped at the array size, not grown past it.
    check_tunnel_records(router, SID_LIST_MAX)

    # Re-check liveness after convergence: a late crash would surface here.
    assert_daemons_alive(router)


def test_route_iterates_to_policy_max_cpaths():
    """
    Scenario 3: a colored static route iterates onto the policy and its
    nexthop set carries all SID_LIST_MAX candidate-paths. Trim the group
    back to exactly the limit first, so the configured policy and the
    delivered tunnel agree.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Trim candidate-paths %d..%d so exactly %d remain",
        SID_LIST_MAX + 1,
        CPATH_OVERFLOW_TOTAL,
        SID_LIST_MAX,
    )
    remove_candidate_paths(router, SID_LIST_MAX + 1, CPATH_OVERFLOW_TOTAL)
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

    # ... and expand one nexthop per candidate-path, i.e. all 16 of them.
    check_route_cpaths(router, _segment_list_names(SID_LIST_MAX))
    assert_daemons_alive(router)


def test_route_updates_on_cpath_change():
    """
    Scenario 4: updating the candidate group is reflected in the resolved
    route. Removing a candidate-path drops its segment-list from the
    route nexthops; re-adding it restores the full set.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Remove candidate-path c8; route must drop segment-list s8")
    remove_candidate_paths(router, 8, 8)
    expected = [n for n in _segment_list_names(SID_LIST_MAX) if n != "s8"]
    check_route_cpaths(router, expected)
    assert_daemons_alive(router)

    logger.info(
        "Re-add candidate-path c8; route must carry all %d segment-lists "
        "again",
        SID_LIST_MAX,
    )
    add_candidate_paths(router, 8, 8)
    check_route_cpaths(router, _segment_list_names(SID_LIST_MAX))
    assert_daemons_alive(router)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

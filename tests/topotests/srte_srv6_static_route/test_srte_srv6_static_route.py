#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_srte_srv6_static_route.py
#
# Copyright (c) 2026 by
# Alibaba Inc, Zhongfeng Guo <guozhongfeng.gzf@alibaba-inc.com>
#

"""
test_srte_srv6_static_route.py:
Test static routes resolving over SRv6 SR-TE policies via color NHT.

Scenarios covered:
 1. A static route iterates onto a single SR-TE policy
    (nexthop = policy endpoint + matching color).
 2. A static route iterates onto multiple SR-TE policies, forming ECMP
    (two colored nexthops on the same prefix, each resolving through
    its own policy).
 3. Static routes require an exact (endpoint, color) policy match:
    a color-only policy (endpoint ::) alone does not resolve a colored
    static route; adding an exact-endpoint policy with the same color
    does.
 4. Candidate-path update: adding/removing a candidate-path at the same
    preference changes the resolved segment-list children of the static
    route (ECMP within one policy).
 5. Candidate-path best/backup roles: adding a higher preference
    candidate-path demotes the current one to backup (isBackup), and
    swapping preferences switches best<->backup on the static route's
    resolved children.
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
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.pathd, pytest.mark.srv6, pytest.mark.staticd]

# Policy 1: single policy, used for cpath update scenarios
P1_COLOR = 1
P1_ENDPOINT = "1000::1"
P1_ROUTE = "2100:1::/64"

# Policies 2/3: multi-policy ECMP
P2_COLOR = 2
P2_ENDPOINT = "1000::2"
P3_COLOR = 3
P3_ENDPOINT = "1000::3"
ECMP_ROUTE = "2100:2::/64"

# Policy 4: color-only policy (endpoint ::)
CO_COLOR = 4
CO_ENDPOINT = "::"
CO_EXACT_ENDPOINT = "2000::4"
CO_ROUTE = "2100:4::/64"

# Policy 5: best/backup switchover
P5_COLOR = 5
P5_ENDPOINT = "1000::5"
P5_ROUTE = "2100:5::/64"


def setup_module(mod):
    tgen = Topogen({None: "r1"}, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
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


def get_route(router, prefix):
    output = json.loads(router.vtysh_cmd("show ipv6 route {} json".format(prefix)))
    routes = output.get(prefix)
    if not routes:
        return None
    return routes[0]


def get_colored_parent(route, endpoint, color):
    for nh in route.get("nexthops", []):
        if (
            nh.get("ip") == endpoint
            and nh.get("srteColor") == color
            and not nh.get("resolver")
        ):
            return nh
    return None


def get_resolved_children(route, endpoint, color):
    children = {}
    for nh in route.get("nexthops", []):
        if (
            nh.get("resolver")
            and nh.get("srteColor") == color
            and nh.get("ip") == endpoint
        ):
            children[nh.get("segment-list")] = nh
    return children


def _check_route_children(router, prefix, endpoint, color, expected_children):
    """
    expected_children: {segment_list_name: is_backup}, the exact set of
    resolved segment-list children expected under the colored nexthop.
    """
    route = get_route(router, prefix)
    if route is None:
        return "route {} not found".format(prefix)
    if not route.get("installed"):
        return "route {} not installed: {}".format(prefix, route)

    parent = get_colored_parent(route, endpoint, color)
    if parent is None:
        return "no colored nexthop {} color {}: {}".format(endpoint, color, route)
    if not parent.get("recursive"):
        return "colored nexthop not recursive: {}".format(parent)
    if not parent.get("active"):
        return "colored nexthop not active: {}".format(parent)

    children = get_resolved_children(route, endpoint, color)
    if set(children.keys()) != set(expected_children.keys()):
        return "children {} != expected {}: {}".format(
            sorted(children.keys()), sorted(expected_children.keys()), route
        )
    for name, is_backup in expected_children.items():
        child = children[name]
        if not child.get("active"):
            return "child {} not active: {}".format(name, child)
        if bool(child.get("isBackup")) != is_backup:
            return "child {} isBackup mismatch: {}".format(name, child)
    return None


def check_route_children(router, prefix, endpoint, color, expected_children):
    func = functools.partial(
        _check_route_children, router, prefix, endpoint, color, expected_children
    )
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _check_route_absent(router, prefix):
    if get_route(router, prefix) is not None:
        return "route {} still present".format(prefix)
    return None


def check_route_absent(router, prefix):
    func = functools.partial(_check_route_absent, router, prefix)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def config_policy(router, color, endpoint, lines):
    cmd = "configure terminal\n"
    cmd += " segment-routing\n"
    cmd += "  traffic-eng\n"
    cmd += "   policy color {} endpoint {}\n".format(color, endpoint)
    for line in lines:
        cmd += "    {}\n".format(line)
    router.vtysh_cmd(cmd)


def add_static_color_route(router, prefix, endpoint, color):
    router.vtysh_cmd(
        """
        configure terminal
         ipv6 route {} {} color {}
        """.format(
            prefix, endpoint, color
        )
    )


def del_static_color_route(router, prefix, endpoint, color):
    router.vtysh_cmd(
        """
        configure terminal
         no ipv6 route {} {} color {}
        """.format(
            prefix, endpoint, color
        )
    )


def test_single_policy_resolution():
    """
    Scenario 1: a static route whose nexthop is a policy endpoint with
    the policy color resolves through that single SR-TE policy.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Add static route {} via {} color {}".format(
            P1_ROUTE, P1_ENDPOINT, P1_COLOR
        )
    )
    add_static_color_route(router, P1_ROUTE, P1_ENDPOINT, P1_COLOR)

    check_route_children(
        router, P1_ROUTE, P1_ENDPOINT, P1_COLOR, {"sl-a1": False}
    )


def test_multi_policy_ecmp():
    """
    Scenario 2: two colored nexthops on the same prefix resolve through
    two different SR-TE policies, forming ECMP.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Add static route {} via {} color {} and via {} color {}".format(
            ECMP_ROUTE, P2_ENDPOINT, P2_COLOR, P3_ENDPOINT, P3_COLOR
        )
    )
    add_static_color_route(router, ECMP_ROUTE, P2_ENDPOINT, P2_COLOR)
    add_static_color_route(router, ECMP_ROUTE, P3_ENDPOINT, P3_COLOR)

    check_route_children(
        router, ECMP_ROUTE, P2_ENDPOINT, P2_COLOR, {"sl-b1": False}
    )
    check_route_children(
        router, ECMP_ROUTE, P3_ENDPOINT, P3_COLOR, {"sl-b2": False}
    )

    def _check_two_parents(router):
        route = get_route(router, ECMP_ROUTE)
        if route is None:
            return "route {} not found".format(ECMP_ROUTE)
        parents = [
            nh
            for nh in route.get("nexthops", [])
            if not nh.get("resolver") and nh.get("srteColor")
        ]
        active = [nh for nh in parents if nh.get("active")]
        if len(active) != 2:
            return "expected 2 active colored nexthops, got {}: {}".format(
                len(active), route
            )
        return None

    logger.info("Check both colored nexthops are active (ECMP)")
    func = functools.partial(_check_two_parents, router)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def test_color_only_policy_not_matched():
    """
    Scenario 3: static colored routes use exact (endpoint, color)
    matching. While only a color-only policy (endpoint ::) exists for
    the color, the static route stays unresolved; once an exact
    endpoint policy with the same color is added, the route resolves.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Add static route {} via {} color {} (only color-only policy "
        "exists)".format(CO_ROUTE, CO_EXACT_ENDPOINT, CO_COLOR)
    )
    add_static_color_route(router, CO_ROUTE, CO_EXACT_ENDPOINT, CO_COLOR)

    logger.info("Color-only policy must not resolve the static route")
    check_route_absent(router, CO_ROUTE)

    logger.info(
        "Add exact policy color {} endpoint {}".format(
            CO_COLOR, CO_EXACT_ENDPOINT
        )
    )
    config_policy(
        router,
        CO_COLOR,
        CO_EXACT_ENDPOINT,
        [
            "candidate-path preference 100 name p4-exact explicit "
            "segment-list sl-co"
        ],
    )

    check_route_children(
        router, CO_ROUTE, CO_EXACT_ENDPOINT, CO_COLOR, {"sl-co": False}
    )

    logger.info(
        "Delete exact policy color {} endpoint {}".format(
            CO_COLOR, CO_EXACT_ENDPOINT
        )
    )
    router.vtysh_cmd(
        """
        configure terminal
         segment-routing
          traffic-eng
           no policy color {} endpoint {}
        """.format(
            CO_COLOR, CO_EXACT_ENDPOINT
        )
    )

    check_route_absent(router, CO_ROUTE)


def test_cpath_update_same_preference():
    """
    Scenario 4: candidate-path update at the same preference. Adding a
    second candidate-path forms segment-list ECMP inside the policy;
    removing it falls back to the original one.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Add candidate-path p1-a2 (preference 100) to policy color 1")
    config_policy(
        router,
        P1_COLOR,
        P1_ENDPOINT,
        [
            "candidate-path preference 100 name p1-a2 explicit "
            "segment-list sl-a2"
        ],
    )

    check_route_children(
        router,
        P1_ROUTE,
        P1_ENDPOINT,
        P1_COLOR,
        {"sl-a1": False, "sl-a2": False},
    )

    logger.info("Remove candidate-path p1-a2 from policy color 1")
    config_policy(
        router,
        P1_COLOR,
        P1_ENDPOINT,
        [
            "no candidate-path preference 100 name p1-a2 explicit "
            "segment-list sl-a2"
        ],
    )

    check_route_children(
        router, P1_ROUTE, P1_ENDPOINT, P1_COLOR, {"sl-a1": False}
    )


def test_cpath_higher_preference_best_backup():
    """
    Scenario 5a: adding a higher preference candidate-path makes it the
    best path and demotes the existing one to backup; removing it
    restores the original best.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Add candidate-path p1-a2 (preference 200) to policy color 1")
    config_policy(
        router,
        P1_COLOR,
        P1_ENDPOINT,
        [
            "candidate-path preference 200 name p1-a2 explicit "
            "segment-list sl-a2"
        ],
    )

    logger.info("sl-a2 (pref 200) is best, sl-a1 (pref 100) becomes backup")
    check_route_children(
        router,
        P1_ROUTE,
        P1_ENDPOINT,
        P1_COLOR,
        {"sl-a2": False, "sl-a1": True},
    )

    logger.info("Remove candidate-path p1-a2 from policy color 1")
    config_policy(
        router,
        P1_COLOR,
        P1_ENDPOINT,
        [
            "no candidate-path preference 200 name p1-a2 explicit "
            "segment-list sl-a2"
        ],
    )

    check_route_children(
        router, P1_ROUTE, P1_ENDPOINT, P1_COLOR, {"sl-a1": False}
    )


def test_cpath_best_backup_switchover():
    """
    Scenario 5b: swapping candidate-path preferences switches best and
    backup roles on the static route's resolved children, in both
    directions.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Add static route {} via {} color {}".format(
            P5_ROUTE, P5_ENDPOINT, P5_COLOR
        )
    )
    add_static_color_route(router, P5_ROUTE, P5_ENDPOINT, P5_COLOR)

    logger.info("Initial: sl-c2 (pref 200) best, sl-c1 (pref 100) backup")
    check_route_children(
        router,
        P5_ROUTE,
        P5_ENDPOINT,
        P5_COLOR,
        {"sl-c2": False, "sl-c1": True},
    )

    logger.info("Swap preferences: p5-c1 -> 200, p5-c2 -> 100")
    config_policy(
        router,
        P5_COLOR,
        P5_ENDPOINT,
        [
            "no candidate-path preference 200 name p5-c2 explicit "
            "segment-list sl-c2",
            "no candidate-path preference 100 name p5-c1 explicit "
            "segment-list sl-c1",
            "candidate-path preference 200 name p5-c1 explicit "
            "segment-list sl-c1",
            "candidate-path preference 100 name p5-c2 explicit "
            "segment-list sl-c2",
        ],
    )

    logger.info("After swap: sl-c1 (pref 200) best, sl-c2 (pref 100) backup")
    check_route_children(
        router,
        P5_ROUTE,
        P5_ENDPOINT,
        P5_COLOR,
        {"sl-c1": False, "sl-c2": True},
    )

    logger.info("Restore preferences: p5-c1 -> 100, p5-c2 -> 200")
    config_policy(
        router,
        P5_COLOR,
        P5_ENDPOINT,
        [
            "no candidate-path preference 200 name p5-c1 explicit "
            "segment-list sl-c1",
            "no candidate-path preference 100 name p5-c2 explicit "
            "segment-list sl-c2",
            "candidate-path preference 100 name p5-c1 explicit "
            "segment-list sl-c1",
            "candidate-path preference 200 name p5-c2 explicit "
            "segment-list sl-c2",
        ],
    )

    logger.info("Restored: sl-c2 (pref 200) best, sl-c1 (pref 100) backup")
    check_route_children(
        router,
        P5_ROUTE,
        P5_ENDPOINT,
        P5_COLOR,
        {"sl-c2": False, "sl-c1": True},
    )


def test_static_route_removed():
    """
    Removing the colored static route deletes it from zebra.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Remove static route {} via {} color {}".format(
            P1_ROUTE, P1_ENDPOINT, P1_COLOR
        )
    )
    del_static_color_route(router, P1_ROUTE, P1_ENDPOINT, P1_COLOR)

    check_route_absent(router, P1_ROUTE)

    logger.info(
        "Remove static route {} (both colors)".format(ECMP_ROUTE)
    )
    del_static_color_route(router, ECMP_ROUTE, P2_ENDPOINT, P2_COLOR)
    del_static_color_route(router, ECMP_ROUTE, P3_ENDPOINT, P3_COLOR)

    check_route_absent(router, ECMP_ROUTE)

    logger.info(
        "Remove static route {} via {} color {}".format(
            P5_ROUTE, P5_ENDPOINT, P5_COLOR
        )
    )
    del_static_color_route(router, P5_ROUTE, P5_ENDPOINT, P5_COLOR)

    check_route_absent(router, P5_ROUTE)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

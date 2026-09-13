#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_srte_srv6_bsid_late_pathd.py
#
# Copyright (c) 2026 by
# Alibaba Inc, Zhongfeng Guo <guozhongfeng.gzf@alibaba-inc.com>
#

"""
test_srte_srv6_bsid_late_pathd.py:
Test SR-TE binding SID delivery when the zebra locator predates pathd.

zebra broadcasts ZEBRA_SRV6_LOCATOR_ADD only when a locator is created
and never re-sends it to a client that connects afterwards.  pathd used
to request locators solely from path_zebra_connected(), i.e. only for
the policies that already carried a binding-locator at connect time.
When the locator predates the connection and binding-locator is
configured later, pathd_srte_policy_binding_locator_modify() validated
the binding SID against an empty cache, srv6_policy_ready_for_zebra()
deferred the policy and nothing ever retried it: pathd reported the
policy Active while zebra had no sr-te tunnel entry and no End.B6.Encap
route for the BSID.

pathd is therefore held back in setup_module and started by a test,
after zebra has created the compress-16 locator, which reproduces that
ordering.  The locator lives in r1/frr.conf while the SR-TE policy does
not: TopoRouter applies the unified config right after starting the
daemons, so a daemon that is held back would never see a policy written
there.  The policy is configured at runtime instead, once pathd answers.

Scenarios covered:
 1. zebra owns the locator before pathd starts, and pathd comes up with
    an empty locator cache.
 2. A policy without a binding SID is delivered to zebra normally, which
    is the reference behaviour the bug did not break.
 3. Configuring binding-sid and then binding-locator at runtime makes
    pathd pull the locator from zebra and re-deliver the policy with its
    BSID once the reply arrives: the tunnel shows the BSID and the
    BSID-prefixed static route resolves onto the policy.
 4. Removing binding-locator withdraws the BSID route and re-adding it
    delivers it again.
"""

import os
import sys
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.pathd, pytest.mark.srv6, pytest.mark.staticd]

LOCATOR_NAME = "lsid1"
LOCATOR_PREFIX = "fd00:201:174::/48"
# srv6_compress_locator() locks the f3216 ratios and sets the argument
# length to 64, so these are what pathd echoes back in the BSID.
BLOCK_LEN = 32
NODE_LEN = 16
FUNC_LEN = 16
ARG_LEN = 64

POLICY_COLOR = 5
POLICY_ENDPOINT = "2:2::2"
SEGMENT_LIST = "SL-172"
SEGMENT_LIST_SID = "fd00:201:172:fff0:10::"

BSID = "fd00:201:174:66::"
BSID_PREFIX = "{}/{}".format(BSID, BLOCK_LEN + NODE_LEN + FUNC_LEN)

NO_CACHED_LOCATORS = "No cached SRv6 locators."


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
        # zebra must own the locator before pathd ever connects, so keep
        # pathd out of the initial start.
        router.net.daemons["pathd"] = 0
    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def start_pathd(router):
    # setup_module left daemons["pathd"] at 0, which would make
    # startDaemons() skip the per-daemon log file setup.
    router.net.daemons["pathd"] = 1
    router.startDaemons(["pathd"])


def traffic_eng_cmd(router, lines):
    cmd = "configure terminal\n"
    cmd += " segment-routing\n"
    cmd += "  traffic-eng\n"
    for line in lines:
        cmd += "   {}\n".format(line)
    router.vtysh_cmd(cmd)


def config_policy(router):
    """Create the segment list, the policy and its candidate path."""
    traffic_eng_cmd(
        router,
        [
            "segment-list {}".format(SEGMENT_LIST),
            "index 10 ipv6-address {}".format(SEGMENT_LIST_SID),
            "exit",
            "policy color {} endpoint {}".format(
                POLICY_COLOR, POLICY_ENDPOINT
            ),
            "candidate-path preference 1 name cc explicit segment-list {}".format(
                SEGMENT_LIST
            ),
            "exit",
        ],
    )


def config_policy_attr(router, lines):
    """Change attributes of the policy created by config_policy()."""
    traffic_eng_cmd(
        router,
        [
            "policy color {} endpoint {}".format(
                POLICY_COLOR, POLICY_ENDPOINT
            )
        ]
        + list(lines),
    )


def get_bsid_route(router):
    output = router.vtysh_cmd("show ipv6 route static json", isjson=True)
    routes = output.get(BSID_PREFIX)
    if not routes:
        return None
    return routes[0]


def _check_bsid_route_absent(router):
    if get_bsid_route(router) is not None:
        return "BSID route {} still present".format(BSID_PREFIX)
    return None


def check_bsid_route_absent(router):
    func = functools.partial(_check_bsid_route_absent, router)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _check_bsid_route(router):
    route = get_bsid_route(router)
    if route is None:
        return "BSID route {} not found".format(BSID_PREFIX)
    if route.get("protocol") != "static":
        return "BSID route protocol is not static: {}".format(route)
    if route.get("prefixLen") != BLOCK_LEN + NODE_LEN + FUNC_LEN:
        return "BSID route prefixLen mismatch: {}".format(route)
    if not route.get("installed"):
        return "BSID route not installed: {}".format(route)
    if not route.get("nexthopGroupId"):
        return "BSID route has no nexthopGroupId: {}".format(route)
    bsid_nh = None
    for nh in route.get("nexthops", []):
        if nh.get("seg6local", {}).get("action") == "End.B6.Encap":
            bsid_nh = nh
            break
    if bsid_nh is None:
        return "BSID route has no End.B6.Encap nexthop: {}".format(route)
    if bsid_nh.get("ip") != POLICY_ENDPOINT:
        return "BSID nexthop is not policy endpoint: {}".format(bsid_nh)
    if bsid_nh.get("srteColor") != POLICY_COLOR:
        return "BSID nexthop has no policy color: {}".format(bsid_nh)
    expected_structure = {
        "blockLen": BLOCK_LEN,
        "nodeLen": NODE_LEN,
        "funcLen": FUNC_LEN,
        "argLen": ARG_LEN,
    }
    sid_structure = bsid_nh["seg6local"].get("sidStructure")
    if sid_structure != expected_structure:
        return "sidStructure mismatch: {} != {}".format(
            sid_structure, expected_structure
        )
    return None


def check_bsid_route(router):
    func = functools.partial(_check_bsid_route, router)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def _check_bsid_nhg(router, nhg_id):
    output = router.vtysh_cmd(
        "show nexthop-group rib {} json".format(nhg_id), isjson=True
    )
    group = output.get(str(nhg_id))
    if group is None:
        return "nexthop group {} not found".format(nhg_id)
    if not group.get("valid"):
        return "nexthop group not valid: {}".format(group)
    for nh in group.get("nexthops", []):
        if nh.get("ip") != POLICY_ENDPOINT:
            continue
        if nh.get("srteColor") != POLICY_COLOR:
            return "policy nexthop color mismatch: {}".format(nh)
        if nh.get("seg6local", {}).get("action") != "End.B6.Encap":
            return "policy nexthop is not End.B6.Encap: {}".format(nh)
        return None
    return "policy endpoint nexthop not found in group: {}".format(group)


def check_bsid_nhg(router, nhg_id):
    func = functools.partial(_check_bsid_nhg, router, nhg_id)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _check_zebra_locator(router):
    output = router.vtysh_cmd(
        "show segment-routing srv6 locator json", isjson=True
    )
    for locator in output.get("locators", []):
        if locator.get("name") != LOCATOR_NAME:
            continue
        if locator.get("prefix") != LOCATOR_PREFIX:
            return "locator {} prefix mismatch: {}".format(
                LOCATOR_NAME, locator
            )
        return None
    return "locator {} not found in zebra: {}".format(LOCATOR_NAME, output)


def check_zebra_locator(router):
    func = functools.partial(_check_zebra_locator, router)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _check_pathd_locator_cache(router, cached):
    output = router.vtysh_cmd("show pathd srv6 locator", daemon="pathd")
    if NO_CACHED_LOCATORS in output:
        found = False
    elif LOCATOR_NAME in output:
        found = True
    else:
        return "pathd did not answer: {}".format(output.strip())
    if found != cached:
        return "pathd locator cache: want cached={}, got {}\n{}".format(
            cached, found, output
        )
    return None


def check_pathd_locator_cache(router, cached):
    func = functools.partial(_check_pathd_locator_cache, router, cached)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def _check_tunnel_row(router, with_bsid):
    output = router.vtysh_cmd("show sr-te tunnel")
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != POLICY_ENDPOINT:
            continue
        if str(POLICY_COLOR) not in fields:
            continue
        if (BSID in fields) == with_bsid:
            return None
    return "no sr-te tunnel row for {} color {} with{} BSID:\n{}".format(
        POLICY_ENDPOINT, POLICY_COLOR, "" if with_bsid else "out", output
    )


def check_tunnel_row(router, with_bsid):
    func = functools.partial(_check_tunnel_row, router, with_bsid)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


def check_bsid_delivered(router):
    """
    The user visible outcome: the tunnel carries the BSID, and the
    BSID-prefixed static route iterates onto the TE policy.
    """
    check_tunnel_row(router, True)
    check_bsid_route(router)
    route = get_bsid_route(router)
    assert route is not None
    logger.info(
        "BSID route {} iterates on nexthop group {}".format(
            BSID_PREFIX, route["nexthopGroupId"]
        )
    )
    check_bsid_nhg(router, route["nexthopGroupId"])


def test_zebra_locator_before_pathd_starts():
    """
    Scenario 1: zebra has created the compress-16 locator while pathd is
    still down, and there is no BSID route yet.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Wait for zebra locator {}".format(LOCATOR_NAME))
    check_zebra_locator(router)
    check_bsid_route_absent(router)


def test_pathd_starts_with_empty_locator_cache():
    """
    Scenario 1: starting pathd now connects it to a zebra that already
    owns the locator.  zebra does not re-broadcast it and there is no
    policy yet for path_zebra_connected() to request one for, so the
    pathd cache must come up empty -- the precondition of the bug.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Start pathd after the zebra locator is already up")
    start_pathd(router)

    check_pathd_locator_cache(router, False)
    check_bsid_route_absent(router)


def test_policy_without_bsid_is_delivered():
    """
    Scenario 2: the policy is configured while pathd runs and carries no
    binding SID, so it must reach zebra.  This is the reference case the
    bug never broke, and it also proves pathd is really connected before
    the binding SID is added.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Configure the TE policy without a binding SID")
    config_policy(router)

    check_tunnel_row(router, False)
    check_bsid_route_absent(router)


def test_bsid_delivered_when_binding_locator_added_late():
    """
    Scenario 3: binding-sid and binding-locator are configured at
    runtime, after pathd connected to a zebra that already owned the
    locator.  pathd must pull the locator from zebra and deliver the
    policy with its BSID once the reply arrives.  Without the request
    the policy stays deferred in pathd forever.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Configure binding-sid then binding-locator at runtime")
    config_policy_attr(
        router,
        [
            "binding-sid {}".format(BSID),
            "binding-locator {}".format(LOCATOR_NAME),
        ],
    )

    # The locator arrives asynchronously, in a second srte_apply_changes()
    # round that also carries the policy to zebra.
    check_pathd_locator_cache(router, True)
    check_bsid_delivered(router)


def test_bsid_withdrawn_when_binding_locator_removed():
    """
    Scenario 4: with the locator cached, removing binding-locator must
    withdraw the BSID route and re-adding it must deliver it again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Remove binding-locator, BSID route must be withdrawn")
    config_policy_attr(
        router, ["no binding-locator {}".format(LOCATOR_NAME)]
    )

    check_bsid_route_absent(router)
    check_tunnel_row(router, False)

    logger.info("Re-add binding-locator, BSID route must come back")
    config_policy_attr(router, ["binding-locator {}".format(LOCATOR_NAME)])

    check_bsid_delivered(router)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

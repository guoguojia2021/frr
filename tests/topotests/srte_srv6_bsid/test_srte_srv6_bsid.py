#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_srte_srv6_bsid.py
#
# Copyright (c) 2026 by
# Alibaba Inc, Zhongfeng Guo <guozhongfeng.gzf@alibaba-inc.com>
#

"""
test_srte_srv6_bsid.py:
Test SRv6 TE policy binding SID delivery from pathd to zebra.

Scenarios covered:
 1. Configuring a binding SID creates a static route in zebra which
    resolves to the nexthop group of the SR-TE policy.
 2. The binding SID route is also the SRv6 MySID entry
    (seg6local End.B6.Encap) and references the same policy NHG.
 3. pathd only sends a valid binding SID to zebra after the policy is
    bound to a locator (binding-locator).
 4. pathd carries the locator block/node/function/argument bit lengths
    in the policy message sent to zebra.
 5. pathd validates the binding SID format against the locator
    (block+node bits must match the locator prefix).
 6. When the locator is deleted, pathd withdraws the binding SID that
    was delivered to zebra.
 7. The binding SID is delivered to zebra only when its format is valid
    and the referenced locator exists.
 8. A manually configured colored static route (nexthop = policy
    endpoint) resolving onto the same SR-TE policy uses its own nexthop
    group, independent from the binding SID route's NHG.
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

LOCATOR_NAME = "MAIN"
LOCATOR_PREFIX = "fcbb:bbbb:1::/48"
BLOCK_LEN = 32
NODE_LEN = 16
FUNC_LEN = 16
ARG_LEN = 0

POLICY_COLOR = 1
POLICY_ENDPOINT = "1000::1"
SEGMENT_LIST = "a"

BSID = "fcbb:bbbb:1:100::"
BSID_PREFIX = "fcbb:bbbb:1:100::/{}".format(BLOCK_LEN + NODE_LEN + FUNC_LEN)
BAD_BSID = "fd00:200:2202:1::"

STATIC_ROUTE_PREFIX = "2001:db8::/64"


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


def get_bsid_route(router):
    output = json.loads(router.vtysh_cmd("show ipv6 route static json"))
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
    nhg_id = route.get("nexthopGroupId")
    if not nhg_id:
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
    sid_structure = bsid_nh["seg6local"].get("sidStructure")
    expected_structure = {
        "blockLen": BLOCK_LEN,
        "nodeLen": NODE_LEN,
        "funcLen": FUNC_LEN,
        "argLen": ARG_LEN,
    }
    if sid_structure != expected_structure:
        return "sidStructure mismatch: {} != {}".format(
            sid_structure, expected_structure
        )
    return None


def check_bsid_route(router):
    func = functools.partial(_check_bsid_route, router)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def _check_bsid_nhg(router, nhg_id):
    output = json.loads(
        router.vtysh_cmd("show nexthop-group rib {} json".format(nhg_id))
    )
    group = output.get(str(nhg_id))
    if group is None:
        return "nexthop group {} not found".format(nhg_id)
    # The BSID group is zebra-internal (zebra_nhe_init -> ZEBRA_ROUTE_NHG),
    # rendered as "zebra", never "static".
    if group.get("type") != "zebra":
        return "nexthop group type is not zebra: {}".format(group)
    if not group.get("valid"):
        return "nexthop group not valid: {}".format(group)
    policy_nh = None
    for nh in group.get("nexthops", []):
        if nh.get("ip") == POLICY_ENDPOINT:
            policy_nh = nh
            break
    if policy_nh is None:
        return "policy endpoint nexthop not found in group: {}".format(group)
    if policy_nh.get("srteColor") != POLICY_COLOR:
        return "policy nexthop color mismatch: {}".format(policy_nh)
    if policy_nh.get("seg6local", {}).get("action") != "End.B6.Encap":
        return "policy nexthop is not End.B6.Encap: {}".format(policy_nh)
    return None


def check_bsid_nhg(router, nhg_id):
    func = functools.partial(_check_bsid_nhg, router, nhg_id)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def config_policy(router, lines):
    cmd = "configure terminal\n"
    cmd += " segment-routing\n"
    cmd += "  traffic-eng\n"
    cmd += "   policy color {} endpoint {}\n".format(
        POLICY_COLOR, POLICY_ENDPOINT
    )
    for line in lines:
        cmd += "    {}\n".format(line)
    router.vtysh_cmd(cmd)


def get_static_color_route(router):
    output = json.loads(router.vtysh_cmd("show ipv6 route static json"))
    routes = output.get(STATIC_ROUTE_PREFIX)
    if not routes:
        return None
    return routes[0]


def _check_static_color_route(router):
    route = get_static_color_route(router)
    if route is None:
        return "static route {} not found".format(STATIC_ROUTE_PREFIX)
    if not route.get("nexthopGroupId"):
        return "static route has no nexthopGroupId: {}".format(route)
    for nh in route.get("nexthops", []):
        if nh.get("ip") == POLICY_ENDPOINT and nh.get("srteColor") == POLICY_COLOR:
            if not nh.get("active"):
                return "static route nexthop not active: {}".format(nh)
            return None
    return "static route has no colored endpoint nexthop: {}".format(route)


def _check_static_nhg(router, nhg_id):
    output = json.loads(
        router.vtysh_cmd("show nexthop-group rib {} json".format(nhg_id))
    )
    group = output.get(str(nhg_id))
    if group is None:
        return "nexthop group {} not found".format(nhg_id)
    if not group.get("valid"):
        return "nexthop group not valid: {}".format(group)
    policy_nh = None
    for nh in group.get("nexthops", []):
        if nh.get("seg6local", {}).get("action") == "End.B6.Encap":
            return (
                "static route NHG unexpectedly has an End.B6.Encap "
                "nexthop: {}".format(group)
            )
        if nh.get("ip") == POLICY_ENDPOINT:
            policy_nh = nh
    if policy_nh is None:
        return "policy endpoint nexthop not found in group: {}".format(group)
    if policy_nh.get("srteColor") != POLICY_COLOR:
        return "policy nexthop color mismatch: {}".format(policy_nh)
    return None


def test_bsid_route_baseline():
    """
    Policy without binding SID: no BSID route in zebra.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Baseline: policy without binding-sid, no BSID route")
    check_bsid_route_absent(router)


def test_bsid_without_binding_locator():
    """
    Scenario 3: binding-sid configured but no binding-locator,
    pathd must not deliver the binding SID to zebra.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Configure binding-sid without binding-locator")
    config_policy(router, ["binding-sid {}".format(BSID)])

    check_bsid_route_absent(router)


def test_bsid_route_installed():
    """
    Scenarios 1, 2 and 4: with a valid binding SID and a binding locator,
    zebra installs the BSID static route (also acting as MySID
    End.B6.Encap) pointing at the policy nexthop group, with the SID
    structure lengths taken from the locator.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Add binding-locator, BSID route must appear")
    config_policy(router, ["binding-locator {}".format(LOCATOR_NAME)])

    check_bsid_route(router)

    route = get_bsid_route(router)
    assert route is not None
    nhg_id = route["nexthopGroupId"]
    logger.info(
        "BSID route references nexthop group {}, check it resolves to "
        "the policy".format(nhg_id)
    )
    check_bsid_nhg(router, nhg_id)


def test_static_route_independent_nhg():
    """
    Scenario 8: a manually added colored static route (nexthop = policy
    endpoint) resolves onto the same SR-TE policy, but zebra must keep
    its nexthop group independent from the BSID route's NHG.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info(
        "Add static route {} via {} color {}".format(
            STATIC_ROUTE_PREFIX, POLICY_ENDPOINT, POLICY_COLOR
        )
    )
    router.vtysh_cmd(
        """
        configure terminal
         ipv6 route {} {} color {}
        """.format(
            STATIC_ROUTE_PREFIX, POLICY_ENDPOINT, POLICY_COLOR
        )
    )

    func = functools.partial(_check_static_color_route, router)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result

    bsid_route = get_bsid_route(router)
    static_route = get_static_color_route(router)
    assert bsid_route is not None
    assert static_route is not None

    bsid_nhg_id = bsid_route["nexthopGroupId"]
    static_nhg_id = static_route["nexthopGroupId"]
    logger.info(
        "BSID route NHG {}, colored static route NHG {}".format(
            bsid_nhg_id, static_nhg_id
        )
    )
    assert (
        bsid_nhg_id != static_nhg_id
    ), "BSID route and colored static route must use independent NHGs"

    logger.info("BSID NHG keeps the End.B6.Encap behavior")
    check_bsid_nhg(router, bsid_nhg_id)

    logger.info(
        "static route NHG resolves to the same policy endpoint/color "
        "without seg6local behavior"
    )
    func = functools.partial(_check_static_nhg, router, static_nhg_id)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, result


def test_bsid_format_validation():
    """
    Scenarios 5 and 7: a binding SID outside the locator block+node bits
    is invalid and must be withdrawn/not delivered to zebra.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Replace binding-sid with one outside the locator prefix")
    config_policy(
        router,
        ["no binding-sid {}".format(BSID), "binding-sid {}".format(BAD_BSID)],
    )

    check_bsid_route_absent(router)

    logger.info("Restore the valid binding-sid")
    config_policy(
        router,
        ["no binding-sid {}".format(BAD_BSID), "binding-sid {}".format(BSID)],
    )

    check_bsid_route(router)


def test_bsid_binding_locator_removed():
    """
    Scenario 7: removing binding-locator while the binding SID is valid
    must withdraw the BSID route from zebra.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Remove binding-locator, BSID route must be withdrawn")
    config_policy(router, ["no binding-locator {}".format(LOCATOR_NAME)])

    check_bsid_route_absent(router)

    logger.info("Re-add binding-locator, BSID route must come back")
    config_policy(router, ["binding-locator {}".format(LOCATOR_NAME)])

    check_bsid_route(router)


def test_bsid_locator_deleted():
    """
    Scenario 6: deleting the locator in zebra makes pathd withdraw the
    binding SID; re-adding the locator delivers it again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Delete locator MAIN, BSID route must be withdrawn")
    router.vtysh_cmd(
        """
        configure terminal
         segment-routing
          srv6
           locators
            no locator {}
        """.format(
            LOCATOR_NAME
        )
    )

    check_bsid_route_absent(router)

    logger.info("Re-add locator MAIN, BSID route must come back")
    router.vtysh_cmd(
        """
        configure terminal
         segment-routing
          srv6
           locators
            locator {}
             prefix {} block-len {} node-len {} func-bits {}
        """.format(
            LOCATOR_NAME, LOCATOR_PREFIX, BLOCK_LEN, NODE_LEN, FUNC_LEN
        )
    )

    check_bsid_route(router)


def test_bsid_route_removed():
    """
    Removing the binding SID deletes the route from zebra.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    logger.info("Remove binding-sid, BSID route must be deleted")
    config_policy(router, ["no binding-sid {}".format(BSID)])

    check_bsid_route_absent(router)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

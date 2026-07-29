#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_solo_second_path.py
#
# Neighbors established WITH `neighbor X solo`, i.e. the default AliNOS peering
# shape (disable_solo_mode unset/false).
#
# Verifies the alibgp specific TO_SENDER behaviour: when the best path was
# learned from a neighbour, that neighbour is advertised the second best
# multipath instead (ANNOUNCE_CHK_TO_SENDER, commit 3ab22ceaab), and each solo
# neighbour owns its update-group.
#
# See DESIGN.md for the test case table this file implements.
#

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
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

R2_PEER = "10.255.1.2"
R3_PEER = "10.255.2.3"

# Prefix advertised by both r2 and r3 (multipath on r1).
PFX_MPATH = "10.0.0.1/32"


def setup_module(mod):
    topodef = {"s1": ("r2", "r1"), "s2": ("r1", "r3")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _updgrp_peer_sets(router):
    """Return the list of peer sets, one entry per update-group.

    Update-group ids are not deterministic, so only the peer membership is
    compared by the callers.
    """
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast update-groups json"))
    peer_sets = []

    for updgrp in output.get("Default", {}).values():
        peers = set()
        for subgrp in updgrp.get("subGroup", []):
            peers.update(subgrp.get("peers", []))
        peer_sets.append(peers)

    return peer_sets


def _paths_aspaths(router, prefix):
    """Return the AS path strings of all paths for prefix on router."""
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix))
    )

    return [
        path.get("aspath", {}).get("string", "") for path in output.get("paths", [])
    ]


def _check_no_path_via_r1(router, prefix):
    """Expect no path learned from r1 (AS 65001) for prefix."""
    for aspath in _paths_aspaths(router, prefix):
        if "65001" in aspath.split():
            return "unexpected path via r1 for {}: aspath {}".format(prefix, aspath)

    return None


def _check_path_via_r1(router, prefix, expected_aspath):
    """Expect a path learned from r1 carrying expected_aspath."""
    aspaths = _paths_aspaths(router, prefix)

    if expected_aspath not in aspaths:
        return "expected aspath {} for {}, got {}".format(
            expected_aspath, prefix, aspaths
        )

    return None


def _check_advertised(router, peer, prefix, expected_path):
    """Expect prefix advertised to peer with expected_path as AS path."""
    output = json.loads(
        router.vtysh_cmd(
            "show bgp ipv4 neighbors {} advertised-routes json".format(peer)
        )
    )
    expected = {
        "advertisedRoutes": {
            prefix: {"path": expected_path},
        },
    }

    return topotest.json_cmp(output, expected)


def _run(func, count=30, wait=1):
    test_func = functools.partial(func)
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=wait)
    return result


def test_bgp_solo_converge():
    """TC1: initial convergence and multipath formation."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("TC1.1: both neighbors reach Established")

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast summary json"))
        expected = {
            "peers": {
                R2_PEER: {
                    "remoteAs": 65002,
                    "state": "Established",
                    "peerState": "OK",
                },
                R3_PEER: {
                    "remoteAs": 65003,
                    "state": "Established",
                    "peerState": "OK",
                },
            },
            "totalPeers": 2,
        }

        return topotest.json_cmp(output, expected)

    assert _run(_bgp_converge, count=60) is None, "Can't converge initial state"

    step("TC1.2: {} is installed as multipath on r1".format(PFX_MPATH))

    def _bgp_multipath():
        output = json.loads(
            r1.vtysh_cmd("show bgp ipv4 unicast {} json".format(PFX_MPATH))
        )
        expected = {
            "paths": [
                {
                    "aspath": {"string": "65002"},
                    "bestpath": {"overall": True},
                    "nexthops": [{"ip": R2_PEER}],
                },
                {
                    "aspath": {"string": "65003"},
                    "multipath": True,
                    "nexthops": [{"ip": R3_PEER}],
                },
            ]
        }

        return topotest.json_cmp(output, expected)

    assert _run(_bgp_multipath) is None, "{} is not multipath via r2/r3".format(
        PFX_MPATH
    )


def test_bgp_solo_second_path_to_sender():
    """TC2: the best path sender is advertised the second best path, and each
    solo neighbour owns its update-group."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC2.1: each solo neighbour owns its update-group")

    def _separate_updgrps():
        peer_sets = _updgrp_peer_sets(r1)

        if len(peer_sets) != 2:
            return "expected 2 update-groups, got {}: {}".format(
                len(peer_sets), peer_sets
            )

        if sorted(peer_sets, key=sorted) != [{R2_PEER}, {R3_PEER}]:
            return "expected one peer per update-group, got {}".format(peer_sets)

        return None

    assert _run(_separate_updgrps) is None, "Can't see separate update-groups"

    step("TC2.2: r1 advertises the second best path towards r2")

    def _second_best_to_r2():
        return _check_advertised(r1, R2_PEER, PFX_MPATH, "65003")

    assert _run(_second_best_to_r2) is None, "r2 is not offered the second best path"

    step("TC2.3: r2 receives the second best path")

    def _r2_gets_second_best():
        return _check_path_via_r1(r2, PFX_MPATH, "65001 65003")

    assert _run(_r2_gets_second_best) is None, "r2 did not receive the second best path"

    step("TC2.4: r1 advertises the best path towards r3")

    def _best_to_r3():
        return _check_advertised(r1, R3_PEER, PFX_MPATH, "65002")

    assert _run(_best_to_r3) is None, "r3 is not offered the best path"


def test_bgp_solo_second_path_gone():
    """TC3: without a second path there is nothing to advertise to the sender,
    and the advertisement returns once the second path is back."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC3.1: r3 stops originating {}".format(PFX_MPATH))

    r3.vtysh_cmd(
        """
        configure terminal
          router bgp 65003
            address-family ipv4 unicast
              no network {} nonconnected
    """.format(
            PFX_MPATH
        )
    )

    def _r1_single_path():
        aspaths = _paths_aspaths(r1, PFX_MPATH)

        if aspaths != ["65002"]:
            return "expected only r2's path on r1, got {}".format(aspaths)

        return None

    assert _run(_r1_single_path) is None, "r3's path was not withdrawn on r1"

    step("TC3.2: nothing is advertised to r2 and r2 holds no path via r1")

    def _nothing_to_r2():
        output = json.loads(
            r1.vtysh_cmd(
                "show bgp ipv4 neighbors {} advertised-routes json".format(R2_PEER)
            )
        )

        if PFX_MPATH in output.get("advertisedRoutes", {}):
            return "{} is still advertised to r2".format(PFX_MPATH)

        return _check_no_path_via_r1(r2, PFX_MPATH)

    assert _run(_nothing_to_r2) is None, "r2 still gets an advertisement"

    step("TC3.3: r3 originates {} again".format(PFX_MPATH))

    r3.vtysh_cmd(
        """
        configure terminal
          router bgp 65003
            address-family ipv4 unicast
              network {} nonconnected
    """.format(
            PFX_MPATH
        )
    )

    def _second_best_restored():
        result = _check_advertised(r1, R2_PEER, PFX_MPATH, "65003")
        if result is not None:
            return result
        return _check_path_via_r1(r2, PFX_MPATH, "65001 65003")

    assert _run(_second_best_restored) is None, "second best path was not restored"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

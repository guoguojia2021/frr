#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_no_solo.py
#
# Neighbors established WITHOUT `neighbor X solo`, i.e. the peering shape
# produced by AliNOS `disable_solo_mode=true`.
#
# Verifies:
#   - neighbors share a single update-group;
#   - ali-solo packet level filtering (commit b668ea3a73) still prevents the
#     best path from being sent back to the neighbour it was learned from,
#     while TO_SENDER second-best advertisement is inactive;
#   - directed WITHDRAW when best path switches to the receiver's own path;
#   - locally originated routes are not filtered (attr->from is unset);
#   - update-group membership follows neighbor down/up.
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
# Prefix used for the best path switch scenario.
PFX_SWITCH = "10.0.0.2/32"
# Prefix originated locally by r1.
PFX_LOCAL = "10.1.1.1/32"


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


def _check_updgrp_membership(router, expected_peers):
    """Expect exactly one update-group holding exactly expected_peers."""
    peer_sets = _updgrp_peer_sets(router)

    if len(peer_sets) != 1:
        return "expected a single update-group, got {}: {}".format(
            len(peer_sets), peer_sets
        )

    if peer_sets[0] != expected_peers:
        return "expected update-group peers {}, got {}".format(
            expected_peers, peer_sets[0]
        )

    return None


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
    aspaths = _paths_aspaths(router, prefix)

    for aspath in aspaths:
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


def _run(func, count=30, wait=1):
    test_func = functools.partial(func)
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=wait)
    return result


def test_bgp_no_solo_converge():
    """TC1: initial convergence, multipath and a shared update-group."""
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

    step("TC1.3: r2 and r3 share a single update-group")

    def _bgp_shared_updgrp():
        return _check_updgrp_membership(r1, {R2_PEER, R3_PEER})

    assert _run(_bgp_shared_updgrp) is None, "r2/r3 do not share an update-group"


def test_bgp_no_solo_no_route_back():
    """TC2: sender gets neither the best path back nor a second best one."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC2.1: r2 (best path sender) receives no path from r1")

    def _r2_no_route_back():
        return _check_no_path_via_r1(r2, PFX_MPATH)

    assert _run(_r2_no_route_back) is None, "r2 got a route back from r1"

    step("TC2.2: r3 (not the sender) receives the best path")

    def _r3_gets_best():
        return _check_path_via_r1(r3, PFX_MPATH, "65001 65002")

    assert _run(_r3_gets_best) is None, "r3 did not receive the best path"

    step("TC2.3: r1 adj-out towards r2 still holds the prefix (shared adj-out)")

    def _r1_adj_out_to_r2():
        output = json.loads(
            r1.vtysh_cmd(
                "show bgp ipv4 neighbors {} advertised-routes json".format(R2_PEER)
            )
        )
        expected = {
            "advertisedRoutes": {
                PFX_MPATH: {"path": "65002"},
            },
        }

        return topotest.json_cmp(output, expected)

    assert _run(_r1_adj_out_to_r2) is None, "shared adj-out towards r2 is unexpected"


def test_bgp_no_solo_directed_withdraw():
    """TC3: best path switching to the receiver's own path triggers a directed
    WITHDRAW towards that receiver."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC3.1: r3 originates {}, r2 receives it via r1".format(PFX_SWITCH))

    r3.vtysh_cmd(
        """
        configure terminal
          router bgp 65003
            address-family ipv4 unicast
              network {} nonconnected
    """.format(
            PFX_SWITCH
        )
    )

    def _r2_gets_r3_path():
        return _check_path_via_r1(r2, PFX_SWITCH, "65001 65003 65003 65003")

    assert _run(_r2_gets_r3_path) is None, "r2 did not receive r3's path via r1"

    step("TC3.2: r2 originates {} and takes over the best path".format(PFX_SWITCH))

    r2.vtysh_cmd(
        """
        configure terminal
          router bgp 65002
            address-family ipv4 unicast
              network {} nonconnected
    """.format(
            PFX_SWITCH
        )
    )

    def _r1_best_from_r2():
        output = json.loads(
            r1.vtysh_cmd("show bgp ipv4 unicast {} json".format(PFX_SWITCH))
        )
        expected = {
            "paths": [
                {
                    "aspath": {"string": "65002"},
                    "bestpath": {"overall": True},
                    "nexthops": [{"ip": R2_PEER}],
                }
            ]
        }

        return topotest.json_cmp(output, expected)

    assert _run(_r1_best_from_r2) is None, "r1 did not switch best path to r2"

    step("TC3.3: the stale advertisement towards r2 is withdrawn")

    def _r2_path_withdrawn():
        return _check_no_path_via_r1(r2, PFX_SWITCH)

    assert _run(_r2_path_withdrawn) is None, "r2 still holds a stale path via r1"

    step("TC3.4: r3 receives the new best path")

    def _r3_gets_new_best():
        return _check_path_via_r1(r3, PFX_SWITCH, "65001 65002")

    assert _run(_r3_gets_new_best) is None, "r3 did not receive the new best path"


def test_bgp_no_solo_local_origin():
    """TC4: locally originated routes are sent to every peer (attr->from unset)."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    step("TC4.1: r1 originates {}, both neighbors receive it".format(PFX_LOCAL))

    r1.vtysh_cmd(
        """
        configure terminal
          router bgp 65001
            address-family ipv4 unicast
              network {} nonconnected
    """.format(
            PFX_LOCAL
        )
    )

    def _both_get_local():
        result = _check_path_via_r1(r2, PFX_LOCAL, "65001")
        if result is not None:
            return result
        return _check_path_via_r1(r3, PFX_LOCAL, "65001")

    assert _run(_both_get_local) is None, "locally originated route not received"

    step("TC4.2: withdrawing {} removes it from both neighbors".format(PFX_LOCAL))

    r1.vtysh_cmd(
        """
        configure terminal
          router bgp 65001
            address-family ipv4 unicast
              no network {} nonconnected
    """.format(
            PFX_LOCAL
        )
    )

    def _both_lost_local():
        result = _check_no_path_via_r1(r2, PFX_LOCAL)
        if result is not None:
            return result
        return _check_no_path_via_r1(r3, PFX_LOCAL)

    assert _run(_both_lost_local) is None, "locally originated route not withdrawn"


def test_bgp_no_solo_updgrp_membership_on_flap():
    """TC5: update-group membership follows neighbor down/up."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("TC5.1: r2 and r3 share a single update-group")

    def _shared_updgrp():
        return _check_updgrp_membership(r1, {R2_PEER, R3_PEER})

    assert _run(_shared_updgrp) is None, "r2/r3 do not share an update-group"

    step("TC5.2: shut r2 down, the session leaves Established")

    r2.vtysh_cmd(
        """
        configure terminal
          router bgp 65002
            neighbor 10.255.1.1 shutdown
    """
    )

    def _r2_session_down():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast summary json"))
        peer = output.get("peers", {}).get(R2_PEER, {})

        if peer.get("state") == "Established":
            return "r2 session is still Established"

        return None

    assert _run(_r2_session_down) is None, "r2 session did not go down"

    step("TC5.3: r2 is removed from the update-group")

    def _updgrp_without_r2():
        return _check_updgrp_membership(r1, {R3_PEER})

    assert _run(_updgrp_without_r2) is None, "r2 was not removed from the update-group"

    step("TC5.4: r1 keeps only the path via r3")

    def _r1_single_path():
        aspaths = _paths_aspaths(r1, PFX_MPATH)

        if aspaths != ["65003"]:
            return "expected only r3's path, got {}".format(aspaths)

        return None

    assert _run(_r1_single_path) is None, "r2's path was not withdrawn on r1"

    step("TC5.5: bring r2 back up, the session re-establishes")

    r2.vtysh_cmd(
        """
        configure terminal
          router bgp 65002
            no neighbor 10.255.1.1 shutdown
    """
    )

    def _r2_session_up():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast summary json"))
        expected = {
            "peers": {
                R2_PEER: {
                    "state": "Established",
                    "peerState": "OK",
                },
            },
        }

        return topotest.json_cmp(output, expected)

    assert _run(_r2_session_up, count=60) is None, "r2 session did not re-establish"

    step("TC5.6: r2 rejoins the shared update-group")

    assert _run(_shared_updgrp) is None, "r2 did not rejoin the update-group"

    step("TC5.7: multipath is restored and r2 still gets no route back")

    def _multipath_restored():
        aspaths = sorted(_paths_aspaths(r1, PFX_MPATH))

        if aspaths != ["65002", "65003"]:
            return "expected both paths on r1, got {}".format(aspaths)

        return _check_no_path_via_r1(r2, PFX_MPATH)

    assert _run(_multipath_restored) is None, "state did not recover after the flap"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

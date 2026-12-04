# SPDX-License-Identifier: ISC

import re
import time
from collections import Counter

from lib import topotest

PREFIX = "192.0.2.0/24"
COLOR_ONLY = 1 << 12
IS_BACKUP = 1 << 10
IS_HIDDEN = 1 << 13


def check_vpn_sessions(router):
    expected = {
        "peers": {
            "2001:db8:1::1": {"state": "Established"},
            "2001:db8:2::1": {"state": "Established"},
            "2001:db8:3::1": {"state": "Established"},
        }
    }

    def check():
        output = router.vtysh_cmd("show bgp ipv4 vpn summary json", isjson=True)
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(check, None, count=45, wait=1)
    assert result is None, "VPN sessions did not converge: {}".format(result)


def check_policy(router, color, endpoint, preference, members):
    def check():
        output = router.vtysh_cmd(
            "show sr-te policy color {} endpoint {} detail".format(color, endpoint)
        )
        match = re.search(
            r"\* Preference: (\d+)\s+ActiveMembers: (\d+)\s+Status: UP", output
        )
        if not match or tuple(map(int, match.groups())) != (preference, members):
            return output
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "policy preference/members mismatch: {}".format(result)


def nexthops_error(output, expected, check_resolved):
    nexthops = output.get("nexthops", [])
    parents = [nh for nh in nexthops if not nh.get("resolver")]
    wanted = {(nh["ip"], nh["color"]): nh for nh in expected}
    actual = Counter((nh.get("ip"), nh.get("srteColor")) for nh in parents)
    if actual != Counter({key: 1 for key in wanted}):
        return "parent keys {}, expected {}".format(actual, list(wanted))

    resolvers = {key: [] for key in actual}
    for nh in nexthops:
        if not nh.get("resolver"):
            continue
        key = (nh.get("ip"), nh.get("srteColor"))
        if key not in resolvers:
            return "orphan resolver: {}".format(nh)
        if (
            not nh.get("active")
            or not isinstance(nh.get("flags"), int)
            or not isinstance(nh.get("segment-list"), str)
            or not nh["segment-list"]
        ):
            return "invalid resolver: {}".format(nh)
        resolvers[key].append(nh)

    for parent in parents:
        key = (parent.get("ip"), parent.get("srteColor"))
        branch = wanted[key]
        if (
            not parent.get("active")
            or not isinstance(parent.get("flags"), int)
            or bool(parent["flags"] & COLOR_ONLY) != branch["colorOnly"]
        ):
            return "parent {}, expected {}".format(parent, branch)
        children = resolvers[key]
        actual_paths = Counter(
            (
                nh["segment-list"],
                bool(nh["flags"] & IS_BACKUP),
                bool(nh["flags"] & IS_HIDDEN),
            )
            for nh in children
        )
        expected_paths = Counter(
            [(name, False, False) for name in branch["primary"]]
            + [(name, True, False) for name in branch["backup"]]
            + [(name, False, True) for name in branch.get("hidden", [])]
        )
        if not check_resolved and not (actual_paths - expected_paths):
            continue
        if not parent.get("recursive") or actual_paths != expected_paths:
            return "{} resolved {}, expected {}; children {}".format(
                key, actual_paths, expected_paths, children
            )
    return None


def route_nexthops_error(router, expected, prefix=PREFIX):
    output = router.vtysh_cmd(
        "show ip route vrf vrf1 {} json".format(prefix), isjson=True
    )
    routes = output.get(prefix, [])
    if not expected:
        return None if not routes else "unexpected route: {}".format(routes)
    if not routes:
        return "missing route: {}".format(output)
    route = routes[0]
    if route.get("protocol") != "bgp" or not route.get("selected"):
        return "route is not selected BGP: {}".format(route)
    error = nexthops_error(route, expected, False)
    if error:
        return "route: " + error

    groups = {}

    def get_group(group_id):
        if group_id not in groups:
            data = router.vtysh_cmd(
                "show nexthop-group rib {} json".format(group_id), isjson=True
            ) if group_id is not None else {}
            groups[group_id] = data.get(str(group_id))
        return groups[group_id]

    def check_group(group_id, branches, resolved):
        group = get_group(group_id)
        if group is None:
            return "missing NHE {}".format(group_id)
        if bool(group.get("colorOnly")) != all(nh["colorOnly"] for nh in branches):
            return "NHE {} colorOnly mismatch: {}".format(group_id, group)
        error = nexthops_error(group, branches, resolved)
        return "NHE {}: {}".format(group_id, error) if error else None

    service_id = route.get("nexthopGroupId")
    error = check_group(service_id, expected, False)
    if error:
        return error
    pic_id = get_group(service_id).get("picNheId")
    error = check_group(pic_id, expected, True)
    if error:
        return error
    if not get_group(pic_id).get("picNht"):
        return "NHE {} is not a PIC NHT".format(pic_id)

    if len(expected) == 1:
        return None
    wanted = {(nh["ip"], nh["color"]): nh for nh in expected}
    for owner_id, resolved in ((service_id, False), (pic_id, True)):
        dependencies = get_group(owner_id).get("srv6Depends", [])
        if len(dependencies) != len(expected):
            return "NHE {} dependencies {}, expected {} branches".format(
                owner_id, dependencies, len(expected)
            )
        seen = set()
        for dep_id in dependencies:
            dependency = get_group(dep_id)
            parents = [
                nh for nh in (dependency or {}).get("nexthops", [])
                if not nh.get("resolver")
            ]
            if len(parents) != 1:
                return "dependency {} not singleton: {}".format(dep_id, dependency)
            key = (parents[0].get("ip"), parents[0].get("srteColor"))
            if key not in wanted or key in seen:
                return "unexpected dependency {}: {}".format(dep_id, dependency)
            seen.add(key)
            error = check_group(dep_id, [wanted[key]], resolved)
            if error:
                return error
    return None


def check_route_nexthops(router, expected, stable=False, prefix=PREFIX):
    _, result = topotest.run_and_expect(
        lambda: route_nexthops_error(router, expected, prefix), None, count=30, wait=1
    )
    if result is not None:
        vpn = router.vtysh_cmd("show bgp ipv4 vpn {} json".format(prefix))
        vrf = router.vtysh_cmd("show bgp vrf vrf1 ipv4 unicast {} json".format(prefix))
        tunnels = router.vtysh_cmd("show sr-te tunnel")
        assert result is None, "{}\nVPN: {}\nVRF: {}\nTunnels: {}".format(
            result, vpn, vrf, tunnels
        )
    if stable:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            time.sleep(0.5)
            result = route_nexthops_error(router, expected, prefix)
            assert result is None, result


def read_srv6_graph(router, prefix=PREFIX):
    routes = router.vtysh_cmd(
        "show ip route vrf vrf1 {} json".format(prefix), isjson=True
    )
    assert routes.get(prefix), "missing route {}".format(prefix)
    service_id = routes[prefix][0]["nexthopGroupId"]
    nodes = {}
    pending = [service_id]
    while pending:
        group_id = pending.pop()
        if group_id in nodes:
            continue
        output = router.vtysh_cmd(
            "show nexthop-group rib {} json".format(group_id), isjson=True
        )
        assert str(group_id) in output, "missing graph node {}".format(group_id)
        node = output[str(group_id)]
        nodes[group_id] = node
        pending.extend(node.get("srv6Depends", []))
        if node.get("picNheId") is not None:
            pending.append(node["picNheId"])
    for group_id, node in nodes.items():
        assert node.get("srv6Ref", 0) > 0, "unreferenced live node {}".format(group_id)
        for dependency_id in node.get("srv6Depends", []):
            assert group_id in nodes[dependency_id].get("srv6Dependents", []), (
                "missing reverse edge {} -> {}".format(group_id, dependency_id)
            )
    return service_id, nodes[service_id]["picNheId"], nodes


def graph_member_ids(graph):
    service_id, pic_id, nodes = graph

    def parent_keys(group_id):
        assert group_id in nodes, "missing graph node {}".format(group_id)
        keys = [
            (nh.get("ip"), nh.get("srteColor"))
            for nh in nodes[group_id].get("nexthops", [])
            if not nh.get("resolver")
        ]
        assert keys and all(None not in key for key in keys), (
            "missing parent keys in NHE {}".format(group_id)
        )
        assert len(keys) == len(set(keys)), (
            "duplicate parent keys in NHE {}: {}".format(group_id, keys)
        )
        return keys

    def members(root_id):
        keys = parent_keys(root_id)
        if len(keys) == 1:
            return {keys[0]: root_id}
        result = {}
        for dependency_id in nodes[root_id].get("srv6Depends", []):
            child_keys = parent_keys(dependency_id)
            assert len(child_keys) == 1, (
                "dependency {} not singleton: {}".format(dependency_id, child_keys)
            )
            key = child_keys[0]
            assert key not in result, (
                "duplicate member {} in NHE {}".format(key, root_id)
            )
            result[key] = dependency_id
        assert set(result) == set(keys), (
            "NHE {} member keys {}, expected {}".format(root_id, list(result), keys)
        )
        return result

    service = members(service_id)
    pic = members(pic_id)
    assert service.keys() == pic.keys(), (
        "service/PIC member keys mismatch: {} != {}".format(list(service), list(pic))
    )
    return {key: (service[key], pic[key]) for key in service}


def check_graph_released(router, group_ids):
    def check():
        remaining = []
        for group_id in group_ids:
            output = router.vtysh_cmd(
                "show nexthop-group rib {} json".format(group_id), isjson=True
            )
            if str(group_id) in output:
                remaining.append(group_id)
        return remaining or None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "unreleased graph nodes: {}".format(result)

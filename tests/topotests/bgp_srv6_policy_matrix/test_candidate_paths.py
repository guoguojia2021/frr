# SPDX-License-Identifier: ISC

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, CWD)
sys.path.append(os.path.join(CWD, ".."))

from lib.common_config import step
from lib.topogen import Topogen, TopoRouter, get_topogen
from srv6_checks import (
    check_graph_released,
    check_policy,
    check_route_nexthops,
    check_vpn_sessions,
    graph_member_ids,
    read_srv6_graph,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.srv6]

MODES = [
    pytest.param(("root", "root"), 1, id="root-only-2"),
    pytest.param(("root", "root", "root"), 2, id="root-only-3"),
    pytest.param(("exact", "exact"), 2, id="exact-only-2"),
    pytest.param(("exact", "exact", "exact"), 3, id="exact-only-3"),
    pytest.param(("root", "exact"), 1, id="mixed-change-root"),
    pytest.param(("root", "exact"), 2, id="mixed-change-exact"),
]


def build_topo(tgen):
    tgen.add_router("dut")
    for index in range(1, 4):
        name = "pe{}".format(index)
        tgen.add_router(name)
        tgen.add_link(tgen.gears["dut"], tgen.gears[name],
                      "dut-eth{}".format(index), "{}-eth0".format(name))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, name, "zebra.conf"))
        router.load_config(TopoRouter.RD_BGP, os.path.join(CWD, name, "bgpd.conf"))
        if name == "dut":
            router.load_config(TopoRouter.RD_PATH, os.path.join(CWD, name, "pathd.conf"))
        router.run("ip link add vrf1 type vrf table 10")
        router.run("ip link set vrf1 up")
        if name != "dut":
            router.run("ip link add customer type dummy")
            router.run("ip link set customer master vrf1")
            router.run("ip address add 192.0.2.1/24 dev customer")
            router.run("ip link set customer up")
    tgen.start_router()
    for name, router in tgen.routers().items():
        with open(os.path.join(CWD, name, "zebra.conf")) as config:
            locator_config = "segment-routing" + config.read().split("segment-routing", 1)[1]
        router.vtysh_cmd("configure terminal\n" + locator_config + "end\n")
    check_vpn_sessions(tgen.gears["dut"])


def teardown_module(mod):
    get_topogen().stop_topology()


def setup_function(function):
    tgen = get_topogen()
    assert not tgen.routers_have_failure(), tgen.errors
    for name in ("pe1", "pe2", "pe3"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    dut = tgen.gears["dut"]
    check_route_nexthops(dut, [])
    running = dut.vtysh_cmd("show running-config")
    for color, endpoint in re.findall(r"^\s*policy color (100[123]) endpoint (\S+)", running, re.M):
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint {endpoint}
end
""")


@pytest.mark.parametrize("policy_types,changed", MODES)
def test_scenarios_7_to_10_candidate_groups(policy_types, changed):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step("场景7：每个 policy 配置同优先级 a/b，以及较低优先级 c")
    for index, policy_type in enumerate(policy_types, 1):
        color = 1000 + index
        endpoint = "::/0" if policy_type == "root" else f"2001:db8:100::{index}"
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name a explicit segment-list a
    candidate-path preference 100 name b explicit segment-list b
    candidate-path preference 50 name c explicit segment-list c
end
""")
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": color,
                         "colorOnly": policy_type == "root",
                         "primary": ["a", "b"], "backup": ["c"]})
        check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected)
    color = 1000 + changed
    endpoint = "::/0" if policy_types[changed - 1] == "root" else f"2001:db8:100::{changed}"

    step("场景8/9/10：增加等优先级 f，目标成员从两路 ECMP 增加到三路")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name f explicit segment-list f
end
""")
    expected[changed - 1]["primary"] = ["a", "b", "f"]
    check_policy(dut, color, endpoint, 100, 3)
    check_route_nexthops(dut, expected)

    step("删除 b，剩余 a/f 继续转发，其他 policy 成员不变")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 100 name b
end
""")
    expected[changed - 1]["primary"] = ["a", "f"]
    check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected)

    step("增加更高优先级 d，d 成为主用，a/f 降为备份")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 200 name d explicit segment-list d
end
""")
    expected[changed - 1].update(primary=["d"], backup=["a", "f"])
    check_policy(dut, color, endpoint, 200, 1)
    check_route_nexthops(dut, expected)

    step("删除高优先级 d，回退到 a/f，c 恢复为备份")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 200 name d
end
""")
    expected[changed - 1].update(primary=["a", "f"], backup=["c"], hidden=[])
    check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected)

    step("新增更低优先级 e，不应改变当前主备集合")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 10 name e explicit segment-list e
end
""")
    check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected, stable=True)

    step("删除备份组 c 后 e 接替；再删除 e，主用 a/f 保持不变")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 50 name c
end
""")
    expected[changed - 1].update(backup=["e"], hidden=[])
    check_route_nexthops(dut, expected, stable=True)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 10 name e
end
""")
    expected[changed - 1]["backup"] = []
    check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("policy_types,changed", MODES)
def test_same_name_preference_migration(policy_types, changed):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    for index, policy_type in enumerate(policy_types, 1):
        color = 1000 + index
        endpoint = "::/0" if policy_type == "root" else f"2001:db8:100::{index}"
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name a explicit segment-list a
    candidate-path preference 100 name b explicit segment-list b
    candidate-path preference 50 name c explicit segment-list c
end
""")
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": color,
                         "colorOnly": policy_type == "root",
                         "primary": ["a", "b"], "backup": ["c"]})
        check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected)
    color = 1000 + changed
    endpoint = "::/0" if policy_types[changed - 1] == "root" else f"2001:db8:100::{changed}"

    step("扩展：将同名 cpath b 从优先级100迁移到200，先删后加")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 100 name b
end
""")
    expected[changed - 1]["primary"] = ["a"]
    check_route_nexthops(dut, expected)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 200 name b explicit segment-list b
end
""")
    expected[changed - 1].update(primary=["b"], backup=["a"])
    check_policy(dut, color, endpoint, 200, 1)
    check_route_nexthops(dut, expected)

    step("将 b 降到50，与 c 同为备份，a 保持主用")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 200 name b
end
""")
    expected[changed - 1].update(primary=["a"], backup=["c"], hidden=[])
    check_route_nexthops(dut, expected)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 50 name b explicit segment-list b
end
""")
    expected[changed - 1]["backup"] = ["b", "c"]
    check_policy(dut, color, endpoint, 100, 1)
    check_route_nexthops(dut, expected)

    step("恢复 b 到100，a/b 再次形成 ECMP")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 50 name b
end
""")
    expected[changed - 1]["backup"] = ["c"]
    check_route_nexthops(dut, expected)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name b explicit segment-list b
end
""")
    expected[changed - 1]["primary"] = ["a", "b"]
    check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("policy_types,changed", MODES)
def test_last_candidate_withdraws_only_its_branch(policy_types, changed):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    for index, policy_type in enumerate(policy_types, 1):
        color = 1000 + index
        endpoint = "::/0" if policy_type == "root" else f"2001:db8:100::{index}"
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name a explicit segment-list a
    candidate-path preference 100 name b explicit segment-list b
    candidate-path preference 50 name c explicit segment-list c
end
""")
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": color,
                         "colorOnly": policy_type == "root",
                         "primary": ["a", "b"], "backup": ["c"]})
        check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected)
    color = 1000 + changed
    endpoint = "::/0" if policy_types[changed - 1] == "root" else f"2001:db8:100::{changed}"
    step("扩展：逐个删除主用 cpath，最终由备份 c 接管")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 100 name b
end
""")
    expected[changed - 1]["primary"] = ["a"]
    check_route_nexthops(dut, expected)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 100 name a
end
""")
    expected[changed - 1].update(primary=["c"], backup=[])
    check_policy(dut, color, endpoint, 50, 1)
    check_route_nexthops(dut, expected)

    step("删除最后一个 cpath，仅撤销该 policy 对应的路由成员")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    no candidate-path preference 50 name c
end
""")
    removed = expected.pop(changed - 1)
    check_route_nexthops(dut, expected, stable=True)

    step("重新增加 cpath，恢复被撤销的成员，其他成员不变")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 50 name c explicit segment-list c
end
""")
    expected.insert(changed - 1, removed)
    check_policy(dut, color, endpoint, 50, 1)
    check_route_nexthops(dut, expected, stable=True)


def _assert_stable_graph_members(before, after, stable_keys):
    before_members = graph_member_ids(before)
    after_members = graph_member_ids(after)
    assert set(after_members) == set(before_members), "业务成员集合不得变化"
    for key in stable_keys:
        assert after_members[key] == before_members[key], "成员 {} singleton ID 改变".format(key)
        member_service, member_pic = before_members[key]
        for graph in (before, after):
            assert graph[2][member_service]["picNheId"] == member_pic, (
                "成员 {} service/PIC 绑定改变".format(key)
            )


@pytest.mark.parametrize("count", [2, 3])
def test_last_exact_candidate_falls_back_to_root(count):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step("建立混合组：X 使用 root、Y 使用精确 policy，均为 a/b100、c50；三成员时保留第三成员")
    for index in range(1, count + 1):
        color = 1000 + index
        color_only = index != 2
        endpoint = "::/0" if color_only else f"2001:db8:100::{index}"
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name a explicit segment-list a
    candidate-path preference 100 name b explicit segment-list b
    candidate-path preference 50 name c explicit segment-list c
end
""")
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": color,
                         "colorOnly": color_only,
                         "primary": ["a", "b"], "backup": ["c"]})
        check_policy(dut, color, endpoint, 100, 2)
    check_route_nexthops(dut, expected, stable=True)
    graph = read_srv6_graph(dut)
    member_keys = {(branch["ip"], branch["color"]) for branch in expected}
    assert set(graph_member_ids(graph)) == member_keys
    keeper_keys = member_keys - {("2001:db8:100::1", 1001)}
    all_ids = set(graph[2])

    step("仅删除 X 的 root b，主用两路变一路；业务成员数、所有 singleton 及根 ID 不变")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    no candidate-path preference 100 name b
end
""")
    expected[0]["primary"] = ["a"]
    check_policy(dut, 1001, "::/0", 100, 1)
    check_route_nexthops(dut, expected, stable=True)
    updated = read_srv6_graph(dut)
    _assert_stable_graph_members(graph, updated, member_keys)
    assert updated[:2] == graph[:2], "同 policy 删除 cpath 不得改变 service/PIC 根"
    all_ids.update(updated[2])
    check_graph_released(dut, set(graph[2]) - set(updated[2]))
    check_route_nexthops(dut, expected, stable=True)
    graph = updated

    step("给 X 的 root 加回 b，主用恢复两路；Y 及第三成员不变，所有 singleton 和根保持")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name b explicit segment-list b
end
""")
    expected[0]["primary"] = ["a", "b"]
    check_policy(dut, 1001, "::/0", 100, 2)
    check_route_nexthops(dut, expected, stable=True)
    updated = read_srv6_graph(dut)
    _assert_stable_graph_members(graph, updated, member_keys)
    assert updated[:2] == graph[:2], "同 policy 增加 cpath 不得改变 service/PIC 根"
    all_ids.update(updated[2])
    check_graph_released(dut, set(graph[2]) - set(updated[2]))
    check_route_nexthops(dut, expected, stable=True)
    graph = updated

    step("新增精确 policy，X 改用 d；允许 X 和根换 ID，Y 及第三成员身份和绑定保持")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint 2001:db8:100::1
    candidate-path preference 200 name d explicit segment-list d
end
""")
    expected[0].update(colorOnly=False, primary=["d"], backup=[])
    check_policy(dut, 1001, "2001:db8:100::1", 200, 1)
    check_route_nexthops(dut, expected, stable=True)
    updated = read_srv6_graph(dut)
    _assert_stable_graph_members(graph, updated, keeper_keys)
    all_ids.update(updated[2])
    check_graph_released(dut, set(graph[2]) - set(updated[2]))
    check_route_nexthops(dut, expected, stable=True)
    graph = updated

    step("删除精确 policy 的最后一个 cpath，X 回退到 root a/b，业务成员数和未变成员绑定保持")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint 2001:db8:100::1
    no candidate-path preference 200 name d
end
""")
    expected[0].update(colorOnly=True, primary=["a", "b"], backup=["c"])
    check_policy(dut, 1001, "::/0", 100, 2)
    check_route_nexthops(dut, expected, stable=True)
    updated = read_srv6_graph(dut)
    _assert_stable_graph_members(graph, updated, keeper_keys)
    all_ids.update(updated[2])
    check_graph_released(dut, set(graph[2]) - set(updated[2]))
    check_route_nexthops(dut, expected, stable=True)
    graph = updated

    step("恢复精确 cpath，X 再次回切到 d，未变成员 singleton 和绑定仍保持")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint 2001:db8:100::1
    candidate-path preference 200 name d explicit segment-list d
end
""")
    expected[0].update(colorOnly=False, primary=["d"], backup=[])
    check_policy(dut, 1001, "2001:db8:100::1", 200, 1)
    check_route_nexthops(dut, expected, stable=True)
    updated = read_srv6_graph(dut)
    _assert_stable_graph_members(graph, updated, keeper_keys)
    all_ids.update(updated[2])
    check_graph_released(dut, set(graph[2]) - set(updated[2]))
    check_route_nexthops(dut, expected, stable=True)

    step("显式撤销全部通告，等待本用例历次观察到的所有图节点释放")
    for index in range(1, count + 1):
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    check_route_nexthops(dut, [], stable=True)
    check_graph_released(dut, all_ids)

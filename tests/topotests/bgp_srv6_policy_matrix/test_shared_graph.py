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
PREFIX_A = "192.0.2.0/24"
PREFIX_B = "192.0.2.0/25"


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
    for index in range(1, 4):
        tgen.gears["dut"].vtysh_cmd(f"""
configure terminal
 ipv6 route 2001:db8:100::{index}/128 2001:db8:{index}::1
end
""")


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
   no network 192.0.2.0/25 nonconnected
end
""")
    dut = tgen.gears["dut"]
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, [], stable=True, prefix=prefix)
    running = dut.vtysh_cmd("show running-config")
    for color, endpoint in re.findall(r"^\s*policy color (100[123]) endpoint (\S+)", running, re.M):
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint {endpoint}
end
""")


@pytest.mark.parametrize("policy_types", [
    pytest.param(("root", "root"), id="root-root"),
    pytest.param(("exact", "exact"), id="exact-exact"),
    pytest.param(("root", "exact"), id="root-exact"),
])
def test_a_shared_service_update_withdraw_restore(policy_types):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step("A：先仅通告前缀 A，两成员分别使用 a、b，记录单前缀图和引用计数")
    for index, kind in enumerate(policy_types, 1):
        endpoint = "::/0" if kind == "root" else f"2001:db8:100::{index}"
        sidlist = "ab"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {1000 + index} endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list {sidlist}
end
""")
        check_policy(dut, 1000 + index, endpoint, 100, 1)
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": 1000 + index,
                         "colorOnly": kind == "root", "primary": [sidlist], "backup": []})
    check_route_nexthops(dut, expected, stable=True, prefix=PREFIX_A)
    check_route_nexthops(dut, [], stable=True, prefix=PREFIX_B)
    single_service, single_pic, single_nodes = read_srv6_graph(dut, PREFIX_A)

    step("增加前缀 B，验证两个前缀复用同一 service/PIC 图，service 引用恰好增加一")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/25 nonconnected
end
""")
        local_route = tgen.gears[name].vtysh_cmd(
            "show bgp vrf vrf1 ipv4 unicast 192.0.2.0/25 json", isjson=True
        )
        assert local_route.get("paths"), "PE route missing: {}".format(local_route)
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, expected, stable=True, prefix=prefix)
    service, pic, nodes = read_srv6_graph(dut, PREFIX_A)
    service_b, pic_b, nodes_b = read_srv6_graph(dut, PREFIX_B)
    assert (service, pic) == (service_b, pic_b) == (single_service, single_pic)
    assert set(nodes) == set(nodes_b) == set(single_nodes)
    assert nodes[service]["srv6Ref"] == single_nodes[single_service]["srv6Ref"] + 1
    assert nodes_b[service_b]["srv6Ref"] == nodes[service]["srv6Ref"]
    members = graph_member_ids((service, pic, nodes))
    assert graph_member_ids((service_b, pic_b, nodes_b)) == members

    step("同一 policy、preference 100、name main 原位从 a 换到 d，两前缀更新且所有 singleton、根 ID 不变")
    endpoint = "::/0" if policy_types[0] == "root" else "2001:db8:100::1"
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list d
end
""")
    check_policy(dut, 1001, endpoint, 100, 1)
    expected[0]["primary"] = ["d"]
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, expected, stable=True, prefix=prefix)
    updated_service, updated_pic, updated_nodes = read_srv6_graph(dut, PREFIX_A)
    updated_b = read_srv6_graph(dut, PREFIX_B)
    assert (updated_service, updated_pic) == updated_b[:2] == (service, pic)
    assert set(updated_nodes) == set(updated_b[2])
    assert updated_nodes[service]["srv6Ref"] == nodes[service]["srv6Ref"]
    assert graph_member_ids((updated_service, updated_pic, updated_nodes)) == members
    assert graph_member_ids(updated_b) == members
    for member_service, member_pic in members.values():
        assert updated_nodes[member_service]["picNheId"] == member_pic
    all_ids = set(nodes) | set(updated_nodes)

    step("两前缀均完成更新，立即等待旧独占叶释放，再检查共享前缀 B 仍正常")
    check_graph_released(dut, set(nodes) - set(updated_nodes))
    check_route_nexthops(dut, expected, stable=True, prefix=PREFIX_B)
    live_b = read_srv6_graph(dut, PREFIX_B)
    assert live_b[:2] == (service, pic)
    assert set(live_b[2]) == set(updated_nodes)
    assert graph_member_ids(live_b) == members

    step("撤销前缀 A，前缀 B 的共享图仍完整有效，service 引用恰好减少一")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    check_route_nexthops(dut, [], stable=True, prefix=PREFIX_A)
    check_route_nexthops(dut, expected, stable=True, prefix=PREFIX_B)
    remaining_service, remaining_pic, remaining_nodes = read_srv6_graph(dut, PREFIX_B)
    assert (remaining_service, remaining_pic) == (service, pic)
    assert set(remaining_nodes) == set(updated_nodes)
    assert remaining_nodes[service]["srv6Ref"] == updated_nodes[service]["srv6Ref"] - 1

    step("撤销最后的前缀 B，等待本次观察到的全部图 ID 回收")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/25 nonconnected
end
""")
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, [], stable=True, prefix=prefix)
    check_graph_released(dut, all_ids)

    step("重新通告两个前缀，按实时 ID 验证 d、b 及共享图恢复，不预设新 ID")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
   network 192.0.2.0/25 nonconnected
end
""")
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, expected, stable=True, prefix=prefix)
    restored_service, restored_pic, restored_nodes = read_srv6_graph(dut, PREFIX_A)
    restored_b = read_srv6_graph(dut, PREFIX_B)
    assert (restored_service, restored_pic) == restored_b[:2]
    assert set(restored_nodes) == set(restored_b[2])
    assert restored_nodes[restored_service]["srv6Ref"] == updated_nodes[service]["srv6Ref"]
    assert graph_member_ids((restored_service, restored_pic, restored_nodes)) == graph_member_ids(restored_b)
    all_ids.update(restored_nodes)
    all_ids.update(restored_b[2])

    step("恢复验证后显式撤销两个前缀，确认恢复图及历次观察节点最终释放")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
   no network 192.0.2.0/25 nonconnected
end
""")
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, [], stable=True, prefix=prefix)
    check_graph_released(dut, all_ids)


@pytest.mark.parametrize("first_kind", ["root", "exact"])
def test_b_partial_graph_sharing_withdraw(first_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step("B：前缀 A 使用 pe1、pe2，前缀 B 仅使用 pe1，第二成员固定为精确 policy")
    for index, kind in enumerate((first_kind, "exact"), 1):
        endpoint = "::/0" if kind == "root" else f"2001:db8:100::{index}"
        sidlist = "ab"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {1000 + index} endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list {sidlist}
end
""")
        check_policy(dut, 1000 + index, endpoint, 100, 1)
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": 1000 + index,
                         "colorOnly": kind == "root", "primary": [sidlist], "backup": []})
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/25 nonconnected
end
""")
    check_route_nexthops(dut, expected, stable=True, prefix=PREFIX_A)
    check_route_nexthops(dut, expected[:1], stable=True, prefix=PREFIX_B)
    service_a, pic_a, nodes_a = read_srv6_graph(dut, PREFIX_A)
    service_b, pic_b, nodes_b = read_srv6_graph(dut, PREFIX_B)
    assert service_a != service_b and pic_a != pic_b
    assert set(nodes_a) & set(nodes_b), "两图必须确实共享成员节点"
    members_a = graph_member_ids((service_a, pic_a, nodes_a))
    members_b = graph_member_ids((service_b, pic_b, nodes_b))
    shared_key = ("2001:db8:100::1", 1001)
    assert members_a[shared_key] == members_b[shared_key]
    all_ids = set(nodes_a) | set(nodes_b)

    step("原位更新公共成员 a 到 d，两个根及各成员 singleton ID 不变，A 的第二成员仍为 b")
    endpoint = "::/0" if first_kind == "root" else "2001:db8:100::1"
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list d
end
""")
    check_policy(dut, 1001, endpoint, 100, 1)
    expected[0]["primary"] = ["d"]
    check_route_nexthops(dut, expected, stable=True, prefix=PREFIX_A)
    check_route_nexthops(dut, expected[:1], stable=True, prefix=PREFIX_B)
    updated_a = read_srv6_graph(dut, PREFIX_A)
    updated_b = read_srv6_graph(dut, PREFIX_B)
    assert updated_a[:2] == (service_a, pic_a)
    assert updated_b[:2] == (service_b, pic_b)
    assert graph_member_ids(updated_a) == members_a
    assert graph_member_ids(updated_b) == members_b
    for graph, members in ((updated_a, members_a), (updated_b, members_b)):
        for member_service, member_pic in members.values():
            assert graph[2][member_service]["picNheId"] == member_pic
    exclusive_old = (set(nodes_a) | set(nodes_b)) - (set(updated_a[2]) | set(updated_b[2]))
    nodes_a, nodes_b = updated_a[2], updated_b[2]
    assert set(nodes_a) & set(nodes_b), "更新后仍须共享公共成员"
    exclusive_a = set(nodes_a) - set(nodes_b)
    assert {service_a, pic_a} <= exclusive_a
    all_ids.update(nodes_a)
    all_ids.update(nodes_b)

    step("按更新前后两图并集计算旧独占叶，等待释放后复查 B，保留共享节点")
    check_graph_released(dut, exclusive_old)
    check_route_nexthops(dut, expected[:1], stable=True, prefix=PREFIX_B)
    live_b = read_srv6_graph(dut, PREFIX_B)
    assert live_b[:2] == (service_b, pic_b)
    assert set(live_b[2]) == set(nodes_b)
    assert graph_member_ids(live_b) == members_b

    step("撤销 A，只要求 A 独占节点释放；等待回收后验证 B 的完整图仍存活")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    check_route_nexthops(dut, [], stable=True, prefix=PREFIX_A)
    check_graph_released(dut, exclusive_a)
    check_route_nexthops(dut, expected[:1], stable=True, prefix=PREFIX_B)
    surviving_service, surviving_pic, surviving_nodes = read_srv6_graph(dut, PREFIX_B)
    assert (surviving_service, surviving_pic) == (service_b, pic_b)
    assert set(surviving_nodes) == set(nodes_b)
    for node in surviving_nodes.values():
        assert not (set(node.get("srv6Dependents", [])) & exclusive_a)

    step("撤销 B，等待两个前缀曾使用的全部图 ID 释放")
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/25 nonconnected
end
""")
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, [], stable=True, prefix=prefix)
    check_graph_released(dut, all_ids)


@pytest.mark.parametrize("second_kind", [
    pytest.param("root", id="all-root"),
    pytest.param("exact", id="mixed"),
])
def test_c_shared_graph_root_exact_two_rounds(second_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step("C：两个前缀以全 root 或 mixed 两成员共享图开始，成员分别使用 a、b")
    for index, kind in enumerate(("root", second_kind), 1):
        endpoint = "::/0" if kind == "root" else f"2001:db8:100::{index}"
        sidlist = "ab"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {1000 + index} endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list {sidlist}
end
""")
        check_policy(dut, 1000 + index, endpoint, 100, 1)
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
   network 192.0.2.0/25 nonconnected
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": 1000 + index,
                         "colorOnly": kind == "root", "primary": [sidlist], "backup": []})
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, expected, stable=True, prefix=prefix)
    service, pic, nodes = read_srv6_graph(dut, PREFIX_A)
    graph_b = read_srv6_graph(dut, PREFIX_B)
    assert (service, pic) == graph_b[:2]
    assert set(nodes) == set(graph_b[2])
    members = graph_member_ids((service, pic, nodes))
    assert graph_member_ids(graph_b) == members
    keeper_key = ("2001:db8:100::2", 1002)
    keeper_service, keeper_pic = members[keeper_key]
    assert nodes[keeper_service]["picNheId"] == keeper_pic
    all_ids = set(nodes)

    for round_number in range(1, 3):
        step(f"第 {round_number} 轮：给 root 成员新增精确 policy，两个前缀一起切换到 d")
        dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint 2001:db8:100::1
    candidate-path preference 100 name main explicit segment-list d
end
""")
        check_policy(dut, 1001, "2001:db8:100::1", 100, 1)
        expected[0].update(colorOnly=False, primary=["d"])
        for prefix in (PREFIX_A, PREFIX_B):
            check_route_nexthops(dut, expected, stable=True, prefix=prefix)
        new_service, new_pic, new_nodes = read_srv6_graph(dut, PREFIX_A)
        new_b = read_srv6_graph(dut, PREFIX_B)
        assert (new_service, new_pic) == new_b[:2]
        assert set(new_nodes) == set(new_b[2])
        assert new_service != service and new_pic != pic
        assert new_nodes[new_service]["srv6Ref"] == nodes[service]["srv6Ref"]
        exclusive_old = set(nodes) - set(new_nodes)
        assert exclusive_old, "切换必须产生待回收的旧图独占节点"
        new_members = graph_member_ids((new_service, new_pic, new_nodes))
        assert new_members[keeper_key] == (keeper_service, keeper_pic)
        assert graph_member_ids(new_b) == new_members
        assert new_nodes[keeper_service]["picNheId"] == keeper_pic
        assert new_b[2][keeper_service]["picNheId"] == keeper_pic
        check_graph_released(dut, exclusive_old)
        for prefix in (PREFIX_A, PREFIX_B):
            check_route_nexthops(dut, expected, stable=True, prefix=prefix)
            live_service, live_pic, live_nodes = read_srv6_graph(dut, prefix)
            assert (live_service, live_pic) == (new_service, new_pic)
            assert set(live_nodes) == set(new_nodes)
            assert graph_member_ids((live_service, live_pic, live_nodes)) == new_members
            assert live_nodes[keeper_service]["picNheId"] == keeper_pic
        all_ids.update(new_nodes)
        service, pic, nodes = new_service, new_pic, new_nodes

        step(f"第 {round_number} 轮：删除精确 policy，两个前缀一起回退到 a，b 保持不变")
        dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1001 endpoint 2001:db8:100::1
end
""")
        expected[0].update(colorOnly=True, primary=["a"])
        for prefix in (PREFIX_A, PREFIX_B):
            check_route_nexthops(dut, expected, stable=True, prefix=prefix)
        new_service, new_pic, new_nodes = read_srv6_graph(dut, PREFIX_A)
        new_b = read_srv6_graph(dut, PREFIX_B)
        assert (new_service, new_pic) == new_b[:2]
        assert set(new_nodes) == set(new_b[2])
        assert new_service != service and new_pic != pic
        assert new_nodes[new_service]["srv6Ref"] == nodes[service]["srv6Ref"]
        exclusive_old = set(nodes) - set(new_nodes)
        assert exclusive_old, "回退必须产生待回收的旧图独占节点"
        new_members = graph_member_ids((new_service, new_pic, new_nodes))
        assert new_members[keeper_key] == (keeper_service, keeper_pic)
        assert graph_member_ids(new_b) == new_members
        assert new_nodes[keeper_service]["picNheId"] == keeper_pic
        assert new_b[2][keeper_service]["picNheId"] == keeper_pic
        check_graph_released(dut, exclusive_old)
        for prefix in (PREFIX_A, PREFIX_B):
            check_route_nexthops(dut, expected, stable=True, prefix=prefix)
            live_service, live_pic, live_nodes = read_srv6_graph(dut, prefix)
            assert (live_service, live_pic) == (new_service, new_pic)
            assert set(live_nodes) == set(new_nodes)
            assert graph_member_ids((live_service, live_pic, live_nodes)) == new_members
            assert live_nodes[keeper_service]["picNheId"] == keeper_pic
        all_ids.update(new_nodes)
        service, pic, nodes = new_service, new_pic, new_nodes

    step("两轮结束后撤销两个前缀，验证所有历次观察到的图节点最终释放")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
   no network 192.0.2.0/25 nonconnected
end
""")
    for prefix in (PREFIX_A, PREFIX_B):
        check_route_nexthops(dut, [], stable=True, prefix=prefix)
    check_graph_released(dut, all_ids)

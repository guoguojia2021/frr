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
from srv6_checks import check_policy, check_route_nexthops, check_vpn_sessions

pytestmark = [pytest.mark.bgpd, pytest.mark.srv6]

MEMBER_CASES = [(2, 1), (2, 2), (3, 1), (3, 2), (3, 3)]
SURVIVOR_CASES = [(2, 1), (2, 2), (3, 1), (3, 3)]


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


def test_scenario_1_single_root_exact_root():
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    step("场景1：单条路由先迭代 color-only policy")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name a explicit segment-list a
end
""")
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
    expected = [{"ip": "2001:db8:100::1", "color": 1001,
                 "colorOnly": True, "primary": ["a"], "backup": []}]
    check_route_nexthops(dut, expected)

    step("新增精确 policy，路由从 a 切到 d")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint 2001:db8:100::1
    candidate-path preference 100 name d explicit segment-list d
end
""")
    expected[0]["colorOnly"] = False
    expected[0]["primary"] = ["d"]
    check_route_nexthops(dut, expected, stable=True)

    step("删除精确 policy，路由回到 color-only 的 a")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1001 endpoint 2001:db8:100::1
end
""")
    expected[0]["colorOnly"] = True
    expected[0]["primary"] = ["a"]
    check_route_nexthops(dut, expected, stable=True)


def test_scenario_2_single_exact_root_fallback_rebuild():
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    step("场景2：单条路由先迭代精确 policy")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint 2001:db8:100::1
    candidate-path preference 100 name d explicit segment-list d
end
""")
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
    expected = [{"ip": "2001:db8:100::1", "color": 1001,
                 "colorOnly": False, "primary": ["d"], "backup": []}]
    check_route_nexthops(dut, expected)
    step("新增 color-only policy，不应抢占精确 policy")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name a explicit segment-list a
end
""")
    check_policy(dut, 1001, "::/0", 100, 1)
    check_route_nexthops(dut, expected, stable=True)
    step("删除精确 policy 后回退，再重建精确 policy 后回切")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1001 endpoint 2001:db8:100::1
end
""")
    expected[0].update(colorOnly=True, primary=["a"])
    check_route_nexthops(dut, expected, stable=True)
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint 2001:db8:100::1
    candidate-path preference 100 name d explicit segment-list d
end
""")
    expected[0].update(colorOnly=False, primary=["d"])
    check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("count,changed", MEMBER_CASES)
def test_scenario_3_all_root_mixed_three_rounds(count, changed):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step(f"场景3：配置 {count} 条不同 color 的 color-only 路径")
    for index in range(1, count + 1):
        color = 1000 + index
        sidlist = "abc"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint ::/0
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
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
                         "colorOnly": True, "primary": [sidlist], "backup": []})
    check_route_nexthops(dut, expected)
    color = 1000 + changed
    endpoint = f"2001:db8:100::{changed}"
    exact_sidlist = "def"[changed - 1]
    for round_number in range(3):
        step(f"第 {round_number + 1} 轮：成员 {changed} 切到精确 policy，其余成员不变")
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name {exact_sidlist} explicit segment-list {exact_sidlist}
end
""")
        expected[changed - 1].update(colorOnly=False, primary=[exact_sidlist])
        check_route_nexthops(dut, expected, stable=True)
        step("删除该精确 policy，恢复全部 color-only")
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint {endpoint}
end
""")
        expected[changed - 1].update(colorOnly=True, primary=["abc"[changed - 1]])
        check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("count,changed", MEMBER_CASES)
def test_scenario_4_all_exact_root_fallback(count, changed):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step(f"场景4：路由先迭代 {count} 条精确 policy")
    for index in range(1, count + 1):
        color = 1000 + index
        endpoint = f"2001:db8:100::{index}"
        sidlist = "def"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": endpoint, "color": color, "colorOnly": False,
                         "primary": [sidlist], "backup": []})
    check_route_nexthops(dut, expected)
    color = 1000 + changed
    sidlist = "abc"[changed - 1]
    step("增加对应 color-only policy，不应改变当前精确迭代")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint ::/0
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
    check_policy(dut, color, "::/0", 100, 1)
    check_route_nexthops(dut, expected, stable=True)
    step("删除对应精确 policy，该成员回退后组成混合组")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint 2001:db8:100::{changed}
end
""")
    expected[changed - 1].update(colorOnly=True, primary=[sidlist])
    check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("count,survivor", SURVIVOR_CASES)
def test_scenario_5_mixed_all_root_shrink_recover(count, survivor):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step(f"场景5：{count} 条 color-only 路径先形成混合组，再恢复")
    for index in range(1, count + 1):
        color = 1000 + index
        sidlist = "abc"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint ::/0
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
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
                         "colorOnly": True, "primary": [sidlist], "backup": []})
    check_route_nexthops(dut, expected)
    color = 1000 + survivor
    endpoint = f"2001:db8:100::{survivor}"
    sidlist = "def"[survivor - 1]
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
    expected[survivor - 1].update(colorOnly=False, primary=[sidlist])
    check_route_nexthops(dut, expected, stable=True)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint {endpoint}
end
""")
    expected[survivor - 1].update(colorOnly=True, primary=["abc"[survivor - 1]])
    check_route_nexthops(dut, expected, stable=True)
    order = range(count, 0, -1) if survivor == 1 else range(1, count + 1)
    for index in order:
        if index == survivor:
            continue
        step(f"删除 color {1000 + index} 的 policy，只保留其他有效成员")
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {1000 + index} endpoint ::/0
end
""")
        expected = [nh for nh in expected if nh["color"] != 1000 + index]
        check_route_nexthops(dut, expected, stable=True)
    step("扩展：最后一个 policy 删除后撤路，重建后恢复单路径")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint ::/0
end
""")
    check_route_nexthops(dut, [], stable=True)
    sidlist = "abc"[survivor - 1]
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint ::/0
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
    check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("count,survivor", SURVIVOR_CASES)
@pytest.mark.parametrize("last_kind", ["root", "exact"])
def test_scenario_6_mixed_shrink_recover(count, survivor, last_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step(f"场景6：从 {count} 条精确 policy 开始")
    for index in range(1, count + 1):
        color = 1000 + index
        endpoint = f"2001:db8:100::{index}"
        sidlist = "def"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": endpoint, "color": color, "colorOnly": False,
                         "primary": [sidlist], "backup": []})
    check_route_nexthops(dut, expected)
    root_index = survivor if last_kind == "root" else (count if survivor == 1 else 1)
    color = 1000 + root_index
    sidlist = "abc"[root_index - 1]
    step("增加 color-only 后先确认精确路径不变，再删除对应精确 policy")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint ::/0
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
    check_policy(dut, color, "::/0", 100, 1)
    check_route_nexthops(dut, expected, stable=True)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint 2001:db8:100::{root_index}
end
""")
    expected[root_index - 1].update(colorOnly=True, primary=[sidlist])
    check_route_nexthops(dut, expected, stable=True)
    order = range(count, 0, -1) if survivor == 1 else range(1, count + 1)
    for index in order:
        if index == survivor:
            continue
        endpoint = "::/0" if index == root_index else f"2001:db8:100::{index}"
        step(f"删除成员 {index} 的 policy，最终保留成员 {survivor}")
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {1000 + index} endpoint {endpoint}
end
""")
        expected = [nh for nh in expected if nh["color"] != 1000 + index]
        check_route_nexthops(dut, expected, stable=True)
    color = 1000 + survivor
    endpoint = "::/0" if last_kind == "root" else f"2001:db8:100::{survivor}"
    sidlist = expected[0]["primary"][0]
    step("扩展：删除最后一个 policy 后撤路，再配置回来")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint {endpoint}
end
""")
    check_route_nexthops(dut, [], stable=True)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
    check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("unrelated_kind", ["root", "exact"])
def test_unadvertised_policy_does_not_change_mixed_route(unrelated_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    step("扩展：两成员混合组不受第三个无关 color 的 policy 影响")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name a explicit segment-list a
   exit
   policy color 1002 endpoint 2001:db8:100::2
    candidate-path preference 100 name e explicit segment-list e
end
""")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
    expected = [
        {"ip": "2001:db8:100::1", "color": 1001, "colorOnly": True,
         "primary": ["a"], "backup": []},
        {"ip": "2001:db8:100::2", "color": 1002, "colorOnly": False,
         "primary": ["e"], "backup": []},
    ]
    check_route_nexthops(dut, expected)
    endpoint = "::/0" if unrelated_kind == "root" else "2001:db8:100::3"
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 1003 endpoint {endpoint}
    candidate-path preference 100 name f explicit segment-list f
end
""")
    check_policy(dut, 1003, endpoint, 100, 1)
    check_route_nexthops(dut, expected, stable=True)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1003 endpoint {endpoint}
end
""")
    check_route_nexthops(dut, expected, stable=True)


@pytest.mark.parametrize("count", [2, 3])
def test_root_changes_preserve_exact_branch(count):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    for index in range(1, count + 1):
        sidlist = "abc"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {1000 + index} endpoint ::/0
    candidate-path preference 100 name {sidlist} explicit segment-list {sidlist}
end
""")
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": 1000 + index,
                         "colorOnly": True, "primary": [sidlist], "backup": []})
    check_route_nexthops(dut, expected)
    exact_sidlist = "def"[count - 1]
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {1000 + count} endpoint 2001:db8:100::{count}
    candidate-path preference 100 name {exact_sidlist} explicit segment-list {exact_sidlist}
end
""")
    expected[-1].update(colorOnly=False, primary=[exact_sidlist])
    check_route_nexthops(dut, expected, stable=True)
    step("扩展：删除、改变被精确 policy 遮蔽的 color-only，精确分支保持不变")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {1000 + count} endpoint ::/0
end
""")
    check_route_nexthops(dut, expected, stable=True)
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {1000 + count} endpoint ::/0
    candidate-path preference 200 name a explicit segment-list a
end
""")
    check_policy(dut, 1000 + count, "::/0", 200, 1)
    check_route_nexthops(dut, expected, stable=True)
    step("修改另一条 color-only 路径，仅该成员发生变化")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1001 endpoint ::/0
end
""")
    removed = expected.pop(0)
    check_route_nexthops(dut, expected, stable=True)
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 200 name d explicit segment-list d
end
""")
    removed["primary"] = ["d"]
    expected.insert(0, removed)
    check_route_nexthops(dut, expected, stable=True)
    step("删除精确 policy，应回退到已经变更的 color-only 路径 a")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {1000 + count} endpoint 2001:db8:100::{count}
end
""")
    expected[-1].update(colorOnly=True, primary=["a"])
    check_route_nexthops(dut, expected, stable=True)

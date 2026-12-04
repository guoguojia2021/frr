# SPDX-License-Identifier: ISC

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, CWD)
sys.path.append(os.path.join(CWD, ".."))

from lib import topotest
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

UPDATE_CASES = [
    pytest.param(("root",), 1, id="single-root"),
    pytest.param(("exact",), 1, id="single-exact"),
    pytest.param(("root", "root"), 1, id="root-root"),
    pytest.param(("root", "root", "root"), 2, id="root-root-root"),
    pytest.param(("exact", "exact"), 2, id="exact-exact"),
    pytest.param(("exact", "exact", "exact"), 3, id="exact-exact-exact"),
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
    step("撤销三个 PE 的通告并等待路由消失，再恢复路由映射及测试配置")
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
    check_route_nexthops(dut, [])
    check_route_nexthops(dut, [], prefix="192.0.2.0/25")
    for index in range(1, 4):
        dut.vtysh_cmd(f"""
configure terminal
 no ipv6 route 2001:db8:100::{index}/128 2001:db8:{index}::1
end
""")
    for index in range(1, 4):
        tgen.gears[f"pe{index}"].vtysh_cmd(f"""
configure terminal
 route-map steer permit 10
  no set extcommunity color
  set extcommunity color 01:{1000 + index}
end
""")
    running = dut.vtysh_cmd("show running-config")
    for color, endpoint in re.findall(
        r"^\s*policy color (100[123]|90[123]) endpoint (\S+)", running, re.M
    ):
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color {color} endpoint {endpoint}
end
""")
    # pathd/path_cli.c: srte_segment_list_no_segment accepts "no index <index>".
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   segment-list f
    index 10 ipv6-address 2001:db8:ffff::6
    no index 20
end
""")


def _check_tunnel_validity(router, index, primary, backup):
    """Check BGP TE validity, not the candidate-path IS_BACKUP flag."""
    def check():
        output = router.vtysh_cmd(
            "show bgp ipv4 vpn 192.0.2.0/24 json", isjson=True
        )
        paths = output.get(f"65000:{index}", {}).get("paths", [])
        if len(paths) != 1:
            return f"成员 {index} 的 VPN 路径不唯一: {output}"
        path = paths[0]
        for key, valid, color in (
            ("Relay-Nexthop(tunnel)", primary, 1000 + index),
            ("Relay-Nexthop(backup-tunnel)", backup, 900 + index),
        ):
            if valid:
                wanted = f"srv6-tunnel:2001:db8:100::{index}|{color}(endpoint|color)"
                if path.get(key) != wanted:
                    return f"{key} 应有效且为 {wanted}: {path}"
            elif key in path:
                return f"{key} 应无效: {path}"
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def _check_nht_status(router, primary, backup):
    def check():
        output = router.vtysh_cmd("show ipv6 nht 2001:db8:100::1 json", isjson=True)
        entries = [
            entry for entry in output.get("default", {}).get("ipv6", {}).values()
            if isinstance(entry, dict) and entry.get("srteColor") == 1001
            and entry.get("srteBackupColor") == 901
        ]
        if not entries:
            return f"缺少主备 color NHT: {output}"
        for entry in entries:
            for field, prefix_field, color_field, color, valid in (
                ("srPolicyStatus", "srPolicyPrefix", "srPolicyColor", 1001, primary),
                ("srBackupPolicyStatus", "srBackupPolicyPrefix", "srBackupPolicyColor", 901, backup),
            ):
                status = entry.get(field)
                if valid:
                    if status != "up" or entry.get(color_field) != color or prefix_field not in entry:
                        return f"{field} 应为有效 policy 绑定: {entry}"
                else:
                    # Default policies become INIT, whose status is omitted from NHT JSON.
                    inactive = status == "down" or (status is None and entry.get(color_field) == color)
                    if not inactive or prefix_field in entry:
                        return f"{field} 应为 DOWN 或已绑定的 INIT 根，且无有效 policy 前缀: {entry}"
            if entry.get("resolvedProtocol") != "static" or not any(
                nh.get("active") for nh in entry.get("nexthops", [])
            ):
                return f"underlay 必须仍然可达: {entry}"
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def _check_non_te_fallback(router, service_sid):
    def check():
        output = router.vtysh_cmd("show ip route vrf vrf1 192.0.2.0/24 json", isjson=True)
        routes = output.get("192.0.2.0/24", [])
        if len(routes) != 1 or routes[0].get("protocol") != "bgp" or not routes[0].get("selected"):
            return f"非 TE 回退后业务路由仍须存在: {output}"
        parents = [nh for nh in routes[0].get("nexthops", []) if not nh.get("resolver")]
        if len(parents) != 1 or parents[0].get("ip") != "2001:db8:100::1":
            return f"独立前缀回退后必须保留唯一业务成员: {parents}"
        member = next(nh for nh in parents if nh["ip"] == "2001:db8:100::1")
        if (not member.get("active") or "flags" not in member
                or member["flags"] & ((1 << 11) | (1 << 12))
                or member.get("segment-list") or member.get("seg6") != service_sid):
            return f"应清除 TE 绑定但保留原业务 SID {service_sid}: {member}"
        bgp = router.vtysh_cmd("show bgp vrf vrf1 ipv4 unicast 192.0.2.0/24 json", isjson=True)
        paths = bgp.get("paths", [])
        if len(paths) != 1 or not paths[0].get("valid") or not paths[0].get("bestpath"):
            return f"非 TE 导入路径仍须有效且最佳: {bgp}"
        group_id = routes[0].get("nexthopGroupId")
        groups = router.vtysh_cmd(f"show nexthop-group rib {group_id} json", isjson=True)
        group = groups.get(str(group_id), {})
        group_parents = [nh for nh in group.get("nexthops", []) if not nh.get("resolver")]
        if (len(group_parents) != 1 or group_parents[0].get("seg6") != service_sid
                or group_parents[0].get("ip") != "2001:db8:100::1"):
            return f"非 TE NHE 必须保留业务 SID 和成员: {groups}"
        for nh in group.get("nexthops", []):
            if (not nh.get("active") or not isinstance(nh.get("flags"), int)
                    or nh["flags"] & ((1 << 11) | (1 << 12)) or nh.get("segment-list")):
                return f"非 TE NHE 必须有效且不保留旧 TE resolver: {groups}"
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def _check_te_preferred_over_non_te(router):
    def check():
        output = router.vtysh_cmd("show bgp vrf vrf1 ipv4 unicast 192.0.2.0/24 json", isjson=True)
        paths = output.get("paths", [])
        if len(paths) != 2 or not all(path.get("valid") for path in paths):
            return f"两个来源必须仍在 BGP 中且有效: {output}"
        members = {}
        for path in paths:
            addresses = {nh.get("ip") for nh in path.get("nexthops", [])}
            for ip in ("2001:db8:100::1", "2001:db8:100::2"):
                if ip in addresses:
                    if ip in members:
                        return f"重复路径来源: {output}"
                    members[ip] = path
        if set(members) != {"2001:db8:100::1", "2001:db8:100::2"}:
            return f"路径来源不正确: {output}"
        non_te, te = members["2001:db8:100::1"], members["2001:db8:100::2"]
        if non_te.get("bestpath") or non_te.get("multipath") or not te.get("bestpath"):
            return f"TE 应优先于有效非 TE 路径且不混合 ECMP: {output}"
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def _assert_graph_update(before, after, unchanged=False):
    assert after[:2] == before[:2], "原位更新改变了 service/PIC 根 ID"
    members = graph_member_ids(before)
    assert graph_member_ids(after) == members, "原位更新改变了成员 singleton ID"
    old_nodes, new_nodes = before[2], after[2]
    for service_id, pic_id in members.values():
        assert old_nodes[service_id]["picNheId"] == pic_id
        assert new_nodes[service_id]["picNheId"] == pic_id
    for root_id in before[:2]:
        assert new_nodes[root_id]["srv6Ref"] == old_nodes[root_id]["srv6Ref"], (
            f"原位更新改变了根节点 {root_id} 的引用计数"
        )
    # A real update may replace leaves. Compare references only for retained IDs.
    for group_id in old_nodes.keys() & new_nodes.keys():
        assert new_nodes[group_id]["srv6Ref"] <= old_nodes[group_id]["srv6Ref"], (
            f"保留节点 {group_id} 的 srv6Ref 增长: "
            f"{old_nodes[group_id]} -> {new_nodes[group_id]}"
        )
    if unchanged:
        assert set(new_nodes) == set(old_nodes), "重复相同 CLI 改变了图 ID 集合"
        for group_id in old_nodes:
            for field in ("srv6Ref", "picNheId", "srv6Depends", "srv6Dependents"):
                old_value = old_nodes[group_id].get(field)
                new_value = new_nodes[group_id].get(field)
                if field in ("srv6Depends", "srv6Dependents"):
                    old_value = sorted(old_value or [])
                    new_value = sorted(new_value or [])
                assert new_value == old_value, (
                    f"重复相同 CLI 改变了节点 {group_id} 的 {field}: "
                    f"{old_value} -> {new_value}"
                )


def _check_keeper_rebind(router, before, after, keeper):
    key = ("2001:db8:100::2", 1002)
    check_route_nexthops(router, [{"ip": key[0], "color": key[1], "colorOnly": False,
                                  "primary": ["b"], "backup": []}],
                         stable=True, prefix="192.0.2.0/25")
    live_keeper = read_srv6_graph(router, "192.0.2.0/25")
    assert live_keeper[:2] == keeper[:2]
    assert set(live_keeper[2]) == set(keeper[2])
    assert live_keeper[2][keeper[0]]["srv6Ref"] == keeper[2][keeper[0]]["srv6Ref"]
    assert live_keeper[2][keeper[0]]["picNheId"] == keeper[1]
    assert graph_member_ids(after)[key] == graph_member_ids(before)[key] == keeper[:2]
    check_graph_released(router, set(before[2]) - set(after[2]) - set(live_keeper[2]))
    check_route_nexthops(router, [{"ip": key[0], "color": key[1], "colorOnly": False,
                                  "primary": ["b"], "backup": []}],
                         stable=True, prefix="192.0.2.0/25")


def _check_sidlist_f(router, expected):
    """Require the exact index/SID pairs in both pathd and zebra text output."""
    wanted = sorted(expected.items())

    def check():
        pathd_output = router.vtysh_cmd("show sr-te segment-list f")
        pathd_rows = re.findall(
            r"^[ \t]+Index:[ \t]*(\d+)[ \t]+IPv6-address:[ \t]*(\S+)[ \t]*$",
            pathd_output, re.M,
        )
        pathd_entries = sorted((int(index), sid.lower()) for index, sid in pathd_rows)
        if (
            not re.search(r"^Segment-list Name: f$", pathd_output, re.M)
            or pathd_entries != wanted
            or len(re.findall(r"^[ \t]+Index:", pathd_output, re.M)) != len(wanted)
        ):
            return f"pathd f 的 Index/SID 应为 {wanted}: {pathd_output}"

        zebra_output = router.vtysh_cmd("show sr-te sidlist")
        # Blocks start at column zero: "f <count>\n  Index SID Value\n ...".
        block = re.search(
            r"^f[ \t]+(\d+)[ \t]*\n(.*?)(?=^\S|\Z)",
            zebra_output, re.M | re.S,
        )
        if block is None:
            return f"zebra 缺少 sidlist f: {zebra_output}"
        zebra_rows = re.findall(
            r"^[ \t]+(\d+)[ \t]+(\S+)[ \t]*$", block.group(2), re.M
        )
        zebra_entries = sorted((int(index), sid.lower()) for index, sid in zebra_rows)
        if int(block.group(1)) != len(wanted) or zebra_entries != wanted:
            return f"zebra f 的 Index/SID 应为 {wanted}: {block.group(0)}"
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


@pytest.mark.parametrize("restore_kind", ["root", "exact"])
def test_backup_color_root_exact_fallback(restore_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    step("配置可达 underlay，再配置主 color 1001 和备用 color 901")
    dut.vtysh_cmd("""
configure terminal
 ipv6 route 2001:db8:100::1/128 2001:db8:1::1
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list a
   exit
   policy color 901 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list c
end
""")
    check_policy(dut, 1001, "::/0", 100, 1)
    check_policy(dut, 901, "::/0", 100, 1)
    # Configure both BGP colors before advertising; do not rely on a refresh.
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 route-map steer permit 10
  no set extcommunity color
  set extcommunity color 01:901 01:1001
 exit
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
    # "backup" below means lower-preference cpaths, NOT the BGP backup color.
    expected = [{"ip": "2001:db8:100::1", "color": 1001,
                 "colorOnly": True, "primary": ["a"], "backup": []}]
    check_route_nexthops(dut, expected)
    _check_tunnel_validity(dut, 1, True, True)

    step("删除主 color 的 root，路由改用备用 color 的 root c")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1001 endpoint ::/0
end
""")
    expected[0].update(color=901, primary=["c"])
    check_route_nexthops(dut, expected)
    _check_tunnel_validity(dut, 1, False, True)

    step("增加备用 exact d，root 与 exact 均保持 UP，备用有效位不变但路由必须切换")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint 2001:db8:100::1
    candidate-path preference 100 name main explicit segment-list d
end
""")
    check_policy(dut, 901, "::/0", 100, 1)
    check_policy(dut, 901, "2001:db8:100::1", 100, 1)
    expected[0].update(colorOnly=False, primary=["d"])
    check_route_nexthops(dut, expected, stable=True)
    # Primary TE is absent; backup TE stays valid on both sides of the switch.
    _check_tunnel_validity(dut, 1, False, True)

    step("删除备用 exact，备用有效位仍为真，路由回到备用 root c")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 901 endpoint 2001:db8:100::1
end
""")
    check_policy(dut, 901, "::/0", 100, 1)
    expected[0].update(colorOnly=True, primary=["c"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)

    step(f"恢复主 color 的 {restore_kind}，路由抢占回主 color 1001 的 a")
    endpoint = "::/0" if restore_kind == "root" else "2001:db8:100::1"
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list a
end
""")
    check_policy(dut, 1001, endpoint, 100, 1)
    expected[0].update(color=1001, colorOnly=restore_kind == "root", primary=["a"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, True, True)


@pytest.mark.parametrize("count", [2, 3])
def test_mixed_backup_color_root_exact(count):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step(f"建立 {count} 路 mixed，每个成员有可达 underlay 和独立的主备 color")
    for index in range(1, count + 1):
        dut.vtysh_cmd(f"""
configure terminal
 ipv6 route 2001:db8:100::{index}/128 2001:db8:{index}::1
end
""")
        color_only = index != 2
        endpoint = "::/0" if color_only else f"2001:db8:100::{index}"
        sidlist = "abf"[index - 1]
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {1000 + index} endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list {sidlist}
   exit
   policy color {900 + index} endpoint ::/0
    candidate-path preference 100 name main explicit segment-list c
end
""")
        check_policy(dut, 1000 + index, endpoint, 100, 1)
        check_policy(dut, 900 + index, "::/0", 100, 1)
        tgen.gears[f"pe{index}"].vtysh_cmd(f"""
configure terminal
 route-map steer permit 10
  no set extcommunity color
  set extcommunity color 01:{900 + index} 01:{1000 + index}
 exit
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": 1000 + index,
                         "colorOnly": color_only, "primary": [sidlist], "backup": []})
    check_route_nexthops(dut, expected)
    for index in range(1, count + 1):
        _check_tunnel_validity(dut, index, True, True)

    step("只删除成员1的主 root，成员1改用备用 root，其余分支仍用原主 color")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1001 endpoint ::/0
end
""")
    expected[0].update(color=901, primary=["c"])
    check_route_nexthops(dut, expected)
    _check_tunnel_validity(dut, 1, False, True)

    step("只给成员1增加备用 exact，其他分支的主 color、主用集合均不变")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint 2001:db8:100::1
    candidate-path preference 100 name main explicit segment-list d
end
""")
    check_policy(dut, 901, "::/0", 100, 1)
    check_policy(dut, 901, "2001:db8:100::1", 100, 1)
    expected[0].update(colorOnly=False, primary=["d"])
    check_route_nexthops(dut, expected, stable=True)
    for index in range(1, count + 1):
        _check_tunnel_validity(dut, index, index != 1, True)

    step("成员1删除备用 exact 后回到备用 root，其他分支继续使用原主路径")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 901 endpoint 2001:db8:100::1
end
""")
    check_policy(dut, 901, "::/0", 100, 1)
    expected[0].update(colorOnly=True, primary=["c"])
    check_route_nexthops(dut, expected, stable=True)
    for index in range(1, count + 1):
        _check_tunnel_validity(dut, index, index != 1, True)

    step("恢复成员1的主 root，所有分支恢复使用各自的主 color")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list a
end
""")
    check_policy(dut, 1001, "::/0", 100, 1)
    expected[0].update(color=1001, primary=["a"])
    check_route_nexthops(dut, expected, stable=True)
    for index in range(1, count + 1):
        _check_tunnel_validity(dut, index, True, True)


@pytest.mark.parametrize("primary_kind", ["root", "exact"])
def test_backup_exact_added_while_primary_valid(primary_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    endpoint = "::/0" if primary_kind == "root" else "2001:db8:100::1"
    step(f"在可达 underlay 上建立主 {primary_kind} a 和备用 root c")
    dut.vtysh_cmd(f"""
configure terminal
 ipv6 route 2001:db8:100::1/128 2001:db8:1::1
 segment-routing
  traffic-eng
   policy color 1001 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list a
   exit
   policy color 901 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list c
end
""")
    check_policy(dut, 1001, endpoint, 100, 1)
    check_policy(dut, 901, "::/0", 100, 1)
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 route-map steer permit 10
  no set extcommunity color
  set extcommunity color 01:901 01:1001
 exit
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
    expected = [{"ip": "2001:db8:100::1", "color": 1001,
                 "colorOnly": primary_kind == "root", "primary": ["a"], "backup": []}]
    check_route_nexthops(dut, expected)
    _check_tunnel_validity(dut, 1, True, True)

    step("主 color 有效时先增加备用 exact d，主备有效位均保持真且当前路由不变")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint 2001:db8:100::1
    candidate-path preference 100 name main explicit segment-list d
end
""")
    check_policy(dut, 1001, endpoint, 100, 1)
    check_policy(dut, 901, "::/0", 100, 1)
    check_policy(dut, 901, "2001:db8:100::1", 100, 1)
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, True, True)

    step("随后删除主 policy，必须使用新备用 exact d，而不是旧备用 root c")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   no policy color 1001 endpoint {endpoint}
end
""")
    expected[0].update(color=901, colorOnly=False, primary=["d"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)

    step("删除备用 exact policy 后回到备用 root c")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   no policy color 901 endpoint 2001:db8:100::1
end
""")
    check_policy(dut, 901, "::/0", 100, 1)
    expected[0].update(colorOnly=True, primary=["c"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)

    step(f"恢复主 {primary_kind}，确认从备用 color 抢占回主 color")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list a
end
""")
    check_policy(dut, 1001, endpoint, 100, 1)
    expected[0].update(color=1001, colorOnly=primary_kind == "root", primary=["a"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, True, True)


@pytest.mark.parametrize("backup_kind", ["root", "exact"])
def test_backup_update_down_with_keeper(backup_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    endpoint = "::/0" if backup_kind == "root" else "2001:db8:100::1"
    step("A 使用两个业务成员，B 仅持有不变成员 Y；X 具有主备 color 和可达 underlay")
    dut.vtysh_cmd(f"""
configure terminal
 ipv6 route 2001:db8:100::1/128 2001:db8:1::1
 ipv6 route 2001:db8:100::2/128 2001:db8:2::1
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list a
   exit
   policy color 901 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list c
   exit
   policy color 1002 endpoint 2001:db8:100::2
    candidate-path preference 100 name main explicit segment-list b
end
""")
    check_policy(dut, 1001, "::/0", 100, 1)
    check_policy(dut, 901, endpoint, 100, 1)
    check_policy(dut, 1002, "2001:db8:100::2", 100, 1)
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 route-map steer permit 10
  no set extcommunity color
  set extcommunity color 01:901 01:1001
 exit
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
    tgen.gears["pe2"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
   network 192.0.2.0/25 nonconnected
end
""")
    expected = [
        {"ip": "2001:db8:100::1", "color": 1001, "colorOnly": True,
         "primary": ["a"], "backup": []},
        {"ip": "2001:db8:100::2", "color": 1002, "colorOnly": False,
         "primary": ["b"], "backup": []},
    ]
    check_route_nexthops(dut, expected, stable=True)
    check_route_nexthops(dut, expected[1:], stable=True, prefix="192.0.2.0/25")
    _check_tunnel_validity(dut, 1, True, True)
    _check_nht_status(dut, True, True)
    graph = read_srv6_graph(dut)
    keeper = read_srv6_graph(dut, "192.0.2.0/25")
    assert graph_member_ids(graph)[("2001:db8:100::2", 1002)] == keeper[:2]
    all_ids = set(graph[2]) | set(keeper[2])

    step("主用有效时原位修改备用 c 到 d，主用图的身份、绑定及引用全部不变")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list d
end
""")
    check_policy(dut, 901, endpoint, 100, 1)
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, True, True)
    _check_nht_status(dut, True, True)
    _assert_graph_update(graph, read_srv6_graph(dut), unchanged=True)

    step("主用有效时关闭备用最后一个 cpath，备用 DOWN 不影响当前业务图")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    no candidate-path preference 100 name main
end
""")
    _check_tunnel_validity(dut, 1, True, False)
    _check_nht_status(dut, True, False)
    check_route_nexthops(dut, expected, stable=True)
    _assert_graph_update(graph, read_srv6_graph(dut), unchanged=True)

    step("恢复备用 c，再关闭主用最后一个 cpath，X 切到备用 color，Y 和 keeper 保持")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list c
end
""")
    check_policy(dut, 901, endpoint, 100, 1)
    _check_tunnel_validity(dut, 1, True, True)
    _check_nht_status(dut, True, True)
    _assert_graph_update(graph, read_srv6_graph(dut), unchanged=True)
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    no candidate-path preference 100 name main
end
""")
    expected[0].update(color=901, colorOnly=backup_kind == "root", primary=["c"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)
    _check_nht_status(dut, False, True)
    updated = read_srv6_graph(dut)
    _check_keeper_rebind(dut, graph, updated, keeper)
    all_ids.update(updated[2])
    graph = updated

    for sidlist in ("d", "c"):
        step(f"备用正在承载时，保持 color/endpoint/preference/name，仅原位换为 {sidlist}")
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list {sidlist}
end
""")
        check_policy(dut, 901, endpoint, 100, 1)
        expected[0]["primary"] = [sidlist]
        check_route_nexthops(dut, expected, stable=True)
        _check_tunnel_validity(dut, 1, False, True)
        _check_nht_status(dut, False, True)
        updated = read_srv6_graph(dut)
        _assert_graph_update(graph, updated)
        _check_keeper_rebind(dut, graph, updated, keeper)
        all_ids.update(updated[2])
        graph = updated

    step("主用恢复后抢占备用，旧独占图释放；随后再次使主用失效")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list a
end
""")
    check_policy(dut, 1001, "::/0", 100, 1)
    expected[0].update(color=1001, colorOnly=True, primary=["a"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, True, True)
    _check_nht_status(dut, True, True)
    updated = read_srv6_graph(dut)
    _check_keeper_rebind(dut, graph, updated, keeper)
    all_ids.update(updated[2])
    graph = updated
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    no candidate-path preference 100 name main
end
""")
    expected[0].update(color=901, colorOnly=backup_kind == "root", primary=["c"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)
    _check_nht_status(dut, False, True)
    updated = read_srv6_graph(dut)
    _check_keeper_rebind(dut, graph, updated, keeper)
    all_ids.update(updated[2])
    graph = updated

    step("正在使用的备用 DOWN：X 在 BGP 中保持有效，但现有规则优选 Y 的 TE 路径，不混合 ECMP")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    no candidate-path preference 100 name main
end
""")
    _check_tunnel_validity(dut, 1, False, False)
    _check_nht_status(dut, False, False)
    _check_te_preferred_over_non_te(dut)
    check_route_nexthops(dut, expected[1:], stable=True)
    updated = read_srv6_graph(dut)
    _check_keeper_rebind(dut, graph, updated, keeper)
    assert updated[:2] == keeper[:2], "缩组后应直接共享 Y 的 service/PIC"
    _check_te_preferred_over_non_te(dut)
    all_ids.update(updated[2])
    graph = updated

    step("恢复备用 d，X 再次参与 TE ECMP，Y 的 singleton 与 keeper 仍保持")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list d
end
""")
    check_policy(dut, 901, endpoint, 100, 1)
    expected[0]["primary"] = ["d"]
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)
    _check_nht_status(dut, False, True)
    updated = read_srv6_graph(dut)
    _check_keeper_rebind(dut, graph, updated, keeper)
    all_ids.update(updated[2])
    graph = updated

    step("撤销 A，等待其独占节点释放，但 keeper B 及共享成员必须继续有效")
    for name in ("pe1", "pe2"):
        tgen.gears[name].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    check_route_nexthops(dut, [], stable=True)
    check_graph_released(dut, set(graph[2]) - set(keeper[2]))
    check_route_nexthops(dut, expected[1:], stable=True, prefix="192.0.2.0/25")
    remaining = read_srv6_graph(dut, "192.0.2.0/25")
    assert remaining[:2] == keeper[:2]
    assert set(remaining[2]) == set(keeper[2])
    assert remaining[2][keeper[0]]["srv6Ref"] == keeper[2][keeper[0]]["srv6Ref"] - 1

    step("撤销最后的 keeper，等待全部历次观察的图节点释放")
    tgen.gears["pe2"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/25 nonconnected
end
""")
    check_route_nexthops(dut, [], stable=True, prefix="192.0.2.0/25")
    check_graph_released(dut, all_ids)


@pytest.mark.parametrize("backup_kind", ["root", "exact"])
def test_backup_down_non_te_srv6_fallback(backup_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    endpoint = "::/0" if backup_kind == "root" else "2001:db8:100::1"
    step("独立单来源前缀配置可达 underlay、主 color a 和备用 color c")
    dut.vtysh_cmd(f"""
configure terminal
 ipv6 route 2001:db8:100::1/128 2001:db8:1::1
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list a
   exit
   policy color 901 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list c
end
""")
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 route-map steer permit 10
  no set extcommunity color
  set extcommunity color 01:901 01:1001
 exit
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
    expected = [{"ip": "2001:db8:100::1", "color": 1001, "colorOnly": True,
                 "primary": ["a"], "backup": []}]
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, True, True)
    _check_nht_status(dut, True, True)
    graph = read_srv6_graph(dut)
    all_te_ids = set(graph[2])
    route = dut.vtysh_cmd("show ip route vrf vrf1 192.0.2.0/24 json", isjson=True)
    service_sid = next(nh["seg6"] for nh in route["192.0.2.0/24"][0]["nexthops"]
                       if not nh.get("resolver"))
    assert service_sid, "必须有业务 SRv6 SID，不能用普通 IP 路由代替回退验证"

    step("关闭主用最后一个 cpath，选中备用 color，并释放旧独占 TE 图")
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    no candidate-path preference 100 name main
end
""")
    expected[0].update(color=901, colorOnly=backup_kind == "root", primary=["c"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)
    _check_nht_status(dut, False, True)
    updated = read_srv6_graph(dut)
    check_graph_released(dut, set(graph[2]) - set(updated[2]))
    all_te_ids.update(updated[2])

    step("备用最后一个 cpath DOWN，单来源前缀须继续走非 TE SRv6，业务 SID 不变")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    no candidate-path preference 100 name main
end
""")
    _check_tunnel_validity(dut, 1, False, False)
    _check_nht_status(dut, False, False)
    _check_non_te_fallback(dut, service_sid)
    check_graph_released(dut, all_te_ids)
    _check_non_te_fallback(dut, service_sid)

    step("恢复备用 d，非 TE 路由重新绑定备用 TE；随后恢复主用 a 并抢占")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 901 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list d
end
""")
    expected[0]["primary"] = ["d"]
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, False, True)
    _check_nht_status(dut, False, True)
    graph = read_srv6_graph(dut)
    all_te_ids.update(graph[2])
    dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint ::/0
    candidate-path preference 100 name main explicit segment-list a
end
""")
    expected[0].update(color=1001, colorOnly=True, primary=["a"])
    check_route_nexthops(dut, expected, stable=True)
    _check_tunnel_validity(dut, 1, True, True)
    _check_nht_status(dut, True, True)
    updated = read_srv6_graph(dut)
    check_graph_released(dut, set(graph[2]) - set(updated[2]))
    all_te_ids.update(updated[2])

    step("撤销独立前缀，确认历次 TE 图全部释放")
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    check_route_nexthops(dut, [], stable=True)
    check_graph_released(dut, all_te_ids)


@pytest.mark.parametrize("policy_types,changed", UPDATE_CASES)
def test_candidate_sidlist_in_place(policy_types, changed):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    expected = []
    step("每个 policy 配置 preference 100/name main/a 和 preference 50/name standby/c")
    for index, policy_type in enumerate(policy_types, 1):
        color = 1000 + index
        endpoint = "::/0" if policy_type == "root" else f"2001:db8:100::{index}"
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list a
    candidate-path preference 50 name standby explicit segment-list c
end
""")
        check_policy(dut, color, endpoint, 100, 1)
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   network 192.0.2.0/24
end
""")
        expected.append({"ip": f"2001:db8:100::{index}", "color": color,
                         "colorOnly": policy_type == "root",
                         "primary": ["a"], "backup": ["c"]})
    check_route_nexthops(dut, expected, stable=True)
    initial_graph = previous_graph = read_srv6_graph(dut)
    all_ids = set(initial_graph[2])
    color = 1000 + changed
    endpoint = (
        "::/0" if policy_types[changed - 1] == "root" else f"2001:db8:100::{changed}"
    )

    # Keep the policy, preference and candidate name; only replace its sidlist.
    for sidlist in ("b", "a"):
        step(f"成员 {changed} 同 preference/name 原位改为 {sidlist}，其他主备分支不变")
        dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list {sidlist}
end
""")
        expected[changed - 1]["primary"] = [sidlist]
        check_policy(dut, color, endpoint, 100, 1)
        check_route_nexthops(dut, expected)
        graph = read_srv6_graph(dut)
        _assert_graph_update(initial_graph, graph)
        _assert_graph_update(previous_graph, graph)
        all_ids.update(graph[2])
        check_graph_released(dut, set(previous_graph[2]) - set(graph[2]))
        check_route_nexthops(dut, expected, stable=True)
        previous_graph = graph

    step("同 preference 50/name standby 将 c 原位替换为 e，所有主用路径保持 a")
    backup_update = f"""
configure terminal
 segment-routing
  traffic-eng
   policy color {color} endpoint {endpoint}
    candidate-path preference 50 name standby explicit segment-list e
end
"""
    dut.vtysh_cmd(backup_update)
    expected[changed - 1]["backup"] = ["e"]
    check_policy(dut, color, endpoint, 100, 1)
    check_route_nexthops(dut, expected)
    updated_graph = read_srv6_graph(dut)
    _assert_graph_update(initial_graph, updated_graph)
    _assert_graph_update(previous_graph, updated_graph)
    all_ids.update(updated_graph[2])
    check_graph_released(dut, set(previous_graph[2]) - set(updated_graph[2]))
    check_route_nexthops(dut, expected, stable=True)

    for repeat in range(1, 4):
        step(f"第 {repeat} 次重复完全相同的备用更新 CLI，图 ID、依赖和引用计数不增长")
        dut.vtysh_cmd(backup_update)
        check_policy(dut, color, endpoint, 100, 1)
        check_route_nexthops(dut, expected, stable=repeat == 3)
        _assert_graph_update(updated_graph, read_srv6_graph(dut), unchanged=True)

    step("撤销所有持有者，确认原位更新历次观察到的图节点全部释放")
    for index in range(1, len(policy_types) + 1):
        tgen.gears[f"pe{index}"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    check_route_nexthops(dut, [], stable=True)
    check_graph_released(dut, all_ids)


@pytest.mark.parametrize("policy_kind", ["root", "exact"])
def test_sidlist_content_in_place(policy_kind):
    tgen = get_topogen()
    dut = tgen.gears["dut"]
    endpoint = "::/0" if policy_kind == "root" else "2001:db8:100::1"
    step(f"单路径 {policy_kind} 使用 sidlist f，核对 pathd 与 zebra 初始内容")
    dut.vtysh_cmd(f"""
configure terminal
 segment-routing
  traffic-eng
   policy color 1001 endpoint {endpoint}
    candidate-path preference 100 name main explicit segment-list f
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
                 "colorOnly": policy_kind == "root", "primary": ["f"], "backup": []}]
    check_policy(dut, 1001, endpoint, 100, 1)
    _check_sidlist_f(dut, {10: "2001:db8:ffff::6"})
    check_route_nexthops(dut, expected, stable=True)
    initial_graph = read_srv6_graph(dut)
    all_ids = set(initial_graph[2])

    try:
        step("不删除 f，原位把 index 10 的 ::6 改为 ::66，验证完整传播且根 ID 不变")
        dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   segment-list f
    index 10 ipv6-address 2001:db8:ffff::66
end
""")
        _check_sidlist_f(dut, {10: "2001:db8:ffff::66"})
        check_policy(dut, 1001, endpoint, 100, 1)
        check_route_nexthops(dut, expected)
        graph = read_srv6_graph(dut)
        _assert_graph_update(initial_graph, graph)
        all_ids.update(graph[2])
        check_graph_released(dut, all_ids - set(graph[2]))
        check_route_nexthops(dut, expected, stable=True)

        step("已引用的 SRv6 sidlist 禁止增加索引，拒绝后两端内容和图应保持不变")
        before_reject = read_srv6_graph(dut)
        output = dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   segment-list f
    index 20 ipv6-address 2001:db8:ffff::67
end
""")
        assert "Segment list f is in use by a policy" in output, output
        _check_sidlist_f(dut, {10: "2001:db8:ffff::66"})
        check_policy(dut, 1001, endpoint, 100, 1)
        check_route_nexthops(dut, expected, stable=True)
        _assert_graph_update(before_reject, read_srv6_graph(dut), unchanged=True)

        step("已引用的 sidlist 也禁止删除现有索引，拒绝不应破坏正在使用的路径")
        output = dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   segment-list f
    no index 10
end
""")
        assert "Segment list f is in use by a policy" in output, output
        _check_sidlist_f(dut, {10: "2001:db8:ffff::66"})
        check_policy(dut, 1001, endpoint, 100, 1)
        check_route_nexthops(dut, expected, stable=True)
        _assert_graph_update(before_reject, read_srv6_graph(dut), unchanged=True)

        step("恢复 f 的 index 10/::6，pathd、zebra、路由和原 service/PIC 图一致")
        dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   segment-list f
    index 10 ipv6-address 2001:db8:ffff::6
end
""")
        _check_sidlist_f(dut, {10: "2001:db8:ffff::6"})
        check_policy(dut, 1001, endpoint, 100, 1)
        check_route_nexthops(dut, expected, stable=True)
        graph = read_srv6_graph(dut)
        _assert_graph_update(initial_graph, graph)
        all_ids.update(graph[2])
        check_graph_released(dut, all_ids - set(graph[2]))
        check_route_nexthops(dut, expected, stable=True)
    finally:
        step("无论用例结果如何，恢复 f 的原始 index 10 并清理 index 20")
        dut.vtysh_cmd("""
configure terminal
 segment-routing
  traffic-eng
   segment-list f
    index 10 ipv6-address 2001:db8:ffff::6
    no index 20
end
""")

    step("撤销 SID 内容更新的持有者，确认相关图最终释放")
    tgen.gears["pe1"].vtysh_cmd("""
configure terminal
 router bgp 65000 vrf vrf1
  address-family ipv4 unicast
   no network 192.0.2.0/24
end
""")
    check_route_nexthops(dut, [], stable=True)
    check_graph_released(dut, all_ids)

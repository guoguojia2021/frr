# bgp_vrf_leak_same_as 测试设计

## 1. 背景

- 被测功能：同 ASN 的本地 VRF 实例间 VPN-to-VRF leak 跳过 as-path 环检查（commit `d19bbd3f`，bgpd/bgp_mplsvpn.c `vpn_leak_to_vrf_update_onevrf()`）。
- 功能文档：commit d19bbd3f27d18af31ead49d8cf7a35a025fac0d4（to #85488305）
- 涉及守护进程：bgpd（zebra 仅配合建 VRF/接口）
- 参考既有套件：`tests/topotests/bgp_vrf_different_asn`（单路由器 + VRF + `import vrf` 模板）、`tests/topotests/bgp_vrf_route_leak_basic`

### 改动语义（源码确认）

1. VRF→VPN→VRF leak 时，若源 VRF 实例 ASN 与目的实例 ASN **不同**，会把源 ASN prepend 进 as-path（`bgp_mplsvpn.c:2822`）；**相同**则不 prepend。
2. 修复前：目的 VRF 的 as-path 环检查 `aspath_loop_check(path, to_bgp->as) > allowas_in` 会把"as-path 中合法携带本机 ASN"的同 AS leak 路由全部丢弃（allowas-in 恒为 0，尤其全量刷新路径传 peer_self）。
3. 修复后：`same_as_local_leak = bgp_orig->as == to_bgp->as` 时跳过环检查；不同 AS 的环保护保持不变。
4. 两条触发路径都需覆盖：
   - 增量路径：路由新进入 VPN 表时（`bgp_route.c:6398`）；
   - 全量刷新路径：运行时新增 `import vrf` 重扫既有 VPN 表（`bgp_route.c:6264`，peer=peer_self）。

## 2. 拓扑

```
        r1（单路由器，无外部邻居）
  ┌──────────────────────────────────────────┐
  │ default  : router bgp 65000              │
  │ vrf_a    : router bgp 65000 vrf vrf_a    │  ← 与本机同 AS（修复目标场景）
  │ vrf_x    : router bgp 65100 vrf vrf_x    │  ← 异 AS（环保护回归）
  │ vrf_b    : router bgp 65000 vrf vrf_b    │  ← 目的 VRF，import vrf_a / vrf_x
  └──────────────────────────────────────────┘
```

- 无需第二台路由器、无需 switch：leak 全部发生在本机 VRF 实例之间。
- 每个 VRF 内挂一个 dummy 接口提供 connected 路由作为 leak 源。

### 链路/IP 规划表

| 节点 | 接口 | VRF | IP | 用途 |
|------|------|-----|----|------|
| r1 | dummy_a | vrf_a | 10.10.1.1/24 | 产生 10.10.1.0/24（as-path [65000]） |
| r1 | dummy_x | vrf_x | 10.10.4.1/24 | 产生 10.10.4.0/24（as-path [65000]，异 AS 源） |
| r1 | dummy_b | vrf_b | 10.10.2.1/24 | 目的 VRF 自身 connected（不参与断言） |

## 3. 初始配置

内核侧（setup 阶段）：

```bash
ip link add vrf_a type vrf table 1001 && ip link set up dev vrf_a
ip link add vrf_x type vrf table 1002 && ip link set up dev vrf_x
ip link add vrf_b type vrf table 1003 && ip link set up dev vrf_b
ip link add dummy_a type dummy && ip link set dummy_a master vrf_a && ip link set up dev dummy_a
ip link add dummy_x type dummy && ip link set dummy_x master vrf_x && ip link set up dev dummy_x
ip link add dummy_b type dummy && ip link set dummy_b master vrf_b && ip link set up dev dummy_b
```

r1/frr.conf（vrf_b 初始即 `import vrf vrf_a`，保证 TC1 覆盖"import 已就绪、路由后到"的真增量路径；TC2 用 remove/re-add 循环覆盖全量刷新路径）：

```
interface dummy_a vrf vrf_a
 ip address 10.10.1.1/24
!
interface dummy_x vrf vrf_x
 ip address 10.10.4.1/24
!
interface dummy_b vrf vrf_b
 ip address 10.10.2.1/24
!
route-map PREPEND_SELF permit 10
 set as-path prepend 65000
!
router bgp 65000
 address-family ipv4 unicast
  import vrf vrf_a
 exit-address-family
!
router bgp 65000 vrf vrf_a
 address-family ipv4 unicast
  redistribute connected route-map PREPEND_SELF
 exit-address-family
!
router bgp 65100 vrf vrf_x
 address-family ipv4 unicast
  redistribute connected route-map PREPEND_SELF
 exit-address-family
!
router bgp 65000 vrf vrf_b
 address-family ipv4 unicast
  redistribute connected
  import vrf vrf_a
 exit-address-family
```

要点：

- `PREPEND_SELF` 使 leak 源路由 as-path 携带 65000——这是触发修复前误丢的必要条件（本地直连路由 as-path 为空，不会命中环检查）。
- default 实例也 `import vrf vrf_a`，顺带覆盖 VRF→default 同 AS leak。

## 4. 测试用例

### TC1: 同 AS VRF→VRF 增量 leak 不被 as-path 环检查误丢（修复核心）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 启动拓扑与 FRR | `show bgp vrf all json` | vrf_a/vrf_x/vrf_b 实例 ASN 分别为 65000/65100/65000 | run_and_expect 30×1s |
| 2 | （自动）vrf_a 路由经 VPN 表 leak | `show bgp ipv4 vpn json` | 10.10.1.0/24 存在于 VPN 表，aspath 含 "65000" | 30×1s 轮询 |
| 3 | （自动）leak 到 vrf_b | `show bgp vrf vrf_b ipv4 unicast 10.10.1.0/24 json` | paths 非空，`aspath.string == "65000"` | 30×1s 轮询 |
| 4 | （自动）leak 到 default | `show bgp ipv4 unicast 10.10.1.0/24 json` | paths 非空，aspath "65000" | 30×1s 轮询 |

### TC2: 全量刷新路径（remove/re-add import vrf）行为与增量路径一致

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | vtysh 对 vrf_b 撤销 `no import vrf vrf_a` | `show bgp vrf vrf_b ipv4 unicast json` | 10.10.1.0/24 消失 | 30×1s 轮询 |
| 2 | 确认路由仍在 VPN 表（刷新前置条件） | `show bgp ipv4 vpn json` | 存在 | 30×1s 轮询 |
| 3 | 重新下发 `import vrf vrf_a`，触发既有 VPN 表全量重扫（peer_self 路径） | `show bgp vrf vrf_b ipv4 unicast json` | 10.10.1.0/24 重新出现（修复前：peer_self allowas-in=0 → 被丢） | 30×1s 轮询 |

### TC3: 异 AS 源的 as-path 环保护不被破坏（回归/反例）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | vtysh 对 vrf_b 下发 `import vrf vrf_x`；vrf_x(AS65100) 的 10.10.4.0/24 as-path [65000]，leak 时 prepend 65100 后环检查命中目的 AS 65000 | `show bgp vrf vrf_b ipv4 unicast json` | 10.10.4.0/24 **不存在**于 vrf_b | 反向断言：先 30×1s 等 10.10.1.0/24 收敛，再 10×1s 确认缺失 |
| 2 | 对照：10.10.1.0/24 仍在 | 同上 | 存在 | — |

说明：反向断言（路由缺失）在同批正向断言收敛后一次性检查，避免把"尚未收敛"误判为"被丢弃"。

### TC4: 撤销 import 后 leak 路由回收

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | vtysh 对 vrf_b 撤销 `no import vrf vrf_a` | `show bgp vrf vrf_b ipv4 unicast json` | 10.10.1.0/24 消失 | 30×1s 轮询 |

## 5. 不覆盖范围

| 场景 | 理由 |
|------|------|
| `debug bgp vpn leak-to-vrf` 新增日志内容断言 | 纯 debug 日志、无功能影响；topotest 断言 zlog 文本脆弱，不做 |
| allowas-in 与同 AS leak 的组合 | 修复后同 AS leak 完全绕过环检查，allowas-in 取值不影响结果；异 AS + allowas-in 场景已有 `bgp_vpnv4_import_allowas_in_between_vrf` 覆盖 |
| 跨路由器真实 VPN（PE-CE-PE）环场景 | 本修复仅针对本机实例间 leak（bgp_orig 为本地实例）；跨 PE 环检查行为未改动 |
| IPv6 / VPNv6 | 代码路径与 IPv4 完全相同（afi 参数化），IPv4 覆盖即可 |

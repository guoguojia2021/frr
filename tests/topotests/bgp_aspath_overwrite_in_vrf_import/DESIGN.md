# bgp_aspath_overwrite_in_vrf_import 测试设计

## 1. 背景

- 被测功能：route-map `set as-path overwrite-standard` / `set as-path overwrite` 施加在 **邻居 in 方向** 与 **VRF import（`import vrf` + `import vrf route-map`）方向** 时的行为。
- 功能文档：`doc/user/bgp.rst` + 源码注释 `bgpd/bgp_routemap.c:5098`
- 涉及守护进程：bgpd
- 设计动机：既有套件 `bgp_set_aspath_overwrite_standard` 仅覆盖 **邻居 out 方向**。源码确认 set 规则本身与方向无关：
  - in 方向：`bgp_route.c:2097 bgp_input_modifier()` 对收到的 attr 执行 `route_map_apply(ROUTE_MAP_IN)`，结果 intern 进本地 RIB；
  - import vrf 方向：`bgp_mplsvpn.c:2795` 对泄漏进来的 attr 执行 `route_map_apply(vpn_policy[BGP_VPN_POLICY_DIR_FROMVPN])`。
  - `attr->aspath_overwrite` 标志保存在 intern 后的 attr 中，**只在此后出方向重发布时**被消费（`bgp_attr.c:4765 bgp_packet_attribute()`）；`overwrite-standard` 不置标志、`overwrite` 置标志。因此 in/import 方向配置的效果必须通过“本地 RIB 的 AS_PATH + 向第三方再通告的 AS_PATH”两级断言验证。
  - 本套件同时是对 bgp_attr.c attrhash 修复（`aspath_overwrite` 纳入 hash key/cmp）在非 out 方向的补充验证：in/import 方向置位标志的 attr 必须与不置位的 attr 区分存储。
- import vrf 方向两条必须考虑的既有逻辑（来自 `bgp_mplsvpn.c`）：
  - `:2610` 泄漏环路检查：被泄漏路由 AS_PATH 含目的 VRF 本地 AS 时拒绝 import —— 用例路径设计必须避开；
  - `:2822` 源/目的 VRF ASN 不同时，import 后在 route-map 结果**最左端 prepend 源 VRF ASN**（`aspath_add_seq`，bgp_aspath.c:1847 为左端 prepend 语义），用于环路检测。
- CLI 模式互斥约束（Round 3 回归确认）：本套件使用 `import vrf`（VRF-to-VRF）泄漏模式，泄漏方向 route-map 必须用 `import vrf route-map RMAP` / `no import vrf route-map`（bgp_vty.c:11347/11466）。vpn-policy 系命令 `route-map vpn import` 与之互斥（`vpn_policy_getafi()`, bgp_vty.c:10395 校验 `BGP_CONFIG_VRF_TO_VRF_IMPORT`），混用会被显式拒绝；两者写同一槽位 `vpn_policy[afi].rmap[FROMVPN]`，应用点相同。
- 同 AS 泄漏场景的两条既有逻辑（TC8/TC9 设计依据，源码确认于 `bgp_mplsvpn.c vpn_leak_to_vrf_update_onevrf()`）：
  - **loop-check 旁路**：`same_as_local_leak`（源实例 `bgp_orig->as == to_bgp->as`）时跳过 `aspath_loop_check` —— 同机同 AS 实例间泄漏不构成环路，且泄漏副本的 parent 位于 SAFI_MPLS_VPN 表（`is_route_injectable_into_vpn()`）结构性保证不会再注回 VPN；若无此旁路，同 AS 泄漏路由的 AS_PATH 必然携带本端 AS 而被全部丢弃。该旁路本身已由套件 `bgp_vrf_leak_same_as` 覆盖，本套件不重复验证旁路，只验证其上叠加 route-map overwrite 的行为；
  - **同 AS 时跳过源 AS prepend**：`:2821` 的 prepend 以 `to_bgp->as != bgp_orig->as` 为前提，同 AS 时不执行。因此同 AS 泄漏路由基线 AS_PATH 保持 redistribute connected 的**空路径**，挂 route-map 后也仅有 route-map 改写结果、无任何源 AS 追加——与 TC5 的 `65100 300 400`（异 AS）形成直接对照。
- 参考既有套件：
  - `tests/topotests/bgp_set_aspath_overwrite_standard`（本特性 out 方向套件，断言风格/轮询范式直接复用）；
  - `tests/topotests/bgp_route_map_vpn_import`（`route-map vpn import` 应用点的参考，单路由器多 VRF 拓扑）；
  - `tests/topotests/bgp_vrf_leak_same_as`（`import vrf` + dummy 接口的 frr.conf 写法参考）。
- 既有套件检索结论：无任何用例在 in 方向或 vrf import 方向施加 `set as-path overwrite[-standard]`，不重复。

## 2. 拓扑

两部分用例，共用一个拓扑（VRF 泄漏用例只使用 r1 + r2；r4/r5 仅 TC14 使用）：

```
 r1 (AS 65001) ---- s1 ---- r2 (AS 65002) ---- s2 ---- r3 (AS 65003)
                               |  |
                               |  +--------- s4 ---- r5 (AS 65005)
                               +------------ s3 ---- r4 (AS 65004)
                            [vrf_src AS 65100, 仅本地]
                            [vrf_same AS 65002, 仅本地, 与 default 同 AS]
```

| 路由器 | 角色 | 说明 |
|--------|------|------|
| r1 | 路由发起方 | AS 65001，通告 10.10.10.1/32（仅覆盖 in 方向用例） |
| r2 | in 方向校验方 / VRF 泄漏源+目的方 | AS 65002；`neighbor r1 route-map in`；本机承载 vrf_src 实例（AS 65100，redistribute connected 10.20.10.1/32）与 vrf_same 实例（AS 65002，与 default 实例**同 AS**，redistribute connected 10.30.10.1/32），default 实例以两条 `import vrf` 接收**同机**泄漏路由并向 r3/r4/r5 再通告 |
| r3 | 再通告校验方 | AS 65003，校验 r2 重发布出来的最终 AS_PATH |
| r4 | 出向隔离校验方（TC14） | AS 65004，r2 对其单独挂 outbound overwrite-standard，校验改写+清标志只作用于该 update group |
| r5 | 出向对照校验方（TC14） | AS 65005，无 outbound 策略，校验 r4 侧改写不泄漏到其它 peer |

链路/IP 规划：

| 链路 | 端点 | IP |
|------|------|-----|
| r1–r2 (s1) | r1-eth0 / r2-eth0 | 192.168.1.1/24 、 192.168.1.2/24 |
| r2–r3 (s2) | r2-eth1 / r3-eth0 | 192.168.2.1/24 、 192.168.2.2/24 |
| r2–r4 (s3) | r2-eth2 / r4-eth0 | 192.168.3.1/24 、 192.168.3.2/24 |
| r2–r5 (s4) | r2-eth3 / r5-eth0 | 192.168.4.1/24 、 192.168.4.2/24 |
| r1 loopback | 10.10.10.1/32 | 被通告前缀 A |
| r2 dummy_a (vrf vrf_src) | 10.20.10.1/32 | 被泄漏前缀 B（异 AS 源） |
| r2 dummy_b (vrf vrf_same) | 10.30.10.1/32 | 被泄漏前缀 C（同 AS 源，TC8/TC9） |

断言统一使用：
- `show bgp ipv4 unicast <prefix> json` → `routes["<prefix>"][0]["path"]`；
- 邻居状态：`show bgp summary json`。

## 3. 初始配置

r1（frr.conf 关键部分）：

```
interface lo
 ip address 10.10.10.1/32
!
interface r1-eth0
 ip address 192.168.1.1/24
!
router bgp 65001
 bgp router-id 10.10.10.1
 bgp route-map delay-timer 1
 no bgp ebgp-requires-policy
 neighbor 192.168.1.2 remote-as 65002
 neighbor 192.168.1.2 timers 3 10
 address-family ipv4 unicast
  network 10.10.10.1/32
 exit-address-family
```

r2（frr.conf 关键部分）：

```
interface dummy_a vrf vrf_src
 ip address 10.20.10.1/32
!
interface dummy_b vrf vrf_same
 ip address 10.30.10.1/32
!
router bgp 65002
 bgp router-id 10.10.10.2
 bgp route-map delay-timer 1
 no bgp ebgp-requires-policy
 neighbor 192.168.1.1 remote-as 65001
 neighbor 192.168.1.1 timers 3 10
 neighbor 192.168.2.2 remote-as 65003
 neighbor 192.168.2.2 timers 3 10
 address-family ipv4 unicast
  import vrf vrf_src
  import vrf vrf_same
 exit-address-family
!
router bgp 65100 vrf vrf_src
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
!
router bgp 65002 vrf vrf_same
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
!
route-map RM_IN permit 10
 ! 初始为空，TC2 起动态注入 set 语句
!
route-map RM_OUT permit 10
 ! 初始为空，TC10 起动态注入 set 语句（挂 r2→r3 out 方向）
```

r3（frr.conf 关键部分）：

```
router bgp 65003
 bgp router-id 10.10.10.3
 no bgp ebgp-requires-policy
 neighbor 192.168.2.1 remote-as 65002
 neighbor 192.168.2.1 timers 3 10
```

说明：
- **实现注记（Round 2 修复后补充）**：munet 环境 VRF 为内核 VRF device 模式，FRR 不代建内核对象。`setup_module` 须在 `start_topology()` 之后、加载配置之前，对 r2 执行 `ip link add vrf_src type vrf table 1001` / `ip link add dummy_a type dummy` 并将 dummy_a 挂入 vrf_src（仿 `bgp_vrf_leak_same_as`），否则 zebra 感知不到接口，redistribute connected 为空。vrf_same（table 1002）与 dummy_b 同理，须一并创建。
- r2 的 `import vrf vrf_src`（default 实例，AS 65002）与 vrf_src（AS 65100）ASN 不同 → 触发 `bgp_mplsvpn.c:2822` 的源 AS 最左端 prepend 逻辑，TC5/TC6 预期值已包含该 prepend。
- 泄漏路由初始 AS_PATH 为 `65100`，不含 65002，满足 `:2610` 环路检查。
- **同 AS 泄漏（前缀 C，TC8/TC9）**：vrf_same 与 default 实例同 AS 65002，redistribute connected 的 AS_PATH 为空，泄漏时因 ASN 相同跳过源 AS prepend → r2 基线路径为**空**（`path == ""`）。其 AS_PATH 不含任何 AS，`aspath_loop_check` 天然不命中；且 `same_as_local_leak` 旁路（源码注释见 §1）保证全表重泄漏路径（postchange）下同样放行。
- vrf 泄漏路由的再通告（TC7/TC9）需要 nexthop 可达：r2 的 default 实例与各源 VRF 同机，泄漏时 nexthop-self（`bgp_mplsvpn.c` 泄漏语义），r2→r3 通告 nexthop 为 192.168.2.1，r3 可达，无需额外静态路由。

## 4. 测试用例

### 前缀约定
- 前缀 A：10.10.10.1/32（r1 eBGP 通告，覆盖 in 方向）
- 前缀 B：10.20.10.1/32（r2 本机 vrf_src 泄漏，异 AS 源，覆盖 import vrf 方向 TC5-TC7）
- 前缀 C：10.30.10.1/32（r2 本机 vrf_same 泄漏，同 AS 源，覆盖 TC8/TC9）

### TC1: 基线 —— 无 route-map 时各方向 AS_PATH 标准

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 启动拓扑，r1–r2、r2–r3 邻居建立 | r2/r3: `show bgp summary json` | 两邻居 Established | 60s 轮询 |
| 2 | 校验基线路径 | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65001"` | 30s 轮询 |
| 3 | 校验再通告基线 | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65002 65001"` | 30s 轮询 |
| 4 | 校验泄漏基线 | r2: `show bgp ipv4 unicast 10.20.10.1/32 json` | `path == "65100"`（同机泄漏，源 AS 最左端 prepend 逻辑同样触发；以实测基线为准并锁定） | 30s 轮询 |

实现注记：`:2822` 的源 AS prepend 判断只看源/目的 ASN 是否不同（与 route-map 无关），且 prepend 发生在 route-map 改写**之后**（顺序：route_map_apply :2795 → aspath_add_seq :2822）。redistribute connected 产生的路由 AS_PATH 为空，泄漏后基线即 `path == "65100"`（实测锁定于 Round 2/3）。TC5/TC6 相对基线的**增量**才是本套件真正断言对象。

### TC2: in 方向 overwrite-standard 替换本地 RIB 的 AS_PATH

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2: `route-map RM_IN permit 10` + `set as-path overwrite-standard 100 200`；`router bgp 65002` → `neighbor 192.168.1.1 route-map RM_IN in` | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"`：in 方向收到的路径被整体替换 | 30s 轮询 |

### TC3: in 方向 overwrite-standard 保留标准再通告 prepend

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | （沿用 TC2 配置，r2 向 r3 重新通告） | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65002 100 200"`：overwrite-standard 未置标志，r2 出方向仍 prepend 本端 AS | 30s 轮询 |

### TC4: 对照 —— in 方向 `overwrite` 置标志后抑制再通告 prepend

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2 RM_IN: `no set as-path overwrite-standard` + `set as-path overwrite 100 200` | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"` | 30s 轮询 |
| 2 | 校验标志经 intern attr 传递到出方向 | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"`：标志置位使 r2→r3 跳过本地 AS prepend（与 out 方向 overwrite 语义一致） | 30s 轮询 |
| 3 | 撤销 in 方向 route-map：`no neighbor 192.168.1.1 route-map RM_IN in`；清空 RM_IN set 语句 | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65001"`：恢复基线 | 30s 轮询 |
| 4 | （同上） | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65002 65001"` | 30s 轮询 |

### TC5: import vrf 方向 overwrite-standard 改写泄漏路由

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2: `route-map RM_VRF_IMPORT permit 10` + `set as-path overwrite-standard 300 400`；`router bgp 65002` → `address-family ipv4 unicast` → `import vrf route-map RM_VRF_IMPORT` | r2: `show bgp ipv4 unicast 10.20.10.1/32 json` | `path == "65100 300 400"`：route-map 替换为 `300 400` 后，因源/目的 ASN 不同在最左端 prepend 源 VRF AS 65100（bgp_mplsvpn.c:2822） | 30s 轮询 |

### TC6: import vrf 方向 no 形式回退

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2: `no import vrf route-map`（default 实例 af 下撤销） | r2: `show bgp ipv4 unicast 10.20.10.1/32 json` | 恢复 TC1 步骤 4 锁定的基线路径 | 30s 轮询 |

### TC7: import vrf 方向 overwrite 置标志对再通告的影响

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2 RM_VRF_IMPORT: `no set as-path overwrite-standard` + `set as-path overwrite 300 400`；重新挂 `import vrf route-map RM_VRF_IMPORT` | r2: `show bgp ipv4 unicast 10.20.10.1/32 json` | `path == "65100 300 400"`（改写 + 源 AS 最左端 prepend，同 TC5） | 30s 轮询 |
| 2 | 校验泄漏路由经 r2 向 r3 再通告 | r3: `show bgp ipv4 unicast 10.20.10.1/32 json` | `path == "65100 300 400"`：intern attr 标志置位，r2→r3 出方向跳过本地 AS prepend | 30s 轮询 |
| 3 | 对照撤销：`no import vrf route-map` | r3: `show bgp ipv4 unicast 10.20.10.1/32 json` | 恢复基线再通告路径（TC1 基线 + 65002 prepend） | 30s 轮询 |

### TC8: 同 AS 泄漏 —— overwrite-standard 改写后无源 AS prepend（对照 TC5）

前置：TC7.3 已撤销 route-map；RM_VRF_IMPORT 无 set 语句。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 校验同 AS 泄漏基线 | r2: `show bgp ipv4 unicast 10.30.10.1/32 json` | 路由存在且 `path == ""`：redistribute connected 空 AS_PATH，同 ASN 跳过源 AS prepend（bgp_mplsvpn.c:2821 条件不成立）；`same_as_local_leak` 旁路放行 | 60s 轮询 |
| 2 | r2: `route-map RM_VRF_IMPORT permit 10` + `set as-path overwrite-standard 300 400`；`import vrf route-map RM_VRF_IMPORT` | r2: `show bgp ipv4 unicast 10.30.10.1/32 json` | `path == "300 400"`：仅 route-map 改写，**无** `65002` 追加——与 TC5 的 `65100 300 400`（异 AS）形成对照 | 30s 轮询 |
| 3 | （沿用，r2 向 r3 再通告） | r3: `show bgp ipv4 unicast 10.30.10.1/32 json` | `path == "65002 300 400"`：overwrite-standard 不置标志，eBGP 出方向标准 prepend | 30s 轮询 |

### TC9: 同 AS 泄漏 —— overwrite 置标志抑制再通告 prepend + 撤销恢复（对照 TC7）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2 RM_VRF_IMPORT: `no set as-path overwrite-standard` + `set as-path overwrite 300 400`；先 `no import vrf route-map` 再重新挂载以强制重泄漏（实现注记 4） | r2: `show bgp ipv4 unicast 10.30.10.1/32 json` | `path == "300 400"`（同 TC8 步骤 2，同 AS 无 prepend） | 30s 轮询 |
| 2 | 校验 intern attr 标志传递到出方向 | r3: `show bgp ipv4 unicast 10.30.10.1/32 json` | `path == "300 400"`：标志置位，r2→r3 跳过本地 AS prepend（对比 TC8 步骤 3 的 `65002 300 400`） | 30s 轮询 |
| 3 | 对照撤销：`no import vrf route-map`；清空 RM_VRF_IMPORT set 语句 | r2/r3: `show bgp ipv4 unicast 10.30.10.1/32 json` | r2 恢复 `path == ""`；r3 恢复 `path == "65002"`（空基线 + 标准 prepend） | 30s 轮询 |

实现注记：
- TC8/TC9 与 TC5-TC7 共用同一 FROMVPN route-map 槽位（`RM_VRF_IMPORT`），route-map 挂载期间前缀 B/C 同时被改写；断言按前缀分离，互不干扰。源 AS prepend 判断按每条路由各自的 `bgp_orig->as` 执行，同一 route-map 下 B 带 prepend、C 不带，恰是本组用例的对照价值所在。
- TC8 步骤 1 断言 `path == ""` 时须容忍 `show ... json` 对空 AS_PATH 的两种呈现（`"path": ""` 或缺省该字段），`_get_path` 缺省返回 `""` 即可覆盖。
- 撤销路径（TC9 步骤 3）会触发 postchange 全表重泄漏，`same_as_local_leak` 旁路在增量与全表两条路径上均生效（旁路取自 `path_vpn` 自身 `bgp_orig`，不依赖触发路径），故恢复期不存在 loop-check 丢弃窗口。
- **route-map 内容变更不触发重泄漏**（实现期核实）：`bgp_routemap.c` / `lib/routemap.c` 中无任何 `vpn_leak_prechange/postchange` 挂钩，挂载状态下修改 route-map set 语句不会重新执行 FROMVPN 泄漏。因此 TC8 步骤 2 依赖"挂载动作本身"（TC7.3 已撤销，重新挂载触发 postchange），TC9 步骤 1 必须显式先 `no import vrf route-map` 再重新挂载，与 TC7.1 同模式。

### TC10-TC13: in × out 方向交互矩阵（前缀 A）

背景（源码核实）：
- in 方向 route-map 在**接收时**作用于 attr，改写结果（含 `overwrite` 置位的 `aspath_overwrite` 标志）被 intern 进本地 RIB（TC2-TC4 已验证）。
- out 方向 route-map 在**通告时**作用于 intern attr 的副本：`subgroup_announce_check` 先 `*attr = *piattr`（bgp_route.c:2762，整结构拷贝，标志一并带入），再对副本执行 `route_map_apply(ROUTE_MAP_OUT)`（bgp_route.c:2976/3018，`prep_for_rmap_apply` bgp_route.h:675）。
- 线上组包只看最终副本的标志：`bgp_packet_attribute` 中 `attr->aspath_overwrite` 置位则原样发送、跳过本地 AS prepend（bgp_attr.c:4765-4784）。
- **设计语义约定（用户拍板）**：in/out 同时施加 set 时，**出向以 outbound route-map 为准**——outbound 改写的内容覆盖 inbound 的改写；outbound 为 `overwrite-standard` 时应保持标准出向处理（保留本端 AS prepend），不受 inbound 遗留标志影响。

约定：in 方向用 RM_IN（set 值 `100 200`），out 方向用 RM_OUT（set 值 `700 800`，r2 初始配置新增空 `route-map RM_OUT permit 10`），均挂在前缀 A 的路径上（r1→r2 in，r2→r3 out）。每个 TC 结束都撤销双侧 route-map 并清空 set 语句，恢复基线（r2 `65001` / r3 `65002 65001`）。

### TC10: in overwrite-standard × out overwrite-standard —— outbound 改写胜出且保留标准 prepend

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2 RM_IN: `set as-path overwrite-standard 100 200`，挂 `neighbor 192.168.1.1 route-map RM_IN in`；RM_OUT: `set as-path overwrite-standard 700 800`，挂 `neighbor 192.168.2.2 route-map RM_OUT out` | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"`：本地 RIB 只反映 in 方向改写（out 方向不影响本地存储） | 30s 轮询 |
| 2 | 校验出向 | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65002 700 800"`：outbound 改写覆盖 inbound 的 `100 200`，overwrite-standard 不置标志，保留标准 prepend | 30s 轮询 |
| 3 | 撤销双侧 route-map，清空两个 set 语句 | r2/r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | r2 恢复 `65001`；r3 恢复 `65002 65001` | 30s 轮询 |

### TC11: in overwrite-standard × out overwrite —— outbound overwrite 置标志抑制 prepend

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2 RM_IN: `set as-path overwrite-standard 100 200`（挂载）；RM_OUT: `set as-path overwrite 700 800`（挂载） | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"` | 30s 轮询 |
| 2 | 校验出向 | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "700 800"`：outbound overwrite 在通告副本上置标志并改写，跳过 65002 prepend；inbound 的 `100 200` 不出现在出向 | 30s 轮询 |
| 3 | 撤销双侧 route-map，清空 set 语句 | r2/r3 | r2 恢复 `65001`；r3 恢复 `65002 65001` | 30s 轮询 |

### TC12: in overwrite × out overwrite —— 双侧都置标志，出向仍由 outbound 决定

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2 RM_IN: `set as-path overwrite 100 200`（挂载，intern attr 标志置位）；RM_OUT: `set as-path overwrite 700 800`（挂载） | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"` | 30s 轮询 |
| 2 | 校验出向 | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "700 800"`：与 TC11 步骤 2 相同——inbound 已置的标志不改变出向结果，出向以 outbound 为准 | 30s 轮询 |
| 3 | 撤销双侧 route-map，清空 set 语句 | r2/r3 | r2 恢复 `65001`；r3 恢复 `65002 65001` | 30s 轮询 |

### TC13: in overwrite × out overwrite-standard —— 标志泄漏关键点（设计语义 vs 现有实现）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r2 RM_IN: `set as-path overwrite 100 200`（挂载，intern attr 标志置位）；RM_OUT: `set as-path overwrite-standard 700 800`（挂载） | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"` | 30s 轮询 |
| 2 | 校验出向 | r3: `show bgp ipv4 unicast 10.10.10.1/32 json` | **设计预期** `path == "65002 700 800"`：出向以 outbound 为准，overwrite-standard 语义 = 标准出向处理，本端 AS 必须 prepend | 30s 轮询 |
| 3 | 撤销双侧 route-map，清空 set 语句 | r2/r3 | r2 恢复 `65001`；r3 恢复 `65002 65001` | 30s 轮询 |

实现注记（TC10-TC13）：
- **TC13 是唯一可能失败的用例，且失败本身是设计产出**：`route_set_aspath_overwrite_standard`（bgp_routemap.c:5107）只替换 path、**不清零**已置位的 `aspath_overwrite` 标志；inbound `overwrite` 置位的标志经 intern attr → 通告副本（`*attr = *piattr`）一路带到 `bgp_packet_attribute`，实际行为很可能是 `700 800`（无 prepend）。按用户给定的设计语义（出向以 outbound 为准、overwrite-standard 保持标准 prepend）断言 `65002 700 800`；若 Round N 实测为 `700 800`，topotest-run 阶段按流程归类为**功能代码问题**（outbound overwrite-standard 未清除遗留标志），产出 DEBUG_REPORT 交用户决策，不在用例侧让步。
- TC10/TC11/TC13 的 inbound 为 overwrite-standard，intern attr 标志为 0；TC12/TC13 的 inbound 为 overwrite，标志为 1——矩阵恰好覆盖「副本标志初值 0/1」×「outbound 置标志/不动标志」全部四象限。
- out 方向 route-map 挂/卸触发 update-group 重发布，无需手动 clear；in 方向 route-map 变更触发 refresh，均已在 TC2-TC4 验证过收敛路径。
- 前缀 B/C（vrf 泄漏路由）在本组用例中不挂载任何 out 方向过滤，随 r2→r3 正常通告，不受干扰；断言只针对前缀 A。

### TC14: in overwrite × 三出向 peer（第二个 peer 挂 outbound overwrite-standard）—— update-group 隔离 + 修复回归

场景（前缀 A）：r2 从 r1 收到的路由需发布给三个 eBGP peer —— r3（无出向策略）、r4（出向 RM_OUT overwrite-standard `700 800`）、r5（无出向策略）。inbound 挂 RM_IN `overwrite 100 200`。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 校验 r2-r4、r2-r5 邻居 | r2: `show bgp summary json` | 192.168.3.2 / 192.168.4.2 均 Established | 60s 轮询 |
| 2 | r2 RM_IN: `set as-path overwrite 100 200`，挂 `neighbor 192.168.1.1 route-map RM_IN in` | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"`，intern attr 标志置位 | 60s 轮询 |
| 3 | 校验无出向策略的 peer | r3、r5: `show bgp ipv4 unicast 10.10.10.1/32 json` | 均 `path == "100 200"`：继承 intern 标志、不 prepend（TC4.2 语义，锁定为既有行为） | 60s 轮询 |
| 4 | r2 RM_OUT: `set as-path overwrite-standard 700 800`，**仅**挂 `neighbor 192.168.3.2 route-map RM_OUT out` | r4: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65002 700 800"`：outbound 改写胜出且 overwrite-standard 清除继承标志、恢复标准 prepend（TC13 修复的回归点） | 60s 轮询 |
| 5 | 校验改写不泄漏到其它 peer | r3、r5: `show bgp ipv4 unicast 10.10.10.1/32 json` | 仍为 `path == "100 200"`：outbound route-map 只作用于 r4 所在 update group 的通告副本 | 60s 轮询 |
| 6 | 撤销 RM_IN/RM_OUT 挂载并清空 set 语句 | r2/r3/r4/r5 | r2 恢复 `65001`；r3/r4/r5 均恢复 `65002 65001` | 60s 轮询 |

实现注记（TC14）：
- 隔离粒度断言（步骤 5）基于 announce 路径：`subgroup_announce_check` 对每个 update-group 做 `*attr = *piattr` 副本后才应用该 neighbor 的 outbound route-map（bgp_route.c:2762/2976），r4 的 RM_OUT 改写只落在 r4 所属 update group 的副本上；r3/r5 若无策略变更，路径保持步骤 3 的值。
- 步骤 4 同时回归 TC13 的功能修复（`route_set_aspath_overwrite_standard` 清零继承的 `aspath_overwrite` 标志）：若修复回归失败，r4 将呈现 `700 800`（无 prepend）。
- r4/r5 同样会收到前缀 B/C 的泄漏路由再通告，但 TC14 只针对前缀 A 断言。

## 5. 不覆盖范围

- iBGP 会话下的 in 方向 overwrite（iBGP 出方向不 prepend，语义差异仅体现在 eBGP，已有 out 方向套件覆盖 prepend 语义本身）；
- EVPN 场景的 VRF import（本套件仅覆盖 `import vrf` 单播泄漏）；
- `aggregate-address` route-map 中的 overwrite（`bgp_attr.c:1263` 路径，属另一应用点）；
- in/import 方向 route-map 多 sequence 匹配/拒绝语义（属 route-map 框架自身，非本特性）。

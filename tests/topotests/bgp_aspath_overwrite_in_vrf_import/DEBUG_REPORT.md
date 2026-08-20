# bgp_aspath_overwrite_in_vrf_import 失败诊断报告

## 1. 失败概况

- 失败轮次：Round 1（2026-08-20，115.48s，1 failed, 6 skipped）
- 失败用例：test_baseline（TC1 步骤 4）
- 失败断言：`vrf-leaked route 10.20.10.1/32 not present on r2`（`_expect_route_present` 轮询 96.4s 超时）
- 验证命令：r2 `show bgp ipv4 unicast json`
- 预期 vs 实际：r2 default VRF 应出现泄漏路由 10.20.10.1/32（path 基线锁定）；实际该前缀在 r2 上**始终不存在**（r1/r2 bgpd.log 均无 10.20.10.1 任何记录）
- TC1.1~1.3（邻居 Established、前缀 A 基线路径）全部通过；后续 6 个 test 因 baseline 失败被 skip。

## 2. 测试步骤回放

| 步骤 | 操作 | 结果 |
|------|------|------|
| TC1.1 | r1-r2 / r2-r3 邻居建立 | ✅ Established |
| TC1.2 | r2 收到 10.10.10.1/32，path=65001 | ✅ |
| TC1.3 | r3 收到 path=65002 65001 | ✅ |
| TC1.4 | r2 出现泄漏路由 10.20.10.1/32 | ❌ 失败点（96s 内未出现） |

## 3. 证据链

1. pytest：`_check' failed after 96.39 seconds`，r2 RIB 无 10.20.10.1/32。
2. `r1/bgpd.log`、`r2/bgpd.log`：均无 `10.20.10` 任何记录 → 路由既未在 r1 vrf_src 实例被泄漏进 vpn 表，也未出现在 r2。
3. r1 配置解析正常（`interface dummy_a vrf vrf_src`、`router bgp 65100 vrf vrf_src` 均被 bgpd 接受，无 .err 报错），r1 侧 redistribute connected 应在本地 vrf_src 实例生效——但它**只在 r1 本地**。
4. r2 侧仅配置了 `import vrf vrf_src`（exec.log 确认），**未配置任何 vpn-policy**，r2 的 vpn 表没有任何来源；且 r2 本机不存在 vrf_src BGP 实例（vrf_src 只建在 r1）。
5. 源码走读（`bgpd/bgp_mplsvpn.c`）：`import vrf` 的泄漏路径 `bgp_vpn_leak()` 只在**同一台路由器**的本地 BGP 实例之间经 vpn 表流转（`:2614` 注释 "The source instance lives on this very router"；跨路由器需 `vpn-policy tovpn` + labeled unicast，本拓扑未配置也不在覆盖范围）。参考套件 `bgp_vrf_leak_same_as`、`bgp_vrf_different_asn` 均为**单路由器多 VRF** 拓扑，与此一致。

## 4. 根因结论

- 分类：**用例设计问题**
- 根因描述：DESIGN.md §2/§3 把 `vrf_src` 实例（dummy_a/10.20.10.1/32 + AS 65100）放在 r1，而把 `import vrf vrf_src` 放在 r2。`import vrf` 是同路由器本地实例间泄漏，r2 上没有 vrf_src 源实例、也没有 vpn-policy 把 r1 的路由送进 vpn 表，因此泄漏路径根本不存在——设计拓扑对 VRF import 部分的假设不成立。in 方向部分（TC2~TC4）路径有效，不受影响。

## 5. 修复方案（已审核通过，2026-08-20）

- 修改对象：`tests/topotests/bgp_aspath_overwrite_in_vrf_import/DESIGN.md`（随后同步 r1/r2 frr.conf 与测试代码）
- 修改内容：将 VRF 部分拓扑改为**在 r2 本地**建 vrf_src：
  - r2 增加 `interface dummy_a vrf vrf_src`（10.20.10.1/32）与 `router bgp 65100 vrf vrf_src`（redistribute connected）；
  - r2 default 实例保留 `import vrf vrf_src`；
  - r1 删除 dummy_a/vrf_src 全部配置，恢复为纯 in 方向路由源（拓扑仍为 3 台，无新增设备）；
  - TC5/TC6/TC7 预期值不变（源/目的 ASN 65100→65002 仍不同，`:2822` 追加逻辑同样触发）；TC7 再通告路径 r2→r3 不受影响。
- 回归方式：topotest-code 修订设计落地后，topotest-run 重跑本套件。

## 6. 修复记录（topotest-code，2026-08-20）

| 文件 | 修改 | 原因 |
|------|------|------|
| `DESIGN.md` §2/§3/前缀约定 | vrf_src 归属 r1→r2：拓扑表、IP 规划表、r1/r2 初始配置、前缀 B 注释同步修订 | 设计层根因：`import vrf` 为同路由器本地实例泄漏，泄漏源必须与 import 同机 |
| `r1/frr.conf` | 删除 `interface dummy_a vrf vrf_src` 与 `router bgp 65100 vrf vrf_src` | r1 恢复为纯 in 方向路由源 |
| `r2/frr.conf` | 新增 `interface dummy_a vrf vrf_src`（10.20.10.1/32）与 `router bgp 65100 vrf vrf_src`（redistribute connected） | 泄漏源移至 import 同机，使 TC1.4/TC5~TC7 的泄漏路径存在 |
| `test_bgp_aspath_overwrite_in_vrf_import.py` | 仅修正 `PREFIX_LEAK` 注释（r1→r2 本机） | 测试逻辑与路由器无关，断言/预期值均不变，无需代码改动 |

- 自检：`python3 -m py_compile` 通过（见下）；TC5/TC6/TC7 预期值 `"300 400 65100"` / `"65002 "+baseline` 不变（源/目的 ASN 65100≠65002 条件仍成立，`bgp_mplsvpn.c:2822` 追加逻辑同样触发）。

---

# Round 2 失败诊断（2026-08-20）

## 1. 失败概况

- 失败轮次：Round 2（拓扑修复后回归，115.58s，1 failed, 6 skipped）
- 失败用例：test_baseline（TC1.4），与 Round 1 同一断言：`vrf-leaked route 10.20.10.1/32 not present on r2`（96.47s 超时）
- Round 1 的设计缺陷（vrf_src 跨路由器）已修复：r2 bgpd.log 确认 `interface dummy_a vrf vrf_src`、`router bgp 65100 vrf vrf_src`、`import vrf vrf_src` 全部被接受。但泄漏路由依然不存在。

## 2. 证据链

1. r2/bgpd.log：三条 VRF 相关配置均正常解析（14:13:42），无 .err 报错。
2. r2/zebra.log：**零条** `dummy_a`/`vrf_src`/`10.20.10` 记录——zebra 从未感知到 dummy_a 接口的存在（无 netlink 接口事件），故 vrf_src 实例没有 connected 路由可 redistribute，泄漏源头为空。
3. 对照组 `tests/topotests/bgp_vrf_leak_same_as/test_bgp_vrf_leak_same_as.py:45-52`：参考套件在 `setup_module` 中**先用 iproute2 在 netns 内创建内核 VRF 设备与 dummy 接口**，FRR 配置才能附着：
   ```python
   for vrf, table in [("vrf_a", 1001), ...]:
       r1.run("ip link add {} type vrf table {}".format(vrf, table))
       r1.run("ip link set up dev {}".format(vrf))
   for dummy, vrf in [("dummy_a", "vrf_a"), ...]:
       r1.run("ip link add {} type dummy".format(dummy))
       r1.run("ip link set {} master {}".format(dummy, vrf))
       r1.run("ip link set up dev {}".format(dummy))
   ```
   本环境（munet）VRF 采用内核 VRF device 模式，FRR 不会代为创建内核设备；frr.conf 的 `interface dummy_a vrf vrf_src` 只是把 FRR 配置附着到同名内核对象上。
4. 本套件 `setup_module` 未做该创建步骤 → dummy_a 不存在 → 整条泄漏链断在源头。

## 3. 根因结论

- 分类：**用例实现问题**（实现时只复用了参考套件的 frr.conf 写法，漏掉了其 setup_module 中的内核设备创建步骤）
- 根因描述：r2 netns 内缺少内核 VRF 设备 `vrf_src` 与 dummy 接口 `dummy_a`，zebra 无从感知接口，vrf_src BGP 实例 redistribute connected 为空，`import vrf` 无路由可泄漏。

## 4. 修复方案（待审核）

- 修改对象：`tests/topotests/bgp_aspath_overwrite_in_vrf_import/test_bgp_aspath_overwrite_in_vrf_import.py`
- 修改内容：`setup_module` 中，在 `tgen.start_topology()` 之后、`load_frr_config` 之前，对 r2 执行（仿 bgp_vrf_leak_same_as）：
  ```python
  r2 = tgen.gears["r2"]
  r2.run("ip link add vrf_src type vrf table 1001")
  r2.run("ip link set up dev vrf_src")
  r2.run("ip link add dummy_a type dummy")
  r2.run("ip link set dummy_a master vrf_src")
  r2.run("ip link set up dev dummy_a")
  ```
  teardown 无需额外清理（netns 随 stop_topology 销毁，参考套件同样不显式删除）。DESIGN.md §3 补一句"setup_module 需先创建内核 VRF/dummy 设备"的实现注记。
- 影响面：仅测试代码 + 设计注记，frr.conf 与预期值不变。
- 回归方式：topotest-code 修复后 topotest-run 重跑（Round 3）。

## 5. 修复记录（topotest-code，2026-08-20）

| 文件 | 修改 | 原因 |
|------|------|------|
| `test_bgp_aspath_overwrite_in_vrf_import.py` | `setup_module` 在 `start_topology()` 后对 r2 创建内核 VRF 设备 `vrf_src`（table 1001）与 dummy 接口 `dummy_a`（挂入 vrf_src 并 up），共 5 条 `r2.run("ip link ...")` | munet 内核 VRF device 模式下 FRR 不代建内核对象，zebra 需 netlink 接口事件才能感知 dummy_a |
| `DESIGN.md` §3 | 补充实现注记：setup_module 须先创建内核 VRF/dummy 设备（仿 bgp_vrf_leak_same_as） | 防止后续维护再次遗漏 |

- 自检：`python3 -m py_compile` 通过；teardown 无需改动（netns 随 stop_topology 销毁）；frr.conf 与 TC 预期值均未变。

---

# Round 3 失败诊断（2026-08-20）

## 1. 失败概况

- 失败轮次：Round 3（内核设备修复后回归，88.23s，4 passed, 1 failed, 2 skipped）
- 通过：test_baseline / test_in_direction_overwrite_standard_local / test_in_direction_overwrite_standard_readvert / test_in_direction_overwrite_and_removal —— **in 方向覆盖全部验证通过**。
- 失败用例：test_vrf_import_overwrite_standard（TC5.2），`expected path '300 400 65100', got '65100'`（60 次轮询超时）。泄漏路由存在于 r2（TC1.4 已通过，基线 path `65100`），但挂上 import route-map 后 path 未发生任何变化。

## 2. 证据链

1. `exec.log:2590-2596`（决定性证据）：TC5.1 的 vtysh 块执行回显——
   ```
   r2(config-router-af)#   route-map vpn import RM_VRF_IMPORT
   % error: Please unconfigure import vrf commands before using vpn commands
   ```
   命令被**显式拒绝**，route-map 从未挂到 FROMVPN 方向（pytest 侧 vtysh_cmd 不检查回显，故未当场暴露）。
2. 源码 `bgpd/bgp_vty.c:10395 vpn_policy_getafi()`：`route-map vpn import`（`af_route_map_vpn_imexport`, bgp_vty.c:11175）以 `v2vimport=false` 进入，检测到 `BGP_CONFIG_VRF_TO_VRF_IMPORT`（由 `import vrf vrf_src` 置位）即打印上述错误并返回 AFI_MAX，handler 直接失败退出——`vpn_policy[afi].rmap[FROMVPN]` 未被设置，后续泄漏自然不带 route-map。
3. FRR 对两种泄漏模式做了 CLI 互斥：`vpn-policy`（MPLS-VPN 模式）系命令与 `import vrf`（VRF-to-VRF 模式）系命令不能混用。本套件用的是 `import vrf` 模式，正确的 route-map 挂载命令是 **`import vrf route-map RMAP`**（`af_import_vrf_route_map`, bgp_vty.c:11347；撤销形式 `no import vrf route-map [RMAP]`, bgp_vty.c:11466，均安装于 BGP_IPV4_NODE）。
4. 该命令写入的正是同一个槽位 `bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN]`，并走同样的 `vpn_leak_prechange/postchange` 重泄漏流程；消费点在 `bgp_mplsvpn.c:2786`（泄漏时 `route_map_apply`），随后 `:2822` 因源/目的 ASN 不同追加源 AS——即预期 `"300 400 65100"` 的推导不受影响，TC5/TC6/TC7 的预期值均不变。
5. 旁证：r2 ASAN 报告仅含此前已知的 9 字节 LeakSanitizer 泄漏（`set_aspath_overwrite` argv_concat，bgp_routemap.c:8156），与本轮失败无关，不阻塞。

## 3. 根因结论

- 分类：**用例实现问题**
- 根因描述：TC5/TC6/TC7 在 `import vrf`（VRF-to-VRF）泄漏模式下错误使用了 `route-map vpn import` / `no route-map vpn import`（属 vpn-policy MPLS-VPN 模式命令）。FRR 在 `vpn_policy_getafi()` 中对两种模式做互斥校验并拒绝执行，route-map 始终未生效，泄漏路由 path 保持基线 `65100`。设计意图（在泄漏方向施加 route-map 并经 attr intern 验证 overwrite 标志）本身成立，仅 CLI 选择错误；DESIGN.md 中对应命令文字一并修订。

## 4. 修复方案（已认可，2026-08-20）

- 修改对象：`tests/topotests/bgp_aspath_overwrite_in_vrf_import/test_bgp_aspath_overwrite_in_vrf_import.py` + `DESIGN.md`（命令文字同步）。
- 修改内容（仅命令替换，断言与预期值不变）：
  - TC5.1 / TC7.1：`route-map vpn import RM_VRF_IMPORT` → `import vrf route-map RM_VRF_IMPORT`；
  - TC6.1 / TC7.3：`no route-map vpn import` → `no import vrf route-map`；
  - DESIGN.md §1 应用点说明与 TC5/TC6/TC7 表格中的命令列同步改为 `import vrf route-map`，并注明与 `route-map vpn import` 的模式互斥关系。
- 预期结果推演：挂 map 后 postchange 触发全表重泄漏 → route-map 改写 `300 400` + `:2822` 追加 `65100` = `"300 400 65100"`（TC5.2/TC7.1）；撤销后恢复基线（TC6/TC7.3）。
- 回归方式：topotest-code 修复后 topotest-run 重跑（Round 4）。

## 5. 修复记录（topotest-code，2026-08-20）

| 文件 | 修改 | 原因 |
|------|------|------|
| `test_bgp_aspath_overwrite_in_vrf_import.py` | TC5.1/TC7.1 `route-map vpn import RM_VRF_IMPORT` → `import vrf route-map RM_VRF_IMPORT`；TC6.1/TC7.3 `no route-map vpn import` → `no import vrf route-map`；文件头与 TC6 注释措辞同步 | 根因修复：改用与 `import vrf` 模式配套的 CLI 家族（bgp_vty.c:11347/11466，安装于 BGP_IPV4_NODE），避开 `vpn_policy_getafi()` 互斥拒绝 |
| `DESIGN.md` | §1 被测功能描述 + TC5/TC6/TC7 步骤表命令列同步为 `import vrf route-map`；§1 新增「CLI 模式互斥约束」条目（互斥校验位置、同槽位同应用点说明） | 设计文档与实现命令措辞保持一致，并沉淀互斥约束避免再犯 |

- 实现前源码核验：`import vrf route-map RMAP` DEF 于 bgp_vty.c:11347（`vpn_policy_getafi(vty,bgp,true)` + prechange/postchange），no 形式 DEF 于 :11466（rmap 名可省、import_vrf 非空时保留 `BGP_CONFIG_VRF_TO_VRF_IMPORT` 标志），均 `install_element(BGP_IPV4_NODE, ...)`（:23650/:23668）——与修复方案描述一致。
- 执行顺序安全性：TC5.1/TC7.1 的 vtysh 块内先定义 `RM_VRF_IMPORT` 再挂载，规避「named but not defined」导致泄漏中断（`vpn_leak_from_vpn_active` 校验）。
- 自检：`python3 -m py_compile` 通过；断言、预期值、轮询参数均未改动。

---

# Round 4 失败诊断（2026-08-20）

## 1. 失败概况

- 失败轮次：Round 4（CLI 修复后回归，88.51s，1 failed, 4 passed, 2 skipped）
- 失败用例：test_vrf_import_overwrite_standard（TC5.2）：`expected path '300 400 65100', got '65100 300 400'`
- Round 3 的 CLI 问题已确认修复：exec.log:2594 `import vrf route-map RM_VRF_IMPORT` 被正常接受（零 `% error`），route-map 已生效（path 从基线 `65100` 变为含 `300 400` 的改写结果）。TC1-TC4 全部通过。

## 2. 测试步骤回放

| 步骤 | 操作 | 结果 |
|------|------|------|
| TC1.1-TC1.4 | 基线收敛 + 泄漏路由锁定（基线 `65100`） | ✅ |
| TC2/TC3/TC4 | in 方向 overwrite-standard/overwrite/回退 | ✅ |
| TC5.1 | 挂 `import vrf route-map RM_VRF_IMPORT`（overwrite-standard 300 400） | ✅ 命令被接受 |
| TC5.2 | 断言 r2 泄漏路由 path == `300 400 65100` | ❌ 实际 `65100 300 400`（60 次轮询超时） |
| TC6/TC7 | 依赖 TC5 | skipped |

## 3. 证据链

1. exec.log:3466-3496：r2 上 `10.20.10.1/32` 实际 path 稳定为 `"65100 300 400"`（多次轮询一致）——route-map 改写 `300 400` 已生效，源 AS `65100` 位于**最左端**。
2. 源码执行顺序（bgp_mplsvpn.c `vpn_leak_to_vrf_update_onevrf`）：先 `route_map_apply`（:2795，改写为 `300 400`），**后**源 AS 注入（:2822-2828 `aspath_add_seq(new_aspath, bgp_orig->as)`）。
3. 决定性语义：`aspath_add_seq`（bgp_aspath.c:1847）注释与实现均为 **prepend 到最左端**（`aspath_add_asns` → `assegment_prepend_asns` / 新 segment 插头部），不是追加到尾部。
4. 因此功能实际行为 = route-map 结果前插入源 VRF AS = `65100 300 400`，与守护进程行为完全一致，**非功能缺陷**。DESIGN.md §1 与 TC5/TC7 表格中"追加源 VRF ASN"的方向推导错误（把 prepend 当成了 append），基线 `65100`（空 path prepend 65100）两种解释巧合一致，导致设计阶段未被发现。

## 4. 根因结论

- 分类：**用例设计问题**（预期值推导与功能实际行为矛盾；实现忠实于设计）
- 根因描述：DESIGN.md 对 `bgp_mplsvpn.c:2822` 源 AS 注入方向的解读错误——`aspath_add_seq` 将源 VRF ASN **prepend 到 AS_PATH 最左端**（bgp_aspath.c:1847），而非追加到尾部。正确预期：TC5.2/TC7.1 r2 为 `"65100 300 400"`；TC7.2 r3 因 overwrite 标志跳过 prepend 同为 `"65100 300 400"`。环路检查（:2610 检查目的 VRF 本地 AS 65002）不受影响（`65100 300 400` 不含 65002）。TC6/TC7.3 的基线恢复预期（`LEAK_BASELINE_PATH` / `"65002 "+baseline`）不变。

## 5. 修复方案（已认可，2026-08-20）

- 修改对象：`DESIGN.md`（预期值修订）+ `test_bgp_aspath_overwrite_in_vrf_import.py`（断言值同步）。
- 修改内容（仅预期字符串，无逻辑改动）：
  - TC5.2 / TC7.1（r2）：`"300 400 65100"` → `"65100 300 400"`；
  - TC7.2（r3，overwrite 标志抑制 prepend）：`"300 400 65100"` → `"65100 300 400"`；
  - DESIGN.md §1 `:2822` 条目改为"**prepend 到最左端**"；TC5/TC7 表格预期列同步，注明 `aspath_add_seq` 的左端 prepend 语义。
- 回归方式：topotest-code 修订落地后 topotest-run 重跑（Round 5）。

## 6. 修复记录（预期值修订，用户认可，2026-08-20）

| 文件 | 修改 | 原因 |
|------|------|------|
| `test_bgp_aspath_overwrite_in_vrf_import.py` | TC5.2/TC7.1（r2）与 TC7.2（r3）预期 `"300 400 65100"` → `"65100 300 400"`；TC5.2 step 描述与失败消息同步 | `aspath_add_seq` 为最左端 prepend，功能实际行为即 `65100 300 400` |
| `DESIGN.md` | §1 `:2822` 条目、§3 说明、TC1 步骤 4、实现注记、TC5/TC7 表格预期列全部由"追加"改为"最左端 prepend"，并补明执行顺序（route_map_apply :2795 → aspath_add_seq :2822） | 纠正设计层方向推导错误，沉淀正确语义 |

- 自检：`python3 -m py_compile` 通过；TC6/TC7.3 基线恢复预期（`LEAK_BASELINE_PATH` / `"65002 "+baseline`）不变；环路检查不受影响（`65100 300 400` 不含目的 VRF AS 65002）。

---

# Round 5 回归结果（2026-08-20）

- 命令：容器 `frr-ubuntu20` 内 `sudo -E pytest -v -s bgp_aspath_overwrite_in_vrf_import/test_bgp_aspath_overwrite_in_vrf_import.py`
- 结果：**7 passed**（TC1-TC7 全部通过），24.94s，无 skip、无 ASAN 新增告警。
- 闭环结论：Round 3 CLI 家族错误（`route-map vpn import` → `import vrf route-map`）与 Round 4 预期方向错误（源 AS 为最左端 prepend，`65100 300 400`）均已修复并验证，套件收敛。

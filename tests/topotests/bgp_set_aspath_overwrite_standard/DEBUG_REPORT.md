# bgp_set_aspath_overwrite_standard 失败诊断报告

## 1. 失败概况

- 失败用例：`test_bgp_baseline`（TC1.2）；其余 7 个用例因首个失败被 pytest skip
- 失败步骤：TC1 第 2 步 —— 校验 r2 收到 10.10.10.1/32 且 AS_PATH 为 `65001`
- 验证命令：`show bgp ipv4 unicast 10.10.10.1/32 json`
- 预期 vs 实际：预期 path `"65001"`；实际断言读到 `None` —— 但设备**实际已收到路由且 AS_PATH 正确**（见证据链）。功能行为无异常，是断言代码读错了 JSON 结构。
- 执行耗时：77.5s（1 failed, 7 skipped）

## 2. 测试步骤回放

| 步骤 | 操作 | 结果 |
|------|------|------|
| TC1.1 | 等待 r1–r2 eBGP Established | ✅ 8.6s 收敛（22:08:54） |
| TC1.2 | 断言 r2 上 10.10.10.1/32 的 AS_PATH == `65001` | ❌ 轮询 64s 超时，`_get_path` 始终返回 None |

## 3. 证据链

1. **pytest 断言差异**（/tmp/topotest_bgp_set_aspath_overwrite_standard.log）：
   `AssertionError: baseline AS_PATH mismatch (expected '65001')`，
   `assert "expected path '65001', got 'None'"`。
2. **exec.log 现场**（22:08:55 起，容器内 `/tmp/topotests/.../exec.log`）：
   `show bgp ipv4 unicast 10.10.10.1/32 json` 的**按前缀查询**返回结构为：
   ```json
   { "prefix": "10.10.10.1/32",
     "paths": [ { "aspath": { "string": "65001", ... }, "valid": true, ... } ] }
   ```
   路由存在且 AS_PATH 正确；不存在顶层 `routes` 键。
3. **实现对照**：`test_*.py` 的 `_get_path()` 按 `output["routes"][prefix][0]["path"]`
   取值——这是**全表 dump**（`show bgp ipv4 unicast json`，参考套件
   bgp_set_aspath_replace 用的格式）的字段结构；按前缀查询的 JSON 是
   `paths[].aspath.string`，两者键名完全不同 → `_get_path` 恒返回 None。
4. DESIGN.md 中"断言统一使用 `routes[...][0]["path"]`"对应的是全表 dump 格式，
   实现时把命令换成了按前缀查询却没有同步适配 JSON 结构 —— 实现与设计不一致。

## 4. 根因结论

- 分类：**用例实现问题**
- 根因描述：`test_bgp_set_aspath_overwrite_standard.py` 中 `_get_path()`
  将"按前缀查询"的 JSON（`paths[0].aspath.string`）误按"全表 dump"结构
  （`routes[prefix][0].path`）解析，导致所有 AS_PATH 断言恒失败。
  bgpd 功能行为（会话建立、AS_PATH 生成）经日志验证正常，功能代码无需改动。

## 5. 修复方案

- 修改对象：`tests/topotests/bgp_set_aspath_overwrite_standard/test_bgp_set_aspath_overwrite_standard.py`
  （仅此一个文件；frr.conf 与 DESIGN.md 不动）
- 修改内容：`_get_path()` 改为发 `show bgp ipv4 unicast json` 全表 dump，取
  `routes[prefix][0]["path"]`，与 DESIGN.md 断言约定和参考套件
  bgp_set_aspath_replace 保持一致；`_expect_no_route()` 同步基于该结构判断键缺失。
- 回归方式：`docker cp` 同步该文件进容器后直接重跑套件（纯测试代码改动，无需重编译）。

## 6. 修复记录

- 修改文件：`tests/topotests/bgp_set_aspath_overwrite_standard/test_bgp_set_aspath_overwrite_standard.py`
- 修改内容：`_get_path()` 的查询命令由按前缀查询
  `show bgp ipv4 unicast <prefix> json`（JSON 为 `paths[].aspath.string`）改为
  全表 dump `show bgp ipv4 unicast json`（JSON 为 `routes[prefix][0]["path"]`），
  与 DESIGN.md 断言约定及参考套件 bgp_set_aspath_replace 一致。
  `_expect_no_route()` 复用 `_get_path()`，键缺失判定逻辑随之自动正确，无需另改。
- 原因：第 3/4 节根因——断言代码按错误的 JSON 结构解析，导致所有 AS_PATH 断言恒失败。

---

# 第二轮失败诊断（回归执行后，TC3.1）

## 1. 失败概况

- 失败用例：`test_tc3_switch_to_overwrite`（TC3.1：overwrite-standard → overwrite 切换）
- 失败步骤：第 2 步，r1 在已有路由状态下执行
  `no set as-path overwrite-standard` + `set as-path overwrite 100 200`（同一 route-map 节点批量下发）
- 验证命令：`show bgp ipv4 unicast json`（r2 侧取 `routes["10.10.10.1/32"][0]["path"]`）
- 预期 vs 实际：预期 `100 200`（overwrite 应整体替换 AS_PATH、**不**再 prepend 本端 AS），
  实际始终为 `65001 100 200`（与 overwrite-standard 时相同，即 local AS 仍被 prepend）。
- 稳定性：连续两轮回归 + 独立复现脚本 3 次 100% 复现，非偶发、非收敛等待问题。

## 2. 测试步骤回放

| 步骤 | 操作 | 结果 |
|------|------|------|
| 1 | 拓扑启动，eBGP 65001↔65002 Established | ✅ |
| 2 | TC1/TC2：`set as-path overwrite-standard 100 200` | ✅ r2 收到 `65001 100 200`（符合预期：替换后仍走标准 eBGP prepend） |
| 3 | TC3.1：切换为 `set as-path overwrite 100 200` | ❌ r2 一直停留在 `65001 100 200`，期望 `100 200` |

## 3. 证据链

### 3.1 配置层已排除

独立复现（临时脚本 test_repro_tc31.py，已删除）在失败时刻 dump r1 运行时状态：

- `show running-config`、`show route-map` 均显示 `set as-path overwrite 100 200` 已生效
  （yang/CLI/route-map 运行时状态全部正确）；
- r1 `debug bgp updates` 日志：切换后触发了强制重宣告（route-map 变更 → delay-timer 1s →
  policy walk → SUBGRP_STATUS_FORCE_UPDATES → 重发 UPDATE），UPDATE **已发出**，
  属性串为 `path 100 200 flags 0`，报文长度 64。

### 3.2 报文长度取证

BGP UPDATE 基线（1 个 ASN 的路径）= 56 字节，每多 1 个 ASN +4 字节：

| 观测长度 | 含义 |
|----------|------|
| 64 字节（实际） | 路径含 3 个 ASN = `65001 100 200` → **组包时 `aspath_overwrite` 标志为 0**，走了 prepend 分支 |
| 60 字节（预期） | 路径含 2 个 ASN = `100 200` → 标志为 1，跳过 prepend |

且**没有先发送 withdraw**（新旧属性 attr_hash 相等，见 3.4），r2 直接用新 UPDATE 覆盖旧路径，
所以问题完全出在重宣告 UPDATE 所携带属性的标志位上。

### 3.3 决定性隔离实验（Phase 2）

在复现脚本中追加：先 `no set as-path overwrite`（r2 回落 `65001`），再**全新**配置
`set as-path overwrite 300 400`（此前无任何 overwrite 类规则）：

```
RESULT r2 path after switch:            65001 100 200   ← 切换场景失败
PHASE2 baseline path after removing rule: 65001          ← 规则移除正常生效
PHASE2 RESULT r2 path after fresh overwrite 300 400: 300 400  ← 全新 overwrite 正常！
```

结论：`set as-path overwrite` 本身工作正常；**只有在旧 adj 已持有 overwrite-standard
属性时切换才失败** → 指向 adj/属性复用路径，而非 route_map_apply → 组包的主链路。

### 3.4 源码走读（根因定位）

关键路径 `bgp_adj_out_set_subgroup()`（bgp_updgrp_adv.c:565-719）：

1. 重宣告时先 `bgp_advertise_clean_subgroup()`（:666-668）清理旧 advertise。
   该函数（bgp_updgrp_adv.c:520-562）只 unintern 了 **update-group 的 advertise 哈希**
   中的 `baa`（:544 `bgp_advertise_attr_unintern(subgrp->hash, baa)`），
   **没有**对 `adj->attr` 调用 `bgp_attr_unintern()`。而 `adj->attr` 是在上次发包时
   通过 `bgp_attr_intern()` 挂进**全局 attrhash** 的（bgp_updgrp_packet.c:967），
   仅在 adj 删除时才释放（bgp_updgrp_adv.c:820）。→ 旧属性（`aspath_overwrite=0`）
   以 refcnt≥1 常驻全局 attrhash。
2. 随后 :704 `adv->baa = bgp_advertise_attr_intern(subgrp->hash, attr)`，
   内部先 `bgp_attr_intern(attr)`（bgp_attr.c:1145 `hash_get(attrhash, ...)`）。
   新属性（overwrite 规则编译，`aspath_overwrite=1`）与常驻旧属性比对时：
   - `attrhash_key_make()`（bgp_attr.c:820-876）与 `attrhash_cmp()`（bgp_attr.c:878-941）
     **均未包含 `aspath_overwrite` 字段**；
   - aspath 按**指针**比较（:885），两次规则编译出的 `100 200` 经 intern 后是同一指针；
   → 哈希命中旧属性对象，`hash_get` 返回 **flag=0 的旧 attr**，新属性的 flag=1 被丢弃。
3. 组包 `bgp_packet_attribute()` 使用 `adv->baa->attr`（bgp_updgrp_packet.c:800）= 旧属性，
   eBGP 分支（bgp_attr.c:4763）见 `attr->aspath_overwrite == 0` → prepend local AS
   → r2 收到 `65001 100 200`。
4. 同时 `adj->attr_hash == attr_hash`（哈希同样不含该标志）→ :672 的
   withdraw-old 分支不触发，无 withdraw，与抓包观测一致。
5. Phase 2 全新场景之所以正常：`300 400` 的 aspath 与任何常驻属性都不同 →
   无哈希碰撞 → 新属性（flag=1）正常生效。

## 4. 根因结论

- **分类：功能代码问题**
- 根因：BGP 全局属性 intern 哈希（attrhash）的 key/cmp 未纳入 `aspath_overwrite`
  标志，且 `bgp_adj_out_set_subgroup()` 重宣告替换旧 advertise 时不释放
  `adj->attr` 的 intern 引用。两者叠加：当新旧出方向属性仅 `aspath_overwrite`
  标志不同（aspath 相同，如 overwrite-standard ↔ overwrite 切换、或编译串相同）时，
  `bgp_attr_intern()` 命中残留的旧属性对象，新标志被静默丢弃，UPDATE 按旧语义组包。
- 影响面：不限于 overwrite-standard；经典 `set as-path overwrite` 在
  "同 aspath、仅标志变化" 的动态切换场景同样受影响（TC3.1 正是用纯 overwrite 切换验证过设计预期）。
  首包/全新配置场景不受影响。

## 5. 修复方案（待审核）

修改对象：`src/sonic-alibgp/alibgp/bgpd/bgp_updgrp_adv.c` 的
`bgp_adj_out_set_subgroup()`。

方案（最小化）：重宣告替换旧 advertise 时，在 intern 新属性**之前**释放
`adj->attr` 的 intern 引用，使旧属性离开全局 attrhash，保证随后
`bgp_attr_intern()` 为新属性（含新标志）建立全新条目：

```c
/* bgp_updgrp_adv.c: withdraw-old 块（:672-694）之后、:704 intern 之前 */
if (adj->attr)
        bgp_attr_unintern(&adj->attr);   /* 释放上一版属性的 intern 引用 */

adj->adv = bgp_advertise_new();
...
adv->baa = bgp_advertise_attr_intern(subgrp->hash, attr);
```

注意顺序：必须在新属性 intern 之前释放。若放到 intern 之后，`hash_get` 已经
命中旧对象并 `refcnt++`，再 unintern 只是把引用计数还原，旧属性仍留在哈希中，
碰撞依旧成立。

（withdraw-old 判断 :673 只读 `adj->attr` 是否非空，位于释放点之前，不受影响；
发包路径 bgp_updgrp_packet.c:967 会重新 `adj->attr = bgp_attr_intern(...)`，
语义不变；属性未变化时新旧为同一 intern 对象，先 unintern 再 intern 引用计数
净变化为零，行为等价。）

备选加固（可一并评估）：在 `attrhash_key_make()`/`attrhash_cmp()` 中纳入
`aspath_overwrite`，从根本上杜绝仅标志不同的属性哈希碰撞。但改全局属性哈希影响面大，
建议先做最小修复并回归本套件后再评估是否需要。

回归方式：topotest-run 重跑 `bgp_set_aspath_overwrite_standard` 全套件。

## 6. 修复记录（2026-08-20，用户已认可第 5 节方案）

- 修改文件：`bgpd/bgp_updgrp_adv.c` — `bgp_adj_out_set_subgroup()`
- 修改内容：在 withdraw-old 块之后、创建新 advertise 与新属性 intern 之前，新增：

  ```c
  if (adj->attr) {
          bgp_attr_unintern(&adj->attr);
          adj->attr = NULL;
  }
  ```

  并附注释说明原因（全局 attrhash 不含 `aspath_overwrite`，残留 intern 副本
  会与新属性碰撞并吞掉新标志）。
- 为什么：第 3.4/4 节根因——重宣告替换 advertise 时旧 `adj->attr` 的 intern
  引用不释放，导致新属性 intern 命中残留旧对象、`aspath_overwrite` 新标志被丢弃。
  释放点必须在新 intern 之前（放到之后只会把引用计数还原，碰撞依旧成立）。
- 风险自查追加（置 NULL 的必要性）：`bgp_attr_unintern()` 仅在 refcnt 归零释放时
  才把指针置 NULL（bgp_attr.c:1364-1368）。同一路由向多 peer/多 update-group
  宣告时同一属性 refcnt>1，unintern 后 `adj->attr` 会残留非空指针而本 adj 已不
  持有引用，后续发包路径（bgp_updgrp_packet.c:962-963）或 adj 删除路径
  （bgp_updgrp_adv.c:830-831）会再次 unintern → 引用计数多减一次 → 属性提前
  释放、悬挂引用。故 unintern 后显式 `adj->attr = NULL`。
  其他 `adj->attr` 消费点已复核：`show` advertised 打印（:351）只是瞬时少显示
  一条待发包目；unset 路径（:803）在「尚未发出任何 UPDATE」窗口内行为与改动前
  一致（原逻辑下 adj->attr 本就为 NULL）；:673 withdraw-old 判断位于释放点之前，
  不受影响。
- 未采纳的备选：attrhash key/cmp 纳入 `aspath_overwrite`（影响面大，留待评估）。
- 回归：待 `/topotest-run` 重新编译并跑全套件（重点 TC3.x 切换场景 + 全部既有 TC）。

## 7. 最终修复调整记录（2026-08-20，改用哈希加固方案，用户已认可）

经复核讨论，最终修复方案**改为仅哈希加固**，第 6 节的 unintern 改动**已回退**：

- 回退：`bgpd/bgp_updgrp_adv.c` `bgp_adj_out_set_subgroup()` 中第 6 节新增的
  `bgp_attr_unintern(&adj->attr); adj->attr = NULL;` 块已删除，恢复原生逻辑。
- 新增修改：`bgpd/bgp_attr.c`（key/cmp 锁步修改）：
  - `attrhash_key_make()`：aspath MIX 之后新增 `MIX(attr->aspath_overwrite);`
  - `attrhash_cmp()`：新增 `attr1->aspath_overwrite == attr2->aspath_overwrite &&`

选择哈希加固而非 unintern 的理由：

1. **拓扑无关**：unintern 方案在多 peer/共享属性（refcnt>1）场景下无法逐出
   残留旧属性，碰撞仍成立；哈希加固让仅标志不同的属性 key 不同，`hash_get`
   必然新建对象，任何拓扑下都不会碰撞。
2. **引用计数本就对称**：`adj->attr` 的 intern（发包 bgp_updgrp_packet.c:967）
   与三个 unintern 出口（重发 :962-963、withdraw 发包后 `bgp_adj_out_remove_subgroup`
   :835-836、adj 移除）配对闭合；旧属性"不提前 unintern"只是存活时间长一些，
   不构成泄漏。TC3.1 故障本质是哈希键碰撞，不是引用计数问题。
3. **无新增引用计数操作面**：避免 double-unintern 类风险。

已知行为差异（可接受）：flag 进 key 后 `adj->attr_hash`（同一 key_make，
bgp_updgrp_adv.c:623-624）在仅标志切换时会变化，命中 :672 withdraw-old 分支，
即 overwrite ↔ overwrite-standard 切换表现为先 withdraw 再重宣告。这与所有
其他属性变化（community/metric 等）的既有行为一致，非新增行为类别；
withdraw 范围受 from-filter 约束（本地起源路由广播、peer 学来的仅发回源 peer）。

`attrhash_cmp` 的 13 处非哈希消费点（bgp_route.c/bgp_evpn*/bgp_mplsvpn/
rfapi/bgp_ls/bgp_advertise.c）均为接收侧属性比较，接收侧 `aspath_overwrite`
恒为 0，语义不变。

回归：待 `/topotest-run` 重新编译并跑 `bgp_set_aspath_overwrite_standard`
全套件（重点 TC3.x 切换场景 + 全部既有 TC）。

## 8. 第 4 轮回归：环境修复 + TC4 失败诊断（2026-08-20）

### 8.1 第 3 轮失败实为环境问题（旧二进制）

第 3 轮套件失败时容器内 `/usr/lib/frr/bgpd` 时间戳停留在 08-19 20:07，
测试实际跑在修复前代码上。原因链：

1. 增量 `docker cp` 只同步了 `bgp_attr.c`，容器内 `bgpd.h` 仍为旧版
   （缺 `BGP_LS_NLRI_MAX_SIZE`、`evpn_overlay_intern` 原型），`-Werror`
   下编译失败但被误判为成功，二进制未更新；
2. 整目录重新同步后又因 `docker cp` 以 root 写入导致 `.deps` 属主错误。

修复：整目录同步 `bgpd/` + `chown -R frr:frr` + 重新 `make && make install`，
二进制更新至 08-20 11:39 后重跑。

### 8.2 第 4 轮执行结果

`1 failed, 3 passed, 4 skipped`（83s）：

| test 函数 | 结果 |
|-----------|------|
| test_initial_advertisement (TC1) | PASSED |
| test_overwrite_standard_prepends_local_as (TC2) | PASSED |
| test_overwrite_vs_overwrite_standard (TC3.1/TC3.2) | **PASSED（第 2/3 轮的失败点，哈希加固生效）** |
| test_overwrite_standard_with_local_as (TC4) | **FAILED** |
| TC5/TC6/TC7/TC8 | SKIPPED（TC4 失败后 routers_have_failure） |

TC3 通过证明功能代码修复（attrhash 纳入 aspath_overwrite）有效；
TC4 为新暴露的问题。

### 8.3 TC4 失败分析

- 失败步骤：TC4.1（`neighbor 192.168.1.2 local-as 65100 no-prepend replace-as`
  后轮询 r2 `show bgp summary json`，期望 Established，64s 超时）。
- 实际：r2 侧 peer 192.168.1.1 一直 `"state":"Idle"`，
  `connectionsEstablished:1, connectionsDropped:1`（exec.log:4491）。
- r1 日志（11:42:37.048）：local-as 生效后 update-group/子组被整体删除
  （"remove from all update group for Outgoing" → "delete update group 1"），
  会话重置；此后直至 teardown 无任何 OPEN/UPDATE 活动（r1/bgpd.log:118-121）。

**根因**：`local-as 65100 no-prepend replace-as` 使 r1 在 OPEN 中以
65100 替代全局 AS 65001（这正是 replace-as 的协议语义），而测试只在 r1
侧做了配置，r2 的 `neighbor 192.168.1.1 remote-as 65001`（r2/frr.conf）
未同步改为 65100 —— r2 收到的 OPEN 携带 AS 65100 与期望的 65001 不符，
拒绝连接（Bad Peer AS），会话永远停留在 Idle。

- 分类：**用例实现问题（TC4/TC5 步骤缺 r2 侧配合动作）**，兼带
  DESIGN.md TC4 步骤表的对应缺漏（设计预期"仍 Established"本身正确，
  但步骤序列只列 r1 操作、不可能达到该预期）。功能代码行为完全符合
  协议语义，非功能缺陷。

### 8.4 修复方案（待审核）

1. `test_bgp_set_aspath_overwrite_standard.py`：
   - TC4.1 在配置 r1 local-as 的同一批操作中，同步在 r2 执行
     `neighbor 192.168.1.1 remote-as 65100`，使会话以新 AS 重建；
   - TC5.1 移除 local-as 的同时，在 r2 恢复 `remote-as 65001`，
     保证后续 TC6/TC7/TC8 的会话基础。
2. `DESIGN.md` TC4/TC5 步骤表补充 r2 侧 remote-as 同步切换步骤（意图不变）。

回归：topotest-run 重跑全套件（测试代码修改无需重编译）。

## 9. TC4 修复记录（2026-08-20，用户已认可第 8.4 节方案）

- 修改文件：
  1. `test_bgp_set_aspath_overwrite_standard.py`
     - TC4.1：r1 配置 local-as 后同步在 r2 执行
       `neighbor 192.168.1.1 remote-as 65100`；
     - TC5.1：r1 移除 local-as 后同步在 r2 恢复
       `neighbor 192.168.1.1 remote-as 65001`。
  2. `DESIGN.md` TC4/TC5 步骤 1 补充 r2 侧 remote-as 同步操作；
     顺带将 TC5 操作文本由 `no set as-path overwrite-standard` 更正为
     `no set as-path overwrite`（TC5 时 route-map 实际持有 overwrite，
     与代码一致，意图不变）。
- 为什么：第 8.3 节根因——replace-as 使 r1 的 OPEN 携带 65100，
  r2 仍按 remote-as 65001 校验对端 AS，会话被拒恒 Idle；
  两侧 AS 期望对齐后 session 重建，TC4.2 方可验证
  prepend 使用 local-as。
- 自检：`python3 -m py_compile` 通过；无裸 sleep；仅改报告指定点。
- 回归：待 `/topotest-run` 重跑全套件（仅测试代码/设计文档变更，
  无需重编译 bgpd）。

## 10. 第 5 轮回归通过，闭环结束（2026-08-20）

- 执行：容器内 `pytest bgp_set_aspath_overwrite_standard`，70s。
- 结果：**8 passed, 0 failed**（TC1~TC8 全绿）。
- 结论：
  1. 功能修复（`attrhash_key_make`/`attrhash_cmp` 纳入 `aspath_overwrite`）
     经 TC3.x 标志切换场景与全部既有用例验证有效；
  2. TC4/TC5 的 r2 侧 remote-as 同步步骤补齐后 local-as 场景通过。
- 遗留观察项（不阻塞）：r1 bgpd 退出时 LeakSanitizer 报
  `set_aspath_overwrite`（bgp_routemap.c:8156，argv_concat）18 字节
  CLI 字符串直接泄漏——仅 route-map 反复修改时累积的字符串未释放，
  无崩溃/UAF，可另行小修。

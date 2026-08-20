# bgp_set_aspath_overwrite_standard 测试设计

## 1. 背景

- 被测功能：route-map `set as-path overwrite-standard AS-PATH` —— 用配置的 AS-PATH 整体替换出方向 AS_PATH，但**保留标准 eBGP 出方向处理**，即本端 AS（或 `neighbor local-as [no-prepend [replace-as]]` 的 local-as）仍会被 prepend。
- 功能文档：`doc/user/bgp.rst`（`set as-path overwrite-standard AS-PATH` 条目）+ 源码注释 `bgpd/bgp_routemap.c:5098`
- 涉及守护进程：bgpd
- 关键实现点：
  - CLI：`bgpd/bgp_routemap.c:8182`（`set_aspath_overwrite_standard` DEFUN，yang xpath `frr-bgp-route-map:as-path-overwrite-standard`）
  - set 处理：`route_set_aspath_overwrite_standard()`（bgp_routemap.c:5107）—— 仅替换 `attr->aspath`，**不设置** `attr->aspath_overwrite` 标志
  - 出方向差异点：`bgp_attr.c:4763` `bgp_packet_attribute()` 中，仅当 `attr->aspath_overwrite` 置位时跳过本地 AS prepend；overwrite-standard 不置位，故走标准 prepend 路径
- 与既有 `set as-path overwrite` 的语义对比（本套件正/反用例的锚点）：
  - `overwrite 100 200` → 对端收到 `100 200`（本端 AS 不 prepend，local-as 处理被跳过）
  - `overwrite-standard 100 200` → 对端收到 `<本端AS> 100 200`
- 参考既有套件：`tests/topotests/bgp_set_aspath_replace`（同为 route-map set as-path 类，2 台路由器 + 单链路拓扑，`show bgp ipv4 unicast json` 断言 `"path"` 字段）；`tests/topotests/bgp_local_as`（local-as/no-prepend/replace-as 行为参考）。
- 既有套件检索结论：`tests/topotests/` 下无任何 `overwrite` / `overwrite-standard` 相关用例，不重复。

## 2. 拓扑

```
 r1 (AS 65001) ---- s1 ---- r2 (AS 65002)
```

| 路由器 | 角色 | 说明 |
|--------|------|------|
| r1 | 路由发起方 | AS 65001，通告 10.10.10.1/32；出方向 route-map 施加于 r1→r2 |
| r2 | 接收校验方 | AS 65002，仅校验收到的 AS_PATH |

链路/IP 规划：

| 链路 | r1 侧 | r2 侧 |
|------|-------|-------|
| r1–r2 (s1) | 192.168.1.1/24 | 192.168.1.2/24 |
| r1 loopback | 10.10.10.1/32 | — |
| r1 loopback2 | 10.10.20.1/32 | — （接口预留，TC8 才 network 通告） |
| r2 loopback | — | 10.10.10.2/32 |

断言统一使用：`show bgp ipv4 unicast 10.10.10.1/32 json` →
`routes["10.10.10.1/32"][0]["path"]`（与 bgp_set_aspath_replace 一致的 JSON 字段）。

## 3. 初始配置

r1（frr.conf 关键部分）：

```
interface lo
 ip address 10.10.10.1/32
!
interface lo2
 ip address 10.10.20.1/32   ! 预留，TC8 才 network 通告
!
router bgp 65001
 bgp router-id 10.10.10.1
 neighbor 192.168.1.2 remote-as 65002
 !
 address-family ipv4 unicast
  network 10.10.10.1/32
  neighbor 192.168.1.2 route-map RM_OVERWRITE out
 exit-address-family
!
route-map RM_OVERWRITE permit 10
! （初始不含任何 set 语句，TC2 起逐步下发/撤销）
```

r2：

```
router bgp 65002
 bgp router-id 10.10.10.2
 neighbor 192.168.1.1 remote-as 65001
 !
 address-family ipv4 unicast
 exit-address-family
```

## 4. 测试用例

### TC1: 基线收敛（无 set 语句）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 启动拓扑，r1/r2 建立 eBGP 邻居 | r2: `show bgp summary json` | peers 192.168.1.1 state Established | 60s 轮询 |
| 2 | r2 收到 r1 通告的 loopback | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65001"`（标准 eBGP prepend 本端 AS） | 60s 轮询 |

### TC2: overwrite-standard 生效 —— 替换 AS_PATH 且仍 prepend 本端 AS（核心正例）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r1: `route-map RM_OVERWRITE permit 10` / `set as-path overwrite-standard 100 200` | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65001 100 200"`：配置 AS 序列替换原路径，且本端 AS 65001 仍被 prepend | 30s 轮询 |

### TC3: 与 `overwrite` 语义对比（反例锚点）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r1 改为 `set as-path overwrite 100 200` | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "100 200"`：不 prepend 本端 AS | 30s 轮询 |
| 2 | r1 改回 `set as-path overwrite-standard 100 200` | 同上 | `path == "65001 100 200"` | 30s 轮询 |

### TC4: overwrite-standard 尊重 neighbor local-as no-prepend replace-as

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r1: `neighbor 192.168.1.2 local-as 65100 no-prepend replace-as`（保持 overwrite-standard 100 200）；同时 r2: `neighbor 192.168.1.1 remote-as 65100`（replace-as 使 r1 的 OPEN 携带 65100，r2 需匹配） | r2: `show bgp summary json` | 邻居（重新）Established | 60s 轮询 |
| 2 | 校验出方向 AS_PATH | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65100 100 200"`：prepend 的是 local-as 65100 而非全局 AS | 30s 轮询 |
| 3 | （对照）同场景下 `set as-path overwrite 100 200` | 同上 | `path == "100 200"`：overwrite 完全跳过 local-as 处理 | 30s 轮询 |

### TC5: no 形式撤销（回退用例）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r1: `no neighbor 192.168.1.2 local-as`；`no set as-path overwrite`；同时 r2: `neighbor 192.168.1.1 remote-as 65001`（r1 恢复以全局 AS 建会话） | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65001"`：恢复初始标准 AS_PATH | 30s 轮询 |

### TC6: 边界 —— 单 ASN 与 AS 4 字节号

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r1: `set as-path overwrite-standard 4294967295` | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | `path == "65001 4294967295"`（asdot 格式断言以实际 JSON 输出为准） | 30s 轮询 |
| 2 | r1: 撤销，`set as-path overwrite-standard 65001` | 同上 | `path == "65001 65001"` | 30s 轮询 |

### TC7: 时序场景 A —— 路由已存在，动态修改 overwrite-standard 的值

验证 route-map 变更后对**已收敛的存量路由**触发重新通告并刷新 AS_PATH（route-map update 路径，而非仅新路由生效）。

前置：TC6 结束后 r2 上 10.10.10.1/32 的 path 为 `65001 65001`。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r1: `set as-path overwrite-standard 300 400`（修改已有 set 语句的值） | r2: `show bgp ipv4 unicast 10.10.10.1/32 json` | 存量路由 path 变为 `65001 300 400`，无邻居重置操作 | 30s 轮询 |
| 2 | r1: 再改为 `set as-path overwrite-standard 500` | 同上 | path 变为 `65001 500` | 30s 轮询 |
| 3 | 对照：r2 `show bgp summary json` | — | 邻居全程 Established（route-map 更新不引起会话抖动） | 断言即时 |

### TC8: 时序场景 B —— 先配置 overwrite-standard，再新增路由

验证 route-map 先行配置时，**后续新增通告的路由**同样命中 set 逻辑（覆盖 "route-map 已存在、路由后到" 的反向时序）。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 保持 r1 上 `set as-path overwrite-standard 500`（来自 TC7 末态） | — | — | — |
| 2 | r1: `network 10.10.20.1/32`（新增一条路由，经同一 out route-map 通告；该 prefix 挂在 r1 的第二个 loopback 上，初始配置预留接口） | r2: `show bgp ipv4 unicast 10.10.20.1/32 json` | 新路由出现且 `path == "65001 500"` | 30s 轮询 |
| 3 | r1: 撤销该路由 `no network 10.10.20.1/32` | r2: `show bgp ipv4 unicast json` | 10.10.20.1/32 从路由表消失；10.10.10.1/32 不受影响（path 仍为 `65001 500`） | 30s 轮询 |

## 5. 不覆盖范围

- **confederation 场景**（bgp confederation 下的 prepend 行为）：overwrite-standard 与 overwrite 的实现差异仅在 `bgp_attr.c` 普通 eBGP 分支，confederation 分支与本功能无交互，topotest 成本高收益低。
- **enforce-first-as 丢弃场景**：overwrite-standard 保留标准处理，本端 AS 恒在最左，first-as 检查必然通过，无负例空间；该场景属于 `overwrite`（非 standard）的文档提示项，归入 overwrite 自身用例范畴。
- **iBGP / route-reflector 出方向**：本命令语义针对 eBGP 出方向 advertise；iBGP 下不 prepend 属通用 BGP 行为，非本功能变更点。
- **yang/CLI 回显类校验**（`show running-config`、yang get）：断言聚焦数据面 AS_PATH 行为；CLI 正确性由 TC2/TC5 的配置下发成功率隐式覆盖。

## 6. 实现备注（供 topotest-code 阶段）

- 套件目录：`tests/topotests/bgp_set_aspath_overwrite_standard/`
- 文件：`test_bgp_set_aspath_overwrite_standard.py` + `r1/{zebra,bgpd}.conf`、`r2/{zebra,bgpd}.conf`（沿用 bgp_set_aspath_replace 的目录式配置风格）
- route-map 的 set 语句在测试步骤中动态下发（`router.vtysh_cmd`），不需要多份初始配置
- 所有收敛断言使用 `functools.partial` + `topotest.poll`，禁止裸 sleep
- `pytestmark = [pytest.mark.bgpd]`

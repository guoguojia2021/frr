# zebra_fib_limit 测试设计

## 1. 背景

- 被测功能：Zebra FIB 规格限制（FIB Route Limit）——限制 Zebra 下发到内核/FPM 的路由总数，超限路由挂 pending 链表不下发，配额释放后自动安装（AliNOS 自研特性）。
- 功能文档：钉钉文档《Zebra FIB 规格限制 设计与实现分析》（nodeId: mExel2BLV59rgdDPiPLyjYQxVgk9rpMq）
- 涉及守护进程：zebra（主体）、sharpd（批量路由注入工具）
- 参考既有套件：`tests/topotests/route_scale`（sharpd 批量注入 + `show ip route summary json` 断言模式）
- 关键源码（本工作区 master）：
  - 计数/挂 pending：`zebra/zebra_rib.c` `rib_process_add_fib()`（zebra_rib.c:1404）
  - 释放循环：`rib_process()` 末尾 while（zebra_rib.c:2085）
  - 内核阻断：`rib_install_kernel()` 检查 `RIB_DEST_PENDING_FPM` 后 early return（zebra_rib.c:718）
  - VTY：`fib route limit (0-4194304)`、`show fib route statistics`、`show pending list`（zebra_vty.c:4571-4681）

### 文档与源码不一致点（已按当前源码设计）

| 文档描述 | 当前 master 源码实际行为 | 对设计的影响 |
|----------|--------------------------|--------------|
| R1：阈值告警用 `==` 浮点比较，永不触发 | zebra_rib.c:1421 已改为 `>=` 且有 `fib_threshold_alarm_switch` 去重 | TC7 按"80% 告警可触发"设计 |
| R2：IPv4 超限告警未检查 `fib_max_alarm_switch` | zebra_rib.c:1438 IPv4 路径已检查该开关 | TC7 按"IPv4/IPv6 告警行为一致"设计 |

## 2. 拓扑

```
 r1 ----- s1
 (zebra + sharpd)
```

- r1：唯一被测路由器，运行 zebra + sharpd。本特性是 zebra RIB 层纯本机逻辑，无需邻居路由器，sharpd 可控注入任意数量 IPv4/IPv6 路由。
- s1：switch，仅为 r1-eth0 提供 link-up，使 connected 路由与 sharp 路由的 nexthop 可解析。

链路/IP 规划：

| 接口 | IPv4 | IPv6 |
|------|------|------|
| r1-eth0 | 192.168.0.1/24 | 2001:db8::1/64 |

sharp 注入路由段：IPv4 从 `10.x.0.0/32` 起按用例分段注入，nexthop `192.168.0.2`；IPv6 从 `2100::/128`、`2300::/128` 起注入，nexthop `2001:db8::2`。

## 3. 初始配置

r1/zebra.conf：

```
interface r1-eth0
 ip address 192.168.0.1/24
 ipv6 address 2001:db8::1/64
!
```

r1/sharpd.conf：空（sharp 命令运行时经 vtysh 下发）。

说明：

- **不在 zebra.conf 预置 `fib route limit`**：connected/local/kernel 路由也占配额，其数量随环境略有波动。所有用例在拓扑收敛后先解析 `show fib route statistics` 文本输出得到基线 `B = ip4_sent + 2 * ip6_sent`，再以 `B + N` 动态设置 limit，保证断言值确定。
- 每个 TC 结束时 `sharp remove routes` 清理注入路由，并将 limit 恢复为默认（4194304），保证用例独立。

## 4. 测试用例

断言约定：

- 主断言用 `show ip route summary json`（`routes[type=sharp].rib/fib` 字段）与 `show ip route <prefix> json`（`installed`/`selected` 字段）——pending 路由 `selected=true` 但无 `installed=true`。
- `show fib route statistics` / `show pending list` 为文本输出（无 json 版本），作为辅助断言（正则解析计数）。
- 内核视角用 `ip route show` / `ip -6 route show` 确认 pending 路由未进内核 FIB（阻断点 2 的直接证据）。
- 告警断言 grep r1 的 zebra 日志（`%MAXPFXEXCEEDTHRESHOLD` / `%MAXPFXEXCEED`）。
- 所有收敛等待使用 `topotest.run_and_expect` 轮询，禁止裸 sleep；"预期不变化"类断言采用短周期反向轮询（若干秒内持续为预期值）。

### TC1: limit 充足时全部安装（正向基线）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 启动拓扑，等待 connected 路由安装 | show ip route summary json | connected/local rib==fib | 60s 轮询 |
| 2 | 解析基线 B | show fib route statistics | 得到 ip4_sent/ip6_sent，B = ip4 + 2*ip6 | 即时 |
| 3 | 配置 `fib route limit B+200` | show running-config | 含 `fib route limit <B+200>` | 即时 |
| 4 | `sharp install routes 10.1.0.0 nexthop 192.168.0.2 100` | show ip route summary json | sharp: rib=100, fib=100 | 60s 轮询 |
| 5 | 检查 pending 为空 | show pending list | IPv4/IPv6 pending 列表均空 | 即时 |
| 6 | 清理：`sharp remove routes 10.1.0.0 100` | show ip route summary json | sharp 路由清零 | 60s 轮询 |

### TC2: IPv4 超限挂 pending（三阻断点核心验证）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 配置 `fib route limit B+50` | — | — | 即时 |
| 2 | `sharp install routes 10.1.0.0 nexthop 192.168.0.2 100` | show ip route summary json | sharp: rib=100, fib=50 | 60s 轮询 |
| 3 | 校验计数 | show fib route statistics | IP4 pending fib count = 50 | 30s 轮询 |
| 4 | 取 show pending list 中任一 pending 前缀 P | show ip route P json | P 有 `selected:true`、无 `installed:true` | 30s 轮询 |
| 5 | 内核校验 | ip route show（shell） | 内核中 sharp 路由恰 50 条，P 不在内核 | 30s 轮询 |
| 6 | 告警校验 | grep zebra 日志 | 出现一条 `%MAXPFXEXCEED`（crit） | 30s 轮询 |
| 7 | 保留现场进入 TC3（不清理） | — | — | — |

### TC3: 删除路由释放配额，pending 自动安装

承接 TC2 现场（rib=100, fib=50, pending=50）。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | `sharp remove routes 10.1.0.0 30`（删除已安装段的 30 条） | show ip route summary json | sharp: rib=70, fib=50（30 条 pending 被 LIFO 释放补位） | 60s 轮询 |
| 2 | 校验 pending 减少 | show fib route statistics | IP4 pending fib count = 20 | 30s 轮询 |
| 3 | 全部删除 `sharp remove routes 10.1.0.30 70` | show ip route summary json | sharp 路由清零 | 60s 轮询 |
| 4 | pending 清空校验 | show pending list | 两个链表均空 | 即时 |

### TC4: 已移除（多 VRF + IPv4/IPv6 共存）

原 TC4 验证配额全局跨 VRF 生效，经用户评审决定移除（本地验证环境内核无 vrf.ko 无法执行），多 VRF 场景归入第 5 节不覆盖范围。TC5~TC7 编号保持不变。

### TC5: IPv6 权重 2 计数与超限（C2）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 配置 `fib route limit B+20` | — | — | 即时 |
| 2 | `sharp install routes 2100:: nexthop 2001:db8::2 20` | show ipv6 route summary json | sharp: rib=20, fib=10（20 配额 / 权重 2） | 60s 轮询 |
| 3 | 校验计数 | show fib route statistics | IP6 sent 增加 10、IP6 pending = 10，total = B+20 | 30s 轮询 |
| 4 | 内核校验 | ip -6 route show（shell） | 内核中 sharp v6 路由恰 10 条 | 30s 轮询 |
| 5 | 删除 2 条已安装 v6：`sharp remove routes 2100:: 2` | show ipv6 route summary json | sharp: rib=18, fib=10（腾 4 配额释放 2 条 pending） | 60s 轮询 |
| 6 | 清理 | show ipv6 route summary json | sharp 清零 | 60s 轮询 |

### TC6: 边界 B2 —— 仅剩 1 配额时 IPv6 pending 不释放

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 配置 `fib route limit B+3`，注入 1 条 IPv4（10.4.0.0，占 1 配额，剩 2） | show ip route summary json | sharp v4: fib=1 | 30s 轮询 |
| 2 | 注入 2 条 IPv6（第 1 条占 2 配额，第 2 条超限 pending） | show ipv6 route summary json | sharp v6: rib=2, fib=1 | 60s 轮询 |
| 3 | 删除那条 IPv4：`sharp remove routes 10.4.0.0 1`（腾 1 配额，仅剩 1 且只有 IPv6 pending） | show ipv6 route summary json | sharp v6 fib **保持 1**（反向轮询 5s，B2：权重 2 无法用 1 配额释放） | 5s 反向轮询 |
| 4 | 校验 pending 仍在 | show fib route statistics | IP6 pending fib count = 1 | 即时 |
| 5 | 再删 1 条已安装 IPv6（腾 2 配额） | show ipv6 route summary json | pending 的 1 条被释放，fib=1, rib=1 | 60s 轮询 |
| 6 | 清理 | — | sharp 清零 | 60s 轮询 |

### TC7: 阈值/超限告警与 60% 迟滞恢复

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 配置 `fib route limit B+100`，记录当前 zebra 日志偏移 | — | — | 即时 |
| 2 | 注入 90 条 IPv4（总数越过 80% 水位） | grep zebra 日志 | 出现一条 `%MAXPFXEXCEEDTHRESHOLD`（warn），且仅一条（switch 去重） | 30s 轮询 |
| 3 | 再注入 20 条（总 110，超限 10 条 pending） | grep zebra 日志 | 出现一条 `%MAXPFXEXCEED`（crit） | 30s 轮询 |
| 4 | 删除 80 条（总数降到 60% 水位以下，告警开关复位） | show fib route statistics | pending=0，总数 < 0.6*limit | 60s 轮询 |
| 5 | 再次注入 110 条使其重新越过 80% 并超限 | grep zebra 日志 | `%MAXPFXEXCEEDTHRESHOLD` 与 `%MAXPFXEXCEED` 各**再次**出现一条（恢复机制生效） | 60s 轮询 |
| 6 | 清理 | show ip route summary json | sharp 清零 | 60s 轮询 |

## 5. 不覆盖范围

| 场景 | 不覆盖理由 |
|------|------------|
| CONFIG_DB `ZEBRA_PARAMETERS.fib_limit` → bgpcfgd 下发路径 | bgpcfgd/Redis 属 SONiC 组件，topotest 环境不存在；VTY `fib route limit` 与其最终调用同一命令，TC 已覆盖等价逻辑 |
| zebra 启动参数 `-L` 与 zebra.sh 各平台默认值 | 平台打包脚本行为，topotest 由框架统一拉起 zebra；`-L` 与 VTY 仅是同一变量 `zebra_config_fib_max` 的不同赋值入口 |
| FPM/fpmsyncd/orchagent/SAI 硬件下发链路（阻断点 3 的对端验证） | topotest 无 FPM 接收端；以内核 FIB（阻断点 2）作为"未下发"的可观测等价证据 |
| 多 VRF 共享全局配额（C1） | 原 TC4 覆盖，经用户评审决定移除；且本地验证环境内核无 vrf.ko（CONFIG_NET_VRF=m 未装 modules-extra）无法执行。计数器为全局变量、代码路径与默认 VRF 相同；如需可基于 git 历史中的 TC4 实现恢复 |
| 运行时动态调大/调小 limit（B3/R3、S4/S5） | 用户评审意见明确不需要；测试中 limit 均在注入路由前一次性设定 |
| pending 链表 LIFO 释放的**精确顺序**断言（R4/B4） | LIFO 是实现细节且 sharp 批量注入顺序在 zebra 内部处理批次上不完全可控，仅断言释放数量不断言具体前缀顺序 |
| 大规模性能/内存（S3/S9，数十万条） | topotest CI 资源受限，规格压测属 route_scale/物理机测试范畴；本套件用 ~100 条小规模验证逻辑正确性 |
| Warmboot 计数重建（S8） | topotest 不支持 SONiC warmboot 流程 |

## 6. 实现备注（供 topotest-code 阶段）

- 基线 B 解析：`show fib route statistics` 无 json，用正则 `r"IP4 sent fib count\s+(\d+)"` / `r"IP6 sent fib count\s+(\d+)"` 解析。
- "不变化"断言（TC6-3）：实现为在 5 秒窗口内多次采样均等于预期值（循环采样），不使用裸 sleep 等待后单次断言。
- 日志断言：读取 `r1` 的 zebra.log（`/tmp/topotests/<module>/r1/zebra.log`），TC7 各步骤记录检查起始偏移，只统计增量日志中的告警条数。
- TC2/TC3 共享现场以缩短运行时间；其余 TC 各自独立建场景并清理。
- sharp 命令：`sharp install routes <start> nexthop <nh> <count>` / `sharp remove routes <start> <count>`（sharp_vty.c:204/591）。

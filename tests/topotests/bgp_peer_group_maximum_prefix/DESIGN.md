# bgp_peer_group_maximum_prefix 测试设计

## 1. 背景
- **被测功能**：AliBGP 扩展的 peer-group 级入方向 maximum-prefix 限制（`maximum-prefix-group` 命令），限制整个 peer-group 所有成员接收的路由前缀总数
- **功能文档**：对话上下文中的 deep-dive 分析报告
- **涉及守护进程**：bgpd
- **参考既有套件**：
  - `tests/topotests/bgp_maximum_prefix_out` — per-peer maximum-prefix-out 测试，复用拓扑结构和轮询模式
  - `tests/topotests/bgp_maximum_prefix_invalid_update` — per-peer maximum-prefix 入方向测试，复用 overflow 验证方法
  - `tests/topotests/bgp_peer_group` — peer-group 基础功能测试，复用 peer-group 成员管理方式

### 源码确认的关键行为

| 行为 | 源码位置 | 说明 |
|------|----------|------|
| group 级限制仅监控告警，不丢弃路由 | `bgp_maximum_prefix_overflow()` L4824-4825 调用 `bgp_group_maximum_prefix_overflow()` **但返回值被忽略** | **设计如此**：无论 warning 还是非 warning 模式，group 超限仅触发 syslog，路由全部接受，session 不中断，不发 CEASE Notification |
| warning-only 模式 syslog 告警 | `bgp_group_maximum_prefix_overflow()` 输出 `MAXPFXEXCEED` zlog | session 保持 Established，路由全部接受 |
| 非 warning 模式 syslog 告警 | 同上，函数 return true 但调用者未使用 | 行为与 warning-only 一致：仅 syslog 告警，路由不丢弃 |
| threshold 百分比 syslog 告警 | `PEER_GROUP_STATUS_PREFIX_THRESHOLD` 输出 `MAXPFX` zlog | 达到 pmax*threshold% 时触发 |
| 去重计数 | `bgp_group_dest_has_counted_peer()` | 同一 prefix 被同 group 多 peer 宣告时 group->pcount 只计一次 |

### JSON 断言字段

`show ip bgp neighbor <peer_ip> json` 输出：

| 字段 | 类型 | 含义 |
|------|------|------|
| `acceptedPrefixCounter` | int | 该 peer 被接受的路由前缀数 |
| `prefixAllowedMax` | int | per-peer 最大前缀限制值 |
| `prefixAllowedMaxWarning` | bool | per-peer warning-only 标志 |
| `prefixAllowedWarningThresh` | int | per-peer 告警阈值百分比 |
| `prefixesConfigExceedMax` | bool | peer 已超限（PEER_STATUS_PREFIX_OVERFLOW） |

`show ip bgp summary json` 输出：

| 字段 | 类型 | 含义 |
|------|------|------|
| `pfxRcd` | int | 该 peer 收到的前缀数 |

**注意**：`show ip bgp peer-group json` 不输出 group->pcount/pmax，需通过 per-peer JSON 字段间接验证。

## 2. 拓扑

```
                    s1 (switch)
                   / |
            r1-eth0  |
           /         |
        [R1]         |
      (AS 65001)     |
         DUT         |
                     |
              +------+------+
              |             |
           r2-eth0      r3-eth0
            [R2]         [R3]
         (AS 65002)   (AS 65003)
         4 prefixes   4 prefixes
```

### 路由器角色

| 路由器 | AS | 角色 | 说明 |
|--------|-----|------|------|
| R1 | 65001 | DUT | 配置 peer-group PG，应用 maximum-prefix-group |
| R2 | 65002 | Peer-group 成员 | 宣告 4 条 loopback 前缀 |
| R3 | 65003 | Peer-group 成员 | 宣告 4 条 loopback 前缀（与 R2 不重叠） |

### IP 规划

| 链路 | IP | 说明 |
|------|----|----|
| R1 r1-eth0 | 192.168.1.1/24 | 共享 L2 网段 |
| R2 r2-eth0 | 192.168.1.2/24 | 共享 L2 网段 |
| R3 r3-eth0 | 192.168.1.3/24 | 共享 L2 网段 |
| R2 loopback 1-4 | 10.2.1.1/32 - 10.2.4.1/32 | R2 宣告的前缀 |
| R3 loopback 1-4 | 10.3.1.1/32 - 10.3.4.1/32 | R3 宣告的前缀 |

**总前缀数**：8 条唯一前缀（4 from R2 + 4 from R3）

## 3. 初始配置

### R1 (DUT) — bgpd.conf
```
router bgp 65001
 no bgp ebgp-requires-policy
 neighbor PG peer-group
 neighbor PG remote-as external
 neighbor PG timers 3 10
 neighbor 192.168.1.2 peer-group PG
 neighbor 192.168.1.3 peer-group PG
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
```

### R2 — bgpd.conf
```
router bgp 65002
 no bgp ebgp-requires-policy
 neighbor 192.168.1.1 remote-as 65001
 neighbor 192.168.1.1 timers 3 10
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
```

### R3 — bgpd.conf
```
router bgp 65003
 no bgp ebgp-requires-policy
 neighbor 192.168.1.1 remote-as 65001
 neighbor 192.168.1.1 timers 3 10
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
```

### R2 — zebra.conf
```
hostname r2
password zebra
log stdout
!
interface lo
 ip address 10.2.1.1/32
 ip address 10.2.2.1/32
 ip address 10.2.3.1/32
 ip address 10.2.4.1/32
```

### R3 — zebra.conf
```
hostname r3
password zebra
log stdout
!
interface lo
 ip address 10.3.1.1/32
 ip address 10.3.2.1/32
 ip address 10.3.3.1/32
 ip address 10.3.4.1/32
```

## 4. 测试用例

### TC1: 基线 — 无限制时路由全部接受

**目的**：验证无 maximum-prefix-group 时，R2 和 R3 的 8 条前缀全部被 R1 接受。此用例建立基线：无论后续是否配置 group 限制，路由都会被接受（group 级限制仅监控告警）。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 启动拓扑，建立 BGP 邻居 | `show bgp summary json` | R2/R3 状态 Established | 60s 轮询 |
| 2 | 检查 R2 接受前缀数 | `show ip bgp neighbor 192.168.1.2 json` | `acceptedPrefixCounter` = 4 | 30s 轮询 |
| 3 | 检查 R3 接受前缀数 | `show ip bgp neighbor 192.168.1.3 json` | `acceptedPrefixCounter` = 4 | 30s 轮询 |
| 4 | 检查 R1 路由表 | `show ip bgp json` | 包含 10.2.x.1/32 和 10.3.x.1/32 共 8 条 | 30s 轮询 |

### TC2: Warning-only 模式 — 超限仅 syslog 告警

**目的**：配置 `maximum-prefix-group PG 5 warning-only`，验证 group 超限后仅触发 syslog 告警，路由不丢弃，邻居状态保持正常。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 配置 group 限制 | `vtysh_cmd("configure terminal\nrouter bgp 65001\naddress-family ipv4 unicast\nneighbor PG maximum-prefix-group 5 warning-only")` | 命令成功 | - |
| 2 | 验证路由不丢弃 | R2+R3 `acceptedPrefixCounter` 之和 | = 8（全部接受，与 TC1 基线一致） | 30s 轮询 |
| 3 | 验证 R2 邻居状态正常 | `show ip bgp neighbor 192.168.1.2 json` | `bgpState` = "Established" | 30s 轮询 |
| 4 | 验证 R3 邻居状态正常 | `show ip bgp neighbor 192.168.1.3 json` | `bgpState` = "Established" | 30s 轮询 |
| 5 | 检查 R1 bgpd 日志 | 检查 bgpd.log | 包含 `MAXPFXEXCEED` 关键字 | 30s 轮询 |
| 6 | 确认无 CEASE Notification | R2/R3 的 JSON 输出 | 不存在 `lastNotificationReason` 包含 "Cease" | 10s 检查 |

### TC3: 非 warning 模式 — 同样仅告警不丢路由

**目的**：配置 `maximum-prefix-group PG 5`（非 warning），验证 group 级限制在非 warning 模式下行为与 warning-only 一致：仅触发 syslog 告警，**路由仍全部接受**，session 不中断，不发 CEASE Notification。

**设计依据**：`bgp_maximum_prefix_overflow()` L4825 调用 `bgp_group_maximum_prefix_overflow()` 但返回值被忽略（设计如此），因此非 warning 模式实际不执行路由丢弃。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 先清除 TC2 配置 | `vtysh_cmd("configure terminal\nrouter bgp 65001\naddress-family ipv4 unicast\nno neighbor PG maximum-prefix-group 5 warning-only")` | 命令成功 | - |
| 2 | 等待路由全部收敛 | `show ip bgp neighbor 192.168.1.2 json` | `acceptedPrefixCounter` = 4 | 60s 轮询 |
| 3 | 配置 group 限制（非 warning） | `vtysh_cmd("configure terminal\nrouter bgp 65001\naddress-family ipv4 unicast\nneighbor PG maximum-prefix-group 5")` | 命令成功 | - |
| 4 | 验证 session 不中断 | `show ip bgp neighbor 192.168.1.2 json` | `bgpState` = "Established" | 30s 轮询 |
| 5 | 验证 R3 session 不中断 | `show ip bgp neighbor 192.168.1.3 json` | `bgpState` = "Established" | 30s 轮询 |
| 6 | 验证路由不丢弃 | R2+R3 `acceptedPrefixCounter` 之和 | = 8（全部接受，与 warning-only 行为一致） | 60s 轮询 |
| 7 | 验证无 CEASE Notification | R2/R3 的 JSON 输出 | 不存在 `lastNotificationReason` 包含 "Cease" | 10s 检查 |
| 8 | 检查 R1 bgpd 日志 | bgpd.log | 包含 `MAXPFXEXCEED` 告警日志（证明监控功能正常触发） | 30s 轮询 |

**关键断言**：session 保持 Established + 路由全部接受（= 8）+ 无 CEASE Notification + MAXPFXEXCEED syslog 存在。这证明 group 级 maximum-prefix-group 是纯监控功能，不影响数据面。

### TC4: 动态调整限制值 — 告警阈值翻转

**目的**：验证动态修改 maximum-prefix-group 值后，syslog 告警正确触发/清除。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 清除前序限制 | `no neighbor PG maximum-prefix-group 5` | 全部 8 条前缀正常 | 60s 轮询 |
| 2 | 配置宽松限制 | `neighbor PG maximum-prefix-group 10 warning-only` | 无告警（8 < 10） | 30s 轮询 |
| 3 | 验证全部接受 | R2+R3 `acceptedPrefixCounter` 之和 | = 8 | 30s 轮询 |
| 4 | 收紧限制至 3 | `neighbor PG maximum-prefix-group 3` | 触发 overflow 检查 | - |
| 5 | 验证告警触发 | bgpd.log | 包含 `MAXPFXEXCEED`（group pcount 8 > pmax 3） | 30s 轮询 |
| 6 | 验证路由不受影响 | R2+R3 `acceptedPrefixCounter` 之和 | = 8（group 限制仅监控） | 30s 轮询 |
| 7 | 放宽限制至 20 | `no neighbor PG maximum-prefix-group 3`，再配 `neighbor PG maximum-prefix-group 20 warning-only` | 超限状态解除 | - |
| 8 | 验证全部正常 | R2+R3 `acceptedPrefixCounter` 之和 | = 8，无新的 MAXPFXEXCEED 日志 | 30s 轮询 |

### TC5: 删除 group 限制后超限不再告警

**目的**：验证删除 maximum-prefix-group 配置后，路由超限时不再产生 MAXPFXEXCEED syslog。路由始终不受影响（group 级限制从未丢弃路由）。

**设计依据**：`peer_group_maximum_prefix_unset()` 仅清除标志位和数值（UNSET FLAG + pmax=0），不调用 overflow 检查，不触发 session reset 或 route refresh，是纯管理操作。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 配置限制触发告警 | `neighbor PG maximum-prefix-group 3 warning-only` | MAXPFXEXCEED 日志出现 | 30s 轮询 |
| 2 | 记录当前日志位置 | 记录 bgpd.log 当前行数 | 作为后续增量日志的起点 | - |
| 3 | 删除限制 | `no neighbor PG maximum-prefix-group 3 warning-only` | 命令成功，纯管理操作无副作用 | - |
| 4 | 验证路由始终正常 | R2+R3 `acceptedPrefixCounter` 之和 | = 8（删除前后均不变） | 30s 轮询 |
| 5 | 触发路由更新 | R2 追加一条新 loopback（或等待 BGP keepalive 周期） | 产生新的路由更新事件 | 30s |
| 6 | 验证超限不再告警 | bgpd.log（从步骤 2 记录位置开始） | 路由已超限（8 > 原 pmax 3）但**不应有新的 MAXPFXEXCEED 日志** | 30s 检查 |

## 5. 不覆盖范围

| 场景 | 不覆盖原因 |
|------|------------|
| 去重计数（同 prefix 多 peer 宣告） | 需要精确控制两台 peer 宣告相同 prefix 并验证 group->pcount 去重，在 topotest 中难以可靠验证计数值（无直接 JSON 字段暴露 group->pcount） |
| threshold 百分比告警触发 | `PEER_GROUP_STATUS_PREFIX_THRESHOLD` 仅触发 zlog，无 JSON 字段可断言；且告警日志格式与 MAXPFXEXCEED 相同（MAXPFX），难以区分 |
| per-group maximum-prefix-group 配置在非 group peer 上 | CLI 命令由 `peer_group_maximum_prefix_set()` 检查 `PEER_STATUS_GROUP` 标志后返回 -1，属于防御性检查，非核心功能 |
| restart-timer（group 级不支持） | group 级 maximum-prefix-group 不支持 restart-timer，无需测试 |
| IPv6 AFI | 仅覆盖 IPv4 unicast，IPv6 行为相同由代码路径一致保证 |
| group limit 触发 CEASE Notification | 源码确认 group 级不发 CEASE（返回值被调用者忽略），TC3 已验证此行为 |

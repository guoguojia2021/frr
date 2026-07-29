# bgp_no_solo 测试设计

> 姊妹套件：`bgp_solo_second_path`（solo 开态 / AliNOS 默认形态），两套件共用拓扑，
> 状态互斥、各自独立启动，不做运行时状态切换。

## 1. 背景

- 被测功能：邻居**不配 solo**（= AliNOS `disable_solo_mode=true` 下 bgpcfgd 的建邻形态）
  时的宣告行为：
  - 邻居共享 update-group（LONESOUL 不再拆分 hash key）；
  - **ali-solo 报文级过滤**（commit `b668ea3a73`）：adj-out 打标 `attr->from`
    （`bgp_updgrp_adv.c` `bgp_adj_out_set_subgroup`）→ bpacket 携带 from
    （`bgp_updgrp_packet.c` `subgroup_update_packet` L734-747/L994）→
    `bpacket_reformat_for_peer`（L356-384，仅 SAFI_UNICAST）逐 peer 判断：
    UPDATE 不发给路由来源邻居；定向 WITHDRAW（old_adv/withdraw_baa）仅发给来源邻居；
  - TO_SENDER 次优宣告失效（`ANNOUNCE_CHK_TO_SENDER` 仅 LONESOUL 触发）→
    **路由来源邻居既收不到最优回送、也收不到次优，等于收不到该前缀的任何路径**；
  - 消费侧 `bgp_packet.c:627-629`：reformat 返回 NULL 时空指针保护 + advance_peer
    无条件推进，被过滤 peer 不阻塞 bpacket_queue。
- **产品约束（deep-dive 报告 C2）**：`disable_solo_mode` 不支持动态修改，bgpcfgd 仅在
  邻居创建时求值。因此本套件从 frr.conf 起始即为无 solo 形态，不做运行时 solo 翻转。
- **断言原则**：`show ... advertised-routes` 显示共享 adj-out，**不反映**报文级过滤，
  对发送方的断言一律在**接收端 RIB** 上做。
- 功能文档：deep-dive 报告《disable_solo_mode 设计与实现分析》v2 勘误版
  （GBrain: `feature-analysis/disable-solo-mode`）
- 涉及守护进程：bgpd
- 参考既有套件：
  - `tests/topotests/bgp_peer_solo` / `bgp_peer_group_solo`（update-groups json 断言方法）

## 2. 拓扑

```
        s1                s2
 r2 ---------- r1 ---------- r3
 (AS 65002)  (AS 65001)   (AS 65003)
              DUT
```

- r1：DUT，AS 65001，**两邻居均不配 solo**；开启 multipath（`maximum-paths 2` +
  `bgp bestpath as-path multipath-relax` + `bgp bestpath compare-routerid`）
- r2：AS 65002，宣告 `10.0.0.1/32`，router-id 10.255.2.2（较小 → 恒为最优路径来源）
- r3：AS 65003，宣告 `10.0.0.1/32`，router-id 10.255.3.3（次优路径来源）

链路/IP 规划：

| 链路 | 接口 | IP |
|------|------|-----|
| s1 | r1-eth0 / r2-eth0 | 10.255.1.1/24 / 10.255.1.2/24 |
| s2 | r1-eth1 / r3-eth0 | 10.255.2.1/24 / 10.255.2.3/24 |

前缀规划：

| 前缀 | 用途 |
|------|------|
| 10.0.0.1/32 | r2/r3 同时宣告，multipath 主前缀（TC1/TC2/TC5） |
| 10.0.0.2/32 | TC3 最优切换场景（r3 出方向 prepend，r2 后加入夺取最优） |
| 10.1.1.1/32 | TC4 r1 本地起源前缀 |

## 3. 初始配置

r1（无 solo）：

```
router bgp 65001
 no bgp ebgp-requires-policy
 bgp bestpath as-path multipath-relax
 bgp bestpath compare-routerid
 neighbor 10.255.1.2 remote-as external
 neighbor 10.255.1.2 timers 1 3
 neighbor 10.255.1.2 timers connect 1
 neighbor 10.255.2.3 remote-as external
 neighbor 10.255.2.3 timers 1 3
 neighbor 10.255.2.3 timers connect 1
 address-family ipv4 unicast
  maximum-paths 2
```

r2 / r3（对称，仅 AS/router-id/IP 不同）：

```
router bgp 6500X
 no bgp ebgp-requires-policy
 bgp router-id 10.255.X.X
 neighbor <r1> remote-as external
 neighbor <r1> timers 1 3
 neighbor <r1> timers connect 1
 address-family ipv4 unicast
  network 10.0.0.1/32 nonconnected
```

r3 额外配置（供 TC3，仅对 10.0.0.2/32 加长 AS-path，不影响 10.0.0.1/32 的 multipath）：

```
ip prefix-list P_TC3 seq 5 permit 10.0.0.2/32
route-map RM_PREPEND permit 10
 match ip address prefix-list P_TC3
 set as-path prepend 65003 65003
route-map RM_PREPEND permit 20
router bgp 65003
 address-family ipv4 unicast
  neighbor 10.255.2.1 route-map RM_PREPEND out
```

运行时追加（vtysh）：TC3 中 r3/r2 先后 `network 10.0.0.2/32 nonconnected`；
TC4 中 r1 `network 10.1.1.1/32 nonconnected`。

## 4. 测试用例

### TC1: 初始收敛 —— multipath 形成 + 共享 update-group

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 启动拓扑 | `show bgp ipv4 unicast summary json` | r2/r3 均 Established，totalPeers=2 | run_and_expect 60s/1s |
| 2 | — | `show bgp ipv4 unicast 10.0.0.1/32 json` | paths 含 2 条，best via 10.255.1.2（asPath "65002"），另一条 multipath=true（asPath "65003"） | run_and_expect 30s/1s |
| 3 | — | `show bgp ipv4 unicast update-groups json` | r2、r3 在**同一 update-group**（1 组 2 peer，**核心断言**） | run_and_expect 30s/1s |

### TC2: 发送方既无回送也无次优（ali-solo 报文级过滤）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | — | **r2 上** `show bgp ipv4 unicast 10.0.0.1/32 json` | r2 仅剩本地 network 一条 path，**无 via r1 的 path**（最优回送被过滤 + TO_SENDER 失效无次优，**核心断言**） | run_and_expect 30s/1s |
| 2 | — | **r3 上** `show bgp ipv4 unicast 10.0.0.1/32 json` | r3 收到 via r1 路径（asPath "65001 65002"），非发送方不受过滤影响 | run_and_expect 30s/1s |
| 3 | — | `show bgp ipv4 neighbors 10.255.1.2 advertised-routes json` | 含 `10.0.0.1/32`（adj-out 有、但对端收不到 —— 固化 C9 诊断特征，防止误判为"回送"） | run_and_expect 30s/1s |

### TC3: 最优切换到"来自发送方的路径" → 定向 WITHDRAW（old_adv/withdraw_baa）

使用独立前缀 `10.0.0.2/32`，r3 出方向 prepend（AS-path 长 3）。

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r3: `network 10.0.0.2/32 nonconnected` | **r2 上** `show bgp ipv4 unicast 10.0.0.2/32 json` | r2 收到 via r1 路径（asPath "65001 65003 65003 65003"）：最优来自 r3，对 r2 不过滤 | run_and_expect 30s/1s |
| 2 | r2: `network 10.0.0.2/32 nonconnected` | r1 上 `show bgp ipv4 unicast 10.0.0.2/32 json` | 最优切换为 via 10.255.1.2（asPath "65002"，更短，无 multipath） | run_and_expect 30s/1s |
| 3 | — | **r2 上** `show bgp ipv4 unicast 10.0.0.2/32 json` | via r1 的路径**消失**（新最优对 r2 被过滤 + 旧宣告被定向 WITHDRAW），仅剩本地 network path | run_and_expect 30s/1s |
| 4 | — | **r3 上** `show bgp ipv4 unicast 10.0.0.2/32 json` | r3 收到新最优（asPath "65001 65002"），隐式替换旧宣告 | run_and_expect 30s/1s |

### TC4: 本地起源路由不受 ali-solo 过滤（attr->from 为空）

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r1: `network 10.1.1.1/32 nonconnected` | **r2 上**与 **r3 上** `show bgp ipv4 unicast 10.1.1.1/32 json` | 两邻居均收到 asPath "65001"（本地起源 from 空，全组发送） | run_and_expect 30s/1s |
| 2 | r1: `no network 10.1.1.1/32 nonconnected`（清理） | 同上 | 两邻居该前缀消失（普通 WITHDRAW from 空，全组广播） | run_and_expect 30s/1s |

### TC5: 邻居 down/up —— update-group 成员移除与重新加入

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 前置确认 | `show bgp ipv4 unicast update-groups json` | r2、r3 同组（1 组 2 peer） | run_and_expect 30s/1s |
| 2 | r2 侧: `neighbor 10.255.1.1 shutdown`（模拟邻居 down） | r1 上 `show bgp ipv4 unicast summary json` | r2 会话离开 Established | run_and_expect 30s/1s |
| 3 | — | r1 上 `show bgp ipv4 unicast update-groups json` | 该 update-group **仅剩 r3 一个 peer**（down 邻居被移出，**核心断言**） | run_and_expect 30s/1s |
| 4 | — | r1 上 `show bgp ipv4 unicast 10.0.0.1/32 json` | 仅剩 via r3 一条 path（r2 路径随会话撤销） | run_and_expect 30s/1s |
| 5 | r2 侧: `no neighbor 10.255.1.1 shutdown`（邻居 up） | r1 上 `show bgp ipv4 unicast summary json` | r2 重新 Established | run_and_expect 60s/1s |
| 6 | — | r1 上 `show bgp ipv4 unicast update-groups json` | r2 **重新加入同一 update-group**（1 组 2 peer，**核心断言**） | run_and_expect 30s/1s |
| 7 | — | r1 上 `show bgp ipv4 unicast 10.0.0.1/32 json` + **r2 上**同前缀 | r1 恢复 2 paths（multipath）；r2 仍无 via r1 路径（up 后过滤依然生效，回归确认） | run_and_expect 30s/1s |

## 5. 不覆盖范围

- **solo 开态（AliNOS 默认形态）**：由姊妹套件 `bgp_solo_second_path` 覆盖。
- **bgpcfgd / CONFIG_DB 层**（开关翻译、创建时求值/非回溯语义、时序约束）：topotest
  仅测 FRR，需 sonic-mgmt / VS 用例覆盖。
- **运行时 solo 翻转**：产品层开关不支持动态修改（C2），非产品场景；纯 FRR 能力已由
  `bgp_peer_solo` 覆盖。
- **bpacket_queue 阻塞/死锁场景**（#83552234，共享 subgroup 中 Active 态 peer 阻塞同组）：
  需构造长期 Active 的 peer 且依赖包队列内部状态，topotest 无稳定观测点，不覆盖。
  注：TC5 的 down/up 仅验证 update-group 成员管理，不触及 Active 态阻塞机理。
- **报文级验证**：ali-solo 过滤/定向 WITHDRAW 的接收端 RIB 终态已由 TC2/TC3 覆盖；
  线上报文序（先 UPDATE 后定向 WITHDRAW 等）需抓包，不在断言范围。
- **非 unicast safi**（报告约束 C7）：ali-solo 过滤仅 SAFI_UNICAST，VPN/EVPN safi
  行为不在本套件范围（无 VPN 拓扑）。
- **iBGP/RR 场景**：iBGP 回送本被 ibgp_to_ibgp 检查拦截，现网关注点为 eBGP multipath。

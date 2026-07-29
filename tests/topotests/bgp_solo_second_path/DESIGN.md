# bgp_solo_second_path 测试设计

> 姊妹套件：`bgp_no_solo`（关 solo / disable_solo_mode=true 形态），两套件共用拓扑，
> 状态互斥、各自独立启动，不做运行时状态切换。

## 1. 背景

- 被测功能：`neighbor X solo`（`PEER_FLAG_LONESOUL`）**开启态**下的宣告行为，即 AliNOS
  默认形态（disable_solo_mode 未配置/false）在 FRR 层的语义：
  - 邻居独占 update-group（`bgp_updgrp.c:458-468` LONESOUL 混入 hash key）；
  - 最优路径来自该邻居时不回送，改为宣告**次优 multipath**（alibgp 自研三态
    `ANNOUNCE_CHK_TO_SENDER`，commit `3ab22ceaab`，`bgp_route.c:2451/2567` 判定、
    `subgroup_announce_action:3911-3936` 取 `bgp_path_info_mpath_next` 宣告）。
- **产品约束（deep-dive 报告 C2）**：`disable_solo_mode` 不支持动态修改，bgpcfgd 仅在
  邻居创建时求值。因此 solo 开/关两态放在**独立套件**中各自静态建立，本套件不做
  两态切换；运行时 `[no] neighbor solo` 翻转（`update_group_adjust_soloness`）已由
  `bgp_peer_solo` 覆盖。
- 功能文档：deep-dive 报告《disable_solo_mode 设计与实现分析》v2 勘误版
  （GBrain: `feature-analysis/disable-solo-mode`）
- 涉及守护进程：bgpd
- 参考既有套件：
  - `tests/topotests/bgp_peer_solo`（单邻居 solo 抑制 adj-out + 运行时翻转）
  - `tests/topotests/bgp_peer_group_solo`（update-groups json 断言方法复用）

## 2. 拓扑

```
        s1                s2
 r2 ---------- r1 ---------- r3
 (AS 65002)  (AS 65001)   (AS 65003)
              DUT
```

- r1：DUT，AS 65001，开启 multipath（`maximum-paths 2` + `bgp bestpath as-path multipath-relax`
  + `bgp bestpath compare-routerid` 保证最优路径确定性），两邻居均配 solo
- r2：AS 65002，宣告 `10.0.0.1/32`，router-id 10.255.2.2（较小 → 恒为最优路径来源）
- r3：AS 65003，宣告 `10.0.0.1/32`，router-id 10.255.3.3（次优路径来源）

链路/IP 规划：

| 链路 | 接口 | IP |
|------|------|-----|
| s1 | r1-eth0 / r2-eth0 | 10.255.1.1/24 / 10.255.1.2/24 |
| s2 | r1-eth1 / r3-eth0 | 10.255.2.1/24 / 10.255.2.3/24 |

## 3. 初始配置

r1：

```
router bgp 65001
 no bgp ebgp-requires-policy
 bgp bestpath as-path multipath-relax
 bgp bestpath compare-routerid
 neighbor 10.255.1.2 remote-as external
 neighbor 10.255.1.2 solo
 neighbor 10.255.1.2 timers 1 3
 neighbor 10.255.1.2 timers connect 1
 neighbor 10.255.2.3 remote-as external
 neighbor 10.255.2.3 solo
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

## 4. 测试用例

### TC1: 初始收敛与 multipath 形成

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 启动拓扑 | `show bgp ipv4 unicast summary json` | r2/r3 均 Established，totalPeers=2 | run_and_expect 60s/1s |
| 2 | — | `show bgp ipv4 unicast 10.0.0.1/32 json` | paths 含 2 条，best 为 via 10.255.1.2（asPath "65002"），另一条 multipath=true（asPath "65003"） | run_and_expect 30s/1s |

### TC2: solo 态 —— 次优路径宣告给发送方 + update-group 独占

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | 沿用初始 solo 配置 | `show bgp ipv4 unicast update-groups json` | r2、r3 分属 2 个不同 update-group（各含 1 peer） | run_and_expect 30s/1s |
| 2 | — | `show bgp ipv4 neighbors 10.255.1.2 advertised-routes json` | 含 `10.0.0.1/32` 且 asPath 为 "65003"（次优路径，TO_SENDER 行为，**核心断言**；solo 下 subgroup 独占，adj-out 即实际发送内容） | run_and_expect 30s/1s |
| 3 | — | **r2 上** `show bgp ipv4 unicast 10.0.0.1/32 json` | r2 收到 via r1 的次优路径（asPath "65001 65003"），接收端确认 | run_and_expect 30s/1s |
| 4 | — | `show bgp ipv4 neighbors 10.255.2.3 advertised-routes json` | 含 `10.0.0.1/32` 且 asPath 为 "65002"（非发送方正常收最优） | run_and_expect 30s/1s |

### TC3: solo 态边界 —— 次优路径消失/恢复

| 步骤 | 操作 | 验证命令 | 预期结果 | 收敛等待 |
|------|------|----------|----------|----------|
| 1 | r3: `no network 10.0.0.1/32 nonconnected` | `show bgp ipv4 unicast 10.0.0.1/32 json` | 仅剩 1 条 path（via r2） | run_and_expect 30s/1s |
| 2 | — | `show bgp ipv4 neighbors 10.255.1.2 advertised-routes json` | 不含 `10.0.0.1/32`（无次优可宣告，TO_SENDER 退化为不宣告）；**r2 上**该前缀仅剩本地 path | run_and_expect 30s/1s |
| 3 | r3 恢复 `network 10.0.0.1/32 nonconnected` | `show bgp ipv4 neighbors 10.255.1.2 advertised-routes json` | 重新含 `10.0.0.1/32` 且 asPath "65003"；**r2 上**恢复收到 "65001 65003" | run_and_expect 30s/1s |

## 5. 不覆盖范围

- **关 solo（disable_solo_mode=true）形态**：由姊妹套件 `bgp_no_solo` 覆盖。
- **bgpcfgd / CONFIG_DB 层**（开关翻译、创建时求值语义）：topotest 仅测 FRR，
  需 sonic-mgmt / VS 用例覆盖。
- **运行时 solo 翻转**（`update_group_adjust_soloness`）：已由 `bgp_peer_solo` 覆盖，
  且产品层开关不支持动态修改，非产品场景。
- **peer-group 上的 solo 继承**：已由 `bgp_peer_group_solo` 覆盖。
- **iBGP/RR 场景**：iBGP 回送本被 ibgp_to_ibgp 检查拦截，现网关注点为 eBGP multipath。

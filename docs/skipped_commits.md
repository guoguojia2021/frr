# Skipped Commits

Old alibgp commits reviewed for cherry-pick into FRR 10.3 codebase. Each entry records the original commit, description, and reason for skipping.

## Skipped

| Commit | Author | Description | Skip Reason |
|--------|--------|-------------|-------------|
| `c02473c18db1` | guozhongfeng | Fix bug when interface shutdown/no shutdown, bgp nexthop is error | Covered by later commit `8f7fd25834` which restores the logic with finer-grained control (unnumbered peers only) |
| `65a46cc7b3a5` | anlan_cs | zebra: remove redundant calling hook for fpm | Already included in upstream FRR 10.3 |
| `a073d8c04c32` | guozhongfeng | Fix when bgp vrf id ffffffff, bgp crash | Already included in upstream FRR 10.3 (BGP_VRF_RANGE boundary checks present) |
| `0f87d9006d64` | hanyu.zly | fix show running config error | Current code is a complete rewrite with the fix incorporated |
| `9519bc5ff519` | hanyu.zly | fix bgpd crash when receive update route with extcommunity | Already fixed in FRR 10.3 via `bgp_attr_get_ecommunity()` accessor with NULL check |
| `9cd7b476f750` | hanyu.zly | fix nh->ifindex miss issue | Target code (`NEXTHOP_FLAG_SRV6_RVIP` early return in `nexthop_active`) no longer exists in 10.3 |
| `16a68c28d36d` | hanyu.zly | revert set table id change | Already included in current code (`rtm_table = zvrf_id(...)`) |
| `4321396cbce6` | hanyu.zly | turn on sr-te function | SR-TE fully integrated in FRR 10.3 with refactored `bnc_find`/`bnc_new` and ecommunity color support |
| `d0b5f634a952` | guozhongfeng | Add module's total memory | Already included in current code |
| `5bf8f724e112` | hanyu.zly | fix a bmp bug: when peer going down, bmp stops sending monitor msg | Upstream event loop handles this correctly; original commit also has memory leak risk in `bmp_pull_by_valid_peerid` |
| `0063ca7a9442` | guozhongfeng | Fix stream_getl2: Attempt to get long out of bounds | Target function `zebra_sr_policy_notify_unknown` no longer exists in FRR 10.3 |
| `376e034478d7` | guozhongfeng | Delete duplicate definition | Already resolved in FRR 10.3: duplicate `ZEBRA_FLAG_*` in `lib/zebra.h` removed, `LOCAL_SID_ROUTE` defined in `zclient.h` |
| `b38f6441d80a` | guozhongfeng | Add nexthop skip install kernel | Refactored in 10.3: `DPLANE_RINFO_FLAG_NO_KERNEL` replaced by `ZEBRA_FLAG_KERNEL_BYPASS` / `ZEBRA_FLAG_FIB_BYPASS` with same functionality |
| `1dda53398012` | hanyu.zly | Not delete prefix from route-map pfx table when prefix associated by multiple seq | Already included in current code (plist_entry_match_cnt check at routemap.c:2266-2274) |
| `3a7b8c9353f4` | hanyu.zly | fix zebra route recursion error | Renamed to `NEXTHOP_GROUP_KERNEL_BYPASS` (1<<10) in current code; bypass propagation fixed via `dplane_ctx_nexthop_init` in ported commit `b38f6441d80a` |
| `11c1f13d5e1b` | guozhongfeng | BGP route check nexthop invalid, should set invalid | Already included in FRR 10.3: `leak_update` has `else unset_flag(BGP_PATH_VALID)` at both update and new-path sites |
| `4823e48d4d56` | guozhongfeng | fix IPv6 route get dt4 sid | Old `sid_lookup_by_vrf` / `seg6_sid` removed in 10.3; new `ensure_vrf_tovpn_sid_per_af` already handles per-AFI SID selection |
| `9fec67ef7c2f` | qingyan.gw | support bfd for static route | Both upstream `bfd-monitoring` and alibaba `bfd-name` mechanisms present in current code; CLI commands (`bfd-name BFDNAME`), `static_next_hop_bfd_name()`, `bfd_state_change_hook`, and `bfd_session_get_by_name` all exist |
| `808242c074e6` | guozhongfeng | End-x support ipv4 nexthop | Old `seg6_sid`/`zapi_loc_sid_info`/`bfd_sr_endx_info` structs removed in 10.3; current opcode mechanism already uses `struct ipaddr` for `endx_nexthop` and CLI accepts `A.B.C.D\|X:X::X:X` |
| `26690979da6c` | 乐倚 | zebra: add kernel_bypass route map | Already included in current code — `route_set_kernel_bypass`, YANG, NB callbacks, CLI, and `ZEBRA_FLAG_KERNEL_BYPASS` all present |
| `87550eac5583` | 乐倚 | zebra: handle kernel bypass flag | Already included — `DPLANE_RINFO_FLAG_NO_KERNEL` replaced by `ZEBRA_FLAG_KERNEL_BYPASS`; `dplane_ctx_set/get_flags` APIs and rt_netlink/rt_socket bypass logic all present |
| `eb834d51ecfc` | guozhongfeng | fix srv6-te policy update nexthop error | Old architecture had dual list pointers (`nh_thread` + `te_nh_thread`) per path; 10.3 uses single BNC per path with `srte_color` differentiation, so `nh_thread` traversal is correct for both TE and non-TE BNCs |
| `4ba6781455` | qingyan.gw | fix bfd down didnot remove static route | Already handled via `path_down` flag: BFD state change sets `sn->path_down = true`, `static_zebra_route_add` skips nexthops with `path_down` at line 447-448 |
| `c2bc5d3274` | hanyu.zly | add clean memory command | Already included — `clean_memory_cmd` with `malloc_trim` + `MallocExtension_ReleaseFreeMemory` exists in `lib/lib_vty.c:130` and `vtysh/vtysh.c` |
| `1fb3f8d8ab` | hanyu.zly | change prefix mask len to blocklen+nodelen | Already included — SRv6 locator display order (Node before Function) and `block_bit_len + node_bit_len` prefix check both present in current code |
| `4fd756b836` | hanyu.zly | fix prefixlen check to block+node+func | Target functions (`zebra_srv6_local_sid_format_valid`, `combine_sid`, `SRV6_FORMAT_F1`) no longer exist in 10.3; SRv6 SID logic fully refactored to upstream `srv6_sid_format` architecture with explicit `block_len`/`node_len`/`function_len` — bug pattern cannot occur |
| `835cc7b431` | hanyu.zly | fix bgp max-med function error | Already fixed — current code uses `bgp->maxmed_value` directly (bgp_attr.c:4871), no shadowing local variable |
| `ab7dfd814c` | hanyu.zly | fix bgpd crash during config bgp network-import check | HACK block rewritten in 10.3: condition simplified to `nhr->srte_color == 0` (bgp_nht.c:1141), no `bnc_nhc` NULL dereference risk; operator precedence bug no longer applicable |
| `017d78a6fd` | hanyu.zly | Remove empty poll event to avoid CPU 100% spike | Already fixed in 10.3: `thread_process_io_helper` has `if (!thread)` NULL check (event.c:1590) that prevents empty poll processing; different fix approach but same result |
| `2ad324a38c` | hanyu.zly | use start timer value to re-connect | Already included in squashed start-timer commit (`3ec7f552fc`); Active state reconnect already uses `peer->v_start` at bgp_fsm.c:2707 |

## Ported (with notes)

| Commit | Author | Description | Notes |
|--------|--------|-------------|-------|
| `f74d595839ae` | hanyu.zly | fix static route delete error | Original `zebra_route_del` no longer exists, but same bug found in new `opcode_sid_uninstall` — fixed `rib_delete` flags to match `rib_add_multipath` (`ZEBRA_FLAG_ALLOW_RECURSION \| ZEBRA_FLAG_LOCAL_SID_ROUTE`) |
| `7ce44634b4bf` | hanyu.zly | fix bgpd crash when sending long attr | Cherry-picked directly — bug still present in FRR 10.3 (`adj` vs `adv->adj` in FIFO flush loop) |
| `b38f6441d80a` | guozhongfeng | Add nexthop skip install kernel | Most logic already refactored in 10.3, but found `dplane_ctx_nexthop_init` had `KERNEL_BYPASS` propagation commented out — fixed to pass `NEXTHOP_GROUP_KERNEL_BYPASS` from nhe to ctx |
| `21f80efdec50` + `dd9d76c277a1` | guozhongfeng | Per VRF DT action conflict check + fix dt46 self-conflict | Ported conflict logic to new opcode mechanism: `dt_actions_conflict()` + `opcode_sid_vrf_action_conflict()` in `zebra_srv6_opcode.c` |
| `8f6ed7334b79` | hanyu.zly | zebra crash when receive route without nh from kernel | Bug still present — `nh` NULL check missing at `zebra_nhg.c:392` and `:400`; fixed both |
| `648b04280d36` | qingyan.gw | Downgrade bmp socket log | Ported BMP-only log downgrades (setsockopt, create socket, outbound connection); `lib/sockunion.c` changes omitted (shared lib, affects all daemons) |
| `0a593be6a7e0` | guozhongfeng | Fix configure end-x recovery failure | Ported per-interface end-x uniqueness to opcode mechanism: `opcode_sid_endx_lookup_by_ifname()` enforces one end-x per interface |
| `cbdfd8b8ab17` | 乐倚 | cli: add kernel-bypass route-map cli | Cherry-picked with conflict resolution — `IS_SET_ZEBRA_KERNEL_BYPASS` macro and `route_map_action_show` support for `set kernel-bypass` config persistence |
| `2c06803af4f8` | 乐倚 | doc: add kernel-bypass route-map doc | Cherry-picked cleanly — added `set kernel-bypass` to `doc/user/routemap.rst` |
| `e8478925fdbe` | hanyu.zly | del useless debug | 2 of 3 unconditional `zlog_debug` lines still present in `bgp_route.c:2926,2931`; removed |
| `d423dc8398` | hanyu.zly | add feature: bgp pic support | Full PIC feature migrated to 10.3: `nexthop_copy_no_context`/`nexthop_group_add_sorted_nodup` (lib), `zebra_pic_nhe_find`/`zebra_update_pic_nhe` (zebra), `bool pic` threading through NHG lookup chain, `pic_nhe_id` in route_entry/dplane ctx, FPM PIC counters, BGP ALLOW_RECURSION unset for SRv6, VTY show PIC info. Protobuf NHG encoder skipped — using netlink encoding path |
| `b21dab6093` | hanyu.zly | block rib_process when t_dplane is running | Cherry-picked with conflict resolution — added `|| t_dplane` in `meta_queue_process`, `t_dplane = NULL` in `rib_process_dplane_results`, and fpm debug logging in `rt_netlink.c` |
| `db5a30f318` | guozhongfeng | Fix advanced_isolated command error | Cherry-picked cleanly — simplified `bgp_config_write_bgp_high_routemap` to use `get_afi_safi_vty_str()` |
| `5297b4ab23` + `d902b37007` + `62fa32ec81` + `6132380c42` + `2ad324a38c` | hanyu.zly | BGP start-timer to prevent neighbor oscillation on interface flap | Squashed into single commit — replaced `BGP_EVENT_ADD(BGP_Start)` with `BGP_TIMER_ON(t_start)` (adapted to 10.3 `peer_connection`), added `timers bgp start-timer` CLI, `default_start` field, `t_start` reject in `bgp_accept`, `v_start` for Active reconnection |
| `eb712a6b4a` | hanyu.zly | Support for Iterative Static Routing with SR-TE | Adapted to 10.3: color-aware `static_nht_data` (typed hash), `zclient_send_rnh_color` for colored NHT registration, cross-AFI IPv6→IPv4 NHT update, `ZAPI_NEXTHOP_FLAG_SRTE` per-nexthop flag, `ip_route_v6gate` DEFPY using `static_route_args`, IPv6 gateway type override in `static_route_nb_run`, `print_rnh` sr-te display |

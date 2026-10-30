#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_fib_limit.py
#
# Copyright (c) 2026 by Alibaba, Inc.
#

"""
test_zebra_fib_limit.py: Test the AliNOS zebra FIB route limit feature.

Suite design: see DESIGN.md in this directory.

TC1: limit 充足时全部安装（正向基线）
TC2: IPv4 超限挂 pending（三阻断点核心验证）
TC3: 删除路由释放配额，pending 自动安装
TC5: IPv6 权重 2 计数与超限
TC6: 边界 B2 —— 仅剩 1 配额时 IPv6 pending 不释放
TC7: 阈值/超限告警与 60% 迟滞恢复

Note: TC4 (multi-vrf global quota) was removed on user request; the
multi-VRF scenario is out of scope, see DESIGN.md section 5.
"""

import os
import re
import sys
import json
import time
from functools import partial
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import step

pytestmark = [pytest.mark.sharpd]

# Default upper bound of "fib route limit" (used to restore between TCs)
FIB_LIMIT_MAX = 4194304

# Cross-testcase shared state (baseline recorded by some TCs)
STATE = {}


def build_topo(tgen):
    "Build function"

    tgen.add_router("r1")

    # s1 only brings the r1-eth0 link up so that connected routes and the
    # sharp nexthop are resolvable.
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_SHARP, os.path.join(CWD, "{}/sharpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


#####################################################
##
##   Helpers
##
#####################################################


def _r1():
    return get_topogen().gears["r1"]


def _read_stats(r1):
    """Parse 'show fib route statistics' (text only, no json version)."""
    out = r1.vtysh_cmd("show fib route statistics", isjson=False)
    stats = {}
    patterns = {
        "max": r"The max fib route\s+(\d+)",
        "config": r"User config fib number\s+(\d+)",
        "ip4_sent": r"IP4 sent fib count\s+(\d+)",
        "ip4_pending": r"IP4 pending fib count\s+(\d+)",
        "ip6_sent": r"IP6 sent fib count\s+(\d+)",
        "ip6_pending": r"IP6 pending fib count\s+(\d+)",
        "total": r"The total fib count\s+(\d+)",
    }
    for key, pat in patterns.items():
        m = re.search(pat, out)
        if m is None:
            return None
        stats[key] = int(m.group(1))
    return stats


def _expect_stats(r1, expected, count=30, wait=1):
    """Poll until every field in `expected` matches the statistics output."""

    def _check():
        stats = _read_stats(r1)
        if stats is None:
            return "cannot parse show fib route statistics"
        for key, val in expected.items():
            if stats[key] != val:
                return "stats {}={} expected {} (full: {})".format(
                    key, stats[key], val, stats
                )
        return None

    _, result = topotest.run_and_expect(_check, None, count=count, wait=wait)
    return result


def _wait_ipv6_dad_complete(r1, count=60, wait=1):
    """Block until no IPv6 address of r1 is still tentative."""

    def _check():
        out = r1.run("ip -6 addr show tentative")
        addrs = [line.strip() for line in out.splitlines() if "inet6" in line]
        if addrs:
            return "addresses still tentative: {}".format(addrs)
        return None

    _, result = topotest.run_and_expect(_check, None, count=count, wait=wait)
    assert result is None, "IPv6 DAD did not complete: {}".format(result)


def _wait_connected_converged(r1, count=60, wait=1):
    """Wait until every connected/local route is in the FIB (DESIGN.md TC1 step 1)."""

    def _check():
        for afi in ("ip", "ipv6"):
            output = json.loads(r1.vtysh_cmd(_summary_cmd(afi)))
            for route in output.get("routes", []):
                if route.get("type") not in ("connected", "local"):
                    continue
                if route.get("fib") != route.get("rib"):
                    return "{}: type={} rib={} fib={}".format(
                        afi, route.get("type"), route.get("rib"), route.get("fib")
                    )
        return None

    _, result = topotest.run_and_expect(_check, None, count=count, wait=wait)
    assert result is None, "connected routes did not converge: {}".format(result)


def _get_baseline(r1):
    """
    Wait for the topology to converge, then return baseline counters.
    B = ip4_sent + 2 * ip6_sent (see DESIGN.md section 3).
    """
    _wait_ipv6_dad_complete(r1)
    _wait_connected_converged(r1)

    holder = {"prev": None}

    def _check():
        stats = _read_stats(r1)
        if stats is None:
            return "cannot parse show fib route statistics"
        if stats["ip4_pending"] != 0 or stats["ip6_pending"] != 0:
            holder["prev"] = None
            return "pending routes not zero: {}".format(stats)
        cur = (stats["ip4_sent"], stats["ip6_sent"])
        if holder["prev"] == cur:
            holder["stats"] = stats
            return None
        holder["prev"] = cur
        return "counters not stable yet: {}".format(cur)

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, "failed to get stable baseline: {}".format(result)

    stats = holder["stats"]
    baseline = {
        "b4": stats["ip4_sent"],
        "b6": stats["ip6_sent"],
        "b": stats["ip4_sent"] + 2 * stats["ip6_sent"],
    }
    logger.info("fib limit baseline: {}".format(baseline))
    return baseline


def _set_limit(r1, limit):
    r1.vtysh_cmd("configure terminal\nfib route limit {}".format(limit), isjson=False)


def _sharp_install(r1, start, nexthop, num, vrf=None):
    vrfopt = "vrf {} ".format(vrf) if vrf else ""
    r1.vtysh_cmd(
        "sharp install routes {}{} nexthop {} {}".format(vrfopt, start, nexthop, num),
        isjson=False,
    )


def _sharp_remove(r1, start, num, vrf=None):
    vrfopt = "vrf {} ".format(vrf) if vrf else ""
    r1.vtysh_cmd(
        "sharp remove routes {}{} {}".format(vrfopt, start, num), isjson=False
    )


def _summary_cmd(afi="ip", vrf=None):
    vrfopt = " vrf {}".format(vrf) if vrf else ""
    return "show {} route{} summary json".format(afi, vrfopt)


def _expect_sharp_summary(r1, rib, fib=None, afi="ip", vrf=None, count=60, wait=1):
    """
    Poll the route summary until sharp rib (and optionally fib) match.

    NOTE: the per-type 'fib' field in 'show ... route summary json' counts
    ZEBRA_FLAG_SELECTED routes and pending routes stay selected, so it can
    NOT observe the pending state. Pass fib only when no pending routes are
    expected; over-limit scenarios must assert via 'show fib route
    statistics' counters and kernel FIB counts instead.
    """
    route = {"type": "sharp", "rib": rib}
    if fib is not None:
        route["fib"] = fib
    expected = {"routes": [route]}
    test_func = partial(
        topotest.router_json_cmp, r1, _summary_cmd(afi, vrf), expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=wait)
    return result


def _expect_sharp_cleared(r1, afi="ip", vrf=None, count=60, wait=1):
    """Poll until no sharp routes remain in the given table."""

    def _check():
        output = json.loads(r1.vtysh_cmd(_summary_cmd(afi, vrf)))
        for route in output.get("routes", []):
            if route.get("type") == "sharp" and route.get("rib", 0) != 0:
                return "sharp routes still present: {}".format(route)
        return None

    _, result = topotest.run_and_expect(_check, None, count=count, wait=wait)
    return result


def _get_pending_prefixes(r1):
    """Parse 'show pending list' (text), return (v4_list, v6_list)."""
    out = r1.vtysh_cmd("show pending list", isjson=False)
    v4part, v6part = out.split("-------- IPv6 pending list --------")
    pat = re.compile(r"([0-9a-fA-F:.]+/\d+)")
    return pat.findall(v4part), pat.findall(v6part)


def _kernel_route_count(r1, pattern, v6=False, vrf=None):
    """Count kernel FIB routes whose line starts with `pattern` (regex)."""
    cmd = "ip -6 route show" if v6 else "ip route show"
    if vrf:
        cmd += " vrf {}".format(vrf)
    out = r1.run(cmd)
    return len(re.findall(pattern, out, re.M)), out


def _expect_kernel_count(r1, pattern, want, v6=False, vrf=None, count=30, wait=1):
    """Poll until the kernel FIB holds exactly `want` matching routes."""

    def _check():
        cnt, _ = _kernel_route_count(r1, pattern, v6=v6, vrf=vrf)
        if cnt != want:
            return "kernel route count {} != {} (pattern {} vrf {})".format(
                cnt, want, pattern, vrf
            )
        return None

    _, result = topotest.run_and_expect(_check, None, count=count, wait=wait)
    return result


def _zebra_log_path():
    tgen = get_topogen()
    return os.path.join(tgen.logdir, "r1", "zebra.log")


def _log_offset():
    path = _zebra_log_path()
    return os.path.getsize(path) if os.path.exists(path) else 0


def _log_alarm_counts(offset):
    """Count alarms in zebra.log after the given byte offset."""
    path = _zebra_log_path()
    if not os.path.exists(path):
        return 0, 0
    with open(path, "r", errors="replace") as f:
        f.seek(offset)
        text = f.read()
    threshold = text.count("%MAXPFXEXCEEDTHRESHOLD:")
    # '%MAXPFXEXCEED:' (with colon) does not match the THRESHOLD variant
    exceed = text.count("%MAXPFXEXCEED:")
    return threshold, exceed


def _expect_alarms(offset, threshold, exceed, count=30, wait=1):
    """Poll zebra.log until alarm counts (after offset) match exactly."""

    def _check():
        got_thr, got_exc = _log_alarm_counts(offset)
        if got_thr == threshold and got_exc == exceed:
            return None
        return "alarms threshold={} exceed={}, expected {}/{}".format(
            got_thr, got_exc, threshold, exceed
        )

    _, result = topotest.run_and_expect(_check, None, count=count, wait=wait)
    return result


def _assert_no_change(sample_func, rounds=5, interval=1):
    """
    Reverse polling: sample_func must return None (== expected state)
    on every sample across the window; used to prove "nothing changed".
    """
    for _ in range(rounds):
        result = sample_func()
        assert result is None, "state changed during hold window: {}".format(result)
        time.sleep(interval)


def _cleanup(r1, removes, baseline):
    """Remove sharp routes, wait until counters return to baseline, reset limit."""
    for vrf, start, num in removes:
        _sharp_remove(r1, start, num, vrf=vrf)

    result = _expect_stats(
        r1,
        {
            "ip4_sent": baseline["b4"],
            "ip6_sent": baseline["b6"],
            "ip4_pending": 0,
            "ip6_pending": 0,
        },
        count=60,
        wait=1,
    )
    assert result is None, "cleanup failed, counters not back to baseline: {}".format(
        result
    )
    # Restore the limit; with counters far below 60% watermark this also
    # resets both alarm de-dup switches at the next route event.
    _set_limit(r1, FIB_LIMIT_MAX)


#####################################################
##
##   Tests
##
#####################################################


def test_tc1_under_limit_all_installed():
    "TC1: limit 充足时全部安装（正向基线）"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = _r1()

    step("TC1-1/2: wait for connected routes to converge and read baseline B")
    baseline = _get_baseline(r1)

    step("TC1-3: configure fib route limit B+200")
    limit = baseline["b"] + 200
    _set_limit(r1, limit)
    running = r1.vtysh_cmd("show running-config", isjson=False)
    assert "fib route limit {}".format(limit) in running, (
        "fib route limit not present in running-config"
    )

    step("TC1-4: install 100 IPv4 sharp routes, expect all installed")
    _sharp_install(r1, "10.1.0.0", "192.168.0.2", 100)
    result = _expect_sharp_summary(r1, rib=100, fib=100)
    assert result is None, "sharp routes not fully installed: {}".format(result)

    step("TC1-5: pending list must be empty")
    v4pend, v6pend = _get_pending_prefixes(r1)
    assert v4pend == [] and v6pend == [], "pending list not empty: {} {}".format(
        v4pend, v6pend
    )

    step("TC1-6: cleanup")
    _cleanup(r1, [(None, "10.1.0.0", 100)], baseline)


def test_tc2_ipv4_over_limit_pending():
    "TC2: IPv4 超限挂 pending（RIB 可见 / 内核无 / installed 缺失 / crit 告警）"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = _r1()

    baseline = _get_baseline(r1)
    STATE["tc2_baseline"] = baseline
    log_off = _log_offset()

    step("TC2-1: configure fib route limit B+50")
    _set_limit(r1, baseline["b"] + 50)

    step("TC2-2: install 100 IPv4 sharp routes, expect rib=100")
    _sharp_install(r1, "10.1.0.0", "192.168.0.2", 100)
    result = _expect_sharp_summary(r1, rib=100)
    assert result is None, "sharp rib mismatch: {}".format(result)

    step("TC2-3: counters: ip4 sent +50, ip4 pending 50")
    result = _expect_stats(
        r1, {"ip4_sent": baseline["b4"] + 50, "ip4_pending": 50}
    )
    assert result is None, "sent/pending counter mismatch: {}".format(result)

    step("TC2-4: a pending prefix is selected but not installed in RIB json")
    v4pend, _ = _get_pending_prefixes(r1)
    assert len(v4pend) == 50, "pending list size {} != 50".format(len(v4pend))
    pending_pfx = v4pend[0]

    def _check_not_installed():
        output = json.loads(
            r1.vtysh_cmd("show ip route {} json".format(pending_pfx))
        )
        entries = output.get(pending_pfx)
        if not entries:
            return "prefix {} not found in RIB".format(pending_pfx)
        entry = entries[0]
        if not entry.get("selected"):
            return "prefix {} not selected".format(pending_pfx)
        if entry.get("installed"):
            return "prefix {} unexpectedly installed".format(pending_pfx)
        return None

    _, result = topotest.run_and_expect(_check_not_installed, None, count=30, wait=1)
    assert result is None, result

    step("TC2-5: kernel FIB holds exactly 50 sharp routes, pending prefix absent")

    def _check_kernel():
        cnt, out = _kernel_route_count(r1, r"^10\.1\.")
        if cnt != 50:
            return "kernel sharp route count {} != 50".format(cnt)
        addr = pending_pfx.split("/")[0]
        if re.search(r"^{}(\s|$)".format(re.escape(addr)), out, re.M):
            return "pending prefix {} unexpectedly in kernel".format(pending_pfx)
        return None

    _, result = topotest.run_and_expect(_check_kernel, None, count=30, wait=1)
    assert result is None, result

    step("TC2-6: exactly one %MAXPFXEXCEED crit alarm logged")
    result = _expect_alarms(log_off, threshold=1, exceed=1)
    assert result is None, "alarm check failed: {}".format(result)

    # TC2-7: keep the scene for TC3 (no cleanup here)


def test_tc3_delete_releases_pending():
    "TC3: 删除路由释放配额，pending 自动安装（承接 TC2 现场）"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = _r1()

    assert "tc2_baseline" in STATE, "TC2 must run before TC3"
    baseline = STATE["tc2_baseline"]

    step("TC3-1: remove 30 installed routes, 30 pending routes take the quota")
    _sharp_remove(r1, "10.1.0.0", 30)
    result = _expect_sharp_summary(r1, rib=70)
    assert result is None, "sharp rib mismatch after delete: {}".format(result)

    step("TC3-2: counters: ip4 sent stays +50, ip4 pending 20")
    result = _expect_stats(
        r1, {"ip4_sent": baseline["b4"] + 50, "ip4_pending": 20}
    )
    assert result is None, "pending routes not released after delete: {}".format(
        result
    )

    step("TC3-3/4: remove all remaining routes, pending list drained")
    _cleanup(r1, [(None, "10.1.0.30", 70)], baseline)
    v4pend, v6pend = _get_pending_prefixes(r1)
    assert v4pend == [] and v6pend == [], "pending list not empty: {} {}".format(
        v4pend, v6pend
    )


def test_tc5_ipv6_weight2():
    "TC5: IPv6 权重 2 计数与超限（C2）"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = _r1()

    baseline = _get_baseline(r1)

    step("TC5-1: configure fib route limit B+20")
    _set_limit(r1, baseline["b"] + 20)

    step("TC5-2: install 20 IPv6 sharp routes, only 10 fit (weight 2)")
    _sharp_install(r1, "2100::", "2001:db8::2", 20)
    result = _expect_sharp_summary(r1, rib=20, afi="ipv6")
    assert result is None, "v6 sharp rib mismatch: {}".format(result)

    step("TC5-3: counters: ip6 sent +10, ip6 pending 10, total = B+20")
    result = _expect_stats(
        r1,
        {
            "ip6_sent": baseline["b6"] + 10,
            "ip6_pending": 10,
            "total": baseline["b"] + 20,
        },
    )
    assert result is None, "v6 counter mismatch: {}".format(result)

    step("TC5-4: kernel v6 FIB holds exactly 10 sharp routes")
    result = _expect_kernel_count(r1, r"^2100:", 10, v6=True)
    assert result is None, result

    step("TC5-5: remove 2 installed v6 -> 4 quota freed -> 2 pending released")
    _sharp_remove(r1, "2100::", 2)
    result = _expect_sharp_summary(r1, rib=18, afi="ipv6")
    assert result is None, "v6 sharp rib mismatch after delete: {}".format(result)
    result = _expect_stats(
        r1, {"ip6_sent": baseline["b6"] + 10, "ip6_pending": 8}
    )
    assert result is None, "v6 pending release after delete wrong: {}".format(
        result
    )
    result = _expect_kernel_count(r1, r"^2100:", 10, v6=True)
    assert result is None, result

    step("TC5-6: cleanup")
    _cleanup(r1, [(None, "2100::2", 18)], baseline)


def test_tc6_boundary_one_quota_ipv6_starves():
    "TC6: 边界 B2 —— 仅剩 1 配额时 IPv6 pending 不释放"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = _r1()

    baseline = _get_baseline(r1)

    step("TC6-1: limit B+3, install 1 IPv4 (1 quota used, 2 left)")
    _set_limit(r1, baseline["b"] + 3)
    _sharp_install(r1, "10.4.0.0", "192.168.0.2", 1)
    result = _expect_stats(r1, {"ip4_sent": baseline["b4"] + 1}, count=30)
    assert result is None, "v4 route not installed: {}".format(result)

    step("TC6-2: install 2 IPv6, first takes 2 quota, second goes pending")
    _sharp_install(r1, "2300::", "2001:db8::2", 2)
    result = _expect_sharp_summary(r1, rib=2, afi="ipv6")
    assert result is None, "v6 sharp rib mismatch: {}".format(result)
    result = _expect_stats(
        r1, {"ip6_sent": baseline["b6"] + 1, "ip6_pending": 1}
    )
    assert result is None, "v6 over-limit behavior wrong: {}".format(result)

    step("TC6-3: remove the IPv4; 1 quota left but IPv6 (weight 2) stays pending")
    _sharp_remove(r1, "10.4.0.0", 1)
    # first wait for the v4 removal itself to be processed
    result = _expect_stats(r1, {"ip4_sent": baseline["b4"]}, count=30)
    assert result is None, "v4 route removal not processed: {}".format(result)

    def _sample_starving():
        stats = _read_stats(r1)
        if stats is None:
            return "cannot parse stats"
        if stats["ip6_pending"] != 1:
            return "ip6_pending {} != 1".format(stats["ip6_pending"])
        if stats["ip6_sent"] != baseline["b6"] + 1:
            return "ip6_sent {} != {}".format(
                stats["ip6_sent"], baseline["b6"] + 1
            )
        cnt, _ = _kernel_route_count(r1, r"^2300:", v6=True)
        if cnt != 1:
            return "kernel v6 sharp route count {} != 1".format(cnt)
        return None

    _assert_no_change(_sample_starving, rounds=5, interval=1)

    step("TC6-4: IP6 pending fib count still 1")
    result = _expect_stats(r1, {"ip6_pending": 1}, count=5)
    assert result is None, "v6 pending unexpectedly released: {}".format(result)

    step("TC6-5: remove 1 installed IPv6 (2 quota freed), pending released")
    _sharp_remove(r1, "2300::", 1)
    result = _expect_stats(
        r1, {"ip6_sent": baseline["b6"] + 1, "ip6_pending": 0}
    )
    assert result is None, "v6 pending not released: {}".format(result)
    result = _expect_kernel_count(r1, r"^2300:", 1, v6=True)
    assert result is None, result

    step("TC6-6: cleanup")
    _cleanup(r1, [(None, "2300::1", 1)], baseline)


def test_tc7_alarms_and_hysteresis():
    "TC7: 阈值/超限告警与 60% 迟滞恢复"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = _r1()

    baseline = _get_baseline(r1)

    step("TC7-1: configure fib route limit B+100")
    limit = baseline["b"] + 100
    _set_limit(r1, limit)

    step("TC7-2: install 90 IPv4 crossing the 80% watermark, one warn alarm")
    off = _log_offset()
    _sharp_install(r1, "10.7.0.0", "192.168.0.2", 90)
    result = _expect_sharp_summary(r1, rib=90, fib=90)
    assert result is None, "install below limit failed: {}".format(result)
    result = _expect_alarms(off, threshold=1, exceed=0)
    assert result is None, "threshold alarm check failed: {}".format(result)

    step("TC7-3: install 20 more exceeding the limit, one crit alarm")
    off = _log_offset()
    _sharp_install(r1, "10.8.0.0", "192.168.0.2", 20)
    result = _expect_sharp_summary(r1, rib=110)
    assert result is None, "sharp rib mismatch: {}".format(result)
    result = _expect_stats(
        r1, {"ip4_sent": baseline["b4"] + 100, "ip4_pending": 10}
    )
    assert result is None, "over-limit install behavior wrong: {}".format(result)
    result = _expect_alarms(off, threshold=0, exceed=1)
    assert result is None, "exceed alarm check failed: {}".format(result)

    step("TC7-4: remove 80 routes, drop below the 60% watermark, switches reset")
    _sharp_remove(r1, "10.7.0.0", 80)
    result = _expect_stats(
        r1, {"ip4_sent": baseline["b4"] + 30, "ip4_pending": 0}
    )
    assert result is None, "counters after mass delete wrong: {}".format(result)
    stats = _read_stats(r1)
    assert stats["total"] < 0.6 * limit, (
        "total {} not below 60% of limit {}".format(stats["total"], limit)
    )

    step("TC7-5: install 80 more, both alarms fire again (hysteresis recovered)")
    off = _log_offset()
    _sharp_install(r1, "10.9.0.0", "192.168.0.2", 80)
    result = _expect_sharp_summary(r1, rib=110)
    assert result is None, "sharp rib mismatch: {}".format(result)
    result = _expect_stats(
        r1, {"ip4_sent": baseline["b4"] + 100, "ip4_pending": 10}
    )
    assert result is None, "re-install behavior wrong: {}".format(result)
    result = _expect_alarms(off, threshold=1, exceed=1)
    assert result is None, "alarm recovery check failed: {}".format(result)

    step("TC7-6: cleanup")
    _cleanup(
        r1,
        [
            (None, "10.7.0.80", 10),
            (None, "10.8.0.0", 20),
            (None, "10.9.0.0", 80),
        ],
        baseline,
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

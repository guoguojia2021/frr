#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_isis_metric_level_topo1.py
#
"""
test_isis_metric_level_topo1.py

                   +---------+    10.0.11.0/24    +---------+
                   |         |  2001:db8:11::/64  |         |
                   |   R1    +--------------------+   R2    |
                   |         |                    |         |
                   +---------+                    +---------+
                     r1-eth0                        r2-eth0

Per-level coverage for the interface metric, on a level-1-2 circuit so that
both levels are observable at once. isis_metric_topo1 drives the same plumbing
through a level-1-only circuit, where "isis metric level-2" has nothing to act
on and the distinction this file exists for cannot be made.

The behaviour under test: "isis metric" provisions both levels and
"isis metric level-x" provisions exactly one. Neither form may reach the other
level, and the level that was not provisioned has to stay distinguishable from
one that was provisioned as 10 - because default-metric-maximum, and the
"Metric source" field, both key on that difference. Concretely:

* an unprovisioned level falls back to default-metric-maximum when the area has
  it, to DEFAULT_CIRCUIT_METRIC otherwise, and reports which one it used;
* "no isis metric level-x" unprovisions that level alone, leaving the sibling's
  value and its "configured" source untouched, and is a no-op on a level nobody
  ever provisioned;
* a hand-typed 10 is a configuration, so it survives "write memory" as the line
  that was typed rather than vanishing into the fallback;
* turning default-metric-maximum on under an already partial provisioning moves
  only the unprovisioned level, and turning it back off restores 10 rather than
  keeping the maximum;
* an area-level high-metric policy outranks both levels, and lifting it returns
  each level to its own configuration;
* yang still refuses a per-level metric the area's metric-style cannot encode.

Assertions are made on the IS-reachability metric each router puts in its own
Level-1 and Level-2 LSPs, on the per-level "Metric"/"Metric source" pair of
"show isis interface detail", and on the metric lines of "show running-config".
The interface metric is the link metric, so the IS-reachability family is the
one that carries it in both levels.
"""

import os
import re
import sys
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.isisd]

# isisd/isis_constants.h
DEFAULT_METRIC = 10  # DEFAULT_CIRCUIT_METRIC, the fallback for an unprovisioned level
MAX_NARROW = 63  # MAX_NARROW_LINK_METRIC, the ceiling for a typed narrow metric
MAX_WIDE = 16777214  # MAX_WIDE_LINK_METRIC == ISIS_WIDE_METRIC_INFINITY

# isisd/isis_tlvs.h. What a high-metric policy writes under "metric-style
# transition". 63, the narrow-style value, is a legal metric and is not
# excluded from a plain narrow SPF pass; 62 is the narrow infinity and is
# excluded from LFA.
NARROW_INFINITY = 62  # ISIS_NARROW_METRIC_INFINITY

R1_LSP = "0000.0000.0011.00-00"
R2_LSP = "0000.0000.0012.00-00"

ROUTERS = ["r1", "r2"]
LSP_IDS = {"r1": R1_LSP, "r2": R2_LSP}
LINKS = [("r1", "r1-eth0"), ("r2", "r2-eth0")]

# Longest prefix first: "Extended IP Reachability" also contains "IP
# Reachability", and "Extended Reachability" must not read as the TLV 2 line.
REACHABILITY_PATTERNS = [
    (
        "wide-ip",
        re.compile(r"\s*Extended IP Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)"),
    ),
    ("narrow-ip", re.compile(r"\s*IP Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)")),
    (
        "wide-is",
        re.compile(r"\s*(?:Extended|MT) Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)"),
    ),
    ("narrow-is", re.compile(r"\s*IS Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)")),
    (
        "ipv6",
        re.compile(r"\s*(?:MT )?IPv6 Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)"),
    ),
]

IFACE_METRIC_RE = re.compile(r"^\s*Metric:\s*(\d+)", re.MULTILINE)
IFACE_SOURCE_RE = re.compile(r"^\s*Metric source:\s*(\S+)", re.MULTILINE)


def build_topo(tgen):
    for router in ROUTERS:
        tgen.add_router(router)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_ISIS, os.path.join(CWD, "{}/isisd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


#
# Auxiliary functions
#


def area_config(*commands):
    for rname in ROUTERS:
        get_topogen().gears[rname].vtysh_cmd(
            "configure terminal\nrouter isis {}\n{}\n".format(
                "1" if rname == "r1" else "2",
                "\n".join(" " + c for c in commands),
            )
        )


def interface_config(*commands):
    """Apply `commands` under both ends of the link; returns r1's vtysh output."""
    output = ""
    for rname, ifname in LINKS:
        output = get_topogen().gears[rname].vtysh_cmd(
            "configure terminal\ninterface {}\n{}\n".format(
                ifname, "\n".join(" " + c for c in commands)
            )
        )
    return output


def baseline(style="wide", metric_maximum=False):
    """
    Put both routers into the unprovisioned state.

    Every test calls this rather than inheriting the previous test's leftovers,
    so the file can be run one test at a time. Area policies are cleared before
    the interface metric: while a high-metric policy is active the destroy
    callback records the removal but leaves the pinned value on the circuit.

    The style is switched before a switch is re-enabled: enabling one first
    would pin the old style's value and, because a style change does not
    re-pin, the test would silently assert yesterday's numbers.
    """
    area_config(
        "no advertise-high-metrics",
        "no set-overload-bit",
        "no default-metric-maximum",
    )
    interface_config("no isis metric")
    area_config("metric-style {}".format(style))
    if metric_maximum:
        area_config("default-metric-maximum")


def level_section(output, level):
    """Cut 'show isis database detail' down to one level's database."""
    header = "IS-IS Level-{} link-state database:".format(level)
    start = output.find(header)
    if start == -1:
        return ""
    other = output.find(
        "IS-IS Level-{} link-state database:".format(3 - level), start + len(header)
    )
    return output[start:] if other == -1 else output[start:other]


def db_metrics(rname, level):
    """{family: {target: metric}} for one router's own LSP at one level."""
    output = get_topogen().gears[rname].vtysh_cmd(
        "show isis database detail {}".format(LSP_IDS[rname])
    )
    families = {}
    for line in level_section(output, level).splitlines():
        for family, pattern in REACHABILITY_PATTERNS:
            match = pattern.match(line)
            if not match:
                continue
            families.setdefault(family, {})[match.group(1)] = int(match.group(2))
            break
    return families


def interface_levels(rname):
    """
    {level: (metric, source)} from 'show isis interface detail'.

    Parsed per level block rather than by collecting every "Metric:" line, so a
    test can assert that the two levels disagree - which is the whole point of
    the per-level form.
    """
    output = get_topogen().gears[rname].vtysh_cmd("show isis interface detail")
    found = {}
    for level in (1, 2):
        header = "Level-{} Information:".format(level)
        start = output.find(header)
        if start == -1:
            continue
        block = output[start + len(header) :]
        cut = block.find("Level-{} Information:".format(3 - level))
        if cut != -1:
            block = block[:cut]
        metric = IFACE_METRIC_RE.search(block)
        source = IFACE_SOURCE_RE.search(block)
        found[level] = (
            int(metric.group(1)) if metric else None,
            source.group(1) if source else None,
        )
    return found


def metric_config_lines(rname="r1"):
    """The metric lines 'write memory' would emit, in file order."""
    running = get_topogen().gears[rname].vtysh_cmd("show running-config")
    return [
        line.strip()
        for line in running.splitlines()
        if line.strip().startswith("isis metric")
    ]


def expect_lsp_metric(level, family, value):
    """Poll both routers until their level-`level` LSP carries `value`."""

    def check():
        problems = []
        for rname in ROUTERS:
            entries = db_metrics(rname, level).get(family, {})
            if not entries:
                problems.append(
                    "{} level-{}: no {} reachability entries".format(
                        rname, level, family
                    )
                )
                continue
            for target, actual in entries.items():
                if actual != value:
                    problems.append(
                        "{} level-{} {} {}: metric {}, expected {}".format(
                            rname, level, family, target, actual, value
                        )
                    )
        return problems or None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def expect_interface_levels(expected):
    """
    Poll until both routers report `expected`, a {level: (metric, source)} map.
    """

    def check():
        problems = []
        for rname in ROUTERS:
            actual = interface_levels(rname)
            for level, want in expected.items():
                if level not in actual:
                    problems.append(
                        "{}: no Level-{} block in show isis interface detail".format(
                            rname, level
                        )
                    )
                elif actual[level] != want:
                    problems.append(
                        "{} level-{}: {}, expected {}".format(
                            rname, level, actual[level], want
                        )
                    )
        return problems or None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def expect_both_levels(level_metric, family="wide-is"):
    """Convenience: one metric expected at each level's LSP."""
    result, problems = expect_lsp_metric(1, family, level_metric[1])
    assert result, "level-1 {}: {}".format(family, problems)
    result, problems = expect_lsp_metric(2, family, level_metric[2])
    assert result, "level-2 {}: {}".format(family, problems)


def assert_converged(result, problems, what):
    assert result, "{}: {}".format(what, problems)


#
# Tests
#


def test_adjacency_up_both_levels():
    logger.info("Test: level-1-2 adjacency up, nothing configured")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()

    # The unprovisioned default is 10 at both levels and says so: "default"
    # rather than "configured", because nobody typed anything.
    result, problems = expect_interface_levels(
        {1: (DEFAULT_METRIC, "default"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "unprovisioned baseline")
    expect_both_levels({1: DEFAULT_METRIC, 2: DEFAULT_METRIC})

    assert metric_config_lines() == [], (
        "an interface nobody provisioned must not print a metric line: "
        "{}".format(metric_config_lines())
    )


def test_bare_metric_provisions_both_levels_and_collapses():
    logger.info("Test: 'isis metric 20' reaches both levels, one buildrun line")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric 20")

    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (20, "configured")}
    )
    assert_converged(result, problems, "bare metric")
    expect_both_levels({1: 20, 2: 20})

    # Both leaves carry the same typed value, so the walker collapses them back
    # into the form that was typed rather than inventing two lines.
    assert metric_config_lines() == ["isis metric 20"], metric_config_lines()


def test_per_level_metric_leaves_the_sibling_unprovisioned():
    logger.info("Test: 'isis metric level-1 20' does not touch level-2")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20")

    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "level-1 only")
    expect_both_levels({1: 20, 2: DEFAULT_METRIC})

    # The unprovisioned level must not acquire a line it never had: emitting
    # one would claim a configuration nobody typed and, on reload, promote that
    # level from "falls back" to "provisioned".
    assert metric_config_lines() == ["isis metric level-1 20"], metric_config_lines()


def test_two_levels_typed_print_two_lines():
    logger.info("Test: both levels typed at different values")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20", "isis metric level-2 30")

    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (30, "configured")}
    )
    assert_converged(result, problems, "both levels")
    expect_both_levels({1: 20, 2: 30})

    assert metric_config_lines() == [
        "isis metric level-1 20",
        "isis metric level-2 30",
    ], metric_config_lines()


def test_a_typed_ten_is_a_configuration_not_a_fallback():
    logger.info("Test: 'isis metric level-1 10' is provisioned, and is written out")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 10")

    # Same number as the unprovisioned fallback, different source. This is the
    # ambiguity that made the metric leaves keep no yang default: with one, a
    # typed 10 and an untyped level are the same tree and cannot be told apart.
    result, problems = expect_interface_levels(
        {1: (DEFAULT_METRIC, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "typed ten")
    assert metric_config_lines() == ["isis metric level-1 10"], metric_config_lines()

    # Typing the sibling at the same value collapses to the bare form, which
    # reloads as both levels provisioned - the same state, written shorter.
    interface_config("isis metric level-2 10")
    result, problems = expect_interface_levels(
        {1: (DEFAULT_METRIC, "configured"), 2: (DEFAULT_METRIC, "configured")}
    )
    assert_converged(result, problems, "both levels typed ten")
    assert metric_config_lines() == ["isis metric 10"], metric_config_lines()


def test_no_per_level_unprovisions_only_that_level():
    logger.info("Test: 'no isis metric level-1' keeps level-2 configured")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20", "isis metric level-2 30")
    interface_config("no isis metric level-1")

    result, problems = expect_interface_levels(
        {1: (DEFAULT_METRIC, "default"), 2: (30, "configured")}
    )
    assert_converged(result, problems, "level-1 removed")
    expect_both_levels({1: DEFAULT_METRIC, 2: 30})

    assert metric_config_lines() == ["isis metric level-2 30"], metric_config_lines()


def test_no_per_level_on_an_unprovisioned_level_is_a_noop():
    logger.info("Test: 'no isis metric level-2' when level-2 was never typed")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20")
    output = interface_config("no isis metric level-2")

    assert "%" not in output, (
        "removing a level nobody provisioned must not be an error: {}".format(output)
    )

    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "state after the no-op")
    assert metric_config_lines() == ["isis metric level-1 20"], metric_config_lines()


def test_no_bare_metric_unprovisions_both_levels():
    logger.info("Test: 'no isis metric' clears both levels at once")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20", "isis metric level-2 30")
    interface_config("no isis metric")

    result, problems = expect_interface_levels(
        {1: (DEFAULT_METRIC, "default"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "both levels removed")
    expect_both_levels({1: DEFAULT_METRIC, 2: DEFAULT_METRIC})
    assert metric_config_lines() == [], metric_config_lines()


def test_default_metric_maximum_fills_only_the_unprovisioned_level():
    logger.info("Test: switch on, one level typed -> the other goes to the maximum")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True)
    interface_config("isis metric level-1 20")

    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (MAX_WIDE, "default-metric-maximum")}
    )
    assert_converged(result, problems, "partial provisioning under the switch")
    expect_both_levels({1: 20, 2: MAX_WIDE})

    assert metric_config_lines() == ["isis metric level-1 20"], metric_config_lines()


def test_default_metric_maximum_switched_on_under_a_partial_provisioning():
    logger.info("Test: switch turned on after level-1 was already typed")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20")
    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "before the switch")

    # Turning the switch on re-derives every circuit from its configuration, so
    # the already-provisioned level keeps 20 while the unprovisioned one moves
    # to the maximum - and the configuration itself is untouched.
    area_config("default-metric-maximum")
    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (MAX_WIDE, "default-metric-maximum")}
    )
    assert_converged(result, problems, "after the switch")
    expect_both_levels({1: 20, 2: MAX_WIDE})
    assert metric_config_lines() == ["isis metric level-1 20"], metric_config_lines()

    # Turning it back off restores the plain fallback, not the maximum: the
    # switch is what pinned level-2, and the pin goes with it.
    area_config("no default-metric-maximum")
    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "after the switch is lifted")
    expect_both_levels({1: 20, 2: DEFAULT_METRIC})


def test_no_per_level_under_the_switch_restores_the_maximum():
    logger.info("Test: 'no isis metric level-1' with the switch on -> maximum")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True)
    interface_config("isis metric level-1 20", "isis metric level-2 30")
    interface_config("no isis metric level-1")

    result, problems = expect_interface_levels(
        {1: (MAX_WIDE, "default-metric-maximum"), 2: (30, "configured")}
    )
    assert_converged(result, problems, "level-1 handed back to the switch")
    expect_both_levels({1: MAX_WIDE, 2: 30})
    assert metric_config_lines() == ["isis metric level-2 30"], metric_config_lines()


def test_high_metric_policy_outranks_both_levels():
    logger.info("Test: advertise-high-metrics pins both levels over the typed values")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20", "isis metric level-2 30")
    area_config("advertise-high-metrics")

    result, problems = expect_interface_levels(
        {
            1: (MAX_WIDE, "advertise-high-metrics"),
            2: (MAX_WIDE, "advertise-high-metrics"),
        }
    )
    assert_converged(result, problems, "both levels pinned")
    expect_both_levels({1: MAX_WIDE, 2: MAX_WIDE})

    # Lifting the policy re-derives each level from its own configuration, so
    # the two typed values come back separately rather than as one number.
    area_config("no advertise-high-metrics")
    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (30, "configured")}
    )
    assert_converged(result, problems, "both levels restored")
    expect_both_levels({1: 20, 2: 30})


def test_the_written_form_round_trips():
    logger.info("Test: what 'write memory' emits reproduces the same state")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    interface_config("isis metric level-1 20")
    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "before the round trip")

    # Replay the emitted lines onto a cleared interface: if the written form
    # carried a level nobody typed, the replay would provision it and a reload
    # would silently change which levels default-metric-maximum owns.
    written = metric_config_lines()
    assert written == ["isis metric level-1 20"], written
    interface_config("no isis metric")
    result, problems = expect_interface_levels(
        {1: (DEFAULT_METRIC, "default"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "cleared")

    interface_config(*written)
    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "after the replay")
    assert metric_config_lines() == written, metric_config_lines()


def test_per_level_metric_is_refused_outside_the_narrow_ceiling():
    logger.info("Test: narrow metric-style rejects a per-level metric above 63")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="narrow")

    output = interface_config("isis metric level-1 64")
    assert "%" in output, (
        "yang must refuse a level-1 metric the narrow TLV cannot encode: "
        "{}".format(output)
    )

    output = interface_config("isis metric level-1 {}".format(MAX_NARROW))
    assert "%" not in output, (
        "63 is MAX_NARROW_LINK_METRIC and must be accepted: {}".format(output)
    )
    result, problems = expect_interface_levels(
        {1: (MAX_NARROW, "configured"), 2: (DEFAULT_METRIC, "default")}
    )
    assert_converged(result, problems, "narrow ceiling accepted")

    baseline(style="wide")


def test_narrow_switch_pins_the_unprovisioned_level_at_the_narrow_maximum():
    logger.info("Test: narrow + switch -> unprovisioned level at 63")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="narrow", metric_maximum=True)
    interface_config("isis metric level-1 20")

    result, problems = expect_interface_levels(
        {1: (20, "configured"), 2: (MAX_NARROW, "default-metric-maximum")}
    )
    assert_converged(result, problems, "narrow pin per level")
    expect_both_levels({1: 20, 2: MAX_NARROW}, family="narrow-is")

    baseline(style="wide")

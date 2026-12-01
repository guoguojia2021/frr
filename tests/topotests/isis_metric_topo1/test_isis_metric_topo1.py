#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_isis_metric_topo1.py
#
"""
test_isis_metric_topo1.py

                   +---------+    10.0.11.0/24    +---------+
                   |         |  2001:db8:11::/64  |         |
                   |   R1    +--------------------+   R2    |
                   |         |                    |         |
                   +---------+                    +---------+
                     r1-eth0                        r2-eth0

Coverage for the IS-IS metric plumbing that had none:

* the "default-metric-maximum" switch, which replaces the fallback metric of an
  interface carrying no explicit "isis metric" with the high-metric value the
  area's metric-style selects (63 on both TLVs under narrow, 62 on both TLVs
  under transition, 16777214 under wide). That value is expensive, not
  unreachable: a narrow SPF pass still routes over it when it is the only way,
  and 63 is not even excluded from LFA.
* the absent-leaf probe in isis_circuit_metric_config_get_and_set(). The metric
  leaves are optional and carry no yang default, so an unprovisioned interface
  has no metric node at all and a bare yang_dnode_get_uint32() on it aborts isisd
  via YANG_DNODE_GET_ASSERT. No isisd.conf here configures a metric, so every
  metric-style and switch transition below walks through that absent-leaf path.
* the "Metric source" field of "show isis interface detail", which says why a
  link costs what it costs - every override path lands on the same number, so
  the number alone cannot tell an operator what pinned it.
* the two advertise-high-metrics forms, which pin both metric arrays to the
  values the area's metric-style selects, so a style switch during a pin needs
  no re-derivation - and which coexist: the overload-bit form adds a startup
  window on top of the global form's pin.
* the per-style link metric ceilings, including that MAX_WIDE_LINK_METRIC and
  ISIS_WIDE_METRIC_INFINITY are the same number on purpose, and that yang
  refuses an out-of-range metric or a metric-style switch that would put one
  out of range rather than letting isisd truncate it on the wire.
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
DEFAULT_METRIC = 10  # DEFAULT_CIRCUIT_METRIC, the unprovisioned fallback
MAX_NARROW = 63  # MAX_NARROW_LINK_METRIC, the ceiling for a typed metric
MAX_WIDE = 16777214  # MAX_WIDE_LINK_METRIC == ISIS_WIDE_METRIC_INFINITY

# isisd/isis_tlvs.h. What a high-metric policy writes under "metric-style
# transition" - to both metric arrays, the upstream dual write. Distinct from
# MAX_NARROW (63): 63 is a legal narrow metric and under "metric-style narrow"
# it is what the policy pins. Under transition 62 is used for the narrow and
# the wide TLV alike, so the plain SPF pass still treats the link as merely
# expensive while LFA excludes it, and a wide-scale reader prices it cheap.
NARROW_INFINITY = 62  # ISIS_NARROW_METRIC_INFINITY

R1_LSP = "0000.0000.0011.00-00"
R2_LSP = "0000.0000.0012.00-00"

ROUTERS = ["r1", "r2"]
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

IFACE_METRIC_RE = re.compile(r"^\s*Metric:\s+(\d+)", re.MULTILINE)
IFACE_METRIC_SOURCE_RE = re.compile(r"^\s*Metric source:\s+(\S+)", re.MULTILINE)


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
            "configure terminal\nrouter isis 1\n{}\n".format(
                "\n".join(" " + c for c in commands)
            )
        )


def interface_config(*commands):
    for rname, ifname in LINKS:
        get_topogen().gears[rname].vtysh_cmd(
            "configure terminal\ninterface {}\n{}\n".format(
                ifname, "\n".join(" " + c for c in commands)
            )
        )


def baseline(
    style="wide", metric_maximum=False, metric=None, advertise_high_metrics=False
):
    """
    Put both routers into a known metric state.

    Every test calls this rather than inheriting the previous test's leftovers,
    so the file can be run one test at a time.

    The order matters: the policy leaves are cleared first, then the style is
    switched, and only then is a switch re-enabled. Enabling one before the
    switch would pin the old style's value and, because a style change does not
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
    if advertise_high_metrics:
        area_config("advertise-high-metrics")
    if metric is not None:
        interface_config("isis metric {}".format(metric))


def parse_reachability_metrics(output):
    """
    Turn 'show isis database detail' into {family: {target: metric}}.

    Only the Level-1 section is parsed. 'show isis database' has no level
    filter (show_database() in isisd/isisd.c), so the reply carries both level
    databases under the
    same LSP ID; these circuits are level-1 only, and letting the Level-2
    section through would overwrite the values under test with ones built from
    the untouched level-2 metric array.
    """
    families = {}

    level2 = output.find("IS-IS Level-2 link-state database:")
    if level2 != -1:
        output = output[:level2]

    for line in output.splitlines():
        for family, pattern in REACHABILITY_PATTERNS:
            match = pattern.match(line)
            if not match:
                continue
            families.setdefault(family, {})[match.group(1)] = int(match.group(2))
            break

    return families


def reachability_metrics(rname, lsp_id):
    router = get_topogen().gears[rname]
    return parse_reachability_metrics(
        router.vtysh_cmd("show isis database detail {}".format(lsp_id))
    )


def expect_metrics(expected):
    """
    Poll both routers until every named TLV family carries the expected metric.

    `expected` maps family to value. Only the families named are checked, so a
    caller can assert on the narrow family alone under wide metric-style.
    """
    lsp_ids = {"r1": R1_LSP, "r2": R2_LSP}

    def check():
        problems = []
        for rname in ROUTERS:
            families = reachability_metrics(rname, lsp_ids[rname])
            for family, value in expected.items():
                entries = families.get(family)
                if not entries:
                    problems.append(
                        "{} {}: no reachability entries, LSP has {}".format(
                            rname, family, sorted(families)
                        )
                    )
                    continue
                for target, actual in entries.items():
                    if actual != value:
                        problems.append(
                            "{} {} {}: metric {}, expected {}".format(
                                rname, family, target, actual, value
                            )
                        )
        return problems or None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def expect_metric_at_most(family, maximum):
    """Poll until no entry in `family` exceeds `maximum` on either router."""
    lsp_ids = {"r1": R1_LSP, "r2": R2_LSP}

    def check():
        problems = []
        for rname in ROUTERS:
            entries = reachability_metrics(rname, lsp_ids[rname]).get(family, {})
            if not entries:
                problems.append("{}: no {} reachability entries".format(rname, family))
            for target, actual in entries.items():
                if actual > maximum:
                    problems.append(
                        "{} {} {}: metric {} exceeds {}".format(
                            rname, family, target, actual, maximum
                        )
                    )
        return problems or None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def expect_interface_metric(metric, source):
    def check():
        problems = []
        for rname in ROUTERS:
            output = get_topogen().gears[rname].vtysh_cmd("show isis interface detail")
            metrics = IFACE_METRIC_RE.findall(output)
            sources = IFACE_METRIC_SOURCE_RE.findall(output)

            if not metrics:
                problems.append("{}: no Metric line".format(rname))
            elif metrics != [str(metric)] * len(metrics):
                problems.append(
                    "{}: metric {}, expected {}".format(rname, metrics, metric)
                )
            if not sources:
                problems.append("{}: no Metric source line".format(rname))
            elif sources != [source] * len(sources):
                problems.append(
                    "{}: metric-source {}, expected {}".format(rname, sources, source)
                )
        return problems or None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def expect_overload_bit(expected):
    def check():
        problems = []
        for rname, lsp_id in (("r1", R1_LSP), ("r2", R2_LSP)):
            output = get_topogen().gears[rname].vtysh_cmd(
                "show isis database {}".format(lsp_id)
            )
            output = output.split("IS-IS Level-2 link-state database:")[0]
            flags = re.search(r"\.00-00\s+.*\d/\d/([01])\s*$", output, re.MULTILINE)
            if flags is None or int(flags.group(1)) != expected:
                problems.append(
                    "{}: expected OL {}:\n{}".format(rname, expected, output)
                )
        return problems or None

    return topotest.run_and_expect(check, None, count=30, wait=0.5)


def assert_converged(result, problems, what):
    assert result, "{}: {}".format(what, problems)


#
# Tests
#


def test_adjacency_up():
    logger.info("Test: baseline wide metric-style, nothing configured")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    result, problems = expect_metrics({"wide-is": DEFAULT_METRIC})
    assert_converged(
        result, problems, "adjacency did not come up at the default metric"
    )


def test_unconfigured_metric_falls_back_to_the_runtime_default():
    logger.info("Test: switch off, no interface metric -> 10, source 'default'")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    result, problems = expect_metrics(
        {"wide-is": DEFAULT_METRIC, "ipv6": DEFAULT_METRIC}
    )
    assert_converged(result, problems, "wide fallback")

    result, problems = expect_interface_metric(DEFAULT_METRIC, "default")
    assert_converged(result, problems, "metric-source")


def test_default_metric_maximum_wide():
    logger.info("Test: switch on under wide -> MAX_WIDE_LINK_METRIC")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True)
    result, problems = expect_metrics({"wide-is": MAX_WIDE, "ipv6": MAX_WIDE})
    assert_converged(result, problems, "wide maximum")

    # The switch gets its own label: it is a different fallback from the yang
    # default, and reporting both as "default" would contradict the number
    # printed above it.
    result, problems = expect_interface_metric(MAX_WIDE, "default-metric-maximum")
    assert_converged(result, problems, "metric-source")


def test_explicit_metric_wins_over_the_switch():
    logger.info("Test: switch on plus an explicit metric -> the explicit metric")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True, metric=25)
    result, problems = expect_metrics({"wide-is": 25, "ipv6": 25})
    assert_converged(result, problems, "configured metric")

    result, problems = expect_interface_metric(25, "configured")
    assert_converged(result, problems, "metric-source")


def test_explicit_metric_equal_to_the_default_wins_over_default_metric_maximum():
    """
    A typed metric that happens to equal the unprovisioned fallback still wins.

    Each metric leaf is optional and carries no schema default, so a level is in
    running_config exactly when an operator typed "isis metric" for it, and its
    absence is what marks that level unprovisioned. Before that, both states were
    two leaves holding 10, and lyd_is_default() - which compares values rather
    than reading the LYD_DEFAULT flag - could not tell them apart. Gating
    default-metric-maximum on that test silently dropped the typed 10 and
    advertised the area maximum, with metric-source reporting
    "default-metric-maximum", so the show output stayed self-consistent and left
    nothing to debug from. The same ambiguity also hid the line from "show
    running-config", so "write memory" lost it.

    The second half is what makes this a provenance test rather than a value
    test: dropping the check altogether would pass the first half and fail here,
    because an untyped metric still has to fall back to the maximum.
    """
    logger.info(
        "Test: default-metric-maximum plus 'isis metric 10' -> 10, not the maximum"
    )
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True, metric=DEFAULT_METRIC)
    result, problems = expect_metrics(
        {"wide-is": DEFAULT_METRIC, "ipv6": DEFAULT_METRIC}
    )
    assert_converged(result, problems, "configured metric equal to the default")

    result, problems = expect_interface_metric(DEFAULT_METRIC, "configured")
    assert_converged(result, problems, "metric-source")

    running = tgen.gears["r1"].vtysh_cmd("show running-config")
    assert "isis metric 10" in running, (
        "a hand-typed metric equal to the fallback must survive "
        "'write memory': {}".format(running)
    )

    interface_config("no isis metric")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "fallback after removal")

    result, problems = expect_interface_metric(MAX_WIDE, "default-metric-maximum")
    assert_converged(result, problems, "metric-source after removal")

    running = tgen.gears["r1"].vtysh_cmd("show running-config")
    assert "isis metric" not in running, (
        "an unprovisioned interface must not print a metric line: {}".format(running)
    )


def test_removing_the_explicit_metric_falls_back_to_the_maximum():
    logger.info("Test: 'no isis metric' under the switch -> back to the maximum")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True, metric=25)
    result, problems = expect_metrics({"wide-is": 25})
    assert_converged(result, problems, "configured metric")

    # "no isis metric" destroys the metric container, which is what marks the
    # interface unprovisioned; the destroy callback re-applies the area maximum.
    interface_config("no isis metric")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "fallback after removal")

    result, problems = expect_interface_metric(MAX_WIDE, "default-metric-maximum")
    assert_converged(result, problems, "metric-source")


def test_default_metric_maximum_transition():
    logger.info("Test: switch on under transition -> 62 on both scales")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Transition is the upstream dual write: both metric arrays get the narrow
    # infinity 62, so TLV 2, TLV 22 and TLV 236 all carry 62. On the narrow
    # scale 62 is the infinity, but a narrow SPF pass still treats it as an
    # ordinary cost; a wide-scale reader prices 62 as a cheap link.
    baseline(metric_maximum=True, style="transition")
    result, problems = expect_metrics({"narrow-is": 62, "wide-is": 62, "ipv6": 62})
    assert_converged(result, problems, "transition high metric")

    # Under transition the Metric line follows circuit->te_metric, now 62 too.
    result, problems = expect_interface_metric(62, "default-metric-maximum")
    assert_converged(result, problems, "metric-source")


def test_default_metric_maximum_narrow():
    logger.info("Test: switch on under narrow -> 63 on both scales")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True, style="narrow")
    # Under narrow the link is expensive but not excluded: 63 is the largest
    # legal narrow metric. The pin writes both arrays to 63, matching the
    # upstream FRR dual write, so TLV 236 (wide format, no narrow counterpart)
    # carries 63 too; a wide-scale reader prices that as a cheap link. A
    # narrow SPF pass still routes over the link when it is the only path.
    result, problems = expect_metrics(
        {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "narrow high metric")

    # Under narrow the Metric line follows circuit->metric, not te_metric.
    result, problems = expect_interface_metric(MAX_NARROW, "default-metric-maximum")
    assert_converged(result, problems, "metric-source")


def test_switching_off_default_metric_maximum_restores_the_runtime_default():
    logger.info("Test: 'no default-metric-maximum' -> 10 again")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True)
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "switch on")

    area_config("no default-metric-maximum")
    result, problems = expect_metrics({"wide-is": DEFAULT_METRIC})
    assert_converged(result, problems, "switch off")

    result, problems = expect_interface_metric(DEFAULT_METRIC, "default")
    assert_converged(result, problems, "metric-source")


def test_switching_off_default_metric_maximum_keeps_an_explicit_metric():
    """
    Turning default-metric-maximum off must not touch a typed metric.

    isis_area_circuit_config_metric_restore() re-derives every bound circuit
    from configuration when the switch goes off. For an unprovisioned interface
    that has to land on DEFAULT_CIRCUIT_METRIC, which the previous test covers;
    for a provisioned one it has to land on the typed value. This is the same
    ambiguity from the other direction - a restore that wrongly fell back to
    the default would move 25 to 10, and would be invisible for an interface
    typed as 10 except through metric-source.

    So the value is asserted with 25 and the provenance with 10.
    """
    logger.info("Test: 'no default-metric-maximum' keeps a typed metric")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True, metric=25)
    result, problems = expect_metrics({"wide-is": 25})
    assert_converged(result, problems, "typed metric under the switch")

    area_config("no default-metric-maximum")
    result, problems = expect_metrics({"wide-is": 25})
    assert_converged(result, problems, "typed metric survives the switch going off")

    result, problems = expect_interface_metric(25, "configured")
    assert_converged(result, problems, "metric-source")

    baseline(metric_maximum=True, metric=DEFAULT_METRIC)
    area_config("no default-metric-maximum")
    result, problems = expect_metrics({"wide-is": DEFAULT_METRIC})
    assert_converged(result, problems, "a typed 10 survives too")

    result, problems = expect_interface_metric(DEFAULT_METRIC, "configured")
    assert_converged(
        result, problems, "metric-source still names it configured, not default"
    )


def test_advertise_high_metrics_overrides_configuration():
    logger.info("Test: advertise-high-metrics beats a configured metric")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric=25)
    result, problems = expect_metrics({"wide-is": 25})
    assert_converged(result, problems, "configured metric")

    area_config("advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "advertise-high-metrics")

    result, problems = expect_interface_metric(MAX_WIDE, "advertise-high-metrics")
    assert_converged(result, problems, "metric-source")

    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": 25})
    assert_converged(result, problems, "restore after advertise-high-metrics")

    result, problems = expect_interface_metric(25, "configured")
    assert_converged(result, problems, "metric-source after restore")


def test_advertise_high_metrics_narrow_families():
    logger.info("Test: advertise-high-metrics under narrow -> 63 on both scales")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="narrow")
    result, problems = expect_metrics({"narrow-is": DEFAULT_METRIC})
    assert_converged(result, problems, "narrow baseline")

    area_config("advertise-high-metrics")
    result, problems = expect_metrics(
        {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "narrow high metric")

    result, problems = expect_interface_metric(MAX_NARROW, "advertise-high-metrics")
    assert_converged(result, problems, "metric-source under narrow")

    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"narrow-is": DEFAULT_METRIC})
    assert_converged(result, problems, "restore under narrow")
    result, problems = expect_interface_metric(DEFAULT_METRIC, "default")
    assert_converged(result, problems, "metric-source after lifting on narrow")

    baseline()


def test_advertise_high_metrics_transition_families():
    logger.info("Test: advertise-high-metrics under transition -> 62 on both scales")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="transition")
    area_config("advertise-high-metrics")
    result, problems = expect_metrics(
        {"narrow-is": NARROW_INFINITY, "wide-is": NARROW_INFINITY, "ipv6": NARROW_INFINITY}
    )
    assert_converged(result, problems, "transition high metric")

    result, problems = expect_interface_metric(NARROW_INFINITY, "advertise-high-metrics")
    assert_converged(result, problems, "metric-source under transition")

    area_config("no advertise-high-metrics")
    result, problems = expect_metrics(
        {"narrow-is": DEFAULT_METRIC, "wide-is": DEFAULT_METRIC}
    )
    assert_converged(result, problems, "restore under transition")

    baseline()


def test_metric_style_switch_does_not_repin_advertise_high_metrics():
    """
    A metric-style switch under a pin must not leave one family stale.

    The values pinned under wide are 62 / 16777214. Switching style only
    changes which array the outgoing TLVs read; nothing is re-derived, which is
    what lets the switch work even though the narrow ceiling is far below the
    pinned wide value. Toggling the policy is what re-derives the new style's
    values.
    """
    logger.info("Test: metric-style changes under advertise-high-metrics")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    area_config("advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "wide pin")

    # Narrow style: the pinned narrow array (62) goes out in TLV 2, and TLV 236
    # still carries the pinned wide array (16777214).
    area_config("metric-style narrow")
    result, problems = expect_metrics({"narrow-is": 62, "ipv6": MAX_WIDE})
    assert_converged(result, problems, "narrow view of the wide pin")
    result, problems = expect_interface_metric(62, "advertise-high-metrics")
    assert_converged(result, problems, "metric-source under narrow")

    area_config("metric-style transition")
    result, problems = expect_metrics(
        {"narrow-is": 62, "wide-is": MAX_WIDE, "ipv6": MAX_WIDE}
    )
    assert_converged(result, problems, "transition view of the wide pin")
    result, problems = expect_interface_metric(MAX_WIDE, "advertise-high-metrics")
    assert_converged(result, problems, "metric-source under transition")

    area_config("metric-style wide")
    result, problems = expect_metrics({"wide-is": MAX_WIDE, "ipv6": MAX_WIDE})
    assert_converged(result, problems, "wide pin again")
    result, problems = expect_interface_metric(MAX_WIDE, "advertise-high-metrics")
    assert_converged(result, problems, "metric-source back under wide")

    # Lifting the pin on a narrow area has to restore the narrow-scale default.
    area_config("metric-style narrow")
    result, problems = expect_metrics({"narrow-is": 62})
    assert_converged(result, problems, "narrow view before lifting")

    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"narrow-is": DEFAULT_METRIC})
    assert_converged(result, problems, "restore on a narrow area")
    result, problems = expect_interface_metric(DEFAULT_METRIC, "default")
    assert_converged(result, problems, "metric-source after lifting on narrow")

    baseline()


def test_metric_style_switch_does_not_repin_default_metric_maximum():
    """
    The same characterization for default-metric-maximum, starting from narrow.

    Narrow pins 63 / 63 (the upstream dual write), so transition and wide keep
    advertising 63 on both scales until the switch is toggled - and then the
    re-derived wide value is 16777214, not 63.
    """
    logger.info("Test: metric-style changes under default-metric-maximum")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="narrow", metric_maximum=True)
    result, problems = expect_metrics(
        {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "narrow pin")

    area_config("metric-style transition")
    result, problems = expect_metrics(
        {"narrow-is": MAX_NARROW, "wide-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "transition view of the narrow pin")

    area_config("metric-style wide")
    result, problems = expect_metrics(
        {"wide-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "wide view of the narrow pin")

    # Toggling re-derives under the current style.
    area_config("no default-metric-maximum")
    result, problems = expect_metrics({"wide-is": DEFAULT_METRIC})
    assert_converged(result, problems, "switch off")
    area_config("default-metric-maximum")
    result, problems = expect_metrics({"wide-is": MAX_WIDE, "ipv6": MAX_WIDE})
    assert_converged(result, problems, "switch back on under wide")
    result, problems = expect_interface_metric(MAX_WIDE, "default-metric-maximum")
    assert_converged(result, problems, "metric-source after re-deriving")

    baseline()


def test_narrow_policy_stack_with_typed_metric():
    """
    Both switches, a typed metric, and step-by-step removal, under narrow.

    The precedence is policy > typed metric > default-metric-maximum > 10, and
    a typed metric under a live policy is recorded in configuration without
    reaching the wire.
    """
    logger.info("Test: narrow policy stack with a typed metric")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="narrow", metric_maximum=True)
    result, problems = expect_metrics(
        {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "switch alone")

    area_config("advertise-high-metrics")
    result, problems = expect_metrics(
        {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "policy on top of the switch")
    result, problems = expect_interface_metric(MAX_NARROW, "advertise-high-metrics")
    assert_converged(result, problems, "the policy is in charge")

    interface_config("isis metric 30")
    result, problems = expect_metrics({"narrow-is": MAX_NARROW})
    assert_converged(result, problems, "a typed metric must not lift the pin")
    running = tgen.gears["r1"].vtysh_cmd("show running-config")
    assert "isis metric 30" in running, running

    area_config("no default-metric-maximum")
    result, problems = expect_metrics({"narrow-is": MAX_NARROW})
    assert_converged(result, problems, "the policy still holds")

    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"narrow-is": 30, "ipv6": 30})
    assert_converged(result, problems, "the typed metric applies once unpinned")
    result, problems = expect_interface_metric(30, "configured")
    assert_converged(result, problems, "metric-source after the pin is lifted")

    area_config("default-metric-maximum")
    result, problems = expect_metrics({"narrow-is": 30})
    assert_converged(result, problems, "an explicit metric outranks the switch")

    interface_config("no isis metric")
    result, problems = expect_metrics(
        {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert_converged(result, problems, "removal falls back to the switch")
    result, problems = expect_interface_metric(MAX_NARROW, "default-metric-maximum")
    assert_converged(result, problems, "metric-source after removal")

    baseline()


def test_transition_policy_stack_with_typed_metric():
    logger.info("Test: transition policy stack with a typed metric")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="transition", metric_maximum=True)
    result, problems = expect_metrics(
        {"narrow-is": NARROW_INFINITY, "wide-is": NARROW_INFINITY, "ipv6": NARROW_INFINITY}
    )
    assert_converged(result, problems, "switch alone")

    area_config("advertise-high-metrics")
    result, problems = expect_metrics(
        {"narrow-is": NARROW_INFINITY, "wide-is": NARROW_INFINITY, "ipv6": NARROW_INFINITY}
    )
    assert_converged(result, problems, "policy on top of the switch")
    result, problems = expect_interface_metric(NARROW_INFINITY, "advertise-high-metrics")
    assert_converged(result, problems, "the policy is in charge")

    interface_config("isis metric 30")
    result, problems = expect_metrics({"wide-is": NARROW_INFINITY})
    assert_converged(result, problems, "a typed metric must not lift the pin")

    area_config("no default-metric-maximum")
    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": 30, "narrow-is": 30})
    assert_converged(result, problems, "the typed metric applies once unpinned")

    interface_config("no isis metric")
    result, problems = expect_metrics({"wide-is": DEFAULT_METRIC})
    assert_converged(result, problems, "removal falls back to the default")

    baseline()


def test_transition_to_narrow_stack_after_style_change():
    """
    Enabling order reversed, then a style change while both switches are on.

    The style change does not re-pin: the transition pin (62 on both scales)
    keeps advertising 62 in the narrow view until the policy is lifted, at
    which point the typed metric applies.
    """
    logger.info("Test: switch first, policy second, then transition -> narrow")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="transition", metric_maximum=True)
    area_config("advertise-high-metrics")
    result, problems = expect_metrics(
        {"narrow-is": NARROW_INFINITY, "wide-is": NARROW_INFINITY}
    )
    assert_converged(result, problems, "both switches in the other order")

    interface_config("isis metric 30")
    result, problems = expect_metrics({"narrow-is": NARROW_INFINITY})
    assert_converged(result, problems, "typed metric stays off the wire")

    area_config("metric-style narrow")
    # No re-pin: both pinned arrays already hold 62, so the narrow TLV and
    # TLV 236 both carry it after the switch.
    result, problems = expect_metrics(
        {"narrow-is": NARROW_INFINITY, "ipv6": NARROW_INFINITY}
    )
    assert_converged(result, problems, "no re-pin on the way to narrow")

    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"narrow-is": 30, "ipv6": 30})
    assert_converged(result, problems, "typed metric applies after lifting")

    area_config("no default-metric-maximum")
    result, problems = expect_metrics({"narrow-is": 30})
    assert_converged(result, problems, "typed metric survives the switch going off")

    baseline()


@pytest.mark.parametrize("metric", [None, 30], ids=["default", "configured"])
def test_overload_holds_the_metric_after_no_advertise_high_metrics(metric):
    """
    The state-desync regression, and the precedence of the two forms.

    Both advertise-high-metrics forms are legal at once: the overload-bit one
    adds a startup window and an overload bit, the global one is a plain pin.
    While both are configured the global form owns the circuits, so turning it
    off must hand them to the overload form rather than to configuration - and
    area->advertise_high_metrics must still track the requested value. If it
    stays stale-true, clearing the overload bit later skips its own restore,
    because isis_area_overload_bit_set() only restores what no policy still
    owns, and the area is stuck at the maximum forever.

    The metric-source label is what makes the handover visible: it names the
    global form while that flag is set and the overload form once it is not, so
    step three proves the flag was cleared at the same time as it proves the
    pin survived.
    """
    logger.info("Test: advertise-high-metrics under an active overload")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expected_metric = DEFAULT_METRIC if metric is None else metric
    expected_source = "default" if metric is None else "configured"
    baseline(metric=metric)
    area_config("advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "advertise-high-metrics on")

    area_config("set-overload-bit advertise-high-metrics")
    result, problems = expect_interface_metric(MAX_WIDE, "advertise-high-metrics")
    assert_converged(result, problems, "the global form still names the pin")

    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "overload must keep holding the metric up")

    result, problems = expect_interface_metric(MAX_WIDE, "overload")
    assert_converged(result, problems, "source handed over to overload")

    result, problems = expect_overload_bit(1)
    assert_converged(result, problems, "overload bit before clearing")

    area_config("no set-overload-bit")
    result, problems = expect_metrics(
        {"wide-is": expected_metric, "wide-ip": expected_metric, "ipv6": expected_metric}
    )
    assert_converged(result, problems, "clearing the overload pin must restore")

    result, problems = expect_interface_metric(expected_metric, expected_source)
    assert_converged(result, problems, "metric-source after clearing overload")
    result, problems = expect_overload_bit(0)
    assert_converged(result, problems, "overload bit after clearing")
    for rname in ROUTERS:
        running = tgen.gears[rname].vtysh_cmd("show running-config")
        assert not re.search(r"^\s*set-overload-bit\b", running, re.MULTILINE), running

    # Behavioural check of the same clearing: a plain "set-overload-bit" carries
    # no high-metric policy. If the short clear had left the overload
    # advertise-high-metrics leaf behind, isis_circuit_area_high_metric_active()
    # would pin again on this line; the metric has to stay at its own value.
    area_config("set-overload-bit")
    result, problems = expect_metrics({"wide-is": expected_metric})
    assert_converged(
        result, problems, "a plain overload must not resurrect the high metric"
    )
    result, problems = expect_overload_bit(1)
    assert_converged(result, problems, "the plain overload raises its bit")
    area_config("no set-overload-bit")
    result, problems = expect_overload_bit(0)
    assert_converged(result, problems, "and taking it down again")

    # And re-enabling must work again, which a stale flag also prevents via the
    # early return in isis_area_advertise_high_metrics_set().
    area_config("advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "advertise-high-metrics re-enable")

    baseline()


def test_interface_metric_typed_while_pinned_does_not_take_effect():
    """
    Precedence: advertise-high-metrics beats a metric typed afterwards.

    The northbound callback for "isis metric" used to write the circuit arrays
    unconditionally, so configuring an interface under an active
    advertise-high-metrics silently unpinned that one link while "show isis
    instance" still reported the policy as Enabled. The typed value belongs in
    the configuration - it has to survive so the restore on the way down can use
    it - but not on the wire.
    """
    logger.info("Test: an interface metric typed under a pin stays off the wire")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    result, problems = expect_interface_metric(DEFAULT_METRIC, "default")
    assert_converged(result, problems, "unconfigured baseline")

    area_config("advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "advertise-high-metrics on")

    interface_config("isis metric 30")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "a typed metric must not lift the pin")

    result, problems = expect_interface_metric(MAX_WIDE, "advertise-high-metrics")
    assert_converged(result, problems, "metric-source under the pin")

    interface_config("no isis metric")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "removing the metric must not lift the pin")

    # The value typed while pinned is still in the configuration, so lifting the
    # policy has to honour it rather than fall back to a default.
    interface_config("isis metric 30")
    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": 30})
    assert_converged(result, problems, "the typed metric applies once unpinned")

    result, problems = expect_interface_metric(30, "configured")
    assert_converged(result, problems, "metric-source after the pin is lifted")

    baseline()


def test_advertise_high_metrics_outranks_default_metric_maximum():
    """
    Precedence with both area switchs on: advertise-high-metrics, then the
    interface metric, then default-metric-maximum.

    The policy and the switch resolve to the same number, so the value alone
    cannot show which tier won - metric-source is what distinguishes them, and
    lifting only the policy has to leave the switch in charge rather than dropping
    the link back to DEFAULT_CIRCUIT_METRIC.
    """
    logger.info("Test: advertise-high-metrics over default-metric-maximum")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True)
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "default-metric-maximum alone")

    result, problems = expect_interface_metric(MAX_WIDE, "default-metric-maximum")
    assert_converged(result, problems, "the switch names itself as the source")

    area_config("advertise-high-metrics")
    interface_config("isis metric 30")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "a typed metric under both switchs")

    result, problems = expect_interface_metric(MAX_WIDE, "advertise-high-metrics")
    assert_converged(result, problems, "the policy, not the switch, is in charge")

    interface_config("no isis metric")
    area_config("no advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "the switch keeps the maximum after the pin")

    result, problems = expect_interface_metric(MAX_WIDE, "default-metric-maximum")
    assert_converged(result, problems, "back to the switch as the source")

    baseline()


def test_overload_pin_holds_against_a_typed_interface_metric():
    """
    The overload variant of the policy pins through the same predicate, so it has
    to resist an interface metric the same way. Upstream's guard only tested
    advertise_high_metrics and left this path open. The on-startup form is the
    same code with a timer deciding when the pin ends, and its expiry restores
    through isis_circuit_metric_config_get_and_set().
    """
    logger.info("Test: the overload pin resists a typed interface metric")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline()
    area_config("set-overload-bit advertise-high-metrics")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "overload pin on")

    interface_config("isis metric 30")
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "a typed metric must not lift the overload pin")

    result, problems = expect_interface_metric(MAX_WIDE, "overload")
    assert_converged(result, problems, "metric-source under the overload pin")

    area_config("no set-overload-bit")
    result, problems = expect_metrics({"wide-is": 30})
    assert_converged(result, problems, "the typed metric applies once overload ends")

    result, problems = expect_interface_metric(30, "configured")
    assert_converged(result, problems, "metric-source after the overload ends")

    baseline()


def test_narrow_metric_above_the_ceiling_never_reaches_the_wire():
    logger.info("Test: 'isis metric 64' under narrow stays off the wire")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # TLV 2 carries the metric in a single byte and only 0-63 is a legal narrow
    # default metric, so isis_circuit_metric_set() rejects anything above
    # MAX_NARROW_LINK_METRIC while oldmetric is set.
    baseline(style="narrow", metric=30)
    result, problems = expect_metrics({"narrow-is": 30})
    assert_converged(result, problems, "narrow baseline")

    interface_config("isis metric 64")
    result, problems = expect_metric_at_most("narrow-is", MAX_NARROW)
    assert_converged(result, problems, "narrow ceiling")

    baseline()


def test_out_of_range_metric_is_reported_to_the_operator():
    """
    An out-of-range 'isis metric' must be refused where the operator can see it.

    yang rejects it before any isisd callback runs: both metric leaves carry
    range "0..16777214" plus a must condition requiring ". < 64" unless the
    instance's metric-style is 'wide'. Under narrow metric-style, 64 therefore
    fails validation, the commit is refused with the validation errors printed
    after it, and the value never reaches running-config.

    The isis_circuit_metric_set() range checks that the modify callbacks
    discard the ferr of are unreachable for exactly this reason - yang mirrors
    both boundaries. They stay as defence in depth should the must condition
    ever be relaxed.
    """
    logger.info("Test: out-of-range metric must be rejected visibly")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(style="narrow", metric=30)
    result, problems = expect_metrics({"narrow-is": 30})
    assert_converged(result, problems, "narrow baseline")

    # vtysh echoes back every command it is fed, so a non-empty reply proves
    # nothing. "Configuration failed" is what nb_cli_classic_commit() prints
    # when it refuses a transaction; isis_sr_topo1 asserts on the same marker.
    # Separate -c arguments keep vtysh in a single invocation so the interface
    # node stays in context.
    output = (
        get_topogen()
        .gears["r1"]
        .cmd('vtysh -c "conf t" -c "interface r1-eth0" -c "isis metric 64"')
    )
    markers = ("Configuration failed", "Failed to edit configuration")
    no_error = "vtysh reported no failure for 'isis metric 64':\n{}".format(output)
    assert any(marker in output for marker in markers), no_error

    running = get_topogen().gears["r1"].vtysh_cmd("show running-config")
    leaked = "rejected value was still committed to running config"
    assert "isis metric 64" not in running, leaked

    # The refused value must not have reached the advertised LSP either.
    result, problems = expect_metrics({"narrow-is": 30})
    assert_converged(result, problems, "metric unchanged after the rejection")

    baseline()


def test_wide_metric_accepts_the_infinity_value():
    """
    The largest configurable wide metric is still a legal configuration.

    This fork sets MAX_WIDE_LINK_METRIC to 0xFFFFFE, the same number as
    ISIS_WIDE_METRIC_INFINITY, and yang caps both metric leaves at
    range "0..16777214" to match. isis_circuit_metric_set() rejects metric >
    MAX_WIDE_LINK_METRIC rather than >=, so the ceiling value itself stays
    legal. In the plain SPF pass the link is still usable as an expensive
    last-resort path; only LFA reads the infinity flag and skips it as a
    candidate. Upstream keeps MAX_WIDE_LINK_METRIC at 0xFFFFFF and drops such
    an adjacency from its plain SPF pass - a known difference, not replicated
    here.
    """
    logger.info("Test: 'isis metric 16777214' is a legal configuration")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric=MAX_WIDE)
    result, problems = expect_metrics({"wide-is": MAX_WIDE, "ipv6": MAX_WIDE})
    assert_converged(result, problems, "maximum as an explicit metric")

    result, problems = expect_interface_metric(MAX_WIDE, "configured")
    assert_converged(result, problems, "metric-source")

    baseline()


def test_style_change_is_refused_while_a_metric_exceeds_the_narrow_ceiling():
    """
    Switching to narrow must be refused rather than silently truncate.

    nb_candidate_validate_yang() runs lyd_validate_all() over the whole
    candidate tree, not just the changed nodes, so committing metric-style
    re-evaluates the must condition on every interface metric leaf. A metric
    above 63 therefore blocks the switch to narrow outright.

    The truncation this test was originally written to catch is unreachable
    through the CLI as a result: isis_tlvs_add_oldstyle_reach() packs TLV 2 with
    a single stream_putc(), but no value large enough to overflow it can reach a
    narrow area by configuration. isis_area_metricstyle_set() does no
    re-validation of its own, so that must condition is the only thing standing
    between a wide metric and a truncated narrow TLV - relaxing it without
    adding a check in the callback would make the truncation live.
    """
    logger.info("Test: wide -> narrow is refused while a metric exceeds 63")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric=MAX_WIDE)
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "wide baseline")

    output = (
        get_topogen()
        .gears["r1"]
        .cmd('vtysh -c "conf t" -c "router isis 1" -c "metric-style narrow"')
    )
    accepted = "'metric-style narrow' went through with a metric of {}".format(MAX_WIDE)
    assert "Configuration failed" in output, "{}:\n{}".format(accepted, output)

    # The refusal must leave the area wide and still advertising the ceiling.
    result, problems = expect_metrics({"wide-is": MAX_WIDE})
    assert_converged(result, problems, "still wide after the refusal")

    # Lowering the metric below the narrow ceiling lets the same switch through.
    baseline(metric=30)
    area_config("metric-style narrow")
    result, problems = expect_metrics({"narrow-is": 30})
    assert_converged(result, problems, "narrow once the metric fits")

    baseline()


def test_isisd_survived_every_absent_leaf_path():
    """
    The abort guard, asserted directly.

    Every transition above re-derived circuit metrics with no "isis metric"
    configured anywhere. Before the yang_dnode_exists() probe, any one of them
    aborted isisd through YANG_DNODE_GET_ASSERT. If the daemon had died the
    earlier polls would have timed out rather than converged, but say so
    explicitly here so the failure names its own cause.
    """
    logger.info("Test: both isisd processes are still alive")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    baseline(metric_maximum=True, style="transition")
    result, problems = expect_metrics(
        {"narrow-is": NARROW_INFINITY, "wide-is": NARROW_INFINITY}
    )
    assert_converged(result, problems, "transition high metric with no metric leaf")
    for rname in ROUTERS:
        router = get_topogen().gears[rname]

        # A daemon that aborted on the absent metric leaf stops answering vtysh,
        # so name the cause instead of letting the earlier polls just time out.
        output = router.vtysh_cmd("show isis summary")
        assert "Area" in output, "{} isisd stopped answering vtysh".format(rname)

    baseline()


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

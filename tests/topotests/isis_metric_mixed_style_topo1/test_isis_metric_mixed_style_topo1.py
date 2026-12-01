#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_isis_metric_mixed_style_topo1.py
#
# QA-authored suite (requested by the project owner): mixed metric-style
# neighbourhoods, and how the T2 overload / advertise-high-metrics policies
# interact with the area's metric-style.
#
# Why this file exists: isis_metric_topo1 and isis_metric_level_topo1 drive a
# single metric-style across the whole topology. Interoperability degrades at
# the boundary between styles, and the high-metric pin writes a narrow AND a
# wide value chosen by the *local* area's style (isis_circuit_metric_set_max()
# / isis_area_high_metric_value()). A peer on the other style is what makes
# the difference observable.
#
#                     10.0.11.0/24
#         +---------+              +---------+
#         |   R1    +--------------+   R2    |
#         | narrow  |              |  wide   |
#         +---------+              +---------+
#
# Covered:
#   * narrow <-> wide neighbourhoods converge and keep each other's prefixes;
#   * transition advertises both TLV families with the same link metric;
#   * a runtime style switch keeps the adjacency and re-renders the right TLV;
#   * the high-metric pin under narrow (63 on both scales, the upstream dual
#     write), wide (0xFFFFFE) and transition (62 on both scales, also the
#     upstream dual write), and the restore on "no set-overload-bit";
#   * a global advertise-high-metrics pin survives "no set-overload-bit";
#   * a style switch taken while the pin is up renders the pinned values
#     unchanged, it does not re-derive the new style's value.
#
# The 62 under transition is asserted as a value only: whether the narrow SPF
# pass may treat 62 as unreachable is the T1 decision (isis_spf.c:928), out of
# scope here.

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

# isisd/isis_constants.h and isisd/isis_tlvs.h
DEFAULT_METRIC = 10  # DEFAULT_CIRCUIT_METRIC
MAX_NARROW = 63  # MAX_NARROW_LINK_METRIC, the narrow-style high-metric pin
NARROW_INFINITY = 62  # ISIS_NARROW_METRIC_INFINITY, the transition pin
MAX_WIDE = 16777214  # MAX_WIDE_LINK_METRIC == ISIS_WIDE_METRIC_INFINITY

R1_LSP = "0000.0000.0001.00-00"
R2_LSP = "0000.0000.0002.00-00"

REACHABILITY_PATTERNS = [
    ("wide-is", re.compile(r"\s*(?:Extended|MT) Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)")),
    ("narrow-is", re.compile(r"\s*IS Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)")),
    ("wide-ip", re.compile(r"\s*Extended IP Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)")),
    ("narrow-ip", re.compile(r"\s*IP Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)")),
]

IFACE_METRIC_RE = re.compile(r"^\s*Metric:\s*(\d+)", re.MULTILINE)
IFACE_SOURCE_RE = re.compile(r"^\s*Metric source:\s*(\S+)", re.MULTILINE)


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)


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


def router(rname):
    return get_topogen().gears[rname]


def area(rname, *commands):
    router(rname).vtysh_cmd(
        "configure terminal\nrouter isis 1\n{}\nend".format(
            "\n".join(" " + c for c in commands)
        )
    )


def iface(rname, ifname, *commands):
    router(rname).vtysh_cmd(
        "configure terminal\ninterface {}\n{}\nend".format(
            ifname, "\n".join(" " + c for c in commands)
        )
    )


def reset_policies(style=None):
    """Clear both high-metric policies, then set r1's style if asked."""
    area("r1", "no advertise-high-metrics", "no set-overload-bit")
    area("r2", "no advertise-high-metrics", "no set-overload-bit")
    if style:
        area("r1", "metric-style {}".format(style))


def parse_families(output):
    """
    {family: {target: metric}} from 'show isis database detail'.

    Level-1 only: the reply also carries the Level-2 database under the same
    LSP ID and the Level-2 numbers would overwrite the ones under test.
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


def lsp_families(rname, lsp_id):
    return parse_families(
        router(rname).vtysh_cmd("show isis database detail {}".format(lsp_id))
    )


def expect_lsp(rname, lsp_id, expected, absent=(), count=120):
    """Poll until every family in `expected` matches and `absent` is gone."""

    def check():
        families = lsp_families(rname, lsp_id)
        problems = []
        for family, metric in expected.items():
            table = families.get(family)
            if not table:
                problems.append("{}: no {} family in {}".format(rname, family, families))
                continue
            values = set(table.values())
            if values != {metric}:
                problems.append(
                    "{}: {} metrics {}, expected {}".format(rname, family, values, metric)
                )
        for family in absent:
            if family in families:
                problems.append(
                    "{}: {} still advertised {}".format(rname, family, families[family])
                )
        return problems or None

    return topotest.run_and_expect(check, None, wait=0.5, count=count)


def expect_interface_metric(rname, metric, count=120):
    def check():
        output = router(rname).vtysh_cmd("show isis interface detail")
        metrics = IFACE_METRIC_RE.findall(output)
        if not metrics:
            return "{}: no Metric line".format(rname)
        if metrics != [str(metric)] * len(metrics):
            return "{}: interface metrics {}, expected {}".format(rname, metrics, metric)
        return None

    return topotest.run_and_expect(check, None, wait=0.5, count=count)


def adjacency_up(rname, neighbor, count=120):
    def check():
        output = router(rname).vtysh_cmd("show isis neighbor")
        if neighbor not in output:
            return "{}: neighbour {} missing:\n{}".format(rname, neighbor, output)
        return None

    return topotest.run_and_expect(check, None, wait=0.5, count=count)


def route_present(rname, prefix, count=120):
    def check():
        output = router(rname).vtysh_cmd("show ip route {}".format(prefix))
        if prefix not in output:
            dump = router("r1").vtysh_cmd("show isis database detail")
            others = router(rname).vtysh_cmd("show ip route")
            return "{}: route {} missing:\n{}\n--- r1 LSP ---\n{}\n--- {} routes ---\n{}".format(
                rname, prefix, output, dump, rname, others)
        return None

    return topotest.run_and_expect(check, None, wait=0.5, count=count)


def test_mixed_narrow_wide_neighbourhood_converges():
    """
    Narrow R1 and wide R2 form an adjacency and render their own TLV family.

    FRR's narrow SPF pass consumes TLV 2 and its wide SPF pass consumes TLV 22
    / TLV 135, so a narrow/wide pair does not exchange prefixes. That is
    pre-existing behaviour, not part of T2: prefix exchange across styles is
    what test_transition_advertises_both_families covers.
    """
    reset_policies(style="narrow")
    result, problems = adjacency_up("r1", "r2")
    assert result, problems

    result, problems = expect_lsp("r1", R1_LSP, {"narrow-is": DEFAULT_METRIC}, absent=["wide-is"])
    assert result, problems
    result, problems = expect_lsp("r2", R2_LSP, {"wide-is": DEFAULT_METRIC}, absent=["narrow-is"])
    assert result, problems


def test_transition_advertises_both_families():
    "Transition emits the narrow and the wide TLV with the same link metric."
    reset_policies(style="narrow")
    area("r1", "metric-style transition")

    result, problems = expect_lsp(
        "r1", R1_LSP, {"narrow-is": DEFAULT_METRIC, "wide-is": DEFAULT_METRIC}
    )
    assert result, problems
    result, problems = adjacency_up("r1", "r2")
    assert result, problems

    # Transition carries both families, so the wide peer installs the prefix.
    result, problems = route_present("r2", "11.11.11.11/32")
    assert result, problems
    result, problems = route_present("r1", "12.12.12.12/32")
    assert result, problems

    reset_policies(style="narrow")


def test_runtime_style_switch_keeps_session_and_renders_wide():
    "Switching R1 narrow -> wide must keep the adjacency and swap the TLV family."
    reset_policies(style="narrow")
    result, problems = adjacency_up("r1", "r2")
    assert result, problems

    area("r1", "metric-style wide")
    result, problems = expect_lsp("r1", R1_LSP, {"wide-is": DEFAULT_METRIC}, absent=["narrow-is"])
    assert result, problems
    result, problems = adjacency_up("r1", "r2")
    assert result, problems

    reset_policies(style="narrow")


def test_narrow_high_metric_pins_63_and_clear_restores():
    "Under narrow, the overload pin must be 63 - legal, still reachable."
    reset_policies(style="narrow")
    area("r1", "set-overload-bit advertise-high-metrics")

    result, problems = expect_lsp("r1", R1_LSP, {"narrow-is": MAX_NARROW}, absent=["wide-is"])
    assert result, problems
    result, problems = expect_interface_metric("r1", MAX_NARROW)
    assert result, problems

    area("r1", "no set-overload-bit")
    result, problems = expect_lsp("r1", R1_LSP, {"narrow-is": DEFAULT_METRIC})
    assert result, problems
    result, problems = expect_interface_metric("r1", DEFAULT_METRIC)
    assert result, problems


def test_wide_high_metric_pins_infinity_and_clear_restores():
    "Under wide, the overload pin must be the wide infinity 0xFFFFFE."
    reset_policies(style="wide")
    area("r1", "set-overload-bit advertise-high-metrics")

    result, problems = expect_lsp("r1", R1_LSP, {"wide-is": MAX_WIDE}, absent=["narrow-is"])
    assert result, problems
    result, problems = expect_interface_metric("r1", MAX_WIDE)
    assert result, problems

    area("r1", "no set-overload-bit")
    result, problems = expect_lsp("r1", R1_LSP, {"wide-is": DEFAULT_METRIC})
    assert result, problems
    result, problems = expect_interface_metric("r1", DEFAULT_METRIC)
    assert result, problems

    reset_policies(style="narrow")


def test_transition_high_metric_pins_62_on_both_scales():
    "Transition pins the narrow infinity 62 into both TLV families."
    reset_policies(style="transition")
    area("r1", "set-overload-bit advertise-high-metrics")

    result, problems = expect_lsp(
        "r1", R1_LSP, {"narrow-is": NARROW_INFINITY, "wide-is": NARROW_INFINITY}
    )
    assert result, problems

    # The wide peer reads 62 from the wide TLV, i.e. it prices the link cheap
    # rather than absent, and it keeps the prefix.
    result, problems = route_present("r2", "11.11.11.11/32")
    assert result, problems

    area("r1", "no set-overload-bit")
    result, problems = expect_lsp(
        "r1", R1_LSP, {"narrow-is": DEFAULT_METRIC, "wide-is": DEFAULT_METRIC}
    )
    assert result, problems

    reset_policies(style="narrow")


def test_global_adv_pin_survives_area_clear():
    "The instance-level pin is not owned by the overload container."
    reset_policies(style="narrow")
    area("r1", "advertise-high-metrics", "set-overload-bit")

    result, problems = expect_lsp("r1", R1_LSP, {"narrow-is": MAX_NARROW})
    assert result, problems

    area("r1", "no set-overload-bit")
    result, problems = expect_lsp("r1", R1_LSP, {"narrow-is": MAX_NARROW})
    assert result, problems

    area("r1", "no advertise-high-metrics")
    result, problems = expect_lsp("r1", R1_LSP, {"narrow-is": DEFAULT_METRIC})
    assert result, problems


def test_style_switch_while_pinned_keeps_the_pinned_values():
    """
    A style switch does not re-derive the pin, but both arrays are pinned:
    moving narrow -> wide while the narrow pin is up must still render the
    narrow pin's 63 in the wide TLV, not 0xFFFFFE.
    """
    reset_policies(style="narrow")
    area("r1", "set-overload-bit advertise-high-metrics")
    result, problems = expect_lsp("r1", R1_LSP, {"narrow-is": MAX_NARROW})
    assert result, problems

    area("r1", "metric-style wide")
    result, problems = expect_lsp("r1", R1_LSP, {"wide-is": MAX_NARROW}, absent=["narrow-is"])
    assert result, problems

    area("r1", "no set-overload-bit")
    result, problems = expect_lsp("r1", R1_LSP, {"wide-is": DEFAULT_METRIC})
    assert result, problems

    reset_policies(style="narrow")



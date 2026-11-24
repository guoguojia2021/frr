#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_isis_overload_startup_topo1.py
#
"""
test_isis_overload_startup_topo1.py

    +---------+   10.0.12.0/24   +---------+   10.0.23.0/24   +---------+
    |   R1    +------------------+   R2    +------------------+   R3    |
    +---------+  2001:db8:12::/64+---------+  2001:db8:23::/64+---------+
       r1-eth0                r2-eth0   r2-eth1                r3-eth0

Coverage for "set-overload-bit advertise-high-metrics on-startup <seconds>",
the one high-metric policy that cannot be exercised from a vtysh prompt. Its
timer is armed inside lsp_generate() under the device_startup guard
(isis_lsp.c:1394-1412), so it only ever runs on a daemon that came up with the
knob already in its configuration; isis_area_overload_bit_set() takes the
"device_startup == false" branch for anything typed later and returns without
arming anything. isis_metric_topo1 therefore reaches the immediate overload
form ("set-overload-bit advertise-high-metrics", on-startup 0) and never this
one.

All three routers start with the same 60 second window but are provisioned
differently, so a single topology covers every tier the expiry has to fall
back through:

    R1  r1-eth0 "isis metric 30" and    -> max, source "advertise-high-metrics"
        the plain advertise-high-metrics
    R2  r2-eth0 no metric, knob on      -> max, source "default-metric-maximum"
        r2-eth1 "isis metric 40"        -> 40,  source "configured"
    R3  r3-eth0 nothing at all          -> 10,  source "default"

Inside the window all four circuits advertise the area maximum no matter what
their configuration says, which is the point of the knob: a device coming
online attracts no transit traffic until the window closes. R3 additionally
gets a metric typed while the window is open, because the precedence rule
"area policy > interface metric" is exactly what a mid-window write tests -
the value has to land in the yang tree for the expiry to restore, and must not
reach the circuit or the LSP before then.

R1 is the tier that does not fall back. Its area carries both
advertise-high-metrics forms at once, so when the window closes and
set_overload_on_start_timer() clears the overload flag and hands every circuit
to the restore, the restore has to leave r1-eth0 alone: the plain leaf is still
configured, has no window of its own, and outranks the metric typed on the
interface. R1 therefore advertises the maximum on both sides of the expiry and
names the same source both times, while R2 and R3 move - which is what makes R1
standing still an observation rather than an absence of one.

R2 is the router that also covers the bind path. Its two circuits are pinned
by isis_circuit_enable() before isis_area_add_circuit() reaches the CSM, and
the CSM calls isis_circuit_configure(), which re-derives the metric from
configuration whenever default-metric-maximum is set. Doing that while a
policy owns the circuit drops r2-eth1 from the maximum back to its typed 40
for the whole window, even though metric-source keeps claiming "overload".
"""

import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.isisd]

# isisd/isis_constants.h
DEFAULT_METRIC = 10  # DEFAULT_CIRCUIT_METRIC, the yang default of isis metric
MAX_WIDE = 16777214  # MAX_WIDE_LINK_METRIC == ISIS_WIDE_METRIC_INFINITY

# Must stay equal to the "on-startup" value in every r*/isisd.conf below. The
# window is measured from the first lsp_generate() after the daemon reads its
# configuration, not from process start, so it begins a moment into the run.
STARTUP_WINDOW = 60

# The metric typed into r1's configuration file. It is never what r1
# advertises - the plain advertise-high-metrics leaf outranks it before the
# window opens and keeps outranking it after the window closes - but it has to
# stay configured for that precedence to mean anything, so the test below
# checks the leaf is still there rather than trusting the configuration file.
R1_METRIC = 30

# The metric typed into r2's second link. Same value as r1's would hide which
# circuit the expiry restored, so keep them apart.
R2_ETH1_METRIC = 40

ROUTERS = ["r1", "r2", "r3"]
LSP = {
    "r1": "0000.0000.0011.00-00",
    "r2": "0000.0000.0012.00-00",
    "r3": "0000.0000.0013.00-00",
}

# What every circuit must settle on once the window closes, keyed by interface
# so that r2's two links can disagree: the metric its configuration names, the
# knob's maximum where it names none, and the yang default where there is no
# knob either. r1 is the exception to the fallback - its area also carries the
# plain advertise-high-metrics leaf, which has no window to expire and outranks
# the "isis metric 30" typed on its interface, so r1 keeps the maximum.
AFTER_WINDOW = {
    "r1": {"r1-eth0": (MAX_WIDE, "advertise-high-metrics")},
    "r2": {
        "r2-eth0": (MAX_WIDE, "default-metric-maximum"),
        "r2-eth1": (R2_ETH1_METRIC, "configured"),
    },
    "r3": {"r3-eth0": (DEFAULT_METRIC, "default")},
}

# What each router's own LSP must advertise, as the sorted list of its
# IS-reachability metrics. r2 is the only router whose two values differ once
# the window closes.
AFTER_WINDOW_LSP = {
    "r1": [MAX_WIDE],
    "r2": sorted([MAX_WIDE, R2_ETH1_METRIC]),
    "r3": [DEFAULT_METRIC],
}

# Inside the window every circuit advertises the maximum whatever its own
# configuration says. r1 names the plain leaf rather than the overload form
# because isis_circuit_metric_source() reports an area-level
# advertise-high-metrics ahead of the overload machinery when both are
# configured - the same precedence that keeps r1 pinned after the expiry, so
# r1's value and its label are identical on both sides of the boundary.
INSIDE_WINDOW = {
    rname: {
        ifname: (MAX_WIDE, "advertise-high-metrics" if rname == "r1" else "overload")
        for ifname in AFTER_WINDOW[rname]
    }
    for rname in ROUTERS
}

INSIDE_WINDOW_LSP = {rname: [MAX_WIDE] * len(AFTER_WINDOW[rname]) for rname in ROUTERS}

WIDE_IS_RE = re.compile(
    r"\s*(?:Extended|MT) Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)"
)
IFACE_NAME_RE = re.compile(r"^\s*Interface:\s+([^,\s]+)", re.MULTILINE)
IFACE_METRIC_RE = re.compile(r"^\s*Metric:\s+(\d+)", re.MULTILINE)
IFACE_METRIC_SOURCE_RE = re.compile(r"^\s*Metric source:\s+(\S+)", re.MULTILINE)


def build_topo(tgen):
    for router in ROUTERS:
        tgen.add_router(router)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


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


def interface_state(rname):
    """{interface: (metric, metric-source)} for every isis circuit of a router."""
    output = get_topogen().gears[rname].vtysh_cmd("show isis interface detail")

    state = {}
    matches = list(IFACE_NAME_RE.finditer(output))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(output)
        block = output[match.end() : end]
        metrics = IFACE_METRIC_RE.findall(block)
        sources = IFACE_METRIC_SOURCE_RE.findall(block)
        state[match.group(1)] = (
            int(metrics[0]) if metrics else None,
            sources[0] if sources else None,
        )
    return state


def wide_is_metrics(rname):
    """
    {neighbour: metric} from the router's own LSP.

    Level-1 only: "show isis database" has no level filter (isisd.c:2895), so
    the reply carries both databases under the same LSP ID and the Level-2
    section would overwrite the values under test with ones built from the
    untouched level-2 metric array.
    """
    output = (
        get_topogen()
        .gears[rname]
        .vtysh_cmd("show isis database detail {}".format(LSP[rname]))
    )

    level2 = output.find("IS-IS Level-2 link-state database:")
    if level2 != -1:
        output = output[:level2]

    return {
        match.group(1): int(match.group(2)) for match in WIDE_IS_RE.finditer(output)
    }


def expect_state(expected, expected_lsp, count, wait=1):
    """
    Poll until every named circuit reports its expected (metric, source) and
    its router's own LSP advertises the expected set of metrics.

    Checking the LSP as well as "show isis interface detail" is what makes
    this a wire-level assertion: the interface view reads the in-memory
    circuit arrays, the LSP is what lsp_build() actually encoded.
    """

    def check():
        problems = []
        for rname, circuits in expected.items():
            state = interface_state(rname)

            for ifname, (metric, source) in circuits.items():
                actual = state.get(ifname)
                if actual is None:
                    problems.append("{}: no circuit for {}".format(rname, ifname))
                elif actual != (metric, source):
                    problems.append(
                        "{} {}: metric/source {}, expected {}/{}".format(
                            rname, ifname, actual, metric, source
                        )
                    )

            advertised = sorted(wide_is_metrics(rname).values())
            if advertised != sorted(expected_lsp[rname]):
                problems.append(
                    "{}: LSP advertises {}, expected {}".format(
                        rname, advertised, sorted(expected_lsp[rname])
                    )
                )
        return problems or None

    return topotest.run_and_expect(check, None, wait=wait, count=count)


def test_startup_window_pins_every_circuit():
    """
    Scenario 5: inside the startup window the area policy owns every circuit.

    Four differently provisioned circuits on three routers all advertising the
    same maximum is the evidence that the policy outranks the interface metric,
    the knob and the yang default alike.
    """
    logger.info("Test: inside the on-startup window every circuit is at the max")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Bounded well inside STARTUP_WINDOW on purpose: this assertion only means
    # something while the timer is still armed, so it must not outlive it and
    # quietly start sampling the restored state.
    result, problems = expect_state(
        INSIDE_WINDOW, INSIDE_WINDOW_LSP, count=30, wait=0.5
    )
    assert result, "startup window did not hold the metrics up: {}".format(problems)


def test_provisioned_circuit_bound_under_the_policy_stays_pinned():
    """
    The bind-order half of scenario 5, sampled on its own so that a failure
    names the defect instead of just the window.

    r2-eth1 carries "isis metric 40" in the configuration file and is bound
    while the window is open: isis_circuit_enable() pins it, then
    isis_area_add_circuit() reaches the CSM, which calls
    isis_circuit_configure(). That function re-derives the metric from
    configuration whenever default-metric-maximum is set, so without the
    high-metric guard the pin is undone and r2 advertises 40 on that link for
    the whole window - while metric-source still says "overload", which is what
    made the defect hard to see in the interface view alone.
    """
    logger.info("Test: a provisioned circuit bound under the policy keeps the max")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    state = interface_state("r2")
    assert state.get("r2-eth1") == (
        MAX_WIDE,
        "overload",
    ), "the bind path let the configured metric through the policy: {}".format(state)

    advertised = sorted(wide_is_metrics("r2").values())
    assert advertised == [MAX_WIDE, MAX_WIDE], (
        "the bind path let the configured metric into the LSP: {}".format(advertised)
    )


def test_interface_metric_typed_during_the_window_does_not_take_effect():
    """
    Scenario 5, the precedence half.

    A metric written while the window is open must land in the configuration
    and nowhere else: not in the circuit arrays, not in the LSP. It is the
    same rule the plain advertise-high-metrics enforces, reached through the
    startup timer instead of the area flag.
    """
    logger.info("Test: typing a metric mid-window changes nothing until expiry")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears["r3"]
    gear.vtysh_cmd("configure terminal\ninterface r3-eth0\n isis metric 50\n")

    # A negative assertion needs a settle, not a poll: run_and_expect returns
    # on its first passing sample and would never see a value that changes a
    # second later. lsp-gen-interval is 2 in every isisd.conf here, so six
    # seconds is past the point where a wrongly applied metric would have been
    # encoded and flooded.
    time.sleep(6)

    state = interface_state("r3")
    assert state == {
        "r3-eth0": (MAX_WIDE, "overload")
    }, "the typed metric reached the circuit during the window: {}".format(state)

    entries = wide_is_metrics("r3")
    assert entries and all(
        metric == MAX_WIDE for metric in entries.values()
    ), "the typed metric reached the LSP during the window: {}".format(entries)

    # The leaf stays in the yang tree either way; put it back so the expiry
    # test below still finds an unprovisioned link on r3.
    gear.vtysh_cmd("configure terminal\ninterface r3-eth0\n no isis metric\n")


def test_window_expiry_restores_each_configured_tier():
    """
    Scenario 6: expiry walks back down the precedence chain.

    r1-eth0 comes back to the metric its configuration names, r2-eth0 to the
    maximum its default-metric-maximum knob substitutes for the yang default,
    r2-eth1 to the metric typed on that same router - proving the restore is
    per circuit rather than per router - and r3-eth0 to that yang default of
    10. All four in one pass is what makes the chain
    "area policy > interface metric > default-metric-maximum > default 10"
    observable rather than inferred.
    """
    logger.info("Test: expiry restores configured / maximum / default")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result, problems = expect_state(
        AFTER_WINDOW, AFTER_WINDOW_LSP, count=STARTUP_WINDOW + 60, wait=1
    )
    assert result, "expiry did not restore the configured tiers: {}".format(problems)


def test_global_advertise_high_metrics_outlives_the_startup_window():
    """
    The window belongs to the overload form; the pin afterwards belongs to the
    plain leaf - and it outranks the metric typed on the interface.

    Sampled on its own, after the expiry has already been observed, so that a
    failure names this precedence rule instead of just the window. r1's area
    carries both advertise-high-metrics forms and r1-eth0 carries "isis metric
    30", so the expiry had three values it could have landed on:

        30   the interface metric, which is what the restore would write if it
             treated the circuit as unowned
        max  the plain leaf, which has no deadline
        max  the overload form, whose deadline has passed

    The number alone cannot tell the last two apart, and it does not have to:
    set_overload_on_start_timer() (isis_lsp.c:449) clears
    area->overload_advertise_high_metrics before calling
    isis_area_overload_bit_set(area, false), so the overload form is provably
    gone by the time this runs. What still holds the circuit up is
    isis_circuit_high_metric_active() answering true on the strength of the
    plain leaf, which makes isis_area_circuit_config_metric_restore() skip the
    circuit rather than re-derive it from configuration.
    """
    logger.info("Test: advertise-high-metrics still owns r1 after the window")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Without this the test can pass vacuously: r1 sits at the maximum inside
    # the window too, so the assertion only means something once the window is
    # demonstrably closed. r3 has no policy of its own and is back on the yang
    # default only after the expiry.
    assert interface_state("r3") == AFTER_WINDOW["r3"], (
        "the startup window is still open, so r1 proves nothing yet: {}".format(
            interface_state("r3")
        )
    )

    running = tgen.gears["r1"].vtysh_cmd("show running-config")
    assert re.search(
        r"^\s*isis metric {}\s*$".format(R1_METRIC), running, re.MULTILINE
    ), "r1-eth0 no longer carries the metric the policy has to outrank:\n{}".format(
        running
    )
    # Anchored, because the overload form renders as "set-overload-bit
    # advertise-high-metrics on-startup 60" and a substring test would read the
    # plain leaf as present on the strength of that line.
    assert re.search(
        r"^\s*advertise-high-metrics\s*$", running, re.MULTILINE
    ), "the plain advertise-high-metrics leaf is gone from r1:\n{}".format(running)

    # One sample rather than a poll: nothing is expected to change any more, and
    # run_and_expect returns on its first passing sample, so it would never
    # notice r1 dropping to 30 a second later.
    state = interface_state("r1")
    assert state == AFTER_WINDOW["r1"], (
        "the expiry handed r1 back to configuration instead of leaving it to "
        "the plain advertise-high-metrics leaf: {}".format(state)
    )

    advertised = sorted(wide_is_metrics("r1").values())
    assert advertised == AFTER_WINDOW_LSP["r1"], (
        "r1's LSP fell back to the interface metric after the expiry: {}".format(
            advertised
        )
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()

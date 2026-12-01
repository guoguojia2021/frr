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
timer is armed at the end of the configuration read under the device_startup
guard (see isis_area_startup_windows_arm() in isis_lsp.c): once by
isis_config_finish() for a bracketed file, once by the frr_config_post hook for
a plain one. isis_area_overload_bit_set() therefore takes the
"device_startup == false" branch for anything typed later and returns without
arming anything. isis_metric_topo1 reaches the immediate overload form
("set-overload-bit advertise-high-metrics", on-startup 0) and never this one.

All three routers start with the same 60 second window but are provisioned
differently, so a single topology covers every tier the expiry has to fall
back through:

    R1  r1-eth0 "isis metric 30" and    -> max, source "advertise-high-metrics"
        the plain advertise-high-metrics
    R2  r2-eth0 no metric,              -> max, source "default-metric-maximum"
        default-metric-maximum on
        r2-eth1 "isis metric 40"        -> 40,  source "configured"
    R3  r3-eth0 nothing at all          -> 10,  source "default"

Inside the window all four circuits advertise the area maximum no matter what
their configuration says, which is the point of the policy: a device coming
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

import json
import os
import re
import sys
import time
import uuid
from contextlib import contextmanager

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
MAX_WIDE = 16777214  # MAX_WIDE_LINK_METRIC == ISIS_WIDE_METRIC_INFINITY

# Must stay equal to the "on-startup" value in every r*/isisd.conf below. The
# window is measured from the end of the configuration read, when the windows
# are armed, rather than from process start, so it begins a moment into the run.
STARTUP_WINDOW = 60

# The window in r3/isisd_no_net.conf. Shorter on purpose: that test waits for
# it to expire before giving the area its NET.
NO_NET_WINDOW = 10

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

# The areas a two-area r3 runs, keyed by area tag. Both areas live in the same
# IS-IS instance and therefore share its system ID, so their own LSPs carry the
# same LSP ID in two separate databases; the area tag is what tells them apart.
# Both databases must advertise the overload bit while their own window runs.
TWO_AREA_TAGS = ("1", "2")

# What every circuit must settle on once the window closes, keyed by interface
# so that r2's two links can disagree: the metric its configuration names, the
# maximum default-metric-maximum substitutes where it names none, and
# DEFAULT_CIRCUIT_METRIC where that switch is off too. r1 is the exception to
# the fallback - its area also carries the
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


def wide_is_metrics(rname, observer=None):
    """
    {neighbour: metric} from the router's LSP, optionally read from a peer.

    Level-1 only: "show isis database" has no level filter (show_database() in
    isisd/isisd.c), so
    the reply carries both databases under the same LSP ID and the Level-2
    section would overwrite the values under test with ones built from the
    untouched level-2 metric array.
    """
    output = (
        get_topogen()
        .gears[observer or rname]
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
    default-metric-maximum and DEFAULT_CIRCUIT_METRIC alike.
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
    maximum default-metric-maximum substitutes for an unprovisioned link,
    r2-eth1 to the metric typed on that same router - proving the restore is
    per circuit rather than per router - and r3-eth0 to DEFAULT_CIRCUIT_METRIC,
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
    set_overload_on_start_timer() in isisd/isis_lsp.c clears
    area->overload_advertise_high_metrics before calling
    isis_area_overload_bit_set(area, false), so the overload form is provably
    gone by the time this runs. What still holds the circuit up is
    isis_circuit_area_high_metric_active() answering true on the strength of the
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


@pytest.mark.parametrize(
    "rname,keep_global,cancel",
    [
        ("r1", False, "no set-overload-bit"),
        ("r2", False, "no set-overload-bit"),
        ("r3", False, "no set-overload-bit"),
        ("r1", True, "no set-overload-bit"),
    ],
    ids=["configured", "default-maximum", "default", "global-policy"],
)
def test_no_set_overload_bit_cancels_startup_window(rname, keep_global, cancel):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears[rname]
    peer = "r1" if rname == "r2" else "r2"
    gear.stop()
    gear.load_config(TopoRouter.RD_ISIS, os.path.join(CWD, rname, "isisd.conf"))
    started = time.monotonic()
    gear.start()
    if rname == "r1" and not keep_global:
        gear.vtysh_cmd("configure terminal\nrouter isis 1\nno advertise-high-metrics\n")

    def check_lsp(expected_ol, expected_metrics):
        problems = []
        for observer in (rname, peer):
            output = tgen.gears[observer].vtysh_cmd(
                "show isis database {}".format(LSP[rname])
            )
            output = output.split("IS-IS Level-2 link-state database:")[0]
            flags = re.search(r"\.00-00\s+.*\d/\d/([01])\s*$", output, re.MULTILINE)
            if flags is None or int(flags.group(1)) != expected_ol:
                problems.append(
                    "{}: expected OL {}:\n{}".format(observer, expected_ol, output)
                )
            metrics = sorted(wide_is_metrics(rname, observer).values())
            if metrics != sorted(expected_metrics):
                problems.append(
                    "{}: LSP metrics {}, expected {}".format(
                        observer, metrics, expected_metrics
                    )
                )
        return problems or None

    inside = {
        ifname: (MAX_WIDE, "advertise-high-metrics" if keep_global else "overload")
        for ifname in AFTER_WINDOW[rname]
    }
    result, problems = expect_state(
        {rname: inside}, {rname: INSIDE_WINDOW_LSP[rname]}, count=30, wait=0.5
    )
    assert result, problems
    result, problems = topotest.run_and_expect(
        lambda: check_lsp(1, INSIDE_WINDOW_LSP[rname]), None, count=30, wait=0.5
    )
    assert result, problems
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "Showing timers for" in timers, timers
    assert "set_overload_on_start_timer" in timers, timers
    assert time.monotonic() - started < STARTUP_WINDOW - 20

    gear.vtysh_cmd(
        "configure terminal\nrouter isis 1\n{}\n".format(cancel)
    )
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "Showing timers for" in timers, timers
    assert "set_overload_on_start_timer" not in timers, timers

    expected = AFTER_WINDOW[rname]
    if rname == "r1" and not keep_global:
        expected = {"r1-eth0": (R1_METRIC, "configured")}
    expected_lsp = [metric for metric, _ in expected.values()]
    result, problems = expect_state(
        {rname: expected}, {rname: expected_lsp}, count=30, wait=0.5
    )
    assert result, problems
    result, problems = topotest.run_and_expect(
        lambda: check_lsp(0, expected_lsp), None, count=30, wait=0.5
    )
    assert result, problems
    # A natural expiry must not satisfy the cancellation assertions.
    assert time.monotonic() - started < STARTUP_WINDOW - 5

    running = gear.vtysh_cmd("show running-config")
    assert not re.search(r"^\s*set-overload-bit\b", running, re.MULTILINE), running
    global_configured = bool(
        re.search(r"^\s*advertise-high-metrics\s*$", running, re.MULTILINE)
    )
    assert global_configured == keep_global, running


def area_overload_bits(rname):
    """{(area_tag, level): OL bit} from the router's own LSPs.

    Areas of one instance share its system ID, so both own LSPs print the same
    hostname-based LSP ID and a flat text parse cannot tell them apart. The
    JSON form nests each LSP under the area that holds it, and reports the
    ATT/P/OL flags as attPOl.

    Only the router's own LSP counts: a neighbour's database is not evidence
    of what this router advertises, and collapsing the entries with max()
    instead of keying them would let a remote LSP's overload bit stand in for a
    missing own LSP.
    """
    output = get_topogen().gears[rname].vtysh_cmd(
        "show isis database json", daemon="isisd"
    )
    bits = {}
    for area in json.loads(output).get("areas", []):
        tag = area["area"]["name"]
        for level in area.get("levels", []):
            for entry in level.get("lsps", []):
                if not entry.get("lsp", {}).get("ownLSP"):
                    continue
                atpol = entry.get("attPOl", "").split("/")
                bits[(tag, level.get("id"))] = (
                    int(atpol[2]) if len(atpol) == 3 else 0
                )
    return bits


def test_startup_windows_arm_for_every_area():
    """
    The startup guard is daemon-wide, the windows are per area.

    Closing the guard after the first area built its LSP left every later area
    without one: area 2 never raised its overload bit and never armed a timer,
    silently ignoring "set-overload-bit ... on-startup" from its own
    configuration. r3 is restarted on a two-area file where both areas carry
    the windowed form, and the database and timer list show whether each armed.
    Area 2 has no circuits on purpose - its window is observable only through
    its own LSP and the timer list, which is exactly what used to be missing.
    """
    logger.info("Test: every area arms its own startup window")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears["r3"]
    gear.stop()
    gear.load_config(
        TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd_two_areas.conf")
    )
    started = time.monotonic()
    gear.start()

    def check(expected):
        bits = area_overload_bits("r3")
        # Both levels of both areas are asserted: an area that raised only the
        # level whose LSP it happened to build first would otherwise pass.
        expected_keys = {
            (tag, level) for tag in TWO_AREA_TAGS for level in (1, 2)
        }
        wrong = {
            (tag, level): bits.get((tag, level))
            for tag, level in expected_keys
            if bits.get((tag, level)) != expected
        }
        if wrong:
            return "expected OL {} for {}, database has {}".format(
                expected, sorted(wrong), bits
            )
        return None

    result, problems = topotest.run_and_expect(lambda: check(1), None, count=30, wait=0.5)
    assert result, problems

    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "Showing timers for" in timers, timers
    assert timers.count("set_overload_on_start_timer") == len(
        TWO_AREA_TAGS
    ), "one window per area, got:\n{}".format(timers)
    assert time.monotonic() - started < STARTUP_WINDOW - 20

    gear.vtysh_cmd(
        "configure terminal\nrouter isis 1\nno set-overload-bit\n"
        "router isis 2\nno set-overload-bit\n"
    )
    result, problems = topotest.run_and_expect(lambda: check(0), None, count=30, wait=0.5)
    assert result, problems
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "set_overload_on_start_timer" not in timers, timers
    # A natural expiry must not satisfy the cancellation assertions.
    assert time.monotonic() - started < STARTUP_WINDOW - 5

    # Back to the single-area configuration the rest of the file assumes. The
    # restart re-arms that area's window, so the inside-window state is what a
    # fresh daemon start should show here.
    gear.stop()
    gear.load_config(TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd.conf"))
    gear.start()
    result, problems = expect_state(
        {"r3": INSIDE_WINDOW["r3"]}, {"r3": INSIDE_WINDOW_LSP["r3"]}, count=90, wait=1
    )
    assert result, problems


def test_plain_config_arms_the_startup_window():
    """
    A configuration file without the vtysh brackets still arms its window.

    A plain file never runs the configuration-end callback the brackets drive,
    but frr_config_read_in() calls the frr_config_post hook once the whole file
    has been read and committed, and isisd arms the windows and closes the
    device-wide guard from there. The windowed form below must therefore
    behave exactly as it does in a bracketed file: bit raised, timer armed,
    circuits pinned until the window closes - not a silent loss of the
    window, and not a raised bit with no timer to clear it.
    """
    logger.info("Test: an unbracketed config file arms the startup window")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears["r3"]
    gear.stop()
    gear.load_config(
        TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd_plain.conf")
    )
    gear.start()

    def window_open():
        bits = area_overload_bits("r3")
        if bits.get(("1", 1)) != 1:
            return "expected OL 1 in area 1, database has {}".format(bits)
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        if "set_overload_on_start_timer" not in timers:
            return "the plain file never armed a startup timer:\n{}".format(timers)
        state = interface_state("r3")
        if state.get("r3-eth0") != (MAX_WIDE, "overload"):
            return "expected the pinned metric, got {}".format(state)
        return None

    result, problems = topotest.run_and_expect(window_open, None, count=30, wait=0.5)
    assert result, "the plain file dropped its startup window: {}".format(problems)

    # "no set-overload-bit" clears the policy together with ahm and the window
    # length, so the window closes here for a reason the test controls rather
    # than a natural expiry.
    gear.vtysh_cmd("configure terminal\nrouter isis 1\nno set-overload-bit\n")

    def window_closed():
        bits = area_overload_bits("r3")
        if bits.get(("1", 1)) != 0:
            return "expected OL 0 in area 1, database has {}".format(bits)
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        if "set_overload_on_start_timer" in timers:
            return "the window is still armed:\n{}".format(timers)
        state = interface_state("r3")
        if state.get("r3-eth0") != (DEFAULT_METRIC, "default"):
            return "expected the default metric, got {}".format(state)
        return None

    result, problems = topotest.run_and_expect(window_closed, None, count=30, wait=0.5)
    assert result, "cancelling the window left state behind: {}".format(problems)

    # Back to the bracketed configuration the rest of the file assumes.
    gear.stop()
    gear.load_config(TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd.conf"))
    gear.start()
    result, problems = expect_state(
        {"r3": INSIDE_WINDOW["r3"]}, {"r3": INSIDE_WINDOW_LSP["r3"]}, count=90, wait=1
    )
    assert result, problems


def test_area_without_net_still_arms_its_window():
    """
    A windowed form on an area with no NET must not become a permanent overload.

    The configuration-end walk builds LSPs only for areas that have an address,
    so it used to skip this one and the guard closed with the bit raised and no
    timer armed. Adding the NET later then built the LSP with the leftover bit,
    for good. The window has to be armed anyway; this test lets it expire
    first, then adds the NET and reads the result.
    """
    logger.info("Test: an area without a NET arms its window before it has one")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears["r3"]
    gear.stop()
    gear.load_config(
        TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd_no_net.conf")
    )
    started = time.monotonic()
    gear.start()

    def window_armed():
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        if "set_overload_on_start_timer" not in timers:
            return "the window was never armed"
        return None

    result, problems = topotest.run_and_expect(window_armed, None, count=20, wait=0.5)
    assert result, "an area without a NET never armed its window: {}".format(problems)

    def window_expired():
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        if "set_overload_on_start_timer" in timers:
            return "the window is still armed"
        return None

    result, problems = topotest.run_and_expect(
        window_expired, None, count=30, wait=0.5
    )
    assert result, problems
    assert time.monotonic() - started >= NO_NET_WINDOW

    gear.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        " net 10.0000.0000.0000.0000.0000.0000.0000.0013.00\n"
    )

    def net_clean():
        bits = area_overload_bits("r3")
        if bits.get(("1", 1)) != 0:
            return "the late NET kept the overload bit: {}".format(bits)
        state = interface_state("r3")
        if state.get("r3-eth0") != (DEFAULT_METRIC, "default"):
            return "expected the configured metric, got {}".format(state)
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        if "set_overload_on_start_timer" in timers:
            return "the NET armed a new window"
        return None

    result, problems = topotest.run_and_expect(net_clean, None, count=30, wait=0.5)
    assert result, "the area came up overloaded or pinned: {}".format(problems)

    gear.stop()
    gear.load_config(TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd.conf"))
    gear.start()
    result, problems = expect_state(
        {"r3": INSIDE_WINDOW["r3"]}, {"r3": INSIDE_WINDOW_LSP["r3"]}, count=90, wait=1
    )
    assert result, problems


def test_runtime_on_startup_write_clears_the_bit():
    """
    A runtime on-startup write must clear the bit without re-arming anything.

    Every set-overload-bit form is override-style and writes the whole
    triplet. This write asks for {enabled: true, advertise-high-metrics:
    false, on-startup: 30}. The area is past startup and a window is already
    running, so isis_area_overload_bit_set() takes its early return: the
    bit drops, while the 60s window armed from the configuration file keeps
    running untouched. The guard only cancels the timer when the overload
    bit was already down before the write, which is not the case here.
    """
    logger.info("Test: a runtime on-startup write clears the overload bit")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears["r3"]
    gear.stop()
    gear.load_config(
        TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd_onstartup_only.conf")
    )
    gear.start()

    def window_open():
        bits = area_overload_bits("r3")
        if bits.get(("1", 1)) != 1:
            return "expected the window's OL bit, database has {}".format(bits)
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        if "set_overload_on_start_timer" not in timers:
            return "the window was never armed"
        # The windowed form alone raises the bit and nothing else: without
        # advertise-high-metrics the circuits keep their configured metrics.
        state = interface_state("r3")
        if state.get("r3-eth0") != (DEFAULT_METRIC, "default"):
            return "the window moved the metric: {}".format(state)
        return None

    result, problems = topotest.run_and_expect(window_open, None, count=30, wait=0.5)
    assert result, "the windowed form alone did not arm: {}".format(problems)

    gear.vtysh_cmd(
        "configure terminal\nrouter isis 1\nset-overload-bit on-startup 30\n"
    )

    def check():
        bits = area_overload_bits("r3")
        if bits.get(("1", 1)) != 0:
            return "the overload bit is still raised: {}".format(bits)
        running = gear.vtysh_cmd("show running-config")
        if not re.search(
            r"^\s*set-overload-bit on-startup 30\s*$", running, re.MULTILINE
        ):
            return "the running config lost the new triplet:\n{}".format(running)
        # The write must not re-arm or cancel the file's own window: the guard
        # only stops the timer when the overload bit was already down.
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        if "set_overload_on_start_timer" not in timers:
            return "the window timer was cancelled:\n{}".format(timers)
        return None

    result, problems = topotest.run_and_expect(check, None, count=30, wait=0.5)
    assert result, "a runtime on-startup write did not clear the bit: {}".format(
        problems
    )

    gear.stop()
    gear.load_config(TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd.conf"))
    gear.start()
    result, problems = expect_state(
        {"r3": INSIDE_WINDOW["r3"]}, {"r3": INSIDE_WINDOW_LSP["r3"]}, count=90, wait=1
    )
    assert result, problems


def test_override_forms_rewrite_the_triplet():
    """
    Every set-overload-bit form replaces the whole overload triplet.

    The reform makes each form write enabled, advertise-high-metrics and
    on-startup together, so the last command decides all three values
    instead of merging with whatever the previous form left behind:

        set-overload-bit advertise-high-metrics    -> {T, T, 0}
        set-overload-bit on-startup 30             -> {T, F, 30}
        set-overload-bit                           -> {T, F, 0}
        no set-overload-bit                        -> {F, F, 0}

    The area starts with the 60s window from r3/isisd_onstartup_only.conf,
    so the first runtime write proves the plain form ends the window instead
    of inheriting it. The on-startup write then shows the post-startup guard
    refusing the bit while recording the new seconds, and the plain write
    proves the seconds recorded by the previous form are dropped again.
    """
    logger.info("Test: every overload form rewrites the whole triplet")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears["r3"]
    gear.stop()
    gear.load_config(
        TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd_onstartup_only.conf")
    )
    gear.start()

    def expect(bit, running_line, metric, source):
        bits = area_overload_bits("r3")
        if bits.get(("1", 1)) != bit:
            return "expected OL {}, database has {}".format(bit, bits)
        running = gear.vtysh_cmd("show running-config")
        if not re.search(
            r"^\s*{}\s*$".format(running_line), running, re.MULTILINE
        ):
            return "running config is not {!r}:\n{}".format(running_line, running)
        got = interface_state("r3").get("r3-eth0")
        if got != (metric, source):
            return "r3-eth0 is {}, expected {}".format(got, (metric, source))
        return None

    # The window provisioned by the file is open before the first write.
    result, problems = topotest.run_and_expect(
        lambda: expect(1, "set-overload-bit on-startup 60", DEFAULT_METRIC, "default"),
        None,
        count=30,
        wait=0.5,
    )
    assert result, problems
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "set_overload_on_start_timer" in timers, timers

    # Plain form: replaces the window, raises the bit, cancels the timer.
    gear.vtysh_cmd("configure terminal\nrouter isis 1\nset-overload-bit\n")
    result, problems = topotest.run_and_expect(
        lambda: expect(1, "set-overload-bit", DEFAULT_METRIC, "default"),
        None,
        count=30,
        wait=0.5,
    )
    assert result, problems
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "set_overload_on_start_timer" not in timers, timers

    # advertise-high-metrics form: pins the maximum and drops on-startup.
    # The pinned metric is the overload policy's, so the source names
    # "overload"; "advertise-high-metrics" is the plain leaf's label.
    gear.vtysh_cmd(
        "configure terminal\nrouter isis 1\nset-overload-bit advertise-high-metrics\n"
    )
    result, problems = topotest.run_and_expect(
        lambda: expect(
            1,
            "set-overload-bit advertise-high-metrics",
            MAX_WIDE,
            "overload",
        ),
        None,
        count=30,
        wait=0.5,
    )
    assert result, problems
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "set_overload_on_start_timer" not in timers, timers

    # on-startup form typed after startup: the guard refuses the bit but the
    # triplet still replaces the advertise-high-metrics leaves.
    gear.vtysh_cmd(
        "configure terminal\nrouter isis 1\nset-overload-bit on-startup 30\n"
    )
    result, problems = topotest.run_and_expect(
        lambda: expect(
            0, "set-overload-bit on-startup 30", DEFAULT_METRIC, "default"
        ),
        None,
        count=30,
        wait=0.5,
    )
    assert result, problems

    # Plain form again: the seconds written above must not survive.
    gear.vtysh_cmd("configure terminal\nrouter isis 1\nset-overload-bit\n")
    result, problems = topotest.run_and_expect(
        lambda: expect(1, "set-overload-bit", DEFAULT_METRIC, "default"),
        None,
        count=30,
        wait=0.5,
    )
    assert result, problems

    # no form: all three leaves cleared, nothing left to render.
    gear.vtysh_cmd("configure terminal\nrouter isis 1\nno set-overload-bit\n")

    def cleared():
        bits = area_overload_bits("r3")
        if bits.get(("1", 1)) != 0:
            return "the overload bit is still raised: {}".format(bits)
        running = gear.vtysh_cmd("show running-config")
        if re.search(r"^\s*set-overload-bit\b", running, re.MULTILINE):
            return "the triplet is still rendered:\n{}".format(running)
        return None

    result, problems = topotest.run_and_expect(cleared, None, count=30, wait=0.5)
    assert result, problems

    gear.stop()
    gear.load_config(TopoRouter.RD_ISIS, os.path.join(CWD, "r3", "isisd.conf"))
    gear.start()
    result, problems = expect_state(
        {"r3": INSIDE_WINDOW["r3"]}, {"r3": INSIDE_WINDOW_LSP["r3"]}, count=90, wait=1
    )
    assert result, problems


STARTUP_VTY_CLIENT = r"""
import json
import socket
import sys

results = []
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.settimeout(10)
    sock.connect('/var/run/frr/isisd.vty')
    for command in json.loads(sys.argv[1]):
        sock.sendall(command.encode() + b'\0')
        reply = bytearray()
        while len(reply) < 4 or reply[-4:-1] != b'\0\0\0':
            chunk = sock.recv(65536)
            if not chunk:
                raise RuntimeError('isisd closed the VTY socket: ' + command)
            reply.extend(chunk)
        results.append((command, reply[-1], reply[:-4].decode()))
        if reply[-1] != 0:
            break
print(json.dumps(results))
"""

STARTUP_NETS = {
    "1": "10.0000.0000.0000.0000.0000.0000.0000.0013.00",
    "2": "10.0001.0000.0000.0000.0000.0000.0000.0013.00",
}


def startup_isis_commands(gear, commands):
    commands = ["enable"] + commands
    results = json.loads(
        gear.net.cmd_raises(["python3", "-c", STARTUP_VTY_CLIENT, json.dumps(commands)])
    )
    for command, status, reply in results:
        assert status == 0, "{} returned {}:\n{}".format(command, status, reply)
    assert len(results) == len(commands), results
    return [reply for _, _, reply in results[1:]]


def startup_file(gear, files, content, suffix="conf"):
    path = "/tmp/isis-startup-{}.{}".format(uuid.uuid4().hex, suffix)
    files.append(path)
    if content is None:
        gear.net.cmd_raises(["test", "!", "-e", path])
    else:
        gear.net.cmd_raises(["ls", "-d", "/tmp"])
        gear.net.cmd_raises(
            [
                "python3",
                "-c",
                "from pathlib import Path; import sys; "
                "Path(sys.argv[1]).write_text(sys.stdin.read())",
                path,
            ],
            stdin=content,
        )
    return path


@contextmanager
def plain_r3(content, tcli=False):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    gear = tgen.gears["r3"]
    options = gear.net.daemons_options
    original = options.get("isisd")
    files = []
    try:
        path = startup_file(gear, files, content)
        gear.killDaemons(["isisd"])
        gear.load_config(
            TopoRouter.RD_ISIS,
            "",
            param="{}-f {}".format("--tcli " if tcli else "", path),
        )
        started = time.monotonic()
        assert gear.startDaemons(["isisd"]) == ""
        yield gear, files, started
    finally:
        gear.killDaemons(["isisd"], assertOnError=False)
        if original is None:
            options.pop("isisd", None)
        else:
            options["isisd"] = original
        try:
            # An empty source preserves the original /etc/frr/isisd.conf.
            assert gear.startDaemons(["isisd"]) == ""
            expect_startup_state(gear, {"1": 1}, MAX_WIDE, 1)
        finally:
            if files:
                gear.net.cmd_raises(["rm", "-f"] + files)


def startup_config(tags=("1",), window=20, interval=2, ahm=True, circuit=True):
    lines = ["hostname r3"]
    for tag in tags:
        lines += [
            "router isis {}".format(tag),
            " net {}".format(STARTUP_NETS[tag]),
            " lsp-gen-interval {}".format(interval),
            " metric-style wide",
            " set-overload-bit {}on-startup {}".format(
                "advertise-high-metrics " if ahm else "", window
            ),
            "exit",
        ]
    if circuit:
        lines += [
            "interface r3-eth0",
            " ip router isis 1",
            " ipv6 router isis 1",
            " isis network point-to-point",
            " isis circuit-type level-1",
            "exit",
        ]
    return "\n".join(lines) + "\n"


def startup_vtysh(gear, commands):
    argv = ["vtysh", "-d", "isisd"]
    for command in commands:
        argv += ["-c", command.strip()]
    gear.net.cmd_raises(argv)


def startup_lsps(gear, own=True):
    output = gear.vtysh_cmd("show isis database json", daemon="isisd")
    entries = {}
    for area in json.loads(output).get("areas", []):
        for level in area.get("levels", []):
            for entry in level.get("lsps", []):
                lsp = entry.get("lsp", {})
                if lsp.get("id") not in (LSP["r3"], "r3.00-00"):
                    continue
                if own and not lsp.get("ownLSP"):
                    continue
                if not isinstance(entry.get("holdtime"), int) or entry["holdtime"] <= 0:
                    continue
                entries[(area["area"]["name"], level["id"])] = entry
    return entries


def startup_state(gear, bits, metric, armed, waiting=0):
    if bits is not None:
        entries = startup_lsps(gear)
        actual = {}
        for key, entry in entries.items():
            flags = entry.get("attPOl", "").split("/")
            actual[key] = flags[2] if len(flags) == 3 else None
        expected = {
            (tag, level): str(bit) for tag, bit in bits.items() for level in (1, 2)
        }
        if actual != expected:
            return "r3 own LSPs {}, expected {}".format(actual, expected)
    output = gear.vtysh_cmd("show isis interface detail", daemon="isisd")
    source = (
        "overload"
        if metric == MAX_WIDE
        else ("default" if metric == DEFAULT_METRIC else "configured")
    )
    for label, value in (
        ("Metric", metric),
        ("IPv6 Metric", metric),
        ("Metric source", source),
        ("IPv6 Metric source", source),
    ):
        actual = re.findall(r"^\s*{}:\s+([^,\s]+)".format(label), output, re.MULTILINE)
        if actual != [str(value)]:
            return "{}: {}, expected {}:\n{}".format(label, actual, value, output)
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    if (
        "Showing timers for" not in timers
        or timers.count("set_overload_on_start_timer") != armed
        or timers.count("isis_config_end_timeout") != waiting
    ):
        return "expected {} startup / {} config timers:\n{}".format(
            armed, waiting, timers
        )
    return None


def expect_startup_state(gear, bits, metric, armed, waiting=0, count=20):
    result, problems = topotest.run_and_expect_type(
        lambda: startup_state(gear, bits, metric, armed, waiting),
        type(None),
        count=count,
        wait=0.25,
    )
    assert result, problems


def expect_startup_peer(gear, metric=DEFAULT_METRIC, count=60):
    peer = get_topogen().gears["r2"]

    def check():
        local = startup_lsps(gear).get(("1", 1))
        remote = startup_lsps(peer, own=False).get(("1", 1))
        if local is None or remote is None:
            return "missing r3 level-1 LSP: local {}, peer {}".format(local, remote)
        for field in ("seqNumber", "chksum", "attPOl"):
            if remote.get(field) != local.get(field):
                return "peer has stale {}: {} != {}".format(field, remote, local)
        if local["attPOl"].split("/")[-1] != "0":
            return "r3 still advertises overload: {}".format(local)
        for observer in (gear, peer):
            output = observer.vtysh_cmd(
                "show isis database detail {}".format(LSP["r3"]), daemon="isisd"
            ).split("IS-IS Level-2 link-state database:")[0]
            reach = WIDE_IS_RE.findall(output)
            if len(reach) != 1 or reach[0] not in (
                ("0000.0000.0012.00", str(metric)),
                ("r2.00", str(metric)),
            ):
                return "{} level-1 IS reachability: {}".format(observer.name, reach)
            ipv6 = re.findall(
                r"IPv6 Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)", output
            )
            if ipv6 != [("2001:db8:23::/64", str(metric))]:
                return "{} level-1 IPv6 reachability: {}".format(observer.name, ipv6)
        return None

    result, problems = topotest.run_and_expect(check, None, count=count, wait=0.25)
    assert result, problems


@pytest.mark.parametrize(
    "content",
    [None, "", "hostname r3\nlog file isisd.log\n"],
    ids=["missing", "empty", "no-area"],
)
def test_plain_no_area_does_not_block_unmarked_vtysh(content):
    """The pending first-batch timer cannot block ordinary runtime VTY writes."""
    with plain_r3(content) as (gear, _, _):
        assert startup_lsps(gear) == {}
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        assert timers.count("isis_config_end_timeout") == 1, timers
        started = time.monotonic()
        startup_vtysh(
            gear, ["configure terminal"] + startup_config().splitlines() + ["end"]
        )
        expect_startup_state(gear, {"1": 0}, DEFAULT_METRIC, 0, waiting=0)
        assert time.monotonic() - started < 6
        running = gear.vtysh_cmd("show running-config", daemon="isisd")
        assert (
            "set-overload-bit advertise-high-metrics on-startup 20" in running
        ), running
        expect_startup_peer(gear)
        assert startup_state(gear, {"1": 0}, DEFAULT_METRIC, 0, waiting=0) is None


def test_empty_plain_private_nb_commit_does_not_arm_startup():
    """A real private JSON candidate creates area, NET and circuit without markers."""
    with plain_r3("", tcli=True) as (gear, files, _):
        assert startup_lsps(gear) == {}
        peer_config = startup_isis_commands(
            get_topogen().gears["r2"], ["show configuration running json with-defaults"]
        )[0]
        peer_instances = json.loads(peer_config)["frr-isisd:isis"]["instance"]
        assert len(peer_instances) == 1, peer_config
        vrf = peer_instances[0]["vrf"]
        overload = {"enabled": True, "on-startup": 20, "advertise-high-metrics": True}
        circuit = {
            "area-tag": "1",
            "ipv4-routing": True,
            "ipv6-routing": True,
            "network-type": "point-to-point",
            "circuit-type": "level-1",
        }
        candidate = {
            "frr-isisd:isis": {
                "instance": [
                    {
                        "area-tag": "1",
                        "vrf": vrf,
                        "area-address": [STARTUP_NETS["1"]],
                        "metric-style": "wide",
                        "overload": overload,
                    }
                ]
            },
            "frr-interface:lib": {
                "interface": [{"name": "r3-eth0", "frr-isisd:isis": circuit}]
            },
        }
        path = startup_file(gear, files, json.dumps(candidate), "json")
        started = time.monotonic()
        replies = startup_isis_commands(
            gear,
            [
                "configure private",
                "configuration load file json {}".format(path),
                "show configuration candidate json with-defaults",
                "commit",
                "end",
                "show configuration running json with-defaults",
            ],
        )
        for output in (replies[2], replies[5]):
            config = json.loads(output)
            instance = config["frr-isisd:isis"]["instance"][0]
            assert (instance["area-tag"], instance["vrf"]) == ("1", vrf)
            assert instance["area-address"] == [STARTUP_NETS["1"]], output
            assert instance["overload"] == overload, output
            interface = next(
                item
                for item in config["frr-interface:lib"]["interface"]
                if item["name"] == "r3-eth0"
            )["frr-isisd:isis"]
            assert all(
                interface.get(key) == value for key, value in circuit.items()
            ), output
        expect_startup_state(gear, {"1": 0}, DEFAULT_METRIC, 0, waiting=0)
        assert time.monotonic() - started < 6
        expect_startup_peer(gear, count=180)
        assert startup_state(gear, {"1": 0}, DEFAULT_METRIC, 0, waiting=0) is None


@pytest.mark.parametrize("content", [None, ""], ids=["missing", "empty"])
def test_first_marked_file_arms_both_levels_in_two_areas(content):
    """Only the first real marked batch reopens startup after a no-area plain file."""
    with plain_r3(content) as (gear, files, _):
        assert startup_lsps(gear) == {}
        timers = gear.vtysh_cmd("show event timers", daemon="isisd")
        assert timers.count("isis_config_end_timeout") == 1, timers
        path = startup_file(gear, files, startup_config(tags=TWO_AREA_TAGS))
        started = time.monotonic()
        # vtysh -f sends real configuration start/end markers.
        gear.net.cmd_raises(["vtysh", "-d", "isisd", "-f", path])
        expect_startup_state(gear, {"1": 1, "2": 1}, MAX_WIDE, 2)
        assert time.monotonic() - started < 6
        startup_vtysh(
            gear,
            [
                "configure terminal",
                "router isis 1",
                "no set-overload-bit",
                "exit",
                "router isis 2",
                "no set-overload-bit",
                "end",
            ],
        )
        expect_startup_state(gear, {"1": 0, "2": 0}, DEFAULT_METRIC, 0)
        assert time.monotonic() - started < 18
        expect_startup_peer(gear)


@pytest.mark.parametrize(
    "interval,window,ahm",
    [(30, 10, True), (60, 15, False)],
    ids=["ahm-gen30-window10", "only-ol-gen60-window15"],
)
def test_plain_net_first_generates_before_long_lsp_interval(interval, window, ahm):
    """Plain post-config generates both own LSPs before rate limiting outlives startup."""
    with plain_r3(startup_config(window=window, interval=interval, ahm=ahm)) as (
        gear,
        _,
        started,
    ):
        expect_startup_state(gear, {"1": 1}, MAX_WIDE if ahm else DEFAULT_METRIC, 1)
        assert time.monotonic() - started < window - 2
        startup_vtysh(
            gear, ["configure terminal", "interface r3-eth0", "isis metric 50", "end"]
        )
        running = gear.vtysh_cmd("show running-config", daemon="isisd")
        assert re.search(r"^\s*isis metric 50\s*$", running, re.MULTILINE), running
        expect_startup_state(gear, {"1": 1}, MAX_WIDE if ahm else 50, 1)
        assert time.monotonic() - started < window - 1
        expect_startup_state(gear, None, 50, 0, count=(window + 3) * 4)
        assert time.monotonic() - started >= window
        expect_startup_state(gear, {"1": 0}, 50, 0, count=(interval + 10) * 4)
        expect_startup_peer(gear, metric=50, count=(interval + 10) * 4)


def test_plain_area_then_marked_second_area_is_runtime():
    """A marked batch after an area-bearing plain file cannot rearm either area."""
    with plain_r3(startup_config()) as (gear, files, _):
        expect_startup_state(gear, {"1": 1}, MAX_WIDE, 1)
        startup_vtysh(
            gear, ["configure terminal", "router isis 1", "no set-overload-bit", "end"]
        )
        expect_startup_state(gear, {"1": 0}, DEFAULT_METRIC, 0)
        startup_vtysh(
            gear,
            [
                "configure terminal",
                "router isis 1",
                "set-overload-bit advertise-high-metrics on-startup 20",
                "end",
            ],
        )
        expect_startup_state(gear, {"1": 0}, DEFAULT_METRIC, 0)
        path = startup_file(gear, files, startup_config(tags=("2",), circuit=False))
        gear.net.cmd_raises(["vtysh", "-d", "isisd", "-f", path])
        expect_startup_state(gear, {"1": 0, "2": 0}, DEFAULT_METRIC, 0)
        running = gear.vtysh_cmd("show running-config", daemon="isisd")
        assert (
            running.count("set-overload-bit advertise-high-metrics on-startup 20") == 2
        ), running
        expect_startup_peer(gear)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            problem = startup_state(gear, {"1": 0, "2": 0}, DEFAULT_METRIC, 0)
            assert problem is None, problem
            time.sleep(0.25)


@pytest.mark.parametrize(
    "content,tcli",
    [(None, False), ("", False), ("", True)],
    ids=["classic-missing", "classic-empty", "transactional-nb-empty"],
)
def test_runtime_net_then_first_marked_batch_does_not_arm(content, tcli):
    """A runtime NET consumes startup eligibility before the first marked batch."""
    with plain_r3(content, tcli=tcli) as (gear, files, daemon_started):
        assert startup_lsps(gear) == {}
        if tcli:
            peer_config = startup_isis_commands(
                get_topogen().gears["r2"],
                ["show configuration running json with-defaults"],
            )[0]
            peer_instances = json.loads(peer_config)["frr-isisd:isis"]["instance"]
            assert len(peer_instances) == 1, peer_config
            vrf = peer_instances[0]["vrf"]
            overload = {
                "enabled": True,
                "on-startup": 20,
                "advertise-high-metrics": True,
            }
            circuit = {
                "area-tag": "1",
                "ipv4-routing": True,
                "ipv6-routing": True,
                "network-type": "point-to-point",
                "circuit-type": "level-1",
            }
            candidate = {
                "frr-isisd:isis": {
                    "instance": [
                        {
                            "area-tag": "1",
                            "vrf": vrf,
                            "area-address": [STARTUP_NETS["1"]],
                            "metric-style": "wide",
                            "overload": overload,
                        }
                    ]
                },
                "frr-interface:lib": {
                    "interface": [{"name": "r3-eth0", "frr-isisd:isis": circuit}]
                },
            }
            path = startup_file(gear, files, json.dumps(candidate), "json")
            replies = startup_isis_commands(
                gear,
                [
                    "configure private",
                    "configuration load file json {}".format(path),
                    "commit",
                    "end",
                    "show configuration running json with-defaults",
                ],
            )
            config = json.loads(replies[-1])
            instance = config["frr-isisd:isis"]["instance"][0]
            assert (instance["area-tag"], instance["vrf"]) == ("1", vrf)
            assert instance["area-address"] == [STARTUP_NETS["1"]], replies[-1]
            assert instance["overload"] == overload, replies[-1]
        else:
            startup_vtysh(
                gear, ["configure terminal"] + startup_config().splitlines() + ["end"]
            )

        expect_startup_state(gear, {"1": 0}, DEFAULT_METRIC, 0)
        running = gear.vtysh_cmd("show running-config", daemon="isisd")
        policy = "set-overload-bit advertise-high-metrics on-startup 20"
        assert policy in running, running
        expect_startup_peer(gear, count=180 if tcli else 60)
        assert time.monotonic() - daemon_started < 580

        marked = time.monotonic()
        if tcli:
            candidate["frr-isisd:isis"]["instance"].append(
                {
                    "area-tag": "2",
                    "vrf": vrf,
                    "area-address": [STARTUP_NETS["2"]],
                    "metric-style": "wide",
                    "overload": overload,
                }
            )
            path = startup_file(gear, files, json.dumps(candidate), "json")
            # Transactional VTY needs a committed candidate inside real markers.
            startup_isis_commands(
                gear,
                [
                    "configure private",
                    "XFRR_start_configuration",
                    "configuration load file json {}".format(path),
                    "commit",
                    "XFRR_end_configuration",
                    "end",
                ],
            )
        else:
            path = startup_file(gear, files, startup_config(tags=TWO_AREA_TAGS))
            gear.net.cmd_raises(["vtysh", "-d", "isisd", "-f", path])

        expect_startup_state(gear, {"1": 0, "2": 0}, DEFAULT_METRIC, 0)
        running = gear.vtysh_cmd("show running-config", daemon="isisd")
        assert running.count(policy) == 2, running
        expect_startup_peer(gear)
        # Stay below the 20-second window so natural expiry cannot hide rearming.
        assert time.monotonic() - marked < 18
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            problem = startup_state(gear, {"1": 0, "2": 0}, DEFAULT_METRIC, 0)
            assert problem is None, problem
            time.sleep(0.25)
        assert time.monotonic() - marked < 18


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()

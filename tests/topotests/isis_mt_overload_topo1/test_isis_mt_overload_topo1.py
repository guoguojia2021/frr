#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_isis_mt_overload_topo1.py
#
"""
test_isis_mt_overload_topo1.py

    +---------+   10.0.12.0/24   +---------+   10.0.23.0/24   +---------+
    |   R1    +------------------+   R2    +------------------+   R3    |
    +---------+  2001:db8:12::/64+---------+  2001:db8:23::/64+---------+
       r1-eth0                r2-eth0   r2-eth1                r3-eth0

Coverage for the ipv6-unicast topology's overload high-metric pin, and above
all for the fact that it is a third pinning mechanism living next to the two
area-level ones:

    set-overload-bit advertise-high-metrics                  area, immediate
    set-overload-bit advertise-high-metrics on-startup N     area, windowed
    topology ipv6-unicast overload advertise-high-metrics    MT

isis_circuit_high_metric_active() knows about all three. The area-level knobs'
own teardown paths did not: isis_area_default_metric_maximum_set(),
isis_area_overload_bit_set() and isis_area_advertise_high_metrics_set() each
hand-rolled a test over area->advertise_high_metrics and
area->overload_advertise_high_metrics, and neither flag says anything about the
MT setting. Toggling any of those knobs while an MT pin was live therefore ran
isis_circuit_metric_config_get_and_set() over every circuit and released the MT
pin.

The MT form under test is the immediate one on purpose. "topology ipv6-unicast
overload advertise-high-metrics" enqueues overload-on-startup 0
(isis_cli.c:1815-1834), so isis_lsp.c:1404 never arms
setting->t_overload_on_startup_timer, and that flag is only ever cleared by the
timer's callback (isisd.c:3479). A pin released here stays released until an
operator touches the MT overload again. The windowed form would heal itself at
expiry and hide the defect.

r2's two links are provisioned differently so that a released pin shows up as a
number instead of having to be inferred: r2-eth0 carries no metric and falls
back to the yang default of 10, r2-eth1 carries 40.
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

# The metric typed into r2's second link. Kept apart from r2-eth0's fallback so
# that a released pin names which circuit it let through.
R2_ETH1_METRIC = 40

# lsp-gen-interval is 2 in every isisd.conf here, so this is past the point
# where a wrongly released metric would have been encoded and flooded.
SETTLE = 6

UNDER_TEST = "r2"
LSP = {
    "r1": "0000.0000.0011.00-00",
    "r2": "0000.0000.0012.00-00",
    "r3": "0000.0000.0013.00-00",
}

BASELINE = {
    "r2-eth0": (DEFAULT_METRIC, "default"),
    "r2-eth1": (R2_ETH1_METRIC, "configured"),
}
BASELINE_LSP = {DEFAULT_METRIC, R2_ETH1_METRIC}

PINNED = {
    "r2-eth0": (MAX_WIDE, "ipv6-overload"),
    "r2-eth1": (MAX_WIDE, "ipv6-overload"),
}
# While the area-level form is configured as well it owns the label, because
# metric-source names the most proximate writer.
PINNED_AREA_POLICY = {
    "r2-eth0": (MAX_WIDE, "advertise-high-metrics"),
    "r2-eth1": (MAX_WIDE, "advertise-high-metrics"),
}
PINNED_LSP = {MAX_WIDE}

MT_OVERLOAD_LINE = "topology ipv6-unicast overload advertise-high-metrics"
MT_TOPOLOGY_LINE = "topology ipv6-unicast"

WIDE_IS_RE = re.compile(
    r"\s*(?:Extended|MT) Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)"
)
IFACE_NAME_RE = re.compile(r"^\s*Interface:\s+([^,\s]+)", re.MULTILINE)
IFACE_METRIC_RE = re.compile(r"^\s*Metric:\s+(\d+)", re.MULTILINE)
IFACE_METRIC_SOURCE_RE = re.compile(r"^\s*Metric source:\s+(\S+)", re.MULTILINE)
# The ATT/P/OL column of a router's own LSP in "show isis database".
LSP_FLAGS_RE = re.compile(r"\.00-00\s+\*?\s*\d+\s+0x\S+\s+0x\S+\s+\d+\s+(\d)/(\d)/(\d)")


def build_topo(tgen):
    for router in ["r1", "r2", "r3"]:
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


def lsp_metrics(rname):
    """
    The distinct IS-reachability metrics in the router's own level-1 LSP.

    Distinct rather than a list because the ipv6-unicast topology adds an MT
    reachability entry next to the standard one for the same neighbour, and
    what matters here is which numbers reached the wire, not how many TLVs
    carried them.

    Level-1 only: "show isis database" has no level filter (isisd.c:2895), so
    the reply carries both databases and the Level-2 section would mix in
    values built from the untouched level-2 metric array.
    """
    output = get_topogen().gears[rname].vtysh_cmd(
        "show isis database detail {}".format(LSP[rname])
    )

    level2 = output.find("IS-IS Level-2 link-state database:")
    if level2 != -1:
        output = output[:level2]

    return {int(match.group(2)) for match in WIDE_IS_RE.finditer(output)}


def lsp_overload_bit(rname):
    """The OL flag of the router's own level-1 LSP, or None if it is not there."""
    output = get_topogen().gears[rname].vtysh_cmd(
        "show isis database {}".format(LSP[rname])
    )

    level2 = output.find("IS-IS Level-2 link-state database:")
    if level2 != -1:
        output = output[:level2]

    match = LSP_FLAGS_RE.search(output)
    return int(match.group(3)) if match else None


def area_config_lines(rname):
    """
    The stripped configuration lines of the "router isis 1" block.

    Read as whole lines rather than substrings: "advertise-high-metrics" is a
    substring of "topology ipv6-unicast overload advertise-high-metrics", so a
    substring test would report the area-level knob as present on the strength
    of the MT one.
    """
    output = get_topogen().gears[rname].vtysh_cmd("show running-config")

    lines = []
    inside = False
    for line in output.splitlines():
        if line.strip().startswith("router isis"):
            inside = True
            continue
        if not inside:
            continue
        if line and not line[0].isspace():
            break
        lines.append(line.strip())
    return lines


def apply_area_config(commands):
    """
    Run configuration commands under "router isis 1" on the router under test.

    A toggle that was silently rejected would make every "still pinned"
    assertion below pass for the wrong reason, so the echo is checked for the
    marker vtysh prints on a rejected or unknown command.
    """
    output = get_topogen().gears[UNDER_TEST].vtysh_cmd(
        "configure terminal\nrouter isis 1\n" + commands
    )
    assert "%" not in output, "configuration rejected: {!r}".format(output)


def expect_r2(expected, expected_lsp, count=30, wait=1):
    """
    Poll until r2's circuits and its own LSP both report the expected state.

    Checking the LSP as well as "show isis interface detail" is what makes this
    a wire-level assertion: the interface view reads the in-memory circuit
    arrays, the LSP is what lsp_build() actually encoded.
    """

    def check():
        state = interface_state(UNDER_TEST)
        if state != expected:
            return "circuits {}, expected {}".format(state, expected)

        advertised = lsp_metrics(UNDER_TEST)
        if advertised != expected_lsp:
            return "LSP advertises {}, expected {}".format(advertised, expected_lsp)

        return None

    return topotest.run_and_expect(check, None, wait=wait, count=count)


def assert_pinned(what, expected=PINNED):
    """
    One sample, after a settle: this is a negative assertion.

    run_and_expect returns on its first passing sample, so polling here would
    never notice a pin that is released a second after the toggle.
    """
    state = interface_state(UNDER_TEST)
    assert state == expected, "{} released the ipv6-unicast pin: {}".format(
        what, state
    )

    advertised = lsp_metrics(UNDER_TEST)
    assert advertised == PINNED_LSP, "{} released the pin in the LSP: {}".format(
        what, advertised
    )


def test_baseline_metrics_follow_configuration():
    """
    The state every later test falls back to: no policy anywhere, so each link
    advertises what its own configuration says and metric-source names the tier
    it came from.
    """
    logger.info("Test: baseline metrics follow the per-interface configuration")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result, problems = expect_r2(BASELINE, BASELINE_LSP, count=60, wait=1)
    assert result, "adjacencies did not come up at the configured metrics: {}".format(
        problems
    )


def test_mt_overload_pins_every_circuit():
    """
    The MT immediate form pins both links, including the one whose metric an
    operator typed. This is the state the three toggles below must not disturb.
    """
    logger.info("Test: topology ipv6-unicast overload advertise-high-metrics pins")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" {}\n".format(MT_OVERLOAD_LINE))
    assert MT_OVERLOAD_LINE in area_config_lines(
        UNDER_TEST
    ), "the MT overload did not reach the running configuration"

    result, problems = expect_r2(PINNED, PINNED_LSP, count=30, wait=1)
    assert result, "the MT overload did not pin every circuit: {}".format(problems)


def test_default_metric_maximum_toggle_does_not_release_the_pin():
    """
    isis_area_default_metric_maximum_set() used to bail out only on the two
    area-level flags, so either direction of this knob walked the circuit list
    and re-derived every metric from configuration - dropping r2-eth1 from the
    maximum back to its typed 40 while metric-source still claimed "ipv6-overload".
    """
    logger.info("Test: default-metric-maximum on and off keeps the MT pin")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" default-metric-maximum\n")
    assert "default-metric-maximum" in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned("default-metric-maximum")

    apply_area_config(" no default-metric-maximum\n")
    assert "default-metric-maximum" not in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned("no default-metric-maximum")


def test_area_overload_toggle_does_not_release_the_pin():
    """
    isis_area_overload_bit_set() restores from configuration in three places,
    none of which consulted the MT setting. Plain "set-overload-bit" carries no
    high-metric policy of its own, so both it and its negation used to walk
    straight into the restore and release the MT pin on the way through.

    The overload bit is sampled before and after rather than asserted against a
    fixed value: the MT overload contributes to that column too, and what has to
    hold is that the area-level command moves it and its negation moves it back.
    """
    logger.info("Test: set-overload-bit on and off keeps the MT pin")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    before = lsp_overload_bit(UNDER_TEST)

    apply_area_config(" set-overload-bit\n")
    result, problems = topotest.run_and_expect(
        lambda: lsp_overload_bit(UNDER_TEST) == 1, True, wait=1, count=30
    )
    assert result, "set-overload-bit did not raise the OL flag (was {}): {}".format(
        before, problems
    )
    time.sleep(SETTLE)
    assert_pinned("set-overload-bit")

    apply_area_config(" no set-overload-bit\n")
    result, problems = topotest.run_and_expect(
        lambda: lsp_overload_bit(UNDER_TEST) == before, True, wait=1, count=30
    )
    assert result, "no set-overload-bit did not restore the OL flag to {}: {}".format(
        before, problems
    )
    time.sleep(SETTLE)
    assert_pinned("no set-overload-bit")


def test_advertise_high_metrics_toggle_does_not_release_the_pin():
    """
    isis_area_advertise_high_metrics_set() guarded its restore with
    "!area->overload_advertise_high_metrics" alone. With only the MT policy
    configured that flag is false, so turning the area-level knob off used to
    release the MT pin as if nothing else were holding the metrics up.
    """
    logger.info("Test: advertise-high-metrics on and off keeps the MT pin")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" advertise-high-metrics\n")
    assert "advertise-high-metrics" in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned("advertise-high-metrics", expected=PINNED_AREA_POLICY)

    apply_area_config(" no advertise-high-metrics\n")
    assert "advertise-high-metrics" not in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned("no advertise-high-metrics")


def test_lifting_the_mt_overload_restores_configuration():
    """
    The pin is the MT policy's to release, and releasing it has to hand each
    circuit back to its own tier rather than to a single value: r2-eth0 to the
    yang default of 10, r2-eth1 to the 40 typed in its configuration.
    """
    logger.info("Test: no topology ipv6-unicast overload restores both tiers")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" no topology ipv6-unicast overload\n")
    lines = area_config_lines(UNDER_TEST)
    assert MT_TOPOLOGY_LINE in lines, "the MT topology disappeared entirely"
    assert MT_OVERLOAD_LINE not in lines, "the MT overload is still configured"

    result, problems = expect_r2(BASELINE, BASELINE_LSP, count=30, wait=1)
    assert result, "lifting the MT overload did not restore the tiers: {}".format(
        problems
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()

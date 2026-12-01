#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_isis_mt_area_overload_startup_topo1.py
#
"""
test_isis_mt_area_overload_startup_topo1.py

    +---------+   10.0.12.0/24   +---------+   10.0.23.0/24   +---------+
    |   R1    +------------------+   R2    +------------------+   R3    |
    +---------+  2001:db8:12::/64+---------+  2001:db8:23::/64+---------+
       r1-eth0                r2-eth0   r2-eth1                r3-eth0

Coverage for the area-level startup high-metric window on a router that also
has the ipv6-unicast topology enabled:

    topology ipv6-unicast
    set-overload-bit advertise-high-metrics on-startup 60

That is the combination production runs. The MT topology is there so that ipv6
reachability is carried in its own topology; the overload and high-metric
policies are the area-level commands, not the MT-specific "topology ipv6-unicast
overload advertise-high-metrics". isis_overload_startup_topo1 covers the same
window on a router with no MT configured at all, so every assertion there is
about the standard topology alone. This suite is about what the window does when
there are two topologies to reach.

Two halves have to be observed separately, because they behave oppositely.

The metric reaches both topologies. The area-level policy pins the shared
arrays: isis_circuit_metric_set_max() (isis_circuit.c:1885) writes
circuit->metric[level-1] and circuit->te_metric[level-1] with the value the
metric-style selects, lsp_build() reads the latter as wide_metric
(isis_lsp.c:1345) and takes the IPv6 metric through
isis_circuit_ipv6_metric() next to it (:1346-1347), and tlvs_add_mt_set()
(isis_mt.c:512-545) emits the IPv6 channel for mtid 2 and the wide metric for
every other mtid in adj->mt_set. area_mt_init() (isis_mt.c:141-150) always
installs mtid 0 as enabled, so a dual-stack adjacency to an MT-speaking
neighbour negotiates {0, 2} and the pinned maximum lands in the Extended
Reachability TLV, the IPv6 Reachability TLV 236 and the MT Reachability TLV of
the ipv6-unicast topology alike. There is no way to max one topology without
the other here, and the assertions below say so explicitly instead of leaving
it implicit in a set of numbers.

The overload bit does not reach the MT topology. It has two carriers and nothing
connects them: the LSP header flag, whose only source is area->overload_bit
(lsp_bits_generate(), called at isis_lsp.c:1047, :1073, :1596 and :1682), and the
MT Router Information TLV, emitted per topology from that topology's own
setting->overload (isis_lsp.c:1109-1111). Area-level "set-overload-bit" raises
the header and leaves every setting->overload at zero, so inside the window r2's
LSP says OL=1 while "MT Router Info: ipv6-unicast" carries no Overload marker.
That is spec-correct - RFC 5120 scopes the header flag to the standard topology -
and it means an MT-aware peer reading TLV 229 sees no overload at all. Traffic is
still shed, because the metric half above does reach mtid 2; the bit simply does
not say so. Pinning the asymmetry down is the point of the second test: if
someone later propagates area->overload_bit into the MT settings, that test goes
red and the change gets made deliberately rather than by accident.

The window can only be armed from configuration. Arming happens at the end of
the configuration phase, in isis_config_finish_areas() (isis_main.c:200): the
marker path reaches it through isis_config_finish() and a file the daemon reads
itself through the frr_config_post hook when that read succeeded and found an
instance (a failed or empty read keeps the phase open for the vtysh -b push,
with the pre-config timer as the backstop), so a plain isisd.conf opens the
window just as a vtysh -b push does. A daemon that comes up without the switch never
arms it later - isis_area_overload_bit_set() takes the "device_startup == false"
branch (isisd.c:3362) and returns without raising the bit. The
XFRR_start_configuration markers in every isisd.conf here mirror the vtysh -b
push rather than being required for the window. No test below tries to re-open
the window from a vtysh prompt.

Both neighbours enable the ipv6-unicast topology on purpose. r2's adjacency MT
set is the intersection of its own settings with what the neighbour advertises
(tlvs_to_adj_mt_set(), isis_mt.c:368), so a neighbour silent about MT would send
r2 down the branch at :389-396 and r2's LSP would carry no MT reachability at
all - the very thing under observation would disappear.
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
DEFAULT_METRIC = 10  # DEFAULT_CIRCUIT_METRIC, the unprovisioned fallback
MAX_WIDE = 16777214  # MAX_WIDE_LINK_METRIC == ISIS_WIDE_METRIC_INFINITY

# Must stay equal to the "on-startup" value in every r*/isisd.conf below. The
# window is measured from the first lsp_generate() after the daemon reads its
# configuration, not from process start, so it begins a moment into the run.
STARTUP_WINDOW = 60

# The metric typed into r2's second link. Kept apart from r2-eth0's fallback so
# that the expiry can be seen restoring per circuit rather than per router.
R2_ETH1_METRIC = 40

# The metric typed into r2-eth0 while the window is open, to check that it does
# not take effect until the window closes. Reverted afterwards, so the expiry
# test still finds an unprovisioned link there.
MID_WINDOW_METRIC = 50

# lsp-gen-interval is 2 in every isisd.conf here, so this is past the point
# where a wrongly applied metric would have been encoded and flooded.
SETTLE = 6

UNDER_TEST = "r2"
LSP = {
    "r1": "0000.0000.0011.00-00",
    "r2": "0000.0000.0012.00-00",
    "r3": "0000.0000.0013.00-00",
}

# "show isis database" takes the full LSP ID, but the reachability lines inside
# the reply name the neighbour by its bare system ID, with no pseudonode suffix
# (isis_tlvs.c:3390-3395). Every link here is point-to-point, so stripping the
# suffix is what makes the two forms comparable.
SYSID = {rname: lspid.rsplit("-", 1)[0] for rname, lspid in LSP.items()}

# Which neighbour each circuit of the router under test leads to. r2-eth0 has no
# operator metric and falls back to DEFAULT_CIRCUIT_METRIC once the window closes;
# r2-eth1 carries 40.
NEIGHBOUR_OF = {"r2-eth0": "r1", "r2-eth1": "r3"}
AFTER_WINDOW_METRIC = {"r1": DEFAULT_METRIC, "r3": R2_ETH1_METRIC}

# The two TLV families a dual-stack adjacency produces once both ends speak MT:
# "Extended Reachability" for mtid 0 and "MT Reachability ... ipv6-unicast" for
# mtid 2 (isis_tlvs.c:3390-3395). Both are expected for both neighbours, at the
# same value, which is the observation this suite exists for.
TOPOLOGIES = ("Extended", "MT")

INSIDE_WINDOW = {
    "r2-eth0": (MAX_WIDE, "overload"),
    "r2-eth1": (MAX_WIDE, "overload"),
}
INSIDE_WINDOW_REACH = {
    (kind, SYSID[rname]): MAX_WIDE
    for kind in TOPOLOGIES
    for rname in NEIGHBOUR_OF.values()
}

AFTER_WINDOW = {
    "r2-eth0": (DEFAULT_METRIC, "default"),
    "r2-eth1": (R2_ETH1_METRIC, "configured"),
}
AFTER_WINDOW_REACH = {
    (kind, SYSID[rname]): metric
    for kind in TOPOLOGIES
    for rname, metric in AFTER_WINDOW_METRIC.items()
}

# area_mt_init() (isis_mt.c:141-150) installs mtid 0 unconditionally and
# "topology ipv6-unicast" adds mtid 2, and isis_lsp.c:1101-1115 emits an MT
# Router Information TLV for every enabled setting. Area-level set-overload-bit
# writes area->overload_bit, which reaches the LSP header and neither of these.
EXPECTED_MT_OVERLOAD = {"ipv4-unicast": False, "ipv6-unicast": False}

REACHABILITY_RE = re.compile(
    r"(Extended|MT) Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)(?:\s+(\S+))?"
)
MT_ROUTER_INFO_RE = re.compile(r"MT Router Info:\s+(\S+)( Overload)?")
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


def lsp_output(rname, detail=True):
    """
    The router's own level-1 LSP, with the level-2 database cut off.

    "show isis database" has no level filter (isisd.c:2875-2876), so the reply
    carries both databases under the same LSP ID and the Level-2 section would
    mix in values built from a metric array none of these tests look at.
    """
    command = "show isis database {}{}".format("detail " if detail else "", LSP[rname])
    output = get_topogen().gears[rname].vtysh_cmd(command)

    level2 = output.find("IS-IS Level-2 link-state database:")
    return output[:level2] if level2 != -1 else output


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


def lsp_reachability(rname):
    """
    {(kind, neighbour): metric} from the router's own level-1 LSP, where kind is
    "Extended" for mtid 0 and "MT" for a multi-topology entry.

    Keeping the two families apart is the whole point: collapsing them into a
    set of numbers, the way isis_overload_startup_topo1 does, cannot tell
    "the maximum reached both topologies" from "it reached one of them twice".
    """
    return {
        (match.group(1), match.group(2)): int(match.group(3))
        for match in REACHABILITY_RE.finditer(lsp_output(rname))
    }


def lsp_mt_overload(rname):
    """
    {topology-name: overload-flag} from the MT Router Information TLVs, which is
    TLV 229 - the per-topology overload carrier, distinct from the LSP header
    flag that lsp_overload_bit() reads.
    """
    return {
        match.group(1): bool(match.group(2))
        for match in MT_ROUTER_INFO_RE.finditer(lsp_output(rname))
    }


def lsp_overload_bit(rname):
    """The OL flag of the router's own level-1 LSP, or None if it is not there."""
    match = LSP_FLAGS_RE.search(lsp_output(rname, detail=False))
    return int(match.group(3)) if match else None


def expect_r2(expected, expected_reach, count=30, wait=1):
    """
    Poll until r2's circuits and both reachability families in its own LSP all
    report the expected state.

    Checking the LSP as well as "show isis interface detail" is what makes this
    a wire-level assertion: the interface view reads the in-memory circuit
    arrays, the LSP is what lsp_build() actually encoded into which TLVs.
    """

    def check():
        problems = []

        state = interface_state(UNDER_TEST)
        if state != expected:
            problems.append("circuits {}, expected {}".format(state, expected))

        reach = lsp_reachability(UNDER_TEST)
        if reach != expected_reach:
            problems.append(
                "LSP reachability {}, expected {}".format(reach, expected_reach)
            )

        return problems or None

    return topotest.run_and_expect(check, None, wait=wait, count=count)


def test_startup_window_pins_both_topologies():
    """
    Inside the window the area policy owns every circuit, and the maximum it
    writes reaches mtid 0 and mtid 2 alike.

    r2-eth0 has no operator metric and r2-eth1 carries 40, so the two links
    would fall back to different tiers once the window closes. That they
    advertise the same maximum in both topologies while it is open is the
    evidence that the policy outranks the interface metric, and that it does so
    without regard to which topology the value is being encoded into.
    """
    logger.info("Test: the startup window pins the standard and the MT topology")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Bounded well inside STARTUP_WINDOW on purpose: this assertion only means
    # something while the timer is still armed, so it must not outlive it and
    # quietly start sampling the restored state.
    result, problems = expect_r2(
        INSIDE_WINDOW, INSIDE_WINDOW_REACH, count=30, wait=0.5
    )
    assert result, "the startup window did not hold both topologies up: {}".format(
        problems
    )


def test_mt_overload_bit_stays_clear_while_the_lsp_header_is_set():
    """
    The asymmetry, sampled on its own so that a failure names it instead of just
    naming the window.

    Area-level "set-overload-bit advertise-high-metrics on-startup 60" raises
    area->overload_bit, which lsp_bits_generate() turns into the LSP header OL
    flag. The MT Router Information TLVs are built separately, each from its own
    setting->overload (isis_lsp.c:1107-1111), and nothing in the area-level path
    writes those. So the header reads 1 while TLV 229 reads clear for every
    topology, ipv6-unicast included.

    A peer that scopes overload avoidance per topology, the way RFC 5120 invites
    it to, sees no overload here at all. The traffic is still shed because the
    metric reaches mtid 2 - see the test above - so this is an observability gap
    rather than a forwarding one, which is exactly why it needs asserting
    instead of being left to whoever reads the LSP next.
    """
    logger.info("Test: set-overload-bit raises the header and not the MT entries")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Without this the test can pass vacuously after the window closes: the
    # header flag goes back to 0 at expiry, and "OL is 0 and MT is clear" would
    # then be indistinguishable from a daemon that never set either.
    state = interface_state(UNDER_TEST)
    assert state == INSIDE_WINDOW, (
        "the startup window is not open, so the overload bits prove nothing "
        "yet: {}".format(state)
    )

    assert lsp_overload_bit(UNDER_TEST) == 1, (
        "set-overload-bit advertise-high-metrics on-startup did not raise the "
        "LSP header OL flag: {}".format(lsp_overload_bit(UNDER_TEST))
    )

    mt_overload = lsp_mt_overload(UNDER_TEST)
    assert mt_overload == EXPECTED_MT_OVERLOAD, (
        "the area-level overload bit reached the MT Router Information TLVs, "
        "which nothing in the area path is supposed to write: {}".format(
            mt_overload
        )
    )


def test_interface_metric_typed_during_the_window_does_not_take_effect():
    """
    A metric written while the window is open must land in the configuration and
    nowhere else: not in the circuit arrays, not in either topology's
    reachability TLV.

    This is the same precedence rule isis_overload_startup_topo1 checks, reached
    here with two topologies in play, so the assertion is that the write fails
    to take effect in both of them. Checking only the interface view would pass
    on a daemon that skipped the pin when encoding the MT TLV.
    """
    logger.info("Test: typing a metric mid-window changes neither topology")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears[UNDER_TEST]
    gear.vtysh_cmd(
        "configure terminal\ninterface r2-eth0\n isis metric {}\n".format(
            MID_WINDOW_METRIC
        )
    )

    # A negative assertion needs a settle, not a poll: run_and_expect returns on
    # its first passing sample and would never see a value that changes a second
    # later.
    time.sleep(SETTLE)

    state = interface_state(UNDER_TEST)
    assert state == INSIDE_WINDOW, (
        "the typed metric reached the circuit during the window: {}".format(state)
    )

    reach = lsp_reachability(UNDER_TEST)
    assert reach == INSIDE_WINDOW_REACH, (
        "the typed metric reached the LSP during the window: {}".format(reach)
    )

    # The leaf stays in the yang tree either way; put it back so that the expiry
    # test below still finds an unprovisioned link on r2-eth0.
    gear.vtysh_cmd("configure terminal\ninterface r2-eth0\n no isis metric\n")

    # Checked rather than assumed: if the revert did not take, the expiry test
    # would find r2-eth0 provisioned and fail reporting a restore that went to
    # the wrong tier, which is not the defect.
    running = gear.vtysh_cmd("show running-config")
    assert "isis metric {}".format(MID_WINDOW_METRIC) not in running, (
        "the mid-window metric was not reverted, so r2-eth0 is no longer the "
        "unprovisioned link the expiry test expects:\n{}".format(running)
    )


def test_window_expiry_restores_both_topologies():
    """
    Expiry walks each circuit back down the precedence chain, and it does so in
    both topologies at once.

    set_overload_on_start_timer() (isis_lsp.c:443-452) clears
    area->overload_advertise_high_metrics, drops the header OL flag and hands
    every circuit to isis_area_circuit_config_metric_restore(). r2-eth0 comes
    back to DEFAULT_CIRCUIT_METRIC (10) because it has no metric of its own,
    r2-eth1 to the 40 typed on it - proving the restore is per circuit rather than
    per router - and each value appears in the Extended Reachability TLV and the
    MT Reachability TLV alike, because there is still only one metric array feeding
    both.
    """
    logger.info("Test: expiry restores the configured tiers in both topologies")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result, problems = expect_r2(
        AFTER_WINDOW, AFTER_WINDOW_REACH, count=STARTUP_WINDOW + 60, wait=1
    )
    assert result, "expiry did not restore the configured tiers: {}".format(problems)

    result, problems = topotest.run_and_expect(
        lambda: lsp_overload_bit(UNDER_TEST) == 0, True, wait=1, count=30
    )
    assert result, "the LSP header OL flag survived the expiry: {}".format(problems)

    # Still clear, as it was inside the window: the expiry drops the header flag
    # and has nothing to drop in TLV 229, because the area-level path never set
    # it there in the first place.
    mt_overload = lsp_mt_overload(UNDER_TEST)
    assert mt_overload == EXPECTED_MT_OVERLOAD, (
        "the MT Router Information TLVs changed across the expiry, which they "
        "have no reason to: {}".format(mt_overload)
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()

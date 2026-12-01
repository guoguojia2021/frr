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
                                   |
                                r2-eth2
                                   |  10.0.24.0/24, no ipv6 on either end
                                   |
                                +---------+
                                |   R4    |
                                +---------+
                                  r4-eth0

Coverage for the ipv6-unicast topology's overload high-metric pin, and above
all for the fact that it is a per-family pin living next to two area-level
ones that own the whole circuit:

    set-overload-bit advertise-high-metrics                  area, immediate
    set-overload-bit advertise-high-metrics on-startup N     area, windowed
    topology ipv6-unicast overload advertise-high-metrics    MT, IPv6 only

The MT pin is derived at LSP build time (isis_circuit_ipv6_metric() in
isis_circuit.c): it makes the IPv6 reachability metric the wide infinity and
never writes circuit->metric or circuit->te_metric. The area-level policies
still pin both families through isis_circuit_area_high_metric_active().

That split is the observation this suite exists for. Under the MT pin the
standard topology keeps advertising what each link is provisioned with (10,
40, 50) while TLV 236 / MT IS reachability carries the infinity; under an
area-level policy the same links move in both families. It also means the
area teardown paths cannot release the MT pin by re-deriving the arrays:
there is nothing of the MT policy in them to release. The tests toggle each
area-level switch underneath the MT pin and assert both families.

The MT form under test is the immediate one on purpose. "topology ipv6-unicast
overload advertise-high-metrics" enqueues overload-on-startup 0, so no startup
timer is armed and the pin stays until an operator touches the MT overload
again. A pin released here would stay released. The windowed form is covered
by the restart-based test near the end of the file; it would heal itself at
expiry and hide a defect.

r2's three links are provisioned differently so that a released pin shows up as
a number instead of having to be inferred: r2-eth0 carries no metric and falls
back to DEFAULT_CIRCUIT_METRIC (10), r2-eth1 carries 40, and r2-eth2 carries 50
with no ipv6 anywhere on the link. That third link is what separates the MT
policy from the area-level ones - the MT predicate gates on
circuit->ipv6_router and the area branches do not - and what makes the
address-family gate in the adjacency MT negotiation observable on the wire.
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

# The metric typed into r2's second link. Kept apart from r2-eth0's fallback so
# that a released pin names which circuit it let through.
R2_ETH1_METRIC = 40

# The metric typed into r2's third link, the pure-IPv4 one. It carries a value
# rather than being left unprovisioned so that it reads the same under every
# toggle in this file: an unprovisioned link would also move to the maximum
# under "default-metric-maximum", for a reason that has nothing to do with the
# MT gate this circuit exists to expose.
R2_ETH2_METRIC = 50

# lsp-gen-interval is 2 in every isisd.conf here, so this is past the point
# where a wrongly released metric would have been encoded and flooded.
SETTLE = 6

UNDER_TEST = "r2"
LSP = {
    "r1": "0000.0000.0011.00-00",
    "r2": "0000.0000.0012.00-00",
    "r3": "0000.0000.0013.00-00",
    "r4": "0000.0000.0014.00-00",
}

# "show isis database" takes the full LSP ID, but the reachability lines inside
# the reply name the neighbour by its bare system ID, with no pseudonode suffix
# (format_item_extended_reach() in isisd/isis_tlvs.c). Every link here is
# point-to-point, so stripping the
# suffix is what makes the two forms comparable.
SYSID = {rname: lspid.rsplit("-", 1)[0] for rname, lspid in LSP.items()}

# The two dual-stack links, which do join the ipv6-unicast topology, and the
# one pure-IPv4 link, which does not.
DUAL_STACK_NEIGHBOURS = ("r1", "r3")
IPV4_ONLY_NEIGHBOUR = "r4"

BASELINE = {
    "r2-eth0": (DEFAULT_METRIC, "default"),
    "r2-eth1": (R2_ETH1_METRIC, "configured"),
    "r2-eth2": (R2_ETH2_METRIC, "configured"),
}

# The IPv6 family has no entries for r2-eth2: the circuit has no "ipv6 router
# isis", so it neither advertises nor displays an IPv6 metric.
BASELINE_IPV6 = {
    "r2-eth0": (DEFAULT_METRIC, "default"),
    "r2-eth1": (R2_ETH1_METRIC, "configured"),
}

# Keyed by neighbour router; expect_r2() maps the system IDs through SYSID.
# "Extended" is the standard topology, "MT" the ipv6-unicast one.
BASELINE_REACH = {
    "Extended": {
        "r1": DEFAULT_METRIC,
        "r3": R2_ETH1_METRIC,
        "r4": R2_ETH2_METRIC,
    },
    "MT": {
        "r1": DEFAULT_METRIC,
        "r3": R2_ETH1_METRIC,
    },
}

# Once the last non-IPv4 topology is gone the area is no longer multi-topology:
# the LSP carries the standard reachability TLV alone and there is no MT entry
# left to compare, so only the standard family is asserted.
BASELINE_REACH_NO_MT = {"Extended": BASELINE_REACH["Extended"]}

# The MT pin owns the IPv6 family only. The standard metric of the dual-stack
# links, and the whole pure-IPv4 link, keep what their configuration says.
PINNED_IPV6 = {
    "r2-eth0": (MAX_WIDE, "ipv6-overload"),
    "r2-eth1": (MAX_WIDE, "ipv6-overload"),
}
PINNED_REACH = {
    "Extended": BASELINE_REACH["Extended"],
    "MT": {
        "r1": MAX_WIDE,
        "r3": MAX_WIDE,
    },
}

# While the area-level form is configured as well it owns both families, and
# its label names the most proximate writer.
PINNED_AREA_POLICY = {
    "r2-eth0": (MAX_WIDE, "advertise-high-metrics"),
    "r2-eth1": (MAX_WIDE, "advertise-high-metrics"),
    # The area-level branches carry no per-circuit gate, so the pure-IPv4 link
    # is pinned too. Same router, same instant, the opposite of the MT pin.
    "r2-eth2": (MAX_WIDE, "advertise-high-metrics"),
}
PINNED_AREA_POLICY_IPV6 = {
    "r2-eth0": (MAX_WIDE, "advertise-high-metrics"),
    "r2-eth1": (MAX_WIDE, "advertise-high-metrics"),
}
PINNED_AREA_POLICY_REACH = {
    "Extended": {
        "r1": MAX_WIDE,
        "r3": MAX_WIDE,
        "r4": MAX_WIDE,
    },
    "MT": {
        "r1": MAX_WIDE,
        "r3": MAX_WIDE,
    },
}

# default-metric-maximum with the MT pin live: only the unprovisioned link
# takes the switch's maximum, and only in the standard topology, where TLV 22
# reads te_metric. The IPv6 family is already at the infinity for both
# dual-stack links, so this state pins down that the switch did not leak into
# the typed 40 or the pure-IPv4 50.
DMM_PINNED = {
    "r2-eth0": (MAX_WIDE, "default-metric-maximum"),
    "r2-eth1": (R2_ETH1_METRIC, "configured"),
    "r2-eth2": (R2_ETH2_METRIC, "configured"),
}
DMM_PINNED_REACH = {
    "Extended": {
        "r1": MAX_WIDE,
        "r3": R2_ETH1_METRIC,
        "r4": R2_ETH2_METRIC,
    },
    "MT": PINNED_REACH["MT"],
}

MT_OVERLOAD_LINE = "topology ipv6-unicast overload advertise-high-metrics"
MT_TOPOLOGY_LINE = "topology ipv6-unicast"

# The on-startup form, used by the restart-based window test below. The value
# must match the "on-startup 60" in r2/isisd_mt_window.conf; the timer is armed
# when the configuration read finishes (isis_config_finish() for the bracketed
# file) and cannot be re-armed from a vtysh prompt afterwards.
MT_WINDOW = 60
MT_WINDOW_LINE = (
    "topology ipv6-unicast overload advertise-high-metrics on-startup {}".format(
        MT_WINDOW
    )
)
MT_WINDOW_TIMER = "isis_area_ipv6_topology_overload_on_start_timer"

# "Extended Reachability: <sysid> (Metric: N)" for the standard topology and
# "MT Reachability: <sysid> (Metric: N) ipv6-unicast" for a multi-topology one.
# The trailing topology name is the only thing that tells the two apart, so it
# has to be captured rather than matched loosely.
REACHABILITY_RE = re.compile(
    r"(Extended|MT) Reachability:\s+(\S+)\s+\(Metric:\s+(\d+)\)(?:\s+(\S+))?"
)
IFACE_NAME_RE = re.compile(r"^\s*Interface:\s+([^,\s]+)", re.MULTILINE)
IFACE_METRIC_RE = re.compile(r"^\s*Metric:\s+(\d+)", re.MULTILINE)
IFACE_METRIC_SOURCE_RE = re.compile(r"^\s*Metric source:\s+(\S+)", re.MULTILINE)
IFACE_IPV6_METRIC_RE = re.compile(r"^\s*IPv6 Metric:\s+(\d+)", re.MULTILINE)
IFACE_IPV6_METRIC_SOURCE_RE = re.compile(
    r"^\s*IPv6 Metric source:\s+(\S+)", re.MULTILINE
)
# The ATT/P/OL column of a router's own LSP in "show isis database".
LSP_FLAGS_RE = re.compile(r"\.00-00\s+\*?\s*\d+\s+0x\S+\s+0x\S+\s+\d+\s+(\d)/(\d)/(\d)")


def build_topo(tgen):
    for router in ["r1", "r2", "r3", "r4"]:
        tgen.add_router(router)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r4"])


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

    "show isis database" has no level filter (show_database() in
    isisd/isisd.c), so the reply
    carries both databases under the same LSP ID and the Level-2 section would
    mix in values built from a metric array none of these tests look at.
    """
    command = "show isis database {}{}".format(
        "detail " if detail else "", LSP[rname]
    )
    output = get_topogen().gears[rname].vtysh_cmd(command)

    level2 = output.find("IS-IS Level-2 link-state database:")
    return output[:level2] if level2 != -1 else output


def interface_state(rname):
    """
    (standard, ipv6) per-interface (metric, metric-source) maps.

    The standard pair is the "Metric"/"Metric source" lines; the IPv6 pair is
    printed next to them whenever the circuit has "ipv6 router isis", so the
    two families can be asserted separately - which is the whole point of the
    MT pin being IPv6-only.
    """
    output = get_topogen().gears[rname].vtysh_cmd("show isis interface detail")

    standard = {}
    ipv6 = {}
    matches = list(IFACE_NAME_RE.finditer(output))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(output)
        block = output[match.end() : end]
        metrics = IFACE_METRIC_RE.findall(block)
        sources = IFACE_METRIC_SOURCE_RE.findall(block)
        standard[match.group(1)] = (
            int(metrics[0]) if metrics else None,
            sources[0] if sources else None,
        )
        v6_metrics = IFACE_IPV6_METRIC_RE.findall(block)
        v6_sources = IFACE_IPV6_METRIC_SOURCE_RE.findall(block)
        if v6_metrics:
            ipv6[match.group(1)] = (
                int(v6_metrics[0]),
                v6_sources[0] if v6_sources else None,
            )
    return standard, ipv6


def lsp_reachability(rname):
    """
    {(kind, neighbour): metric} from the router's own level-1 LSP, where kind is
    "Extended" for the standard topology and "MT" for a multi-topology one.

    The standard entry carries the metric of the circuit's te_metric array;
    the MT entry carries what isis_circuit_ipv6_metric() handed lsp_build().
    Keeping them apart is what shows that the MT pin never touched the
    standard family.
    """
    return {
        (match.group(1), match.group(2)): int(match.group(3))
        for match in REACHABILITY_RE.finditer(lsp_output(rname))
    }


def lsp_overload_bit(rname):
    """The OL flag of the router's own level-1 LSP, or None if it is not there."""
    match = LSP_FLAGS_RE.search(lsp_output(rname, detail=False))
    return int(match.group(3)) if match else None


def area_config_lines(rname):
    """
    The stripped configuration lines of the "router isis 1" block.

    Read as whole lines rather than substrings: "advertise-high-metrics" is a
    substring of "topology ipv6-unicast overload advertise-high-metrics", so a
    substring test would report the area-level switch as present on the strength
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


def reachability_problems(expected_reach):
    """
    Compare r2's own LSP against {kind: {neighbour: metric}}, naming misses.

    Only the named entries are checked, which lets a caller assert the standard
    family without depending on how quickly the MT entries appear. The
    pure-IPv4 tests assert the absence of specific MT entries themselves.
    """
    reach = lsp_reachability(UNDER_TEST)
    problems = []
    for kind, entries in expected_reach.items():
        for rname, metric in entries.items():
            actual = reach.get((kind, SYSID[rname]))
            if actual != metric:
                problems.append(
                    "{} reachability to {}: {}, expected {}".format(
                        kind, rname, actual, metric
                    )
                )
    return problems


def expect_r2(expected, expected_ipv6, expected_reach, count=30, wait=1):
    """
    Poll until r2's circuits and its own LSP both report the expected state.

    Checking the LSP as well as "show isis interface detail" is what makes this
    a wire-level assertion: the interface view reads what the metric readers
    would hand an operator, the LSP is what lsp_build() actually encoded.
    """

    def check():
        standard, ipv6 = interface_state(UNDER_TEST)
        if standard != expected:
            return "circuits {}, expected {}".format(standard, expected)
        if ipv6 != expected_ipv6:
            return "ipv6 circuits {}, expected {}".format(ipv6, expected_ipv6)

        problems = reachability_problems(expected_reach)
        if problems:
            return "; ".join(problems)
        return None

    return topotest.run_and_expect(check, None, wait=wait, count=count)


def expect_mt_reachability(neighbours, count=60, wait=1):
    """
    Poll until every named neighbour carries both a standard and an MT
    reachability entry in r2's own LSP, then return the parsed table.

    The MT entries land later than the standard ones. adj->mt_set is intersected
    out of the peer's hellos (tlvs_to_adj_mt_set() in isis_mt.c) and gated on
    v6_usable, which isisd derives from the circuit's own IPv6 addresses; while
    zebra has not delivered those, the circuit advertises mtid 0 alone and the
    LSP is only rebuilt on the next hello. A single sample taken straight after
    start_router() therefore reads an LSP that is about to change, and the
    absence assertions that follow would pass for the wrong reason - "no MT
    entry" because it is too early, not because the address family gated it out.
    """

    def check():
        reach = lsp_reachability(UNDER_TEST)
        missing = [
            (kind, SYSID[rname])
            for rname in neighbours
            for kind in ("Extended", "MT")
            if (kind, SYSID[rname]) not in reach
        ]
        if missing:
            return "missing {}, have {}".format(missing, reach)
        return None

    result, problems = topotest.run_and_expect(check, None, wait=wait, count=count)
    assert result, "the ipv6-unicast topology never reached the LSP: {}".format(
        problems
    )
    return lsp_reachability(UNDER_TEST)


def assert_pinned(what, expected, expected_ipv6, expected_reach):
    """
    One sample, after a settle: this is a negative assertion.

    run_and_expect returns on its first passing sample, so polling here would
    never notice a pin that is released a second after the toggle.
    """
    standard, ipv6 = interface_state(UNDER_TEST)
    assert standard == expected, "{} released the standard metric: {}".format(
        what, standard
    )
    assert ipv6 == expected_ipv6, "{} released the IPv6 pin: {}".format(what, ipv6)

    problems = reachability_problems(expected_reach)
    assert not problems, "{} released the pin in the LSP: {}".format(
        what, "; ".join(problems)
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

    result, problems = expect_r2(
        BASELINE, BASELINE_IPV6, BASELINE_REACH, count=60, wait=1
    )
    assert result, "adjacencies did not come up at the configured metrics: {}".format(
        problems
    )


def test_mt_overload_pins_only_the_ipv6_family():
    """
    The MT policy raises the IPv6 reachability metric and nothing else.

    The two dual-stack links keep advertising 10 and 40 in the standard
    topology; only their MT entries move to the infinity. The pure-IPv4 link
    has no IPv6 family at all and keeps its 50.
    """
    logger.info("Test: topology ipv6-unicast overload advertise-high-metrics pins")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" {}\n".format(MT_OVERLOAD_LINE))
    assert MT_OVERLOAD_LINE in area_config_lines(
        UNDER_TEST
    ), "the MT overload did not reach the running configuration"

    result, problems = expect_r2(BASELINE, PINNED_IPV6, PINNED_REACH, count=30, wait=1)
    assert result, "the MT overload did not respect the circuit scope: {}".format(
        problems
    )


def test_pure_ipv4_link_is_outside_the_mt_pin():
    """
    r2-eth2 carries no ipv6 address and no "ipv6 router isis", so the adjacency
    to r4 comes up with v6_usable false. This test asserts the consequence that
    reaches the wire.

    On the wire: process_hello() in isisd/isis_pdu.c derives v6_usable from the
    link-local count AND the number of IPv6 Interface Address TLVs in the IIH,
    and send_hello() in the same file emits those TLVs only when
    circuit->ipv6_router is set. Omitting "ipv6 router isis" is therefore
    enough on its own - the gate does not depend on whether the interface
    happens to have a link-local address. With v6_usable false,
    tlvs_to_adj_mt_set() in isisd/isis_mt.c leaves ipv6-unicast out of
    adj->mt_set, so tlvs_add_mt_set() never emits an MT reachability entry for
    r4. The two dual-stack neighbours get one each next to their standard
    entry.

    r4 is configured with "topology ipv6-unicast" on purpose. That sends r2 down
    the intersection branch of tlvs_to_adj_mt_set(), where the address-family
    check turns ipv6-unicast away; without it r2 would take the "other end does
    not have MT enabled" branch and identical output would prove considerably
    less.
    """
    logger.info("Test: the pure-IPv4 link stays out of the ipv6-unicast topology")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Polled, because the two entries this test asserts are absent for r4 are
    # only meaningful once the ones for r1 and r3 have had their chance to
    # appear. See expect_mt_reachability().
    reach = expect_mt_reachability(DUAL_STACK_NEIGHBOURS)

    neighbour = SYSID[IPV4_ONLY_NEIGHBOUR]
    assert ("Extended", neighbour) in reach, (
        "the pure-IPv4 adjacency to {} is not up: {}".format(
            IPV4_ONLY_NEIGHBOUR, reach
        )
    )
    assert ("MT", neighbour) not in reach, (
        "the pure-IPv4 link advertised ipv6-unicast reachability, so v6_usable "
        "gated nothing: {}".format(reach)
    )


def test_default_metric_maximum_toggle_does_not_release_the_pin():
    """
    default-metric-maximum under the MT pin: the switch takes only the
    unprovisioned link, and only in the standard topology.

    Before the split the MT pin lived in te_metric, so the area teardown path
    of this switch re-derived every circuit from configuration and dropped
    r2-eth1 from the maximum back to its typed 40. Now the pin is derived at
    build time and the switch's own effect is exactly what it should be:
    r2-eth0 to the wide maximum, r2-eth1 and r2-eth2 left alone, and the IPv6
    entries still at the infinity.

    r2-eth2 is the reason it carries a typed metric: an unprovisioned link here
    would legitimately move to the maximum under this switch, and the assertion
    would no longer be about the MT pin.
    """
    logger.info("Test: default-metric-maximum on and off keeps the MT pin")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" default-metric-maximum\n")
    assert "default-metric-maximum" in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned(
        "default-metric-maximum", DMM_PINNED, PINNED_IPV6, DMM_PINNED_REACH
    )

    apply_area_config(" no default-metric-maximum\n")
    assert "default-metric-maximum" not in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned(
        "no default-metric-maximum", BASELINE, PINNED_IPV6, PINNED_REACH
    )


def test_area_overload_toggle_does_not_release_the_pin():
    """
    Plain "set-overload-bit" carries no high-metric policy of its own, so both
    it and its negation must leave both families where they were: standard at
    the configured tiers, IPv6 at the MT infinity.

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
    assert_pinned("set-overload-bit", BASELINE, PINNED_IPV6, PINNED_REACH)

    apply_area_config(" no set-overload-bit\n")
    result, problems = topotest.run_and_expect(
        lambda: lsp_overload_bit(UNDER_TEST) == before, True, wait=1, count=30
    )
    assert result, "no set-overload-bit did not restore the OL flag to {}: {}".format(
        before, problems
    )
    time.sleep(SETTLE)
    assert_pinned("no set-overload-bit", BASELINE, PINNED_IPV6, PINNED_REACH)


def test_advertise_high_metrics_toggle_does_not_release_the_pin():
    """Area-wide high metrics pin both families and restore the MT-only split."""
    logger.info("Test: advertise-high-metrics on and off keeps the MT pin")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" advertise-high-metrics\n")
    assert "advertise-high-metrics" in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned(
        "advertise-high-metrics",
        PINNED_AREA_POLICY,
        PINNED_AREA_POLICY_IPV6,
        PINNED_AREA_POLICY_REACH,
    )

    apply_area_config(" no advertise-high-metrics\n")
    assert "advertise-high-metrics" not in area_config_lines(UNDER_TEST)
    time.sleep(SETTLE)
    assert_pinned("no advertise-high-metrics", BASELINE, PINNED_IPV6, PINNED_REACH)


def test_lifting_the_mt_overload_restores_configuration():
    """
    The pin is the MT policy's to release, and releasing it has to hand each
    circuit back to its own tier rather than to a single value: r2-eth0 to
    DEFAULT_CIRCUIT_METRIC (10), r2-eth1 to the 40 typed in its configuration, and
    r2-eth2 to the 50 it never left.
    """
    logger.info("Test: no topology ipv6-unicast overload restores both tiers")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" no topology ipv6-unicast overload\n")
    lines = area_config_lines(UNDER_TEST)
    assert MT_TOPOLOGY_LINE in lines, "the MT topology disappeared entirely"
    assert MT_OVERLOAD_LINE not in lines, "the MT overload is still configured"

    result, problems = expect_r2(
        BASELINE, BASELINE_IPV6, BASELINE_REACH, count=30, wait=1
    )
    assert result, "lifting the MT overload did not restore the tiers: {}".format(
        problems
    )


def test_mt_pin_should_stop_at_the_pure_ipv4_link():
    """The MT policy must leave the pure-IPv4 circuit at its configured metric."""
    logger.info("Test: the MT pin should stop at the pure-IPv4 link")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Reapply after the preceding test removed the MT overload.
    apply_area_config(" {}\n".format(MT_OVERLOAD_LINE))
    assert MT_OVERLOAD_LINE in area_config_lines(
        UNDER_TEST
    ), "the MT overload did not reach the running configuration"

    result, problems = expect_r2(BASELINE, PINNED_IPV6, PINNED_REACH, count=15, wait=1)
    assert result, "the MT pin did not stop at the pure-IPv4 link: {}".format(problems)

    reach = lsp_reachability(UNDER_TEST)
    neighbour = SYSID[IPV4_ONLY_NEIGHBOUR]
    assert reach.get(("Extended", neighbour)) == R2_ETH2_METRIC, reach
    assert ("MT", neighbour) not in reach, reach


def test_destroying_the_mt_topology_releases_the_pin():
    """
    "no topology ipv6-unicast" deletes the whole presence container, not a
    leaf. The delete has to release the pin and forget the overload
    configuration, so that re-creating the bare topology does not resurrect a
    policy nobody configured.

    With the topology gone the area is no longer multi-topology, so the LSP
    falls back to the standard reachability TLV: the MT entries themselves
    disappear rather than reverting to the configured values.
    """
    logger.info("Test: no topology ipv6-unicast releases the pin")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # The preceding test left the immediate MT overload applied.
    apply_area_config(" no {}\n".format(MT_TOPOLOGY_LINE))
    lines = area_config_lines(UNDER_TEST)
    assert MT_TOPOLOGY_LINE not in lines, lines
    assert MT_OVERLOAD_LINE not in lines, lines

    result, problems = expect_r2(
        BASELINE, BASELINE_IPV6, BASELINE_REACH_NO_MT, count=30, wait=1
    )
    assert result, "destroying the ipv6-unicast topology left the pin: {}".format(
        problems
    )

    apply_area_config(" {}\n".format(MT_TOPOLOGY_LINE))
    assert MT_TOPOLOGY_LINE in area_config_lines(
        UNDER_TEST
    ), "the bare topology did not come back"
    time.sleep(SETTLE)
    # Negative assertion: one sample after a settle, not a poll, so a pin that
    # reappears a moment later is not missed.
    standard, ipv6 = interface_state(UNDER_TEST)
    assert standard == BASELINE and ipv6 == BASELINE_IPV6, (
        "re-creating the topology resurrected a pin nobody configured: "
        "{}, {}".format(standard, ipv6)
    )


def start_r2_with(isisd_conf):
    """
    Restart r2 on top of another isisd configuration and return the instant the
    daemons were asked to come up, for the window-elapsed guards below.
    """
    gear = get_topogen().gears[UNDER_TEST]
    gear.stop()
    gear.load_config(TopoRouter.RD_ISIS, isisd_conf)
    started = time.monotonic()
    gear.start()
    return started


def test_mt_startup_window_cancel():
    """
    The MT overload's own startup window, armed from configuration, has to pin
    while the timer runs and let go as soon as "no topology ipv6-unicast
    overload" arrives - the timer must not stay armed to put the bit back
    later, and the circuits have to return to their three tiers.
    """
    logger.info("Test: the MT startup window pins, then a cancel releases it")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    gear = tgen.gears[UNDER_TEST]
    started = start_r2_with(os.path.join(CWD, "r2", "isisd_mt_window.conf"))

    result, problems = expect_r2(BASELINE, PINNED_IPV6, PINNED_REACH, count=60, wait=1)
    assert result, "the MT startup window never pinned: {}".format(problems)

    lines = area_config_lines(UNDER_TEST)
    assert MT_WINDOW_LINE in lines, lines
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "Showing timers for" in timers, timers
    assert MT_WINDOW_TIMER in timers, timers
    assert time.monotonic() - started < MT_WINDOW - 20

    apply_area_config(" no topology ipv6-unicast overload\n")
    lines = area_config_lines(UNDER_TEST)
    assert MT_WINDOW_LINE not in lines, lines
    assert MT_TOPOLOGY_LINE in lines, lines

    result, problems = expect_r2(
        BASELINE, BASELINE_IPV6, BASELINE_REACH, count=30, wait=1
    )
    assert result, "cancelling the window did not restore the tiers: {}".format(
        problems
    )
    timers = gear.vtysh_cmd("show event timers", daemon="isisd")
    assert "Showing timers for" in timers, timers
    assert MT_WINDOW_TIMER not in timers, timers
    # A natural expiry must not satisfy the cancellation assertions.
    assert time.monotonic() - started < MT_WINDOW - 5

    # Leave r2 on the configuration the rest of the suite assumes.
    start_r2_with(os.path.join(CWD, "r2", "isisd.conf"))
    result, problems = expect_r2(
        BASELINE, BASELINE_IPV6, BASELINE_REACH, count=90, wait=1
    )
    assert result, "r2 did not come back on its original configuration: {}".format(
        problems
    )


def test_area_delete_and_recreate_restores_metrics():
    """
    A circuit that leaves its area leaves the area's pin too.

    Deleting the IS-IS instance deconfigures r2's circuits while the MT policy
    is still active. The pinned maximum must not follow the links into the
    re-created area, which configures no policy at all: without the restore on
    the detach path every circuit would advertise MAX_WIDE while metric-source
    claimed "configured"/"default", i.e. a maximum nobody configured.
    """
    logger.info("Test: deleting and re-creating the area restores the metrics")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" {}\n".format(MT_OVERLOAD_LINE))
    result, problems = expect_r2(BASELINE, PINNED_IPV6, PINNED_REACH, count=15, wait=1)
    assert result, "the MT overload did not pin before the area delete: {}".format(
        problems
    )

    gear = tgen.gears[UNDER_TEST]
    gear.vtysh_cmd("configure terminal\nno router isis 1\n")
    gear.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        " lsp-gen-interval 2\n"
        " net 10.0000.0000.0000.0000.0000.0000.0000.0012.00\n"
        " metric-style wide\n"
        " topology ipv6-unicast\n"
    )

    result, problems = expect_r2(
        BASELINE, BASELINE_IPV6, BASELINE_REACH, count=60, wait=1
    )
    assert result, "the pin followed the circuits into the re-created area: {}".format(
        problems
    )


def test_recreate_after_default_metric_maximum_restores_fallback():
    """
    A maximum pinned by the replaced area's default-metric-maximum must not
    survive the rebind.

    Deleting the area deconfigures the circuits while both the MT pin and
    default-metric-maximum are active, so the detach-time restore reads the old
    area and the unprovisioned link comes out at MAX_WIDE. The re-created area
    configures neither, and re-deriving the metric on the bind path is what
    hands that link back to DEFAULT_CIRCUIT_METRIC. Without it the stale
    maximum stays on the circuit arrays and is advertised as if it were a
    configured value.
    """
    logger.info("Test: default-metric-maximum does not outlive the area that set it")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    apply_area_config(" default-metric-maximum\n {}\n".format(MT_OVERLOAD_LINE))
    result, problems = expect_r2(
        DMM_PINNED, PINNED_IPV6, DMM_PINNED_REACH, count=15, wait=1
    )
    assert result, "the pin did not settle before the delete: {}".format(problems)

    gear = tgen.gears[UNDER_TEST]
    gear.vtysh_cmd("configure terminal\nno router isis 1\n")
    gear.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        " lsp-gen-interval 2\n"
        " net 10.0000.0000.0000.0000.0000.0000.0000.0012.00\n"
        " metric-style wide\n"
        " topology ipv6-unicast\n"
    )

    result, problems = expect_r2(
        BASELINE, BASELINE_IPV6, BASELINE_REACH, count=60, wait=1
    )
    assert result, "the old area's maximum followed the circuits: {}".format(problems)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()

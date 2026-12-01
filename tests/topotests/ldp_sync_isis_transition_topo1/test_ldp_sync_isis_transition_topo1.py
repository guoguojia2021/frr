#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_ldp_sync_isis_transition_topo1.py
#
"""
test_ldp_sync_isis_transition_topo1.py

                   +---------+   10.0.1.0/24    +---------+
                   |         | 2001:db8:1::/64  |         |
                   |   R1    +------------------+   R2    |
                   |         |                  |         |
                   +---------+                  +---------+
                     r1-eth0                      r2-eth0

LDP-IGP sync hold-down under "metric-style transition", the one style where
isisd advertises every link twice: once in narrow-scale TLVs (2 / 128) built
from circuit->metric, and once in wide-scale TLVs (22 / 135 / 236) built from
circuit->te_metric.

ldpd is deliberately not started. With no LDP peer the sync-complete
notification never arrives, and no holddown timer is configured, so the
hold-down is stable for the whole test instead of being a race against LDP
convergence.

The regression being pinned down: lsp_build used to collapse both metric arrays
into one value selected by "area->oldmetric", while the hold-down selected the
array to pin by "area->newmetric". Under transition both flags are set, so the
writer and the reader picked different arrays and the hold-down was completely
inert - the link kept advertising its normal cost in both TLV families while
its LDP labels were unsynced, which is exactly the blackhole RFC 3277 exists to
prevent.

The last test covers the same defect on the two styles transition sits between.
TLV 236 is wide-format whatever the metric-style, so the hold-down has to pin
circuit->te_metric under narrow as well or IPv6 reachability goes out at 62 -
a cheap link to a wide-scale reader - and a narrow -> wide switch during
hold-down then exposes the family that was never pinned. Pinning both arrays
unconditionally, as isis_circuit_metric_set_max() already did, closes both.
"""

import os
import re
import sys
import pytest
from functools import partial

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.isisd]

# isisd/isis_constants.h
NARROW_INFINITY = 62  # ISIS_NARROW_METRIC_INFINITY
MAX_NARROW = 63  # MAX_NARROW_LINK_METRIC, what a narrow policy pins
WIDE_INFINITY = 16777214  # ISIS_WIDE_METRIC_INFINITY
DEFAULT_METRIC = 10  # DEFAULT_CIRCUIT_METRIC, the unprovisioned fallback

R1_LSP = "0000.0000.0001.00-00"
R2_LSP = "0000.0000.0002.00-00"

# Longest prefix first: "Extended IP Reachability" also contains the text
# "IP Reachability", and "Extended Reachability" must not be read as the
# old-style TLV 2 line.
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
LDP_SYNC_STATE_RE = re.compile(r"^\s*State:\s+(.+)$", re.MULTILINE)


def build_topo(tgen):
    for router in ["r1", "r2"]:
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


def parse_reachability_metrics(output):
    """
    Turn 'show isis database detail' into {family: {target: metric}}.

    Splitting by family is the whole point: under transition metric-style the
    same neighbour appears once as a narrow-scale TLV 2 and once as a
    wide-scale TLV 22, and the two carry independently scaled metrics.

    Only the Level-1 section is parsed. 'show isis database' has no level
    filter (isisd.c:2895), so the reply carries both level databases under the
    same LSP ID. These circuits are level-1 only, and the Level-2 LSP still
    repeats the connected prefixes built from the untouched level-2 metric
    array - parsing it too would overwrite every IP-family value under test.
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


def expect_reachability_metrics(rname, lsp_id, expected):
    """
    Poll until every requested family carries the expected metric everywhere.

    Returns (converged, problems). Only the families named in `expected` are
    checked, so a caller can assert on the narrow family alone.
    """

    def check():
        families = reachability_metrics(rname, lsp_id)
        problems = []

        for family, value in expected.items():
            entries = families.get(family)
            if not entries:
                problems.append(
                    "{}: no reachability entries, LSP has {}".format(family, families)
                )
                continue
            for target, actual in entries.items():
                if actual != value:
                    problems.append(
                        "{} {}: metric {}, expected {}".format(
                            family, target, actual, value
                        )
                    )

        return problems or None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def expect_ldp_sync_state(rname, expected):
    def check():
        router = get_topogen().gears[rname]
        output = router.vtysh_cmd("show isis mpls ldp-sync")
        states = LDP_SYNC_STATE_RE.findall(output)
        if not states:
            return ["no State line in:\n{}".format(output)]
        if states != [expected] * len(states):
            return ["state {}, expected {}".format(states, expected)]
        return None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def expect_interface_metric(rname, metric, source):
    def check():
        router = get_topogen().gears[rname]
        output = router.vtysh_cmd("show isis interface detail")
        metrics = IFACE_METRIC_RE.findall(output)
        sources = IFACE_METRIC_SOURCE_RE.findall(output)

        if not metrics:
            return ["no Metric line in:\n{}".format(output)]
        if metrics != [str(metric)] * len(metrics):
            return ["metric {}, expected {}".format(metrics, metric)]
        if not sources:
            return ["no Metric source line in:\n{}".format(output)]
        if sources != [source] * len(sources):
            return ["metric-source {}, expected {}".format(sources, source)]
        return None

    return topotest.run_and_expect(check, None, wait=0.5, count=120)


def flap_link(rname, ifname):
    """
    Re-trigger the hold-down.

    Re-enabling 'mpls ldp-sync' on an already-up adjacency does not pin the
    metric; the pin happens in the adjacency state-change hook, so the adjacency
    has to be torn down and rebuilt.
    """
    router = get_topogen().gears[rname]
    router.peer_link_enable(ifname, False)
    topotest.sleep(3, "Waiting for the adjacency to drop")
    router.peer_link_enable(ifname, True)
    topotest.sleep(3, "Waiting for the adjacency to come back")


def isis_conf(rname, *commands):
    router = get_topogen().gears[rname]
    router.vtysh_cmd(
        "configure terminal\nrouter isis 1\n{}\n".format(
            "\n".join(" " + c for c in commands)
        )
    )


def iface_conf(rname, ifname, *commands):
    router = get_topogen().gears[rname]
    router.vtysh_cmd(
        "configure terminal\ninterface {}\n{}\n".format(
            ifname, "\n".join(" " + c for c in commands)
        )
    )


#
# Tests
#


def test_adjacency_up():
    logger.info("Test: wait for the r1-r2 adjacency and the initial hold-down")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # No holddown timer is configured and no LDP peer exists, so the interface
    # settles into "Sync not achieved" and stays there.
    for rname in ["r1", "r2"]:
        converged, problems = expect_ldp_sync_state(rname, "Sync not achieved")
        assert converged, "ldp-sync state on {}: {}".format(rname, problems)


def test_transition_holddown_pins_both_tlv_families():
    logger.info("Test: narrow and wide TLVs each reach their own infinity")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Before the fix both families reported DEFAULT_METRIC here: the hold-down
    # wrote circuit->te_metric while lsp_build read circuit->metric.
    for rname, lsp_id in [("r1", R1_LSP), ("r2", R2_LSP)]:
        converged, problems = expect_reachability_metrics(
            rname,
            lsp_id,
            {
                "narrow-is": NARROW_INFINITY,
                "wide-is": WIDE_INFINITY,
                "narrow-ip": NARROW_INFINITY,
                "wide-ip": WIDE_INFINITY,
                # RFC 5308 TLV 236 has no narrow counterpart, so it is emitted
                # once and must follow the wide scale under transition.
                "ipv6": WIDE_INFINITY,
            },
        )
        assert converged, "{} LSP {}: {}".format(rname, lsp_id, problems)


def test_transition_holddown_interface_metric():
    logger.info("Test: show isis interface detail reports the hold-down")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # The Metric line follows the wide array under transition, and metric-source
    # has to name ldp-sync rather than let an operator guess why the link costs
    # 16777214.
    for rname in ["r1", "r2"]:
        converged, problems = expect_interface_metric(rname, WIDE_INFINITY, "ldp-sync")
        assert converged, "{}: {}".format(rname, problems)


def test_restore_clears_both_tlv_families():
    logger.info("Test: disabling ldp-sync restores both TLV families")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2"]:
        isis_conf(rname, "no mpls ldp-sync")

    for rname, lsp_id in [("r1", R1_LSP), ("r2", R2_LSP)]:
        converged, problems = expect_reachability_metrics(
            rname,
            lsp_id,
            {
                "narrow-is": DEFAULT_METRIC,
                "wide-is": DEFAULT_METRIC,
                "narrow-ip": DEFAULT_METRIC,
                "wide-ip": DEFAULT_METRIC,
                "ipv6": DEFAULT_METRIC,
            },
        )
        assert converged, "{} LSP {}: {}".format(rname, lsp_id, problems)

        converged, problems = expect_interface_metric(rname, DEFAULT_METRIC, "default")
        assert converged, "{}: {}".format(rname, problems)


def test_running_config_during_holddown():
    """
    Hold-down state cannot reach the saved config.

    isisd installs if_cmd_init_default() (isis_circuit.c:1838), so the interface
    stanza of 'show running-config' - and of 'write memory', which writes the same
    text through vty_write_config() - is rendered from the yang tree by
    if_nb_config_write(). cli_show_ip_isis_metric() reads the yang leaf, while
    LDP-sync hold-down only writes circuit->te_metric[] and circuit->metric[]. It
    never touches yang, so the pinned infinity stays invisible to the config
    writer and a reload restores the operator's metric rather than the hold-down
    value.

    The legacy writer that does read live C state, isis_interface_config_write(),
    is inside '#ifdef FABRICD' (isis_circuit.c:1348-1611), and fabricd has no
    ldp-sync configuration path, so that route is not reachable here either.
    """
    logger.info("Test: hold-down state must not leak into the saved config")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2"]:
        isis_conf(rname, "metric-style transition", "mpls ldp-sync")
    iface_conf("r1", "r1-eth0", "isis metric 30")
    flap_link("r1", "r1-eth0")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"wide-is": WIDE_INFINITY}
    )
    assert converged, "hold-down not active: {}".format(problems)

    running = get_topogen().gears["r1"].vtysh_cmd("show running-config")
    leaked = "isis metric {}".format(WIDE_INFINITY)
    assert leaked not in running, "hold-down metric leaked into the saved config"

    # The point is not just that the infinity is absent: a reload has to bring
    # the interface back at the metric the operator configured.
    kept = "configured metric was not preserved in the saved config:\n{}".format(
        running
    )
    assert "isis metric 30" in running, kept

    iface_conf("r1", "r1-eth0", "no isis metric")


def test_metric_style_change_during_holddown():
    """
    A metric-style switch during hold-down must not expose an unpinned family.

    Hold-down pins both metric arrays whichever style the area has when it
    starts, so the switch only changes which array the outgoing TLVs read and
    there is nothing left to re-pin. isis_area_metricstyle_set() only moves the
    two flags and schedules a regeneration; it never re-derives circuit metrics.
    Gating each array on the style in force at hold-down start left
    circuit->te_metric at the configured cost under narrow, and the switch to
    wide then advertised a cheap link whose labels were not synced.
    """
    logger.info("Test: narrow -> wide during hold-down still deters wide peers")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2"]:
        isis_conf(rname, "metric-style narrow", "mpls ldp-sync")
    flap_link("r1", "r1-eth0")

    # Under narrow the wide family is not advertised for IPv4, but RFC 5308
    # TLV 236 is wide-format and is emitted whatever the style, so it has to
    # carry the wide infinity rather than the 62 sitting in circuit->metric.
    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"narrow-is": NARROW_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "narrow hold-down: {}".format(problems)

    for rname in ["r1", "r2"]:
        isis_conf(rname, "metric-style wide")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"wide-is": WIDE_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "after narrow -> wide: {}".format(problems)


def start_hold(rname, style):
    """Clear everything, switch style, then re-trigger the hold-down."""
    isis_conf(
        rname,
        "no advertise-high-metrics",
        "no mpls ldp-sync",
        "metric-style {}".format(style),
    )
    isis_conf(rname, "mpls ldp-sync")
    flap_link(rname, "{}-eth0".format(rname))


def clear_policies(rname):
    isis_conf(rname, "no advertise-high-metrics", "no mpls ldp-sync", "metric-style wide")


def test_policy_during_holddown_does_not_break_the_hold():
    """
    A high-metric policy enabled during hold-down must leave the pin alone.

    set_max is a separate writer from isis_circuit_metric_set(), so it does not
    pass through isis_ldp_sync_if_metric_config(); without an explicit guard a
    wide advertise-high-metrics would rewrite 16777214 over the hold-down and a
    narrow one would rewrite 63 over 62. The hold-down value has to survive
    until sync completes, and only then may the policy take over.
    """
    logger.info("Test: advertise-high-metrics enabled while hold-down is active")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2"]:
        start_hold(rname, "wide")

    for rname, lsp_id in [("r1", R1_LSP), ("r2", R2_LSP)]:
        converged, problems = expect_reachability_metrics(
            rname,
            lsp_id,
            {"wide-is": WIDE_INFINITY, "ipv6": WIDE_INFINITY},
        )
        assert converged, "{} hold-down: {}".format(rname, problems)
    converged, problems = expect_interface_metric("r1", WIDE_INFINITY, "ldp-sync")
    assert converged, "r1 before the policy: {}".format(problems)

    for rname in ["r1", "r2"]:
        isis_conf(rname, "advertise-high-metrics")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"wide-is": WIDE_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "hold must survive the policy: {}".format(problems)
    converged, problems = expect_interface_metric("r1", WIDE_INFINITY, "ldp-sync")
    assert converged, "source must stay ldp-sync: {}".format(problems)

    # Sync completes: the policy, pinned under the current wide style, owns the
    # circuits from here on.
    for rname in ["r1", "r2"]:
        isis_conf(rname, "no mpls ldp-sync")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"wide-is": WIDE_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "policy after sync: {}".format(problems)
    converged, problems = expect_interface_metric(
        "r1", WIDE_INFINITY, "advertise-high-metrics"
    )
    assert converged, "source must hand over to the policy: {}".format(problems)

    for rname in ["r1", "r2"]:
        clear_policies(rname)


def test_narrow_policy_during_holddown_keeps_the_hold_value():
    """
    The same guard under narrow, where the values actually differ.

    Hold-down pins 62 / 16777214; a narrow advertise-high-metrics pins
    63 / 63 (the upstream dual write). Without the guard the policy would turn
    the 62 into 63 during hold-down and the sync procedure would remove a value
    it never set.
    """
    logger.info("Test: narrow policy enabled while hold-down is active")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2"]:
        start_hold(rname, "narrow")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"narrow-is": NARROW_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "narrow hold-down: {}".format(problems)
    converged, problems = expect_interface_metric("r1", NARROW_INFINITY, "ldp-sync")
    assert converged, "r1 before the policy: {}".format(problems)

    for rname in ["r1", "r2"]:
        isis_conf(rname, "advertise-high-metrics")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"narrow-is": NARROW_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "hold must not become 63: {}".format(problems)
    converged, problems = expect_interface_metric("r1", NARROW_INFINITY, "ldp-sync")
    assert converged, "source must stay ldp-sync: {}".format(problems)

    for rname in ["r1", "r2"]:
        isis_conf(rname, "no mpls ldp-sync")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert converged, "narrow policy after sync: {}".format(problems)
    converged, problems = expect_interface_metric(
        "r1", MAX_NARROW, "advertise-high-metrics"
    )
    assert converged, "source must hand over to the policy: {}".format(problems)

    for rname in ["r1", "r2"]:
        clear_policies(rname)


def test_restore_after_style_change_leaves_the_other_circuit_pinned():
    """
    One circuit restores while the other stays held, after a style switch.

    Restoration is per circuit, so the two ends can legitimately diverge until
    both sync procedures finish. r1 must come back at the narrow policy value
    (63) while r2 is still pinned at the hold-down (62 / 16777214).
    """
    logger.info("Test: per-circuit restore under a narrow policy")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2"]:
        start_hold(rname, "narrow")
        isis_conf(rname, "advertise-high-metrics")

    converged, problems = expect_reachability_metrics(
        "r2", R2_LSP, {"narrow-is": NARROW_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "r2 hold-down: {}".format(problems)

    isis_conf("r1", "no mpls ldp-sync")

    converged, problems = expect_reachability_metrics(
        "r1", R1_LSP, {"narrow-is": MAX_NARROW, "ipv6": MAX_NARROW}
    )
    assert converged, "r1 restored at the policy value: {}".format(problems)
    converged, problems = expect_interface_metric(
        "r1", MAX_NARROW, "advertise-high-metrics"
    )
    assert converged, "r1 source: {}".format(problems)

    converged, problems = expect_reachability_metrics(
        "r2", R2_LSP, {"narrow-is": NARROW_INFINITY, "ipv6": WIDE_INFINITY}
    )
    assert converged, "r2 must still be held: {}".format(problems)
    converged, problems = expect_interface_metric("r2", NARROW_INFINITY, "ldp-sync")
    assert converged, "r2 source must stay ldp-sync: {}".format(problems)

    for rname in ["r1", "r2"]:
        clear_policies(rname)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

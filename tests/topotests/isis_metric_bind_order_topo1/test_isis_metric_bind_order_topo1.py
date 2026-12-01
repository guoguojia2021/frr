#!/usr/bin/env python
# SPDX-License-Identifier: ISC
"""
test_isis_metric_bind_order_topo1.py

                   +---------+    10.0.11.0/24    +---------+
                   |         |  2001:db8:11::/64  |         |
                   |   R1    +--------------------+   R2    |
                   |         |                    |         |
                   +---------+                    +---------+
                     r1-eth0                        r2-eth0

Coverage for the order in which default-metric-maximum and "ip router isis"
reach a device.

r2's isisd.conf carries default-metric-maximum and no interface block, so every
circuit here is bound at runtime rather than at config load - the ordering a
device gets when its area is provisioned first and its links are enabled
afterwards. What makes default-metric-maximum apply on that path is
isis_circuit_configure()'s bind-order guard, and only it:
nb_candidate_commit_apply() replaces running_config after every NB_EV_APPLY
callback has run, so the guard reads the pre-transaction tree, finds no metric
anybody typed, and substitutes the area maximum. The metric leaves carry no yang
default, so an unprovisioned level reaches no leaf callback at all and nothing
else catches this path. Take the guard out and the circuit comes up at
DEFAULT_CIRCUIT_METRIC while metric-source still names default-metric-maximum -
the value/label contradiction is what makes the regression silent in every other
view, and what this suite fails on.

Only one bind shape exists, and it is worth recording why. The guard reads
running_config, so binding an interface that already carries an isis subtree
would take a different branch of isis_circuit_metric_config_get_and_set() - one
where the metric leaves are present because somebody typed them, rather than
absent. That shape cannot be constructed:

* "no ip router isis" tears the whole container down, so unbind-then-bind is a
  second bind into a bare interface, not a bind into an existing subtree;
* building the container without enabling routing fails yang validation, because
  interface-config declares "leaf area-tag" as mandatory, and the only command
  that sets area-tag is "ip router isis <tag>" / "ipv6 router isis <tag>", which
  enables routing in the same transaction and so binds the circuit there and
  then.

Container creation and circuit binding are therefore always one transaction, and
the guard always reads a tree with no isis subtree on the interface. The
present-leaf branch is still covered, just not from here: it is what the restore
paths walk when default-metric-maximum or a policy is lifted on an already-bound
circuit, which is what isis_metric_topo1 exercises.

Every test unbinds before it binds, so none of them depends on the one before
it. That matters here rather than being mere tidiness: topotests skips every
test after the first failure, so a test that inherited its state from an earlier
one would report nothing at all exactly when the earlier one broke.
"""

import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.isisd]

DEFAULT_METRIC = 10  # DEFAULT_CIRCUIT_METRIC, the unprovisioned fallback
MAX_WIDE = 16777214  # MAX_WIDE_LINK_METRIC == ISIS_WIDE_METRIC_INFINITY
KNOB_LABEL = "default-metric-maximum"

BIND = (
    "interface r2-eth0\n"
    " ip router isis 1\n"
    " ipv6 router isis 1\n"
    " isis network point-to-point\n"
    " isis circuit-type level-1\n"
)
UNBIND = "interface r2-eth0\n no ip router isis 1\n no ipv6 router isis 1\n"

IFACE_NAME_RE = re.compile(r"^\s*Interface:\s+([^,\s]+)", re.MULTILINE)
IFACE_METRIC_RE = re.compile(r"^\s*Metric:\s+(\d+)", re.MULTILINE)
IFACE_METRIC_SOURCE_RE = re.compile(r"^\s*Metric source:\s+(\S+)", re.MULTILINE)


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


def r2_vtysh(commands):
    output = get_topogen().gears["r2"].vtysh_cmd("configure terminal\n" + commands)
    assert "%" not in output, output


def area_config(*commands):
    r2_vtysh("router isis 1\n{}\n".format("\n".join(" " + c for c in commands)))


def running_config(rname):
    return get_topogen().gears[rname].vtysh_cmd("show running-config")


def wait_for(ifname, expected, count=24, wait=0.5):
    state = interface_state("r2")
    for _ in range(count):
        if state.get(ifname) == expected:
            return state
        time.sleep(wait)
        state = interface_state("r2")
    return state


def unbound():
    """Normalize: no circuit bound, so the next bind is the one under test."""
    r2_vtysh(UNBIND)
    state = interface_state("r2")
    assert state == {}, state


def test_the_fixture_really_starts_unbound():
    """Anti-vacuity: default-metric-maximum is live and no circuit exists yet."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    assert "\n default-metric-maximum\n" in running_config("r2")
    assert interface_state("r2") == {}, interface_state("r2")


def test_binding_after_the_knob_picks_up_the_maximum():
    """Nothing isis-related on the interface, then one transaction binds it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    area_config("default-metric-maximum")
    unbound()

    r2_vtysh(BIND)
    state = wait_for("r2-eth0", (MAX_WIDE, KNOB_LABEL))
    assert state.get("r2-eth0") == (MAX_WIDE, KNOB_LABEL), state


def test_bind_without_the_knob_falls_back_to_the_yang_default():
    """Control: same bind, default-metric-maximum off, so 10 and 'default'."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    area_config("no default-metric-maximum")
    assert "\n default-metric-maximum\n" not in running_config("r2")

    unbound()
    r2_vtysh(BIND)
    state = wait_for("r2-eth0", (DEFAULT_METRIC, "default"))
    assert state.get("r2-eth0") == (DEFAULT_METRIC, "default"), state


def test_knob_toggled_at_runtime_then_bound():
    """default-metric-maximum set after startup, then a bind into a bare
    interface."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    area_config("default-metric-maximum")
    assert "\n default-metric-maximum\n" in running_config("r2")

    unbound()
    r2_vtysh(BIND)
    state = wait_for("r2-eth0", (MAX_WIDE, KNOB_LABEL))
    assert state.get("r2-eth0") == (MAX_WIDE, KNOB_LABEL), state


def test_a_typed_metric_still_wins_over_the_knob():
    """default-metric-maximum is a fallback, not an override."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    unbound()
    r2_vtysh(BIND + " isis metric 40\n")
    state = wait_for("r2-eth0", (40, "configured"))
    assert state.get("r2-eth0") == (40, "configured"), state


def test_memory_leak():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.report_memory_leaks()

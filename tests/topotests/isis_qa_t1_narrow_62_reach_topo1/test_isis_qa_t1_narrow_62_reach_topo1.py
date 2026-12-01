#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# T1 acceptance, criterion 1 (QA-authored): a link advertised with the narrow
# metric 62 must be reachable in the narrow SPF tree, at cost + 62.
#
# Baseline (HEAD cc8648ea72) isis_spf.c:928 skips any oldstyle IS-reachability
# entry whose metric equals ISIS_NARROW_METRIC_INFINITY (62) while expanding
# the narrow tree from ANOTHER ROUTER'S LSP - so R1 never learns the R2 -> R3
# link and has no route to R3's loopback. After T1 that link is a plain cost
# of 62: route 33.33.33.33/32 via R1 -> R2 -> R3 with metric 10 + 62 + 10.
#
# (The root's own link metric is used as typed either way; the skip only
# affects transit links read from neighbours' LSPs, which is why R1's own
# link is metric 10 here and the 62 sits on R2's link to R3.)
#
#     +---------+  10.0.12.0/24 (10)  +---------+  10.0.23.0/24 (62)
#     |   R1    +---------------------+   R2    +---------------------+
#     +---------+                     +---------+                     |
#                                                                     |
#                                                         +---------+ |
#                                                         |   R3    +-+
#                                                         +---------+
#                                                         lo 33.33.33.33
#
# narrow metric-style on all three routers; level-1 only.
#
# Criterion 3 (project-requested): the same R2 -> R3 link pinned by the
# instance-level advertise-high-metrics policy under transition style. R2
# keeps no overload bit, so it stays usable as transit. R2's LSP then carries
# 62 in both the narrow TLV and the wide TLV - the upstream dual write, aligned
# by D1:
#   * narrow tree: R1 still reaches 33.33.33.33/32 through the link at
#     10 + 62 + 10 = 82 - the price T1 accepts;
#   * wide tree: the wide TLV now carries 62 too, so a wide reader prices the
#     link as an ordinary cheap cost and reaches 33.33.33.33/32 at the same 82.
#     The "most expensive" effect of the pin therefore holds only on the
#     narrow scale; this test freezes that aligned behavior.

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.isisd]

NARROW_INFINITY = 62
LO_METRIC = 10
LINK_METRIC = 10
EXPECTED_PATH_METRIC = LINK_METRIC + NARROW_INFINITY + LO_METRIC  # 82

R2_LSP = "0000.0000.0002.00-00"


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    r3 = tgen.add_router("r3")

    s1 = tgen.add_switch("s1")
    s1.add_link(r1)
    s1.add_link(r2)

    s2 = tgen.add_switch("s2")
    s2.add_link(r2)
    s2.add_link(r3)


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


def test_62_advertised_by_the_peer():
    "The 62 link exists in R2's LSP and every adjacency is up."

    def check():
        for rname, neighbor in (("r1", "r2"), ("r2", "r3")):
            output = get_topogen().gears[rname].vtysh_cmd("show isis neighbor")
            if neighbor not in output:
                return "{}: no adjacency to {}:\n{}".format(rname, neighbor, output)
        lsp = get_topogen().gears["r2"].vtysh_cmd("show isis database detail {}".format(R2_LSP))
        if "IS Reachability: 0000.0000.0003.00 (Metric: 62)" not in lsp:
            return "r2 LSP lacks the 62 link:\n{}".format(lsp)
        return None

    result, problems = topotest.run_and_expect(check, None, count=120, wait=0.5)
    assert result, problems


def test_62_transit_link_is_reachable_in_the_narrow_tree():
    "T1 criterion 1: route via the 62 transit link, metric 10 + 62 + 10 = 82."

    def check():
        output = get_topogen().gears["r1"].vtysh_cmd("show ip route 33.33.33.33/32")
        if "33.33.33.33/32" not in output:
            return "route missing:\n{}".format(output)
        if "metric {}".format(EXPECTED_PATH_METRIC) not in output:
            return "unexpected path metric:\n{}".format(output)
        if "10.0.12.2" not in output:
            return "unexpected next hop:\n{}".format(output)
        return None

    result, problems = topotest.run_and_expect(check, None, count=180, wait=0.5)
    assert result, "narrow metric 62 transit link is unreachable: {}".format(problems)


def area(rname, *commands):
    get_topogen().gears[rname].vtysh_cmd(
        "configure terminal\nrouter isis 1\n{}\nend".format(
            "\n".join(" " + c for c in commands)
        )
    )


def test_transition_pin_prices_62_on_both_trees():
    """
    T1 criterion 3: a transition pin leaves the narrow and the wide tree
    usable at 62.

    R2 (the transit router) runs transition style and the instance-level
    advertise-high-metrics policy, so its LSP carries 62 in the narrow TLV and
    62 in the wide TLV for the R2 -> R3 link while R2 stays usable as transit.
    Both trees reach R3 at the pinned price of 82: on the wide scale 62 is an
    ordinary cheap cost, not the infinity, which is the aligned (upstream)
    dual-write behavior.
    """
    r1 = get_topogen().gears["r1"]
    r2 = get_topogen().gears["r2"]

    area("r2", "metric-style transition", "advertise-high-metrics")

    # Freeze what the pin advertises: 62 in the narrow and the wide TLV.
    def check_pin():
        lsp = r2.vtysh_cmd("show isis database detail {}".format(R2_LSP))
        for needle in (
            "IS Reachability: 0000.0000.0003.00 (Metric: 62)",
            "Extended Reachability: 0000.0000.0003.00 (Metric: 62)",
        ):
            if needle not in lsp:
                return "r2 LSP lacks {!r}:\n{}".format(needle, lsp)
        return None

    result, problems = topotest.run_and_expect(check_pin, None, count=120, wait=0.5)
    assert result, problems

    # Narrow tree: the pinned link is still a plain 62 cost for R1.
    def check_narrow():
        output = r1.vtysh_cmd("show ip route 33.33.33.33/32")
        if "33.33.33.33/32" not in output:
            return "narrow route missing:\n{}".format(output)
        if "metric {}".format(EXPECTED_PATH_METRIC) not in output:
            return "narrow path metric is not the pinned 82:\n{}".format(output)
        if "10.0.12.2" not in output:
            return "narrow next hop changed:\n{}".format(output)
        return None

    result, problems = topotest.run_and_expect(check_narrow, None, count=180, wait=0.5)
    assert result, problems

    # Wide tree: R3 has to speak transition so a wide reader sees its prefix,
    # and R1 reads the wide TLV of R2. That TLV now carries 62 as well, so the
    # price stays 82 instead of the old wide infinity.
    area("r3", "metric-style transition")
    area("r1", "metric-style wide")

    def check_wide():
        output = r1.vtysh_cmd("show ip route 33.33.33.33/32")
        if "33.33.33.33/32" not in output:
            return "wide route missing:\n{}".format(output)
        if "metric {}".format(EXPECTED_PATH_METRIC) not in output:
            return "wide path metric is not the pinned 82:\n{}".format(output)
        return None

    result, problems = topotest.run_and_expect(check_wide, None, count=180, wait=0.5)
    assert result, problems

    # Restore the configured styles and drop the pin.
    area("r1", "metric-style narrow")
    area("r3", "metric-style narrow")
    area("r2", "metric-style narrow", "no advertise-high-metrics")
    result, problems = topotest.run_and_expect(check_narrow, None, count=180, wait=0.5)
    assert result, problems

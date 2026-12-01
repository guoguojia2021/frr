#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# T1 acceptance, criterion 2 (QA-authored): an adjacency whose narrow metric
# is 62 must never be selected as an LFA backup, even after T1 makes the link
# reachable in the narrow SPF tree.
#
#                10.0.12.0/24 (10)
#        +---------+              +---------+
#        |   R1    +--------------+   R2    |
#        +----+----+              +----+----+
#             |  \                    | 10.0.23.0/24 (10)
#  10.0.13.0/24 \  \                 |
#       (62)     \  +----------------+  R3 lo 33.33.33.33/32
#                 \                     /
#                  +-------------------+
#                    10.0.13.0/24 (62)
#
# R1's primary path to R3's loopback is R1 -> R2 -> R3 (metric 30). The direct
# R1 -> R3 link is loop-free and would be the natural LFA backup, but its
# metric is 62: isis_spf.c:1521 marks such an adjacency
# F_ISIS_SPF_ADJ_METRIC_INFINITY and isis_lfa.c:2162 excludes it. The test
# asserts the primary route exists and that no backup nexthop leaks through
# the 62 link.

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

PREFIX = "33.33.33.33/32"
PRIMARY_NEXTHOP = "10.0.12.2"  # R1 -> R2
BACKUP_LINK_NEXTHOP = "10.0.13.3"  # R1 -> R3 over the 62 link
EXPECTED_PRIMARY_METRIC = 30  # 10 + 10 + R3 passive lo 10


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

    s3 = tgen.add_switch("s3")
    s3.add_link(r1)
    s3.add_link(r3)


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


def route_info(rname, prefix):
    routes = get_topogen().gears[rname].vtysh_cmd(
        "show ip route {} json".format(prefix), isjson=True
    )
    if not routes or prefix not in routes:
        return None
    entries = routes[prefix]
    return entries[0] if entries else None


def test_primary_path_goes_through_the_10_link():
    "The route exists and is the R1 -> R2 -> R3 path with metric 30."

    def check():
        entry = route_info("r1", PREFIX)
        if entry is None:
            return "no route to {}:\n{}".format(
                PREFIX, get_topogen().gears["r1"].vtysh_cmd("show ip route")
            )
        nexthops = [nh.get("ip", "") for nh in entry.get("nexthops", [])]
        if PRIMARY_NEXTHOP not in nexthops:
            return "primary nexthops {}, expected {}".format(nexthops, PRIMARY_NEXTHOP)
        if entry.get("metric") != EXPECTED_PRIMARY_METRIC:
            return "metric {}, expected {}".format(
                entry.get("metric"), EXPECTED_PRIMARY_METRIC
            )
        return None

    result, problems = topotest.run_and_expect(check, None, count=180, wait=0.5)
    assert result, problems


def test_62_link_is_not_selected_as_lfa_backup():
    "T1 criterion 2: the 62 adjacency is excluded from LFA backups."

    def check():
        entry = route_info("r1", PREFIX)
        if entry is None:
            return "no route yet"
        backups = [nh.get("ip", "") for nh in entry.get("backupNexthops", [])]
        if BACKUP_LINK_NEXTHOP in backups:
            return "the 62 adjacency leaked into the LFA backup: {}".format(backups)
        return None

    result, problems = topotest.run_and_expect(check, None, count=180, wait=0.5)
    assert result, problems

    # Report what the backup set actually looks like, for the evidence trail.
    entry = route_info("r1", PREFIX)
    logger.info(
        "LFA backup nexthops for %s on r1: %s",
        PREFIX,
        [nh.get("ip", "") for nh in entry.get("backupNexthops", [])],
    )

#!/usr/bin/python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by
# Yuqing Zhao <galadriel.zyq@alibaba-inc.com>
#

"""
Test that adding the same prefix-list entry repeatedly without an explicit
sequence number reuses the existing entry instead of creating duplicates
with new sequence numbers.

Covers both IPv4 and IPv6 prefix-lists, matching SONiC 202505 patch 0021
(upstream commits 8384d41144, 24ae7cd30a).
"""

import json
import os
import sys
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.zebra]

PLIST4 = "PL_DUP_V4"
PLIST4_BATCH = "PL_DUP_BATCH"
PLIST6 = "PL_DUP_V6"


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _add_entry(router, line, times=3):
    config = """
    configure terminal
     {}
    end
    """.format(line)
    for _ in range(times):
        router.vtysh_cmd(config)


def _get_entries(router, cmd, name):
    output = json.loads(router.vtysh_cmd(cmd))
    # vtysh wraps the JSON of lib show commands per daemon, e.g.
    # {"zebra": {"PL_DUP_V4": {...}}}; look the name up under the daemon key.
    if name not in output:
        for daemon_output in output.values():
            if name in daemon_output:
                output = daemon_output
                break
    assert name in output, "prefix-list {} not found: {}".format(name, output)
    return output[name]["entries"]


def test_prefix_list_duplicate_entry_ipv4():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Add the same IPv4 prefix-list entry 3 times without a sequence number")
    _add_entry(r1, "ip prefix-list {} permit 10.1.0.32/32".format(PLIST4))

    step("Verify that only a single entry exists, with sequence number 5")
    entries = _get_entries(r1, "show ip prefix-list {} json".format(PLIST4), PLIST4)
    assert len(entries) == 1, "duplicate entries created: {}".format(entries)
    assert entries[0]["sequenceNumber"] == 5
    assert entries[0]["type"] == "permit"
    assert entries[0]["prefix"] == "10.1.0.32/32"

    step("Add a different entry and verify it is still added")
    _add_entry(r1, "ip prefix-list {} deny 10.99.0.0/16 le 24".format(PLIST4), times=1)
    entries = _get_entries(r1, "show ip prefix-list {} json".format(PLIST4), PLIST4)
    assert len(entries) == 2, "unexpected entries: {}".format(entries)


def test_prefix_list_duplicate_lines_in_one_config():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Apply a single config section that contains the same entry 3 times")
    r1.vtysh_cmd(
        """
        configure terminal
         ip prefix-list {0} permit 10.2.0.32/32
         ip prefix-list {0} permit 10.2.0.32/32
         ip prefix-list {0} permit 10.2.0.32/32
        end
        """.format(PLIST4_BATCH)
    )

    step("Verify that only a single entry exists, with sequence number 5")
    entries = _get_entries(
        r1, "show ip prefix-list {} json".format(PLIST4_BATCH), PLIST4_BATCH
    )
    assert len(entries) == 1, "duplicate entries created: {}".format(entries)
    assert entries[0]["sequenceNumber"] == 5
    assert entries[0]["prefix"] == "10.2.0.32/32"


def test_prefix_list_duplicate_entry_ipv6():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Add the same IPv6 prefix-list entry 3 times without a sequence number")
    _add_entry(r1, "ipv6 prefix-list {} permit 2001:db8::/64".format(PLIST6))

    step("Verify that only a single entry exists, with sequence number 5")
    entries = _get_entries(r1, "show ipv6 prefix-list {} json".format(PLIST6), PLIST6)
    assert len(entries) == 1, "duplicate entries created: {}".format(entries)
    assert entries[0]["sequenceNumber"] == 5
    assert entries[0]["type"] == "permit"
    assert entries[0]["prefix"] == "2001:db8::/64"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

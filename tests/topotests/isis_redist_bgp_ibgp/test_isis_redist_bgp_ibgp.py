#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Alibaba AliNOS
#

"""
test_isis_redist_bgp_ibgp.py

Verify that IS-IS redistribution of BGP filters iBGP routes by default
(matching Cisco/H3C behavior) and that the optional "allow-ibgp" keyword
re-enables redistribution of iBGP routes.

Topology:

      r2 (AS65001, iBGP)          r3 (AS65002, eBGP)
       10.200.2.0/24               10.200.3.0/24
            |  s1                       |  s2
            +----------- r1 ------------+
                     (redistribute bgp)
                            |  s3
                            r4 (IS-IS observer)
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.isisd, pytest.mark.bgpd]

EBGP_PREFIX = "10.200.3.0/24"
IBGP_PREFIX = "10.200.2.0/24"


def setup_module(mod):
    topodef = {
        "s1": ("r1", "r2"),
        "s2": ("r1", "r3"),
        "s3": ("r1", "r4"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    daemon_files = [
        (TopoRouter.RD_ZEBRA, "zebra.conf"),
        (TopoRouter.RD_ISIS, "isisd.conf"),
        (TopoRouter.RD_BGP, "bgpd.conf"),
    ]
    for rname, router in tgen.routers().items():
        for rd, fname in daemon_files:
            path = os.path.join(CWD, rname, fname)
            if os.path.isfile(path):
                router.load_config(rd, path)

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _has_isis_route(router, prefix):
    """Return True if `prefix` is installed on `router` with protocol isis."""
    output = json.loads(router.vtysh_cmd("show ip route {} json".format(prefix)))
    for entry in output.get(prefix, []):
        if entry.get("protocol") == "isis":
            return True
    return False


def _set_redistribute(router, allow_ibgp, respin=False):
    cmd = "redistribute ipv4 bgp level-2"
    if allow_ibgp:
        cmd += " allow-ibgp"
    prefix = "no redistribute ipv4 bgp level-2\n  " if respin else ""
    router.vtysh_cmd(
        """
configure terminal
 router isis 1
  {}{}
""".format(
            prefix, cmd
        )
    )


def test_isis_redist_bgp_default_filters_ibgp():
    """eBGP route must be redistributed; iBGP route must NOT by default."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r4 = tgen.gears["r4"]

    # Wait for the eBGP-derived route to reach r4 through IS-IS. This proves
    # the BGP->IS-IS redistribution path has converged before we assert that
    # the iBGP route is (correctly) absent.
    ok, _ = topotest.run_and_expect(
        functools.partial(_has_isis_route, r4, EBGP_PREFIX), True, count=60, wait=2
    )
    assert ok, "eBGP route {} was not redistributed into IS-IS".format(EBGP_PREFIX)

    assert not _has_isis_route(
        r4, IBGP_PREFIX
    ), "iBGP route {} leaked into IS-IS by default (should be filtered)".format(
        IBGP_PREFIX
    )


def test_isis_redist_bgp_allow_ibgp():
    """With allow-ibgp, the iBGP route must also be redistributed."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r4 = tgen.gears["r4"]

    _set_redistribute(r1, allow_ibgp=True)

    ok, _ = topotest.run_and_expect(
        functools.partial(_has_isis_route, r4, IBGP_PREFIX), True, count=60, wait=2
    )
    assert ok, "iBGP route {} not redistributed after allow-ibgp".format(IBGP_PREFIX)

    assert _has_isis_route(
        r4, EBGP_PREFIX
    ), "eBGP route {} disappeared after allow-ibgp".format(EBGP_PREFIX)


def test_isis_redist_bgp_revert_default():
    """Removing allow-ibgp must withdraw the iBGP route again."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r4 = tgen.gears["r4"]

    _set_redistribute(r1, allow_ibgp=False)

    ok, _ = topotest.run_and_expect(
        functools.partial(_has_isis_route, r4, IBGP_PREFIX), False, count=60, wait=2
    )
    assert ok, "iBGP route {} still present after reverting allow-ibgp".format(
        IBGP_PREFIX
    )

    assert _has_isis_route(
        r4, EBGP_PREFIX
    ), "eBGP route {} disappeared after reverting allow-ibgp".format(EBGP_PREFIX)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Peer NHT may resolve via 0.0.0.0/0, but received BGP routes may not unless
zebra `ip nht resolve-via-default` is configured.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)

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
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _prefix_paths(output):
    if not output:
        return []
    if output.get("paths"):
        return output["paths"]
    routes = output.get("routes") or {}
    for prefix in ("203.0.113.0/24", "203.0.113.0"):
        if prefix in routes:
            return routes[prefix]
    return []


def test_peer_session_via_default_route():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _session_up():
        output = json.loads(r2.vtysh_cmd("show ip bgp neighbor json"))
        expected = {
            "10.0.12.1": {"bgpState": "Established"},
            "10.255.0.3": {"bgpState": "Established"},
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_session_up)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2 did not establish BGP with r3 over the default route"


def test_route_invalid_without_resolve_via_default():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _prefix_present_but_invalid():
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 203.0.113.0/24 json"))
        paths = _prefix_paths(output)
        if not paths:
            return "203.0.113.0/24 not received"
        if any(path.get("valid") for path in paths):
            return "203.0.113.0/24 unexpectedly valid without ip nht resolve-via-default"
        return None

    test_func = functools.partial(_prefix_present_but_invalid)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "received route should stay invalid when only a default exists"


def test_route_valid_after_resolve_via_default():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r2.vtysh_cmd(
        """
        configure terminal
        ip nht resolve-via-default
        end
        """
    )

    def _prefix_valid():
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 203.0.113.0/24 json"))
        paths = _prefix_paths(output)
        if not paths:
            return "203.0.113.0/24 not received"
        if any(path.get("valid") for path in paths):
            return None
        return "203.0.113.0/24 still invalid after ip nht resolve-via-default"

    test_func = functools.partial(_prefix_valid)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "203.0.113.0/24 should become valid after ip nht resolve-via-default"


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

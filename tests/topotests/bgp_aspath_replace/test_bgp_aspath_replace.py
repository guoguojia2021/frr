#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Test for BGP route-map `set as-path replace` functionality.
# Verify that as-path ASN values are replaced with the configured ASN.
#

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_aspath_replace():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _bgp_converge():
        output = json.loads(
            r2.vtysh_cmd("show ip bgp neighbor 10.0.0.1 json")
        )
        expected = {
            "10.0.0.1": {
                "bgpState": "Established",
                "addressFamilyInfo": {"ipv4Unicast": {"acceptedPrefixCounter": 2}},
            }
        }
        return topotest.json_cmp(output, expected)

    step("Wait for BGP convergence on r2")
    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "BGP convergence failed on r2"

    def _bgp_aspath_replaced():
        output = json.loads(r2.vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "192.168.1.0/24": [{"valid": True, "path": "65535"}],
                "192.168.2.0/24": [{"valid": True, "path": "65535"}],
            }
        }
        return topotest.json_cmp(output, expected)

    step("Check if as-path is replaced with 65535 on r2")
    test_func = functools.partial(_bgp_aspath_replaced)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "as-path replace did not work on r2"


def test_bgp_aspath_replace_change_asn():
    """Change replacement ASN from 65535 to 65000."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Change set as-path replace any to use ASN 65000")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_AS_REPLACE permit 10
 set as-path replace any 65000
"""
    )

    def _check():
        output = json.loads(r2.vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "192.168.1.0/24": [{"valid": True, "path": "65000"}],
                "192.168.2.0/24": [{"valid": True, "path": "65000"}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "as-path replace with changed ASN 65000 did not work"


def test_bgp_aspath_replace_specific_asn():
    """Replace only specific ASN 65001 with 65500."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Set as-path replace for specific ASN 65001 -> 65500")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_AS_REPLACE permit 10
 no set as-path replace
 set as-path replace 65001 65500
"""
    )

    def _check():
        output = json.loads(r2.vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "192.168.1.0/24": [{"valid": True, "path": "65500"}],
                "192.168.2.0/24": [{"valid": True, "path": "65500"}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "as-path replace specific ASN 65001->65500 did not work"


def test_bgp_aspath_replace_remove_set():
    """Remove set as-path replace, path should revert to original 65001."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Remove set as-path replace from route-map")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_AS_REPLACE permit 10
 no set as-path replace
"""
    )

    def _check():
        output = json.loads(r2.vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "192.168.1.0/24": [{"valid": True, "path": "65001"}],
                "192.168.2.0/24": [{"valid": True, "path": "65001"}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "as-path not reverted after removing set as-path replace"


def test_bgp_aspath_replace_restore_any():
    """Re-add set as-path replace any 65535 after removal."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Restore set as-path replace any 65535")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_AS_REPLACE permit 10
 set as-path replace any 65535
"""
    )

    def _check():
        output = json.loads(r2.vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "192.168.1.0/24": [{"valid": True, "path": "65535"}],
                "192.168.2.0/24": [{"valid": True, "path": "65535"}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "as-path replace any 65535 did not work after restore"


def test_bgp_aspath_replace_no_configured_asn():
    """Use 'set as-path replace any' without configured ASN, defaults to local AS 65002."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Set as-path replace any without configured ASN (defaults to local AS)")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_AS_REPLACE permit 10
 no set as-path replace
 set as-path replace any
"""
    )

    def _check():
        output = json.loads(r2.vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "192.168.1.0/24": [{"valid": True, "path": "65002"}],
                "192.168.2.0/24": [{"valid": True, "path": "65002"}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "as-path replace any (default local AS) did not work"


def test_bgp_aspath_replace_specific_no_match():
    """Replace specific ASN 65099 that doesn't exist in path, path should stay 65001."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Set as-path replace for non-matching ASN 65099")
    r2.vtysh_cmd(
        """
configure terminal
route-map RM_AS_REPLACE permit 10
 no set as-path replace
 set as-path replace 65099 65500
"""
    )

    def _check():
        output = json.loads(r2.vtysh_cmd("show ip bgp json"))
        expected = {
            "routes": {
                "192.168.1.0/24": [{"valid": True, "path": "65001"}],
                "192.168.2.0/24": [{"valid": True, "path": "65001"}],
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_check)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "as-path wrongly replaced when specific ASN did not match"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

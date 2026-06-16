# SPDX-License-Identifier: ISC
#
# Copyright (c) 2023 by
# Alibaba, Inc. Wenbo Li
#

"""
test_kernel_bypass_reconfig.py: Test kernel bypass route-map reconfig.
"""
from lib.topolog import logger
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib import topotest
import os
import sys
import pytest
import json
from functools import partial
# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, '../'))

# pylint: disable=C0413
pytestmark = [pytest.mark.bgpd]

def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")

    switch = tgen.add_switch('s1')
    switch.add_link(tgen.gears['r1'])
    switch.add_link(tgen.gears['r2'])

def setup_module(mod):
    "Sets up the pytest environment"
    # This function initiates the topology build with Topogen...
    tgen = Topogen(build_topo, mod.__name__)
    # ... and here it calls Mininet initialization functions.
    tgen.start_topology()
    print("topology started")
    # This is a sample of configuration loading.
    router_list = tgen.routers()

    # For all registred routers, load the zebra configuration file
    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )
        if rname != "r1":
            router.load_config(
                TopoRouter.RD_STATIC,
                os.path.join(CWD, '{}/staticd.conf'.format(rname))
            )

    # After loading the configurations, this function loads configured daemons.
    tgen.start_router()


def teardown_module(mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    # This function tears down the whole topology.
    tgen.stop_topology()


def test_ebgp_peers():
    "Assert that BGP peers."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info('waiting for bgp peers to go up')

    for router in tgen.routers().values():
        ref_file = '{}/{}/peers.json'.format(CWD, router.name)
        expected = json.loads(open(ref_file).read())
        test_func = partial(topotest.router_json_cmp,
                            router, 'show bgp neighbors json', expected)
        _, res = topotest.run_and_expect(test_func, None, count=10, wait=2)
        assertmsg = '{}: bgp did not established'.format(router.name)
        assert res is None, assertmsg


def test_ebgp_convergence():
    "Assert that BGP is converging."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info('waiting for bgp peers to go up')

    for router in tgen.routers().values():
        ref_file = '{}/{}/ip_route_summary.json'.format(CWD, router.name)
        expected = json.loads(open(ref_file).read())
        test_func = partial(topotest.router_json_cmp,
                            router, 'show ip route summary json', expected)
        _, res = topotest.run_and_expect(test_func, None, count=50, wait=1)
        assertmsg = '{}: bgp did not converge'.format(router.name)
        assert res is None, assertmsg


def _wait_kernel_matches_rib_bgp(router, count=120, wait=1):
    "Poll until kernel BGP route count catches up with zebra RIB FIB BGP count."
    def _check():
        rib = router.vtysh_cmd("show ip route summary json", isjson=True)
        fib_bgp = sum(
            r.get("fib", 0) for r in rib.get("routes", [])
            if r.get("type") in ("ebgp", "ibgp")
        )
        kern = json.loads(router.cmd("ip -j route"))
        kern_bgp = [r for r in kern if r.get("protocol") == "bgp"]
        if fib_bgp > 0 and len(kern_bgp) >= fib_bgp:
            return None
        return "zebra fib_bgp={}, kernel_bgp={}".format(fib_bgp, len(kern_bgp))
    return topotest.run_and_expect(_check, None, count=count, wait=wait)


def _dump_kernel_rib_diag(router, tag):
    "Dump zebra dplane / kernel route / dmesg netlink to logs for post-mortem."
    router.logger.error("[%s] show zebra dplane detailed:\n%s", tag,
                        router.vtysh_cmd("show zebra dplane detailed"))
    router.logger.error("[%s] show ip route json:\n%s", tag,
                        router.vtysh_cmd("show ip route json"))
    router.logger.error("[%s] ip route show table all:\n%s", tag,
                        router.cmd("ip route show table all"))
    router.logger.error("[%s] dmesg tail:\n%s", tag,
                        router.cmd("dmesg | tail -50"))


def test_kernel_route():
    "Assert kernel route."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears['r1']

    _, sync_res = _wait_kernel_matches_rib_bgp(router)
    if sync_res is not None:
        router.logger.error("kernel/RIB BGP mismatch persisted: %s", sync_res)
        _dump_kernel_rib_diag(router, "pre-json-cmp")

    ref_file = '{}/{}/ref_all_route.json'.format(CWD, router.name)
    expected = json.loads(open(ref_file).read())
    test_func = partial(topotest.json_cmp,
                    json.loads(router.cmd("ip -j route")), expected)
    _, res = topotest.run_and_expect(test_func, None, count=120, wait=1)
    router.logger.debug("cmd output {}".format(router.cmd("ip -j route")))
    if res is not None:
        _dump_kernel_rib_diag(router, "all-route-fail")
    assert res is None, '{}: kernel route install failed'.format(router.name)

    router.vtysh_cmd(
        """
        configure
        route-map tag-map permit 1
        set tag 9999
        !
        route-map kernel-map permit 1
        set kernel-bypass
        match tag 9999
        !
        ip protocol any route-map kernel-map
        router bgp 100
        address-family ipv4 unicast
            neighbor 192.168.0.2 route-map tag-map in
            neighbor 192.168.0.2 soft-reconfiguration inbound
        """
    )

    ref_file = '{}/{}/ref_bypass_route.json'.format(CWD, router.name)
    expected = json.loads(open(ref_file).read())
    test_func = partial(topotest.json_cmp,
            json.loads(router.cmd("ip -j route")), expected)
    _, res = topotest.run_and_expect(test_func, None, count=50, wait=1)
    router.logger.debug("cmd output {}".format(router.cmd("ip -j route")))
    assert res is None, '{}: kernel route bypass failed'.format(router.name)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip('Memory leak test/report is disabled')

    tgen.report_memory_leaks()


if __name__ == '__main__':
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test that removing BGP confederation identifier does not crash bgpd.

Prior to the fix, `no bgp confederation identifier` caused a use-after-free
in the update-group hash: peer_sort() in updgrp_hash_key_make() read the
live bgp confederation state which had already been cleared, producing a
different hash key than at insertion time.  hash_release() then failed to
find the bucket, leaving a freed update_group in the hash.  The next
route-processing walk would dereference updgrp->conf == NULL and SIGSEGV.
"""

import os
import sys
import json
import time
import pytest
import functools

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger


def setup_module(mod):
    topodef = {"s1": ("r1", "r2"), "s2": ("r1", "r3")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for rname, router in router_list.items():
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


def test_bgp_confed_convergence():
    """Wait for confederation peers to establish and exchange routes."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _check_established():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 summary json"))
        peers = output.get("ipv4Unicast", {}).get("peers", {})
        for peer_ip in ("10.0.1.2", "10.0.2.2"):
            peer = peers.get(peer_ip, {})
            if peer.get("state") != "Established":
                return "peer {} not established".format(peer_ip)
            if peer.get("pfxRcd", 0) < 1:
                return "peer {} no prefixes received".format(peer_ip)
        return None

    _, res = topotest.run_and_expect(_check_established, None, count=60, wait=1)
    assert res is None, "confederation peers did not converge: " + str(res)


def test_bgp_confed_unset_no_crash():
    """Remove confederation identifier and verify bgpd does not crash."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no bgp confederation identifier 100
        """
    )

    # Allow time for the work queue to process pending route updates.
    # The crash (if unfixed) happens in the meta-queue work_queue_run
    # triggered by peer session teardown after confed removal.
    time.sleep(5)

    # The primary assertion: bgpd must still be running.
    assert not tgen.routers_have_failure(), "bgpd crashed after confed removal"

    # Verify the router is still functional.
    output = r1.vtysh_cmd("show bgp ipv4 summary json")
    assert output, "vtysh_cmd returned empty after confed removal"


def test_bgp_confed_restore_and_reconverge():
    """Re-add confederation and verify sessions re-establish."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        bgp confederation identifier 100
        bgp confederation peers 65002
        """
    )

    def _check_established():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 summary json"))
        peers = output.get("ipv4Unicast", {}).get("peers", {})
        for peer_ip in ("10.0.1.2", "10.0.2.2"):
            peer = peers.get(peer_ip, {})
            if peer.get("state") != "Established":
                return "peer {} not established".format(peer_ip)
        return None

    _, res = topotest.run_and_expect(_check_established, None, count=60, wait=1)
    assert res is None, "peers did not re-establish after confed restore"

    # Remove confed a second time to prove stability across cycles.
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no bgp confederation identifier 100
        """
    )

    time.sleep(5)
    assert not tgen.routers_have_failure(), "bgpd crashed on second confed removal"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

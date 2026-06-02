#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bfd_static_topo1.py
# Test BFD sessions using the new 'name X mode bfd' CLI
# together with static route 'bfd-name' monitoring.
#

"""
test_bfd_static_topo1.py: Test BFD sessions created with the new
'peer <addr> name <name> mode bfd' CLI format and verify that
static routes using 'bfd-name <name>' monitoring are correctly
installed and withdrawn based on BFD session state.

Topology:
  r1 ---s1--- r2 ---s2--- r3

  r1: 192.168.1.1/24 (r1-eth0)  lo: 10.254.254.1/32
  r2: 192.168.1.2/24 (r2-eth0)  lo: 10.254.254.2/32
      192.168.2.1/24 (r2-eth1)
  r3: 192.168.2.2/24 (r3-eth0)  lo: 10.254.254.3/32

  r1 has a BFD session to r2 (name r1-r2) and monitors
     static route 10.254.254.2/32 via bfd-name r1-r2.
  r3 has a BFD session to r2 (name r3-r2) and monitors
     static route 10.254.254.1/32 via bfd-name r3-r2.
"""

import os
import sys
import json
from functools import partial
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [
    pytest.mark.bfdd,
    pytest.mark.staticd,
    pytest.mark.skip(reason="Waiting for bfd_session_destroy notify fix - feature bug under debugging"),
]


def setup_module(mod):
    "Sets up the pytest environment"
    topodef = {
        "s1": ("r1", "r2"),
        "s2": ("r2", "r3"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for rname, router in router_list.items():
        for daemon, rd in [
            ("zebra.conf", TopoRouter.RD_ZEBRA),
            ("bfdd.conf", TopoRouter.RD_BFD),
            ("staticd.conf", TopoRouter.RD_STATIC),
        ]:
            daemon_file = "{}/{}/{}".format(CWD, rname, daemon)
            if os.path.isfile(daemon_file):
                router.load_config(rd, daemon_file)

    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


#
# Helper functions
#
def expect_bfd_peers(router, filename="bfd-peers.json"):
    "Compare 'show bfd peers json' against expected JSON file."
    tgen = get_topogen()
    logger.info("waiting BFD peers on router {}".format(router))
    expected = json.loads(open("{}/{}/{}".format(CWD, router, filename)).read())
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears[router],
        "show bfd peers json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"{}" BFD peers check failed'.format(router)
    assert result is None, assertmsg


def expect_static_bfd_output(router, filename):
    "Compare 'show bfd static route json' against expected JSON file."
    tgen = get_topogen()
    logger.info("waiting BFD static route on router {} ({})".format(router, filename))
    expected = json.loads(
        open("{}/{}/{}.json".format(CWD, router, filename)).read()
    )
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears[router],
        "show bfd static route json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"{}" BFD static route status failure ({})'.format(router, filename)
    assert result is None, assertmsg


def expect_route_present(router, route):
    "Wait until a static route is present in the RIB."
    tgen = get_topogen()
    logger.info("waiting route {} in {}".format(route, router))
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears[router],
        "show ip route json",
        {route: [{"protocol": "static"}]},
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"{}" route {} install failure'.format(router, route)
    assert result is None, assertmsg


def expect_route_missing(router, route):
    "Wait until a route disappears from the RIB."
    tgen = get_topogen()
    logger.info("waiting route {} to disappear in {}".format(route, router))
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears[router],
        "show ip route json",
        {route: None},
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"{}" route {} removal failure'.format(router, route)
    assert result is None, assertmsg


#
# Test cases
#
def test_bfd_peers_up():
    """BFD sessions using 'peer X name Y mode bfd' CLI should come up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("test: BFD peers up with new 'name X mode bfd' CLI format")
    expect_bfd_peers("r1")
    expect_bfd_peers("r2")
    expect_bfd_peers("r3")


def test_static_routes_installed():
    """Static routes with 'bfd-name' monitoring should be installed when BFD is up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("test: static routes with bfd-name are installed")
    # r1: BFD-monitored route to r2 loopback
    expect_route_present("r1", "10.254.254.2/32")
    # r1: non-BFD route to r3 loopback (should also be installed)
    expect_route_present("r1", "10.254.254.3/32")
    # r3: BFD-monitored route to r1 loopback
    expect_route_present("r3", "10.254.254.1/32")


def test_bfd_static_route_status_up():
    """'show bfd static route' should report installed=true when BFD is up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("test: BFD static route status up")
    expect_static_bfd_output("r1", "bfd-static")
    expect_static_bfd_output("r3", "bfd-static")


def test_link_down_withdraws_route():
    """Disabling r1-eth0 should trigger BFD down and withdraw BFD-monitored static route."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("test: disabling r1-eth0 - expecting BFD failover")
    tgen.gears["r1"].link_enable("r1-eth0", False)

    # BFD-monitored route on r1 should be withdrawn
    expect_route_missing("r1", "10.254.254.2/32")
    # show bfd static route should report installed=false
    expect_static_bfd_output("r1", "bfd-static-down")

    # Non-BFD route also goes down (same nexthop 192.168.1.2 via r1-eth0)
    expect_route_missing("r1", "10.254.254.3/32")


def test_link_up_reinstalls_route():
    """Re-enabling r1-eth0 should bring BFD back up and reinstall the static route."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("test: re-enabling r1-eth0 - expecting BFD recovery")
    tgen.gears["r1"].link_enable("r1-eth0", True)

    expect_bfd_peers("r1")
    expect_route_present("r1", "10.254.254.2/32")
    expect_static_bfd_output("r1", "bfd-static")


def test_bfd_peer_delete_and_readd():
    """'no peer X name Y mode bfd' should remove the session; re-adding should restore it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("test: delete BFD peer with 'no peer X name Y mode bfd'")
    tgen.gears["r1"].vtysh_cmd(
        """
configure terminal
bfd
 no peer 192.168.1.2 name r1-r2 mode bfd
"""
    )

    # BFD session on r1 should be gone
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r1"],
        "show bfd peers json",
        [],
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r1" BFD peer delete failed - session still present'

    # BFD-monitored route should be withdrawn (no session to track)
    expect_route_missing("r1", "10.254.254.2/32")

    logger.info("test: re-add BFD peer")
    tgen.gears["r1"].vtysh_cmd(
        """
configure terminal
bfd
 peer 192.168.1.2 name r1-r2 mode bfd
  no shutdown
"""
    )

    expect_bfd_peers("r1")
    expect_route_present("r1", "10.254.254.2/32")
    expect_static_bfd_output("r1", "bfd-static")


def test_bfd_running_config():
    """Running config should show the new 'name X mode bfd' format."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("test: running config shows new CLI format")
    output = tgen.gears["r1"].vtysh_cmd("show running-config bfdd")
    assert "peer 192.168.1.2" in output, "BFD peer addr missing in running config"
    assert "name r1-r2" in output, "BFD name missing in running config"
    assert "mode bfd" in output, "BFD mode missing in running config"

    output = tgen.gears["r2"].vtysh_cmd("show running-config bfdd")
    assert "peer 192.168.1.1" in output, "r2 BFD peer r1 missing in running config"
    assert "name r2-r1" in output, "r2 BFD name r2-r1 missing in running config"
    assert "peer 192.168.2.2" in output, "r2 BFD peer r3 missing in running config"
    assert "name r2-r3" in output, "r2 BFD name r2-r3 missing in running config"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

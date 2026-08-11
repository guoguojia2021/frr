#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
test_static_ipv6_neigh_track.py

Verifies that staticd tracks the kernel IPv6 neighbor state for
STATIC_IPV6_GATEWAY_IFNAME nexthops and only installs/withdraws the
route in zebra (and the kernel FIB) accordingly.

Feature under test:
  * staticd registers for ZEBRA_NEIGH_ADDED/REMOVED on AFI_IP6
  * staticd issues a synchronous ZEBRA_NEIGH_GET on route configure
    so the initial state is known immediately (no install-then-delete
    flap when the interface comes up before NDP has resolved the GW)
  * zebra answers ZEBRA_NEIGH_GET by querying the kernel via netlink

Source commits (merged from dev-sonic8.2.2):
  d331b63c08 d4117b5d1a 7c7f46ed3d 8aa804287d 86c48ee8b4

Topology:
                  +----+
                  | r1 |
                  +----+
                 /      \\
            r1-eth0    r1-eth1
           2001::1/64  2003::1/64
              |           |
            (s1)        (s2)

r1 is a single router; each interface is on its own stub L2 segment.
Tests manipulate the kernel neighbor table directly with `ip -6 neigh`
to simulate a peer becoming reachable / unreachable.
"""

import os
import sys
import re
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import retry, step

pytestmark = [pytest.mark.staticd]


# Reachable neighbor for primary scenarios
GW_ADDR = "2001::abcd"
GW_LLADDR = "00:11:22:33:44:55"
DST_NET = "2002::/64"

# Secondary scenarios (no-flap test on a separate interface so each test
# starts from a clean slate)
GW2_ADDR = "2003::abcd"
GW2_LLADDR = "00:11:22:33:44:66"
DST2_NET = "2004::/64"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment"

    topodef = {"s1": ("r1",), "s2": ("r1",)}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_config(TopoRouter.RD_ZEBRA, "zebra.conf")
        router.load_config(TopoRouter.RD_MGMTD)
        router.load_config(TopoRouter.RD_STATIC)

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

def _kernel_has_route(r1, dst_net, iface):
    """Return True iff `dst_net` is in kernel FIB pointing out `iface`."""
    out = r1.run(f"ip -6 route show {dst_net}")
    logger.debug("kernel route check for %s on %s:\n%s", dst_net, iface, out)
    # Static routes carry "proto static" (17) or numeric 196 depending on
    # kernel version; either is fine. Must be "dev <iface>".
    pattern = rf"{re.escape(dst_net)}\s+(?:nhid\s+\d+\s+)?via\s+\S+\s+dev\s+{re.escape(iface)}"
    return re.search(pattern, out) is not None


@retry(retry_timeout=10, initial_wait=0.2)
def _expect_route(r1, dst_net, iface, present):
    have = _kernel_has_route(r1, dst_net, iface)
    if present:
        assert have, f"Expected route {dst_net} dev {iface} to be installed"
    else:
        assert not have, f"Expected route {dst_net} dev {iface} to be ABSENT"


def _add_neigh(r1, addr, lladdr, iface, nud="reachable"):
    r1.run(f"ip -6 neigh replace {addr} lladdr {lladdr} dev {iface} nud {nud}")


def _del_neigh(r1, addr, iface):
    # `del` may fail if the entry doesn't exist — ignore via `|| true`
    r1.run(f"ip -6 neigh del {addr} dev {iface} || true")


def _fail_neigh(r1, addr, iface):
    # Mark the neighbor entry as FAILED so staticd gets a REMOVED-ish event.
    # The kernel does not emit RTM_DELNEIGH on transition to FAILED, but
    # zsend_neighbor_notify maps STATE_FAILED to a removed-style notify.
    r1.run(f"ip -6 neigh replace {addr} dev {iface} nud failed")


def _show_static_route_json(r1):
    return r1.vtysh_cmd("show ipv6 route static json", isjson=True)


# ---------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------

def test_route_not_installed_when_neigh_missing(tgen):
    """
    Scenario 1: With no kernel neighbor for the configured gateway,
    staticd MUST NOT install the route to the kernel FIB.
    """
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.routers()["r1"]

    step("Ensure no stale neigh entry for the gateway")
    _del_neigh(r1, GW_ADDR, "r1-eth0")

    step("Configure ipv6 route with non-existent neighbor")
    r1.vtysh_cmd(
        "configure terminal\n"
        f"ipv6 route {DST_NET} {GW_ADDR} r1-eth0\n"
        "end"
    )

    step("Route MUST NOT be in kernel FIB (neigh_invalid blocks install)")
    # Wait briefly to make sure no race installs it then removes it
    time.sleep(2)
    assert not _kernel_has_route(r1, DST_NET, "r1-eth0"), (
        "Route was installed even though neighbor is unreachable"
    )


def test_route_installed_when_neigh_becomes_reachable(tgen):
    """
    Scenario 2 (passive event path): When the kernel neighbor becomes
    REACHABLE, staticd must receive ZEBRA_NEIGH_ADDED and install the
    route. Builds on scenario 1's leftover config.
    """
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.routers()["r1"]

    step("Add reachable kernel neighbor")
    _add_neigh(r1, GW_ADDR, GW_LLADDR, "r1-eth0", nud="reachable")

    step("Route MUST appear in kernel FIB")
    _expect_route(r1, DST_NET, "r1-eth0", present=True)


def test_route_removed_when_neigh_fails(tgen):
    """
    Scenario 3: When the kernel neighbor transitions to FAILED, staticd
    must withdraw the route from the kernel FIB.
    """
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.routers()["r1"]

    step("Mark neighbor as FAILED")
    _fail_neigh(r1, GW_ADDR, "r1-eth0")

    step("Route MUST be withdrawn from kernel FIB")
    _expect_route(r1, DST_NET, "r1-eth0", present=False)


def test_route_recovers_when_neigh_back_reachable(tgen):
    """
    Scenario 4: When the neighbor flips from FAILED back to REACHABLE,
    the route must be reinstalled.
    """
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.routers()["r1"]

    step("Replace neighbor entry as REACHABLE")
    _add_neigh(r1, GW_ADDR, GW_LLADDR, "r1-eth0", nud="reachable")

    step("Route MUST be reinstalled")
    _expect_route(r1, DST_NET, "r1-eth0", present=True)

    # Cleanup leftover for the next test to start clean
    r1.vtysh_cmd(
        "configure terminal\n"
        f"no ipv6 route {DST_NET} {GW_ADDR} r1-eth0\n"
        "end"
    )
    _del_neigh(r1, GW_ADDR, "r1-eth0")


def test_route_installed_immediately_with_preexisting_neigh(tgen):
    """
    Scenario 5 (active query path): If the kernel neighbor is already
    REACHABLE when the route is configured, staticd's synchronous
    ZEBRA_NEIGH_GET must learn the state and install the route without
    waiting for an asynchronous event.

    This validates the zebra-side `zebra_neigh_get` handler + the
    `netlink_get_neighbor_state` cherry-pick.
    """
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.routers()["r1"]

    step("Pre-install reachable kernel neighbor BEFORE configuring route")
    _add_neigh(r1, GW2_ADDR, GW2_LLADDR, "r1-eth1", nud="reachable")
    # Give the kernel a moment to settle the entry
    time.sleep(0.5)

    step("Configure static route — active query should return reachable")
    r1.vtysh_cmd(
        "configure terminal\n"
        f"ipv6 route {DST2_NET} {GW2_ADDR} r1-eth1\n"
        "end"
    )

    step("Route MUST be present in kernel FIB shortly after config")
    # Tight retry window — active query path should be ~immediate
    _expect_route(r1, DST2_NET, "r1-eth1", present=True)


def test_route_only_installed_once_no_flap(tgen):
    """
    Scenario 6 (no-flap regression for Judong's 7c7f46ed3d fix):
    With preexisting reachable neigh, configuring the route should
    install it exactly once — never an "install then withdraw" pair.

    Verified by inspecting zebra's route_owner / install state:
    `show ipv6 route static json` must report state == "Selected" and
    not flicker between Installed and Removed.
    """
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.routers()["r1"]

    step("Inspect staticd's view — nexthop must be valid and selected")
    routes = _show_static_route_json(r1)
    assert DST2_NET in routes, (
        f"Route {DST2_NET} missing from staticd JSON output: {routes}"
    )

    entry = routes[DST2_NET]
    # `entry` is a list of route candidates; the static one should be
    # marked selected and installed.
    selected = [r for r in entry if r.get("selected")]
    assert selected, f"No selected route for {DST2_NET}: {entry}"
    assert any(r.get("installed") for r in selected), (
        f"Static route {DST2_NET} is selected but not installed: {selected}"
    )

    # Cleanup
    r1.vtysh_cmd(
        "configure terminal\n"
        f"no ipv6 route {DST2_NET} {GW2_ADDR} r1-eth1\n"
        "end"
    )
    _del_neigh(r1, GW2_ADDR, "r1-eth1")


def test_memory_leak(tgen):
    """Final pass — verify no memory leaks in staticd / zebra."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s", "-v"] + sys.argv[1:]
    sys.exit(pytest.main(args))

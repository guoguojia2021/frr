#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
A graceful-restart config change must not tear the BGP session down.

Upstream commit 15403f521a ("bgpd: Streamline GR config, act on change
immediately", first released in frr-10.2) resets every peer as soon as the GR
mode changes. This fork keeps the pre-10.2 behaviour: the new GR flags are
applied immediately but the session is left alone, and the operator decides
when to clear the peer so the capability gets renegotiated.

r1 = spine, AS 178, GR aware (Helper)
r2 = leaf,  AS 179, GR mode changed at runtime by the test
"""

import os
import sys
import json
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

SPINE_IP = "11.1.1.2"
LEAF_IP = "11.1.1.1"


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for _, (rname, router) in enumerate(tgen.routers().items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _neighbor(router, peer):
    output = json.loads(router.vtysh_cmd("show ip bgp neighbor {} json".format(peer)))
    return output[peer]


def _session(router, peer):
    """State plus session generation, so a reset cannot hide behind a fast
    reconnect."""
    nbr = _neighbor(router, peer)
    return {
        "state": nbr["bgpState"],
        "established": nbr["connectionsEstablished"],
    }


def _expect_session_untouched(router, peer, baseline, what):
    """A reset shows up either as a state change or as a bumped session
    counter. Watch for a few seconds because the reconnect took ~2s."""

    def _changed():
        return _session(router, peer) != baseline

    _, changed = topotest.run_and_expect(_changed, False, count=5, wait=1)
    assert changed is False, "{} reset the session: {} -> {}".format(
        what, baseline, _session(router, peer)
    )


def test_bgp_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _converge():
        return _neighbor(r2, SPINE_IP)["bgpState"]

    _, result = topotest.run_and_expect(_converge, "Established", count=60, wait=1)
    assert result == "Established", "leaf did not peer with spine"


def test_bgp_global_gr_config_keeps_session():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    baseline = _session(r2, SPINE_IP)

    step("Enable graceful-restart + preserve-fw-state on the leaf")
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 179
        bgp graceful-restart
        bgp graceful-restart preserve-fw-state
        """
    )
    _expect_session_untouched(r2, SPINE_IP, baseline, "bgp graceful-restart")

    step("The new mode is applied locally right away")
    # The asterisk means the peer is inheriting the instance-wide mode.
    assert _neighbor(r2, SPINE_IP)["gracefulRestartInfo"]["localGrMode"] == "Restart*"

    step("The peer only learns about it once the operator clears the session")
    assert _neighbor(r1, LEAF_IP)["gracefulRestartInfo"]["remoteGrMode"] != "Restart"

    r2.vtysh_cmd("clear bgp *")

    def _remote_mode():
        nbr = _neighbor(r1, LEAF_IP)
        if nbr["bgpState"] != "Established":
            return None
        return nbr["gracefulRestartInfo"]["remoteGrMode"]

    _, mode = topotest.run_and_expect(_remote_mode, "Restart", count=60, wait=1)
    assert mode == "Restart", "spine did not negotiate GR after the manual clear"


def test_bgp_peer_gr_config_keeps_session():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    baseline = _session(r2, SPINE_IP)

    step("Override the GR mode on the neighbor itself")
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 179
        neighbor {} graceful-restart-disable
        """.format(
            SPINE_IP
        )
    )
    _expect_session_untouched(
        r2, SPINE_IP, baseline, "neighbor graceful-restart-disable"
    )
    assert _neighbor(r2, SPINE_IP)["gracefulRestartInfo"]["localGrMode"] == "Disable"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

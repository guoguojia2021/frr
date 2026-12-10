#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
"""
BGP-LS IS-IS 'distribute link-state' scenarios:

- r1, r2 run IS-IS L2 (p2p), r2 works as BGP-LS producer using
  'distribute link-state' *without* 'mpls-te on/export'.
- rr is a BGP-LS consumer.
- r2 uses a very long hostname so the BGP-LS Attribute (Node Name + area +
  MT-IDs + SRGB + MSD) exceeds 255 bytes and exercises extended-length
  attribute encoding on the wire.
"""

import functools
import json
import os
import sys

import pytest

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.isisd]

CWD = os.path.dirname(os.path.realpath(__file__))

R2_SYSID = "0000.0000.0002.00"
R2_LONG_HOSTNAME = "r2-" + "x" * 237


def build_topo(tgen):
    for name in ["r1", "r2", "rr"]:
        tgen.add_router(name)

    sw = tgen.add_switch("s1")
    sw.add_link(tgen.gears["r1"])
    sw.add_link(tgen.gears["r2"])

    sw = tgen.add_switch("s2")
    sw.add_link(tgen.gears["r2"])
    sw.add_link(tgen.gears["rr"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, rname, "frr.conf"))

    # The unified frr.conf is applied through mgmtd, which does not forward the
    # non-YANG 'hostname' command to isisd. Start isisd with its own -f config
    # so the long hostname is present when the LSP is first built.
    tgen.gears["r2"].load_config(
        TopoRouter.RD_ISIS, "isisd.conf", "-f /etc/frr/isisd.conf"
    )

    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _routes(router):
    out = json.loads(router.vtysh_cmd("show bgp link-state link-state json"))
    return out.get("routes", {})


def _counts(router):
    counts = {"node": 0, "link": 0, "prefix": 0}
    for _key, paths in _routes(router).items():
        if not paths:
            continue
        nlri = paths[0].get("nlri") or {}
        nlri_type = nlri.get("nlriType")
        if nlri_type == "node":
            counts["node"] += 1
        elif nlri_type == "link":
            counts["link"] += 1
        elif nlri_type in ("ipv4Prefix", "ipv6Prefix"):
            counts["prefix"] += 1
    return counts


def _node_attrs(router, igp_router_id):
    for _key, paths in _routes(router).items():
        if not paths:
            continue
        nlri = paths[0].get("nlri") or {}
        if nlri.get("nlriType") != "node":
            continue
        descriptors = nlri.get("localNodeDescriptors") or {}
        if descriptors.get("igpRouterId") == igp_router_id:
            return paths[0].get("linkStateAttrs") or {}
    return None


def test_bgp_ls_producer_exports_without_mpls_te():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _check():
        counts = _counts(r2)
        if counts["node"] and counts["link"] and counts["prefix"]:
            return None
        return counts

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, '"r2" did not export a full TED via distribute link-state'


def test_bgp_ls_consumer_receives_distributed_routes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rr = tgen.gears["rr"]

    def _check():
        counts = _counts(rr)
        if counts["node"] and counts["link"] and counts["prefix"]:
            return None
        return counts

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, '"rr" did not receive the distributed BGP-LS routes'


def test_bgp_ls_node_attributes_and_extended_length():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rr = tgen.gears["rr"]

    def _check():
        attrs = _node_attrs(rr, R2_SYSID)
        if attrs is None:
            return "node NLRI missing"

        name = attrs.get("nodeName")
        if name != R2_LONG_HOSTNAME:
            return "nodeName len=%s" % (len(name) if name else 0)

        if "isisAreaId" not in attrs:
            return "isisAreaId missing"

        mt_ids = attrs.get("multiTopologyIds") or []
        if 2 not in mt_ids:
            return "multiTopologyIds=%s" % mt_ids

        srgb = attrs.get("srCapabilities") or {}
        if srgb.get("lowerBound") != 200000 or srgb.get("rangeSize") != 2000:
            return "srCapabilities=%s" % srgb

        msd = attrs.get("msd") or []
        if not msd or msd[0].get("value") != 7:
            return "msd=%s" % msd

        return None

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, result


def test_bgp_ls_prefix_sid_attribute():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rr = tgen.gears["rr"]

    def _check():
        for _key, paths in _routes(rr).items():
            if not paths:
                continue
            nlri = paths[0].get("nlri") or {}
            if nlri.get("nlriType") not in ("ipv4Prefix", "ipv6Prefix"):
                continue
            descriptors = nlri.get("prefixDescriptors") or {}
            if descriptors.get("ipReachabilityInformation") != "2.2.2.2/32":
                continue
            attrs = paths[0].get("linkStateAttrs") or {}
            sid = (attrs.get("prefixSid") or {}).get("sid")
            if sid != 2:
                return "prefixSid=%s" % sid
            return None
        return "2.2.2.2/32 NLRI missing"

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, result


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

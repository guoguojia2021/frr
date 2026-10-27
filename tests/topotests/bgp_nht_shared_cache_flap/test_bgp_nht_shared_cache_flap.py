#!/usr/bin/env python
# SPDX-License-Identifier: ISC
"""A shared BNC must remain responsive when one recursive ECMP member goes down.

The session uses control; data1/data2 resolve the advertised nexthops. Removing
data2 changes only the member count, not peer state or nexthop reachability.
Repeatedly scanning all BNC paths inside evaluate_paths makes this quadratic.
"""

import functools
import ipaddress
import json
from pathlib import Path
import time

import pytest
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

CWD = Path(__file__).parent
ROUTES = 100000  # Expose quadratic shared-cache scans without the field's 12.8M paths.
SETUP_TIMEOUT = 180  # Wall-clock deadline for each initialization stage.
RESPONSE_TIMEOUT = 30  # The unpatched 100k-path case also exceeds this margin.
pytestmark = [pytest.mark.bgpd, pytest.mark.sharpd, pytest.mark.staticd]


def build_topo(tgen):
    r1, r2 = tgen.add_router("r1"), tgen.add_router("r2")
    for name in ("control", "data1", "data2"):
        tgen.add_link(r1, r2, name, name)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        daemons = [TopoRouter.RD_ZEBRA, TopoRouter.RD_STATIC, TopoRouter.RD_BGP]
        if name == "r2":
            daemons.append(TopoRouter.RD_SHARP)
        router.load_frr_config(
            str(CWD / name / "frr.conf"), daemons=[(d, None) for d in daemons]
        )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


class VtyshError(RuntimeError):
    pass


def run_vtysh(router, args, timeout=RESPONSE_TIMEOUT):
    # Include the fault command itself: its trailing "end" also waits for bgpd.
    started = time.monotonic()
    rc, output, error = router.net.cmd_status(
        ["timeout", "-k", "1", str(timeout), "vtysh"] + args
    )
    elapsed = time.monotonic() - started
    logger.info("vtysh %s: %.3fs rc=%s", " ".join(args), elapsed, rc)
    if rc != 0 or elapsed >= timeout:
        raise VtyshError(
            "vtysh failed (rc={}, elapsed={:.3f}s, limit={:.3f}s): {}\n{}{}".format(
                rc, elapsed, timeout, " ".join(args), output, error
            )
        )
    return output


def bgp_json(router, command, timeout=RESPONSE_TIMEOUT):
    return json.loads(run_vtysh(router, ["-d", "bgpd", "-c", command], timeout))


def wait_for(check, timeout, retry_errors=False):
    deadline = time.monotonic() + timeout
    result = "no check completed"
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            result = check(timeout=min(RESPONSE_TIMEOUT, remaining))
        except (VtyshError, json.JSONDecodeError) as error:
            if not retry_errors:
                raise
            result = str(error)
            logger.info("initialization query will be retried: %s", result)
        remaining = deadline - time.monotonic()
        if remaining > 0 and result is None:
            return
        if remaining > 0:
            time.sleep(min(1, remaining))
    pytest.fail("condition not met within {}s: {}".format(timeout, result))


def check_nexthops(router, width, families=("ipv4", "ipv6"), timeout=RESPONSE_TIMEOUT):
    data = bgp_json(router, "show bgp nexthop json", timeout)
    for family in families:
        address = "198.18.0.1" if family == "ipv4" else "2001:db8:2::1"
        bnc = data.get(family, {}).get(address, {})
        expected = {"valid": True, "pathCount": ROUTES}
        result = topotest.json_cmp(bnc, expected)
        if result is not None:
            return result
        if len(bnc.get("nexthops", [])) != width:
            return "{}: expected {} resolved members: {}".format(family, width, bnc)
    return None


def test_shared_cache_interface_flap():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    families = (
        ("ipv4", "100.64.0.0", "10.255.0.1"),
        ("ipv6", "2001:db8:100::", "2001:db8:ffff::1"),
    )

    expected = {
        family + "Unicast": {"peers": {"10.255.0.2": {"state": "Established"}}}
        for family, _, _ in families
    }
    wait_for(
        lambda timeout: topotest.json_cmp(
            bgp_json(r1, "show bgp summary json", timeout), expected
        ),
        SETUP_TIMEOUT,
        retry_errors=True,
    )

    # Sharp has a single installation cursor: finish one AF before starting another.
    for family, start, nexthop in families:
        run_vtysh(
            r2,
            [
                "-c",
                "sharp install routes {} nexthop {} {}".format(start, nexthop, ROUTES),
            ],
        )
        wait_for(
            functools.partial(check_nexthops, r1, 2, (family,)),
            SETUP_TIMEOUT,
            retry_errors=True,
        )

    for command, width in (("shutdown", 1), ("no shutdown", 2)):
        logger.info("data2: %s", command)
        run_vtysh(
            r1,
            [
                "-c", "configure terminal", "-c", "interface data2",
                "-c", command, "-c", "end",
            ],
        )
        wait_for(functools.partial(check_nexthops, r1, width), 60)
        summary = bgp_json(r1, "show bgp summary json")
        for family, start, _ in families:
            peer = summary[family + "Unicast"]["peers"]["10.255.0.2"]
            assert peer["state"] == "Established" and peer["pfxRcd"] == ROUTES, peer
            assert peer["connectionsDropped"] == 0, peer
            for address in (start, str(ipaddress.ip_address(start) + ROUTES - 1)):
                data = bgp_json(
                    r1, "show bgp {} unicast {} json".format(family, address)
                )
                paths = data.get("paths", [])
                assert len(paths) == 1 and paths[0].get("valid"), data
                assert paths[0].get("bestpath", {}).get("overall"), data

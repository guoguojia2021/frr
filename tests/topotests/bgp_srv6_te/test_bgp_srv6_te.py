#!/usr/bin/env python

# Copyright (c) 2023 by
# Lingyu Zhang <hanyu.zly@alibaba-inc.com>
#
# Permission to use, copy, modify, and/or distribute this software
# for any purpose with or without fee is hereby granted, provided
# that the above copyright notice and this permission notice appear
# in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NETDEF DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NETDEF BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
# DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
# ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
# OF THIS SOFTWARE.
#

"""
Test if AddPath RX direction is not negotiated via AddPath capability.
"""


r"""
topology:
      +----------------------+   
      |         ce3          |   
      |       2.2.2.2        |           
      | fd00:0:200:171::/128 |   
      +----------------------+   
           162.0.1.2| ce3-eth0   
                    |            
                     |           
          162.0.1.1 | pe3-eth2   
                    +----------------------+
                    |         pe3          |
                    |       1.1.1.1        |
                    |                      |
                    +----------------------+
      2001:db8:12::1 | pe3-eth0  pe3-eth1|2001:db8:13::2
                 ____/                    \____
                /                              \
                 |                              |
                  \                              |
                   \                             \
     2001:db8:12::1 | pe1-eth1           pe2-eth1 | 2001:db8:13::1
      +---------+----------+         +----------+-----------+
      |       pe1          |         |         pe2          | 
      |     3.3.3.3        |         |       4.4.4.4        |               
      |                    |         |                      |
      +----------+---------+         +------------+---------+       
        192.0.1.2 |pe1-eth0                      16.1.1.1 | pe2-eth0   
                  /                              /
                |                               |
                |                               |
                | 192.0.1.1 ce1-eth0             |  16.1.1.2 ce2-eth0
        +-------+-------+               +-------+-------+
        |  peer1(ce1)   |               |  peer2(ce2)   |
        |  5.5.5.5      |               |  6.6.6.6      |
        +---------------+               +---------------+
"""
import os
import sys
import json
import shutil
import tempfile
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd, pytest.mark.esr, pytest.mark.srv6]


def build_topo(tgen):
    tgen.add_router("pe1")
    tgen.add_router("pe2")
    tgen.add_router("pe3")
    tgen.add_router("ce3")

    peer1 = tgen.add_exabgp_peer("peer1", ip="192.0.1.1", defaultRoute="via 192.0.1.2")
    peer2 = tgen.add_exabgp_peer("peer2", ip="16.1.1.2", defaultRoute="via 16.1.1.1")

    tgen.add_link(tgen.gears["pe1"], tgen.gears["pe3"], "pe1-eth1", "pe3-eth0")
    tgen.add_link(tgen.gears["pe2"], tgen.gears["pe3"], "pe2-eth1", "pe3-eth1")
    tgen.add_link(tgen.gears["pe3"], tgen.gears["ce3"], "ce3-eth0", "pe3-eth2")
    tgen.add_link(tgen.gears["pe1"], tgen.gears["peer1"], "pe1-eth0", "ce1-eth0")
    tgen.add_link(tgen.gears["pe2"], tgen.gears["peer2"], "pe2-eth0", "ce2-eth0")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for i, (rname, router) in enumerate(router_list.items(), 1):
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_PATH, os.path.join(CWD, "{}/pathd.conf".format(rname))
        )

    tgen.gears["pe1"].run("sudo ip link add vrf1 type vrf table 10")
    tgen.gears["pe1"].run("sudo ip link set vrf1 up")
    tgen.gears["pe1"].run("sudo ip link set pe1-eth0 master vrf1")

    tgen.gears["pe2"].run("sudo ip link add vrf1 type vrf table 10")
    tgen.gears["pe2"].run("sudo ip link set vrf1 up")
    tgen.gears["pe2"].run("sudo ip link set pe2-eth0 master vrf1")

    tgen.gears["pe3"].run("sudo ip link add vrf1 type vrf table 10")
    tgen.gears["pe3"].run("sudo ip link set vrf1 up")
    tgen.gears["pe3"].run("sudo ip link set pe3-eth2 master vrf1")

    tgen.start_router()

    # Re-apply SRv6 locator configuration on all PE routers after startup.
    # This ensures the locator is present even if config recovery during
    # community runs did not fully apply the startup configuration.
    for rname in ["pe1", "pe2", "pe3"]:
        apply_srv6_locator(tgen.gears[rname])

    # Start ExaBGP
    peer1 = tgen.gears["peer1"]
    peer1.start(os.path.join(CWD, "peer1"), os.path.join(CWD, "exabgp.env"))

    peer2 = tgen.gears["peer2"]
    peer2.start(os.path.join(CWD, "peer2"), os.path.join(CWD, "exabgp.env"))


LOCATOR_CONFIG = """
configure terminal
  segment-routing
   srv6
    locators
     locator lsid prefix fd00:201:f0ff::/48 block-len 32 node-len 16 func-bits 32 argu-bits 48
      opcode ::fff0:1:0:1:0 end-dt46 vrf vrf1
"""


def apply_srv6_locator(router):
    router.vtysh_cmd(LOCATOR_CONFIG)


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_srv6_te():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["pe1"]
    pe2 = tgen.gears["pe2"]
    pe3 = tgen.gears["pe3"]

    step("Check basic BGP setup.")
    # check bgp neighbor state
    def _bgp_converge(router):
        output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn summary json"))
        expected = {
            "peers":{
                "2001:db8:12::1": {
                    "pfxRcd": 1,
                    "state": "Established"
                },
                "2001:db8:13::1": {
                    "pfxRcd": 1,
                    "state": "Established"
                },
            }
        }
        return topotest.json_cmp(output, expected)

    # Check r2 initial convergence in default table
    test_func = functools.partial(_bgp_converge, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    if result is not None:
        # Dump diagnostic info from all routers for troubleshooting
        diag_cmds = [
            "show bgp ipv4 vpn summary",
            "show bgp ipv4 vpn",
            "show bgp ipv4 vpn 1.1.1.1/32",
            "show bgp ipv4 vpn 2.2.2.2/32",
        ]
        vrf_cmds = [
            "show bgp vrf vrf1 ipv4 unicast",
            "show bgp vrf vrf1 ipv4 unicast 1.1.1.1/32",
            "show bgp vrf vrf1 ipv4 unicast 2.2.2.2/32",
        ]
        for rname, router in [("pe1", pe1), ("pe2", pe2), ("pe3", pe3)]:
            print("\n===== {} BGP VPN Summary =====".format(rname))
            for cmd in diag_cmds:
                print("--- {} ---".format(cmd))
                print(router.vtysh_cmd(cmd))
            print("\n===== {} VRF vrf1 Routes =====".format(rname))
            for cmd in vrf_cmds:
                print("--- {} ---".format(cmd))
                print(router.vtysh_cmd(cmd))
            # Also show adj-rib-out to see what's being advertised
            print("\n===== {} adj-rib-out to peers =====".format(rname))
            print(router.vtysh_cmd("show bgp ipv4 vpn neighbors 2001:db8:12::2 advertised-routes"))
            print(router.vtysh_cmd("show bgp ipv4 vpn neighbors 2001:db8:12::1 advertised-routes"))
            print(router.vtysh_cmd("show bgp ipv4 vpn neighbors 2001:db8:13::2 advertised-routes"))
            print(router.vtysh_cmd("show bgp ipv4 vpn neighbors 2001:db8:13::1 advertised-routes"))

    assert result is None, 'Failed check basic BGP setup in "{}"'.format(pe3)

    step("Check bgp route status.")
    # check bgp route
    def _bgp_check_route(router):
        """
        检查 PE3 上关于 prefix 1.1.1.1 和 2.2.2.2 的 BGP 路由是否符合预期。
        如果任意一项不满足，则返回详细的比较结果；全部匹配则返回 None 表示成功。
        """

        # 检查第一个 prefix: 1.1.1.1
        output1 = json.loads(router.vtysh_cmd("show bgp ipv4 vpn 1.1.1.1 json"))
        expected1 = {
            "1:1": {
                "prefix": "1.1.1.1/32",
                "paths": [
                    {
                        "aspath": {
                            "string": "100",
                            "segments": [{"type": "as-sequence", "list": [100]}],
                        },
                        "Relay-Nexthop(ip)": "if pe3-eth0",
                        "Relay-Nexthop(tunnel)": "srv6-tunnel:2001:db8:12::1|2(endpoint|color)",
                        "Relay-Nexthop(backup-tunnel)": "srv6-tunnel:2001:db8:12::1|1(endpoint|color)",
                        "extendedCommunity": {"string": "RT:1:1 Color:01:1 Color:01:2"},
                        "remoteLabel": 3,
                        "remoteSid": "fd00:201:f0ff:fff0:1:0:1:0",
                    }
                ]
            }
        }

        result1 = topotest.json_cmp(output1, expected1)
        if result1 is not None:
            return f"Failed checking route 1.1.1.1:\n{result1}"

        # 检查第二个 prefix: 2.2.2.2
        output2 = json.loads(router.vtysh_cmd("show bgp ipv4 vpn 2.2.2.2 json"))
        expected2 = {
            "2:2": {
                "prefix": "2.2.2.2/32",
                "paths": [
                    {
                        "aspath": {
                            "string": "100",
                            "segments": [{"type": "as-sequence", "list": [100]}],
                            "length": 1,
                        },
                        "Relay-Nexthop(ip)": "if pe3-eth1",
                        "valid": True,
                        "version": 1,
                        "extendedCommunity": {
                            "string": "RT:2:2 Color:00:1 Color:00:2"
                        },
                        "remoteLabel": 3,
                        "remoteSid": "fd00:201:f0ff:fff0:1:0:1:0",
                    }
                ]
            }
        }

        result2 = topotest.json_cmp(output2, expected2)
        if result2 is not None:
            return f"Failed checking route 2.2.2.2:\n{result2}"

        # 所有检查都通过
        return None

    test_func = functools.partial(_bgp_check_route, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, 'Failed check bgp route in "{}"'.format(pe3)

    step("modifation the color of the route, and check the sr-te status. Multi-color to single-color")
    def _bgp_checkout_route_1(router):
        output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn 1.1.1.1 json"))
        expected = {
            "1:1": {
                "prefix": "1.1.1.1/32",
                "paths": [
                    {
                        "aspath": {
                            "string": "100",
                            "segments": [{"type": "as-sequence", "list": [100]}],
                        },
                        "Relay-Nexthop(ip)": "if pe3-eth0",
                        "Relay-Nexthop(tunnel)": "srv6-tunnel:2001:db8:12::1|2(endpoint|color)",
                        "extendedCommunity": {"string": "RT:1:1 Color:01:2"},
                        "remoteLabel": 3,
                        "remoteSid": "fd00:201:f0ff:fff0:1:0:1:0",
                    }
                ]
            }
        }
        return topotest.json_cmp(output, expected)

    pe1.vtysh_cmd(
        """
          configure terminal
            route-map setcolor permit 10
              set extcommunity color 01:2
        """
    )

    test_func = functools.partial(_bgp_checkout_route_1, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, 'Failed check single-color in "{}"'.format(pe3)

    step("modifation the color of the route, and check the sr-te status. Single-color to Multi-color")
    def _bgp_checkout_route_2(router):
        output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn 1.1.1.1 json"))
        expected = {
            "1:1": {
                "prefix": "1.1.1.1/32",
                "paths": [
                    {
                        "aspath": {
                            "string": "100",
                            "segments": [{"type": "as-sequence", "list": [100]}],
                        },
                        "Relay-Nexthop(ip)": "if pe3-eth0",
                        "Relay-Nexthop(tunnel)": "srv6-tunnel:2001:db8:12::1|2(endpoint|color)",
                        "extendedCommunity": {"string": "RT:1:1 Color:01:2"},
                        "remoteLabel": 3,
                        "remoteSid": "fd00:201:f0ff:fff0:1:0:1:0",
                    }
                ]
            }
        }
        return topotest.json_cmp(output, expected)

    pe1.vtysh_cmd(
        """
          configure terminal
            route-map setcolor permit 10
              set extcommunity color 01:1 01:2
        """
    )

    test_func = functools.partial(_bgp_checkout_route_2, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, 'Failed check multi-color in "{}"'.format(pe3)

    step("modifation the color flag of the route, and check the sr-te status. Spefic-color to color-only")
    def _bgp_checkout_route_3(router):
        output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn 2.2.2.2 json"))
        expected = {
            "2:2": {
                "prefix": "2.2.2.2/32",
                "paths": [
                    {
                        "aspath": {
                            "string": "100",
                            "segments": [{"type": "as-sequence", "list": [100]}],
                        },
                        "Relay-Nexthop(ip)": "if pe3-eth1",
                        "extendedCommunity": {"string": "RT:2:2 Color:00:1 Color:00:2"},
                        "remoteLabel": 3,
                        "remoteSid": "fd00:201:f0ff:fff0:1:0:1:0",
                    }
                ]
            }
        }
        
        # Check that output does not contain "Relay-Nexthop(tunnel)"
        output_str = str(output)
        if "Relay-Nexthop(tunnel)" in output_str:
            return f"Output contains forbidden string 'Relay-Nexthop(tunnel)'"
        
        # Check that all expected content (except Relay-Nexthop(tunnel) lines) is present
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_checkout_route_3, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, 'Failed check spefic-color in "{}"'.format(pe3)

    pe2.vtysh_cmd(
        """
          configure terminal
            route-map setcolor permit 10
              set extcommunity color 01:1 01:2
        """
    )
    def _bgp_checkout_route_4(router):
        output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn 2.2.2.2 json"))
        expected = {
            "2:2": {
                "prefix": "2.2.2.2/32",
                "paths": [
                    {
                        "aspath": {
                            "string": "100",
                            "segments": [{"type": "as-sequence", "list": [100]}],
                        },
                        "Relay-Nexthop(ip)": "if pe3-eth1",
                        "Relay-Nexthop(tunnel)":"srv6-tunnel:2001:db8:13::1|2(endpoint|color)",
                        "Relay-Nexthop(backup-tunnel)":"srv6-tunnel:2001:db8:13::1|1(endpoint|color)",
                        "extendedCommunity": {"string": "RT:2:2 Color:01:1 Color:01:2"},
                        "remoteLabel": 3,
                        "remoteSid": "fd00:201:f0ff:fff0:1:0:1:0",
                    }
                ]
            }
        }
        return topotest.json_cmp(output, expected)
    
    test_func = functools.partial(_bgp_checkout_route_4, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, 'Failed check color-only in "{}"'.format(pe3)

    step("Remove all color attributes and verify tunnel info is removed")
    def _bgp_check_no_color_route(router):
        # Remove color attributes
        pe2.vtysh_cmd(
            """
              configure terminal
                route-map setcolor permit 10
                  no set extcommunity color 01:1 01:2
            """
        )
        
        output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn 2.2.2.2 json"))
        expected = {
            "2:2": {
                "prefix": "2.2.2.2/32",
                "paths": [
                    {
                        "aspath": {
                            "string": "100",
                            "segments": [{"type": "as-sequence", "list": [100]}],
                        },
                        "Relay-Nexthop(ip)": "if pe3-eth1",
                        # Should not have tunnel information when no color attributes
                        "extendedCommunity": {"string": "RT:2:2"},
                        "remoteLabel": 3,
                    }
                ]
            }
        }
        
        # Verify tunnel information is not present
        output_str = str(output)
        if "Relay-Nexthop(tunnel)" in output_str:
            return f"Output still contains tunnel info after removing color attributes: {output_str}"
        
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_check_no_color_route, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, 'Failed to verify removal of tunnel info in "{}"'.format(pe3)


# The colored VPN route falls back to the color-only root policy of its primary
# color until an endpoint-specific policy for the same (endpoint, color) is
# configured.  Switching between the two policies keeps the primary and backup
# validity bits unchanged, so nothing but the explicit "matched policy changed"
# notification can tell bgpd to reinstall the route.  The reinstall is visible
# in zebra: the nexthop group of the route stops (or starts) carrying
# NEXTHOP_GROUP_COLOR_ONLY, which reflects whether the nexthop resolved over
# the color-only root policy or over an endpoint-specific one.
#
# test_srte_switch_to_endpoint_specific_policy configures that policy and
# expects the route to switch onto it.
# test_srte_switch_back_to_color_only_policy removes it again and expects the
# route to switch back to the color-only root policy.
SWITCH_PREFIX = "2.2.2.2/32"
SWITCH_RD = "2:2"
SWITCH_ENDPOINT = "2001:db8:13::1"
SWITCH_COLOR = 2
BACKUP_COLOR = 1
# Endpoint of the other PE's loopback interface (pe1), which pe3/pathd.conf
# already carries endpoint-specific policies for.
OTHER_ENDPOINT = "2001:db8:12::1"
# Segment list used by the color-only root policies and by the existing
# endpoint-specific policies for OTHER_ENDPOINT in pe3/pathd.conf.
ROOT_SIDLIST = "b"
# Segment list of the endpoint-specific policy (the color-only root policy for
# this color uses segment-list "b" in pe3/pathd.conf).
SPECIFIC_SIDLIST = "d"
NEXTHOP_FLAG_COLOR_ONLY = 1 << 12
TUNNEL = "srv6-tunnel:{}|{}(endpoint|color)".format(SWITCH_ENDPOINT, SWITCH_COLOR)
BACKUP_TUNNEL = "srv6-tunnel:{}|1(endpoint|color)".format(SWITCH_ENDPOINT)


def _switch_route_entry(router):
    output = json.loads(
        router.vtysh_cmd("show ip route vrf vrf1 {} json".format(SWITCH_PREFIX))
    )
    routes = output.get(SWITCH_PREFIX)
    return routes[0] if routes else None


def _switch_colored_parent(route):
    for nh in route.get("nexthops", []):
        if (
            not nh.get("resolver")
            and nh.get("ip") == SWITCH_ENDPOINT
            and nh.get("srteColor") == SWITCH_COLOR
        ):
            return nh
    return None


def _switch_nexthop_group(router, group_id):
    if group_id is None:
        return None
    output = json.loads(
        router.vtysh_cmd("show nexthop-group rib {} json".format(group_id))
    )
    return output.get(str(group_id))


def _check_switch_state(router, color_only):
    route = _switch_route_entry(router)
    if route is None:
        return "route {} not found in vrf1".format(SWITCH_PREFIX)

    parent = _switch_colored_parent(route)
    if parent is None:
        return "no colored nexthop {} color {}: {}".format(
            SWITCH_ENDPOINT, SWITCH_COLOR, route
        )
    if not parent.get("active"):
        return "colored nexthop not active: {}".format(parent)

    group_id = route.get("nexthopGroupId")
    if group_id is None:
        return "route {} has no nexthop group".format(SWITCH_PREFIX)
    group = _switch_nexthop_group(router, group_id)
    if group is None:
        return "nexthop group {} not found".format(group_id)
    if bool(group.get("colorOnly")) != color_only:
        return "nexthop group {} colorOnly is {}, want {}".format(
            group_id, group.get("colorOnly"), color_only
        )
    return None


def check_switch_state(router, color_only, ctx):
    func = functools.partial(_check_switch_state, router, color_only)
    _, result = topotest.run_and_expect(func, None, count=30, wait=1)
    assert result is None, "{}: {}".format(ctx, result)


def _set_color_attr(pe2, enable):
    set_cmd = "" if enable else "no "
    pe2.vtysh_cmd(
        """
          configure terminal
            route-map setcolor permit 10
              {}set extcommunity color 01:1 01:2
        """.format(set_cmd)
    )


def _set_endpoint_policy(pe3, endpoint, sidlist, enable):
    if enable:
        pe3.vtysh_cmd(
            """
              configure terminal
                segment-routing
                 traffic-eng
                  policy color {color} endpoint {endpoint}
                   candidate-path preference 10 name {sidlist} explicit segment-list {sidlist} weight 1
            """.format(
                color=SWITCH_COLOR,
                endpoint=endpoint,
                sidlist=sidlist,
            )
        )
    else:
        pe3.vtysh_cmd(
            """
              configure terminal
                segment-routing
                 traffic-eng
                  no policy color {color} endpoint {endpoint}
            """.format(color=SWITCH_COLOR, endpoint=endpoint)
        )


def _set_specific_policy(pe3, enable):
    _set_endpoint_policy(pe3, SWITCH_ENDPOINT, SPECIFIC_SIDLIST, enable)


def _set_root_color_policy(pe3, enable):
    if enable:
        pe3.vtysh_cmd(
            """
              configure terminal
                segment-routing
                 traffic-eng
                  policy color {color} endpoint ::
                   candidate-path preference 10 name {sidlist} explicit segment-list {sidlist} weight 1
            """.format(color=SWITCH_COLOR, sidlist=ROOT_SIDLIST)
        )
    else:
        pe3.vtysh_cmd(
            """
              configure terminal
                segment-routing
                 traffic-eng
                  no policy color {color} endpoint ::
            """.format(color=SWITCH_COLOR)
        )


def _set_color_flag(pe2, flag):
    """Set the color extended community with an explicit CO flag (0 or 1)."""
    if flag:
        colors = "{flag:d}{color} {flag:d}{backup}".format(
            flag=flag, color=BACKUP_COLOR, backup=SWITCH_COLOR
        )
    else:
        colors = "{} {}".format(BACKUP_COLOR, SWITCH_COLOR)
    pe2.vtysh_cmd(
        """
          configure terminal
            route-map setcolor permit 10
              no set extcommunity color
              set extcommunity color {}
        """.format(colors)
    )


def _vpn_route_error(router, tunnel, backup_tunnel, community=None):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 vpn {} json".format(SWITCH_PREFIX))
    )
    path = {
        "Relay-Nexthop(tunnel)": tunnel,
        "Relay-Nexthop(backup-tunnel)": backup_tunnel,
    }
    if community is not None:
        path["extendedCommunity"] = {"string": community}
    expected = {SWITCH_RD: {"paths": [path]}}
    return topotest.json_cmp(output, expected)


def _wait_vpn_route(router, tunnel, backup_tunnel, community=None, count=30):
    func = functools.partial(_vpn_route_error, router, tunnel, backup_tunnel, community)
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    return result


def _colored_parents(route, color):
    return [
        nh
        for nh in route.get("nexthops", [])
        if not nh.get("resolver") and nh.get("srteColor") == color
    ]


def _wait_colored_route(pe3):
    def _bgp_tunnel_restored(router):
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 vpn {} json".format(SWITCH_PREFIX))
        )
        expected = {
            SWITCH_RD: {
                "paths": [
                    {
                        "Relay-Nexthop(tunnel)": TUNNEL,
                        "Relay-Nexthop(backup-tunnel)": BACKUP_TUNNEL,
                    }
                ]
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_tunnel_restored, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Colored route not restored on pe3: {}".format(result)


def _wait_uncolored_route(pe3):
    def _bgp_tunnel_gone(router):
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 vpn {} json".format(SWITCH_PREFIX))
        )
        expected = {
            SWITCH_RD: {
                "paths": [
                    {
                        "Relay-Nexthop(tunnel)": None,
                        "Relay-Nexthop(backup-tunnel)": None,
                        "extendedCommunity": {"string": "RT:2:2"},
                    }
                ]
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_tunnel_gone, pe3)
    success, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Color attribute not removed on pe3: {}".format(result)


def test_srte_switch_to_endpoint_specific_policy():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["pe2"]
    pe3 = tgen.gears["pe3"]

    step("Colored route resolves over the color-only root policy")
    # test_bgp_srv6_te removes the color attribute at its end; put it back.
    _set_color_attr(pe2, True)
    _wait_colored_route(pe3)
    # No endpoint-specific policy for (2001:db8:13::1, 2) yet, only
    # "policy color 2 endpoint ::": the nexthop resolves over that root
    # policy's segment list and the nexthop group is marked color-only.
    _set_specific_policy(pe3, False)
    check_switch_state(pe3, True, "color-only fallback")

    step("Configure the endpoint-specific policy: the route switches onto it")
    _set_specific_policy(pe3, True)
    # The primary and backup validity bits do not change during the switch, so
    # the new policy only takes effect if zebra flagged the policy change
    # (ZAPI_MESSAGE_SRTE_POLICY_CHANGED) and bgpd reinstalled the route: the
    # nexthop group must be recomputed without the color-only marker.
    check_switch_state(pe3, False, "endpoint-specific policy")


def test_srte_switch_back_to_color_only_policy():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["pe2"]
    pe3 = tgen.gears["pe3"]

    step("Colored route resolves over the endpoint-specific policy")
    _set_color_attr(pe2, True)
    _wait_colored_route(pe3)
    _set_specific_policy(pe3, True)
    check_switch_state(pe3, False, "endpoint-specific policy")

    step("Remove the endpoint-specific policy: back to the color-only root")
    _set_specific_policy(pe3, False)
    check_switch_state(pe3, True, "color-only fallback restored")

    step("Remove the color attribute and leave the topology as found")
    _set_color_attr(pe2, False)
    _wait_uncolored_route(pe3)


def test_srte_backup_color_failover():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["pe2"]
    pe3 = tgen.gears["pe3"]

    step("Colored route resolves over the primary color-only policy")
    _set_color_attr(pe2, True)
    _wait_colored_route(pe3)
    _set_specific_policy(pe3, False)
    check_switch_state(pe3, True, "primary color-only policy")

    step("Remove the primary color-only policy: the route fails over to the backup color")
    try:
        _set_root_color_policy(pe3, False)
        # The primary color has no policy left, so bgpd announces the route
        # with the backup color.  Only the backup tunnel line remains.
        result = _wait_vpn_route(pe3, None, BACKUP_TUNNEL)
        assert result is None, (
            "Removing the primary color-only policy did not move the route "
            "onto the backup color: {}".format(result)
        )

        def _backup_failover(router):
            route = _switch_route_entry(router)
            if route is None:
                return "route {} not found in vrf1".format(SWITCH_PREFIX)
            parents = _colored_parents(route, BACKUP_COLOR)
            if len(parents) != 1:
                return "expected one nexthop resolved with backup color {}, got {}".format(
                    BACKUP_COLOR, route.get("nexthops")
                )
            if not parents[0].get("active"):
                return "backup-colored nexthop is not active: {}".format(parents[0])
            group = _switch_nexthop_group(router, route.get("nexthopGroupId"))
            if group is None:
                return "nexthop group {} not found".format(
                    route.get("nexthopGroupId")
                )
            if not group.get("colorOnly"):
                return "nexthop group {} is not color-only: {}".format(
                    group.get("id"), group
                )
            return None

        _, result = topotest.run_and_expect(
            functools.partial(_backup_failover, pe3), None, count=30, wait=1
        )
        assert result is None, "Backup color failover in zebra failed: {}".format(
            result
        )
    finally:
        step("Restore the primary color-only policy")
        _set_root_color_policy(pe3, True)

    _wait_colored_route(pe3)
    check_switch_state(pe3, True, "primary color-only policy restored")


def test_srte_exact_match_color_flag():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["pe2"]
    pe3 = tgen.gears["pe3"]

    step("Color-only resolution while the color carries the default CO flag (01)")
    _set_specific_policy(pe3, False)
    _set_color_attr(pe2, True)
    _wait_colored_route(pe3)
    check_switch_state(pe3, True, "color-only policy")

    step("CO flag 00 asks for an exact endpoint match: the root policy must not be used")
    _set_color_flag(pe2, 0)
    try:
        # Only "policy color 2 endpoint ::" exists for this endpoint: an
        # exact-match color must not fall back to it, so no tunnel is built.
        result = _wait_vpn_route(
            pe3, None, None, community="RT:2:2 Color:00:1 Color:00:2"
        )
        assert result is None, (
            "A color-only root policy was used for a CO-flag 00 color: {}".format(
                result
            )
        )

        step("Configure the exact endpoint policy: the tunnel comes up")
        _set_specific_policy(pe3, True)
        # The backup color has no exact endpoint policy either, so only the
        # primary tunnel is shown.
        result = _wait_vpn_route(pe3, TUNNEL, None)
        assert result is None, (
            "The CO-flag 00 color did not match the endpoint-specific policy: "
            "{}".format(result)
        )
        check_switch_state(pe3, False, "endpoint-specific policy")
    finally:
        step("Restore the color-only state")
        _set_specific_policy(pe3, False)
        _set_color_attr(pe2, True)

    _wait_colored_route(pe3)
    check_switch_state(pe3, True, "color-only policy restored")


def _start_peer1_with_extra_route(peer1):
    """Restart peer1 with an extra 2.2.2.2/32 announcement."""
    tmpdir = tempfile.mkdtemp(prefix="peer1-ecmp-")
    shutil.copy(os.path.join(CWD, "peer1", "exabgp.cfg"), tmpdir)
    cfg = os.path.join(tmpdir, "exabgp.cfg")
    with open(cfg) as cfg_file:
        text = cfg_file.read()
    text = text.replace(
        "route 1.1.1.1/32 next-hop 192.0.1.1;",
        "route 1.1.1.1/32 next-hop 192.0.1.1;\n"
        "        route 2.2.2.2/32 next-hop 192.0.1.1;",
    )
    assert "route 2.2.2.2/32 next-hop 192.0.1.1;" in text, (
        "Failed to inject 2.2.2.2/32 into {}".format(cfg)
    )
    with open(cfg, "w") as cfg_file:
        cfg_file.write(text)
    peer1.stop()
    peer1.start(tmpdir, os.path.join(CWD, "exabgp.env"))
    return tmpdir


def _restart_peer1(peer1):
    peer1.stop()
    peer1.start(os.path.join(CWD, "peer1"), os.path.join(CWD, "exabgp.env"))


def _ecmp_nexthops_error(output, expected, resolved=False):
    nexthops = output.get("nexthops", [])
    parents = [nh for nh in nexthops if not nh.get("resolver")]
    if (
        len(parents) != len(expected)
        or {nh.get("ip") for nh in parents} != set(expected)
    ):
        return "expected branches {}, got {}".format(expected, nexthops)

    resolvers = [nh for nh in nexthops if nh.get("resolver")]
    if resolved and len(resolvers) != len(expected):
        return "expected one resolved SIDLIST per branch {}, got {}".format(
            expected, resolvers
        )
    for nh in parents:
        endpoint = nh["ip"]
        color_only, sidlist = expected[endpoint]
        if nh.get("srteColor") != SWITCH_COLOR or not nh.get("active"):
            return "{} is not active with color {}: {}".format(
                endpoint, SWITCH_COLOR, nh
            )
        if (
            "flags" not in nh
            or bool(nh["flags"] & NEXTHOP_FLAG_COLOR_ONLY) != color_only
        ):
            return "{} COLOR_ONLY should be {}: {}".format(endpoint, color_only, nh)
        if resolved:
            branch = [child for child in resolvers if child.get("ip") == endpoint]
            if (
                not nh.get("recursive")
                or len(branch) != 1
                or not branch[0].get("active")
                or branch[0].get("srteColor") != SWITCH_COLOR
                or branch[0].get("segment-list") != sidlist
            ):
                return (
                    "{} should resolve only over SIDLIST {}: parent {}, children {}"
                ).format(endpoint, sidlist, nh, branch)
    return None


def _ecmp_state_error(router, expected):
    route = _switch_route_entry(router)
    if route is None:
        return "route {} not found in vrf1".format(SWITCH_PREFIX)
    result = _ecmp_nexthops_error(route, expected)
    if result is not None:
        return "route {}: {}".format(SWITCH_PREFIX, result)

    groups = {}

    def _group(group_id):
        key = str(group_id)
        if key not in groups:
            groups[key] = _switch_nexthop_group(router, group_id)
        return groups[key]

    def _group_error(group_id, branches, resolved=False):
        group = _group(group_id)
        if group is None:
            return "nexthop group {} not found".format(group_id)
        color_only = all(state[0] for state in branches.values())
        if bool(group.get("colorOnly")) != color_only:
            return "nexthop group {} colorOnly is {}, want {}".format(
                group_id, group.get("colorOnly"), color_only
            )
        error = _ecmp_nexthops_error(group, branches, resolved)
        if error is not None:
            return "nexthop group {}: {}".format(group_id, error)
        return None

    group_id = route.get("nexthopGroupId")
    result = _group_error(group_id, expected)
    if result is not None:
        return result
    pic_id = _group(group_id).get("picNheId")
    result = _group_error(pic_id, expected, resolved=True)
    if result is not None:
        return "PIC: {}".format(result)
    if not _group(pic_id).get("picNht"):
        return "nexthop group {} is not a PIC NHT".format(pic_id)

    for owner_id, resolved in ((group_id, False), (pic_id, True)):
        depends = _group(owner_id).get("srv6Depends", [])
        if len(depends) != len(expected):
            return "nexthop group {} needs one SRv6 dependency per branch: {}".format(
                owner_id, depends
            )
        endpoints = set()
        for dep_id in depends:
            dependency = _group(dep_id)
            if dependency is None:
                return "nexthop group {} dependency {} not found".format(
                    owner_id, dep_id
                )
            parents = [
                nh for nh in dependency.get("nexthops", []) if not nh.get("resolver")
            ]
            if len(parents) != 1 or parents[0].get("ip") not in expected:
                return "nexthop group {} has unexpected dependency {}: {}".format(
                    owner_id, dep_id, dependency
                )
            endpoint = parents[0]["ip"]
            if endpoint in endpoints:
                return "nexthop group {} has duplicate dependencies for {}".format(
                    owner_id, endpoint
                )
            endpoints.add(endpoint)
            result = _group_error(dep_id, {endpoint: expected[endpoint]}, resolved)
            if result is not None:
                return "nexthop group {} dependency: {}".format(owner_id, result)
    return None


def _wait_ecmp_state(router, expected, count=60):
    func = functools.partial(_ecmp_state_error, router, expected)
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    return result


# Check individual branches and PIC dependencies while group COLOR_ONLY stays clear.
def test_srte_ecmp_mixed_color_only():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["pe1"]
    pe2 = tgen.gears["pe2"]
    pe3 = tgen.gears["pe3"]
    peer1 = tgen.gears["peer1"]

    tmpdir = None
    try:
        step("Make pe1 export a second VPN path for {}".format(SWITCH_PREFIX))
        pe1.vtysh_cmd(
            """
              configure terminal
                ip prefix-list ip1 seq 10 permit 2.2.2.2/32
                router bgp 200 vrf vrf1
                 address-family ipv4 unicast
                  rd vpn export 2:2
            """
        )
        tmpdir = _start_peer1_with_extra_route(peer1)
        _set_color_attr(pe2, True)

        step("Wait for mixed ECMP: SWITCH uses root b, OTHER uses exact d")
        _set_specific_policy(pe3, False)
        _set_endpoint_policy(pe3, OTHER_ENDPOINT, ROOT_SIDLIST, False)
        _set_endpoint_policy(pe3, OTHER_ENDPOINT, SPECIFIC_SIDLIST, True)
        expected = {
            SWITCH_ENDPOINT: (True, ROOT_SIDLIST),
            OTHER_ENDPOINT: (False, SPECIFIC_SIDLIST),
        }
        result = _wait_ecmp_state(pe3, expected)
        assert result is None, "Mixed ECMP baseline did not converge: {}".format(
            result
        )

        def _switch_and_check(endpoint, enable):
            ctx = "{} -> {}; the other branch stays unchanged".format(
                endpoint, "exact d" if enable else "root b"
            )
            step(ctx)
            _set_endpoint_policy(pe3, endpoint, SPECIFIC_SIDLIST, enable)
            expected[endpoint] = (
                not enable,
                SPECIFIC_SIDLIST if enable else ROOT_SIDLIST,
            )
            result = _wait_ecmp_state(pe3, expected)
            assert result is None, "{}: {}".format(ctx, result)

        _switch_and_check(SWITCH_ENDPOINT, True)
        _switch_and_check(SWITCH_ENDPOINT, False)
        _switch_and_check(OTHER_ENDPOINT, False)

        for first, second in (
            (SWITCH_ENDPOINT, OTHER_ENDPOINT),
            (OTHER_ENDPOINT, SWITCH_ENDPOINT),
        ):
            step(
                "From both fallback, switch {} then {} to exact and back".format(
                    first, second
                )
            )
            _switch_and_check(first, True)
            _switch_and_check(second, True)
            _switch_and_check(second, False)
            _switch_and_check(first, False)
    finally:
        _set_specific_policy(pe3, False)
        _set_endpoint_policy(pe3, OTHER_ENDPOINT, SPECIFIC_SIDLIST, False)
        _set_endpoint_policy(pe3, OTHER_ENDPOINT, ROOT_SIDLIST, True)
        if tmpdir:
            _restart_peer1(peer1)
            shutil.rmtree(tmpdir, ignore_errors=True)
        pe1.vtysh_cmd(
            """
              configure terminal
                router bgp 200 vrf vrf1
                 address-family ipv4 unicast
                  rd vpn export 1:1
            """
        )
        pe1.vtysh_cmd(
            """
              configure terminal
                no ip prefix-list ip1 seq 10
            """
        )
        _set_color_attr(pe2, False)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

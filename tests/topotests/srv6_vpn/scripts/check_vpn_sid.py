# Copyright 2025, Alibaba Cloud
# Tests SRv6 SID lifecycle at the zebra opcode CLI / bgpd srv6-locator
# boundary.  Exercises three regression scenarios:
#   Bug 1: `no srv6-locator` under VRF BGP must not crash/hang bgpd
#   Bug 2: `no opcode` / `no srv6-locator` must release the SID so
#          bgpd clears tovpn_sid and re-advertises VPN routes without SID
#   Bug 3: re-adding opcode/srv6-locator must re-allocate the SID in bgpd
#
# This script replaces the original sharpd-based scale test with a
# lightweight single-route version that does not require sharpd.

from lib.lutil import luCommand
import time

SID_OLD = "fd00:301:2021:fff1:eee::"
SID_NEW = "fd00:301:2021:fff1:222::"
LOC_CMD = (
    'vtysh -c "conf t" -c "segment-routing" -c "srv6" -c "locators" '
    '-c "locator a prefix fd00:301:2021::/48 block-len 32 node-len 16 '
    'func-bits 32 argu-bits 48"'
)

# --- Setup: advertise a single route from CE1 ---
luCommand(
    "ce1",
    'vtysh -c "conf ter" -c "router bgp 100" -c "address-family ipv4 unicast" '
    '-c "network 200.0.0.2/32 nonconnected"',
    ".", "none", "Setup: advertise 200.0.0.2/32 from CE1",
)
time.sleep(20)

# Wait for VPN route (with SID) to appear on PE3
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 200.0.0.2/32"',
    SID_OLD, "wait",
    "Initial: VPN route with SID on PE3", 60, False, 0.5,
)

# Verify initial local state on PE1: both /80 (static) and /128 (BGP)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_OLD + "/80"),
    "seg6local", "pass",
    "Initial: /80 static seg6local route on PE1",
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_OLD + "/128"),
    "seg6local", "pass",
    "Initial: /128 BGP seg6local route on PE1",
)

# =========================================================
# Bug 1 + Bug 2: no srv6-locator under VRF BGP
#   Must not crash bgpd, and must release the SID so bgpd
#   clears tovpn_sid and re-advertises VPN routes without SID.
# =========================================================
luCommand(
    "pe1",
    'vtysh -c "conf t" -c "router bgp 200 vrf PUBLIC-TC0" -c "no srv6-locator a"',
    ".", "none",
    "Bug1: no srv6-locator (should not crash/hang bgpd)",
)
time.sleep(10)

luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 200.0.0.2/32"',
    SID_OLD, "fail",
    "Bug2: VPN SID should be gone on PE3 after no srv6-locator",
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_OLD + "/128"),
    "seg6local", "fail",
    "Bug2: /128 BGP seg6local route should be gone on PE1",
)

# =========================================================
# Bug 3: re-add srv6-locator, SID should be re-allocated
# =========================================================
luCommand(
    "pe1",
    'vtysh -c "conf t" -c "router bgp 200 vrf PUBLIC-TC0" -c "srv6-locator a"',
    ".", "none",
    "Bug3: re-add srv6-locator",
)
time.sleep(10)

luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 200.0.0.2/32"',
    SID_OLD, "wait",
    "Bug3: VPN SID should be back on PE3 after re-add srv6-locator",
    60, False, 0.5,
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_OLD + "/128"),
    "seg6local", "pass",
    "Bug3: /128 BGP seg6local route should be back on PE1",
)

# =========================================================
# Bug 2 (opcode path): no opcode, SID should be released
# =========================================================
luCommand(
    "pe1",
    '{} -c "no opcode ::FFF1:0EEE:0:0:0"'.format(LOC_CMD),
    ".", "none",
    "Bug2: no opcode (should not error)",
)
time.sleep(10)

luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 200.0.0.2/32"',
    SID_OLD, "fail",
    "Bug2: VPN SID should be gone after no opcode",
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_OLD + "/80"),
    "seg6local", "fail",
    "Bug2: /80 static route should be gone after no opcode",
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_OLD + "/128"),
    "seg6local", "fail",
    "Bug2: /128 BGP route should be gone after no opcode",
)

# =========================================================
# Bug 3 (opcode path, different SID): new opcode, new SID
# =========================================================
luCommand(
    "pe1",
    '{} -c "opcode ::FFF1:0222:0:0:0 end-dt46 vrf PUBLIC-TC0"'.format(LOC_CMD),
    ".", "none",
    "Bug3: add opcode with new SID value",
)
time.sleep(10)

luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 200.0.0.2/32"',
    SID_NEW, "wait",
    "Bug3: new VPN SID should appear on PE3", 60, False, 0.5,
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_NEW + "/80"),
    "seg6local", "pass",
    "Bug3: new /80 static route on PE1",
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_NEW + "/128"),
    "seg6local", "pass",
    "Bug3: new /128 BGP route on PE1",
)

# =========================================================
# Bug 3 (opcode path, same SID): delete and re-add same opcode
# =========================================================
luCommand(
    "pe1",
    '{} -c "no opcode ::FFF1:0222:0:0:0"'.format(LOC_CMD),
    ".", "none",
    "Delete opcode for same-SID re-add test",
)
time.sleep(5)

luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_NEW + "/128"),
    "seg6local", "fail",
    "Same-SID: /128 BGP route should be gone after delete",
)

luCommand(
    "pe1",
    '{} -c "opcode ::FFF1:0222:0:0:0 end-dt46 vrf PUBLIC-TC0"'.format(LOC_CMD),
    ".", "none",
    "Re-add same opcode SID",
)
time.sleep(10)

luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 200.0.0.2/32"',
    SID_NEW, "wait",
    "Bug3: same SID should reappear after re-add", 60, False, 0.5,
)
luCommand(
    "pe1",
    'vtysh -c "show ipv6 route {}"'.format(SID_NEW + "/128"),
    "seg6local", "pass",
    "Bug3: /128 BGP route should be back after same-SID re-add",
)

# =========================================================
# Cleanup: restore original opcode and remove CE1 route
# =========================================================
luCommand(
    "pe1",
    '{} -c "no opcode ::FFF1:0222:0:0:0" '
    '-c "opcode ::FFF1:0EEE:0:0:0 end-dt46 vrf PUBLIC-TC0"'.format(LOC_CMD),
    ".", "none",
    "Cleanup: restore original opcode",
)
luCommand(
    "ce1",
    'vtysh -c "conf ter" -c "router bgp 100" -c "address-family ipv4 unicast" '
    '-c "no network 200.0.0.2/32 nonconnected"',
    ".", "none",
    "Cleanup: remove CE1 route",
)

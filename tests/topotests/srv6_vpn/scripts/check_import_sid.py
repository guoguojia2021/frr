from lib.lutil import luCommand
from lib.topogen import Topogen, TopoRouter, get_topogen
import time
import pdb

num = 1000
b = int(num / (256 * 256))
if b > 0:
    r = num - b * (256 * 256)
else:
    r = num
c = int(r / 256)
if c > 0:
    d = r - c * 256 - 1
else:
    d = r


# bgpd in this tree rejects `redistribute sharp` (sharpd redistribution is
# restricted in lib/route_types.txt), so the scale prefixes are added as /32
# addresses on ce1 lo and matched by `redistribute connected` on ce1.  A single
# `ip -batch` call injects them all; per-command vtysh config takes minutes for
# 1000 prefixes in this image.  The commands are built inline: ltemplate
# exec()s the script body, so helper functions would not see script-local names.
add_lines = []
del_lines = []
for i in range(num):
    prefix = "10.{}.{}.{}".format((i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF)
    add_lines.append("addr add {}/32 dev lo".format(prefix))
    del_lines.append("addr del {}/32 dev lo".format(prefix))
add_cmd = "ip -batch - <<'EOF'\n" + "\n".join(add_lines) + "\nEOF"
del_cmd = "ip -batch - <<'EOF'\n" + "\n".join(del_lines) + "\nEOF"


luCommand("pe1", 'vtysh -c "show ip  bgp  vrf PUBLIC-TC0 ipv4 neighbors 192.168.1.2"', "Established", "wait", "neighbors establish", 30)

luCommand(
    "ce1",
    add_cmd,
    ".",
    "fail",
    "Adding {} routes".format(num),
)
time.sleep(10)
luCommand(
    "pe1",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    "fd00:301:2021:fff1:eee::",
    "wait",
    "should see VPN sid",
    60,
    False,
    0.5,
)
luCommand("pe1", 'vtysh -c "show bgp neighbors fd00:0:200:101::"', "Established", "wait", "neighbors establish", 30)
time.sleep(30)
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    "fd00:301:2021:fff1:eee::",
    "wait",
    "should see VPN sid",
    60,
    False,
    0.5,
)
luCommand(
    "pe1",
    'vtysh -c "conf t" -c "router bgp 200 vrf PUBLIC-TC0" -c "no srv6-locator a"',
    ".",
    "fail",
    "Deletion of srv6-locator"
)
time.sleep(10)
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    "fd00:301:2021:fff1:eee::",
    "fail",
    "shouldn't see VPN sid",
)
luCommand(
    "pe1",
    'vtysh -c "conf t" -c "router bgp 200 vrf PUBLIC-TC0" -c "srv6-locator a"',
    ".",
    "fail",
    "Re-installation of srv6-locator"
)
time.sleep(10)
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    "fd00:301:2021:fff1:eee::",
    "wait",
    "should see VPN sid",
    60,
    False,
    0.5,
)
luCommand(
    "ce1",
    del_cmd,
    ".",
    "fail",
    "Removing {} routes".format(num),
)
time.sleep(10)
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    '1:10.{}.{}.{}'.format(b, c, d),
    "fail",
    "Successfully remove routes",
)
luCommand(
    "ce1",
    add_cmd,
    ".",
    "fail",
    "Adding {} routes".format(num),
)
time.sleep(10)
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    "fd00:301:2021:fff1:eee::",
    "wait",
    "should see VPN sid",
    60,
    False,
    0.5,
)
luCommand(
    "pe1",
    'vtysh -c "conf t" -c "segment-routing" -c "srv6" -c "locators" -c "locator a prefix fd00:301:2021::/48 block-len 32 node-len 16 func-bits 32 argu-bits 48" -c "no opcode ::FFF1:0EEE:0:0:0"',
    ".",
    "fail",
    "Deletion of opcode",
)
time.sleep(10)
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    "fd00:301:2021:fff1:eee::",
    "fail",
    "shouldn't see VPN sid",
)
luCommand(
    "pe1",
    'vtysh -c "conf t" -c "segment-routing" -c "srv6" -c "locators" -c "locator a prefix fd00:301:2021::/48 block-len 32 node-len 16 func-bits 32 argu-bits 48" -c \
    "opcode ::FFF1:0222:0:0:0 end-dt46 vrf PUBLIC-TC0"',
    ".",
    "fail",
    "Dynamic installation of new opcode",
)
time.sleep(10)
luCommand(
    "pe3",
    'vtysh -c "show bgp ipv4 vpn 10.{}.{}.{}"'.format(b, c, d),
    "fd00:301:2021:fff1:222::",
    "wait",
    "should see new VPN sid",
    60,
    False,
    0.5,
)

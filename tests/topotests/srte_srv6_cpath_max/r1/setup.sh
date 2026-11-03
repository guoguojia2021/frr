#!/bin/sh
# SBFD echo packets are SRv6-encapsulated and must physically traverse the
# segment list before looping back, so seg6 has to be on for every interface.
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.default.seg6_enabled=1
sysctl -w net.ipv6.conf.all.accept_local=1
# ip6-in-ip6 fallback decap device used for the sbfd echo return path.
ip link set ip6tnl0 up

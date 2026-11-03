#!/bin/sh
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.default.seg6_enabled=1
ip link set ip6tnl0 up
# The End.DT46 opcode binds to this VRF, so it has to exist before pathd/zebra
# load their configuration.
ip link add vrf10 type vrf table 10
ip link set vrf10 up

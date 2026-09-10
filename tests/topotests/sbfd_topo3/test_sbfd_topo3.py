#!/usr/bin/env python

"""
test_sbfd_topo3.py

Same topology as sbfd_topo2, but asserts that the detect-multiplier /
min-rx / min-tx given on the "sbfd echo source-address" line actually
reach bfdd -- both on a fresh session and, more importantly, when the
session is re-registered (the path ptm_sbfd_sess_new() takes for an
already known peer).

     +----+----+        +----+----+        +----+----+
     |         |        |         |        |         |
     |   RT1   |   1    |   RT2   |   1    |   RT3   |
     |         +--------+         |--------|         |
     |         |        |         |        |         |
     +----+----+        +----+----+        +----+----+
"""

import os
import re
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, '../'))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bfdd, pytest.mark.sbfd, pytest.mark.esr]

# frr-pathd.yang defaults, i.e. what we see when the CLI values are dropped.
DEF_MULT = 3
DEF_RX = 300
DEF_TX = 300


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router('r{}'.format(routern))

    switch = tgen.add_switch('s1')
    switch.add_link(tgen.gears['r1'])
    switch.add_link(tgen.gears['r2'])

    switch = tgen.add_switch('s2')
    switch.add_link(tgen.gears['r2'])
    switch.add_link(tgen.gears['r3'])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    cmd1 = "sysctl -w net.ipv6.conf.all.seg6_enabled=1"
    cmd2 = "sysctl -w net.ipv6.conf.default.seg6_enabled=1"
    cmd3 = "sysctl -w net.ipv6.conf.{}-eth0.seg6_enabled=1"
    cmd4 = "sysctl -w net.ipv6.conf.{}-eth1.seg6_enabled=1"
    for rname, router in router_list.items():
        router.load_config(TopoRouter.RD_ZEBRA,
                           os.path.join(CWD, '{}/zebra.conf'.format(rname)))
        router.load_config(TopoRouter.RD_PATH,
                           os.path.join(CWD, '{}/pathd.conf'.format(rname)))
        router.load_config(TopoRouter.RD_BFD,
                           os.path.join(CWD, '{}/bfdd.conf'.format(rname)))
        router.load_config(TopoRouter.RD_STATIC,
                           os.path.join(CWD, '{}/staticd.conf'.format(rname)))
        router.run(cmd1)
        router.run(cmd2)
        router.run(cmd3.format(rname))
        if rname == 'r2':
            router.run(cmd4.format(rname))
        # bring up the ip6-in-ip6 fallback decap device for sbfd echo return
        router.run("ip link set ip6tnl0 up")

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _timers_match(router, mult, rx, tx):
    """Return True when `show bfd peers` reports exactly these local timers."""
    output = router.cmd("vtysh -c 'show bfd peers'")

    for pattern in (r'Detect-multiplier: {}\n'.format(mult),
                    r'Receive interval: {}ms\n'.format(rx),
                    r'Transmission interval: {}ms\n'.format(tx),
                    r'Echo transmission interval: {}ms\n'.format(tx)):
        if not re.search(pattern, output):
            return output
    return True


def check_timers(router, mult, rx, tx, what):
    logger.info('expecting %s: mult=%s rx=%sms tx=%sms', what, mult, rx, tx)
    check = partial(_timers_match, router, mult, rx, tx)
    success, result = topotest.run_and_expect(check, True, count=20, wait=1)
    assert success is True, '{}: timers did not reach {} / {}ms / {}ms\n{}'.format(
        what, mult, rx, tx, result)


def sbfd_echo(r1, args):
    r1.cmd("vtysh -c 'config t' -c 'segment-routing' -c 'traffic-eng' "
           "-c 'policy color 100 endpoint 3001::3' "
           "-c 'sbfd echo source-address {}'".format(args))


# step 1: a bare "sbfd echo source-address" keeps the YANG defaults
def test_sbfd_timer_defaults():
    "Assert a fresh sbfd echo session starts on the YANG default timers."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net['r1']
    sbfd_echo(r1, '3001::1')
    time.sleep(3)

    check_timers(r1, DEF_MULT, DEF_RX, DEF_TX, 'fresh session defaults')


# step 2: THE REGRESSION. reconfiguring the same session with explicit
# timers goes through ptm_sbfd_sess_new()'s existing-session branch.
def test_sbfd_timer_reregister():
    "Assert explicit timers take effect on an already registered session."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net['r1']
    sbfd_echo(r1, '3001::1 5 100 200')
    time.sleep(3)

    check_timers(r1, 5, 100, 200, 're-registered session')


# step 3: and again with different values, to show it is not a one-shot
def test_sbfd_timer_reregister_again():
    "Assert a second timer change on the same session also lands."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net['r1']
    sbfd_echo(r1, '3001::1 7 250 400')
    time.sleep(3)

    check_timers(r1, 7, 250, 400, 'second re-registration')


# step 4: tear the session down and bring it back with timers, which is
# what pathd's candidate-path DELADD does.
def test_sbfd_timer_after_no_sbfd():
    "Assert timers survive a `no sbfd` followed by a fresh config."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net['r1']
    r1.cmd("vtysh -c 'config t' -c 'segment-routing' -c 'traffic-eng' "
           "-c 'policy color 100 endpoint 3001::3' -c 'no sbfd'")
    time.sleep(3)

    sbfd_echo(r1, '3001::1 4 150 350')
    time.sleep(3)

    check_timers(r1, 4, 150, 350, 'session after no sbfd')


# step 5: the session must still come up and stay up
def test_sbfd_still_up():
    "Assert the sbfd echo session is up after all the timer changes."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net['r1']

    def _is_up(router):
        output = router.cmd("vtysh -c 'show bfd peers'")
        if not re.search(r'sidlist SL1', output):
            return output
        if not re.search(r'Status: up', output):
            return output
        if not re.search(r'Peer Type: echo', output):
            return output
        return True

    success, result = topotest.run_and_expect(partial(_is_up, r1), True,
                                              count=30, wait=1)
    assert success is True, result


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip('Memory leak test/report is disabled')

    tgen.report_memory_leaks()


if __name__ == '__main__':
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))

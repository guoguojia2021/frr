#!/usr/bin/env python
# SPDX-License-Identifier: ISC

import json
import os
import re
import sys
import time
import uuid

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.isisd]

WINDOW = 30
BASE_METRIC = 30
MAX_WIDE = 16777214
TIMER = "set_overload_on_start_timer"
LSP_ID = "0000.0000.0011.00-00"
PEER_ID = "0000.0000.0012.00"
LEAVES = ("enabled", "on-startup", "advertise-high-metrics")
VALIDATION_ERROR = "Overload startup duration and high metrics require enabled=true."
FORMS = [
    (True, 0, False, "set-overload-bit"),
    (True, 0, True, "set-overload-bit advertise-high-metrics"),
    (True, WINDOW, False, "set-overload-bit on-startup 30"),
    (True, WINDOW, True, "set-overload-bit advertise-high-metrics on-startup 30"),
    (False, 0, False, None),
]
FORM_IDS = ["plain", "ahm", "startup", "ahm-startup", "no"]

# The load/commit commands are daemon-only, so use the VTY protocol directly.
VTY_CLIENT = r"""
import json
import socket
import sys

results = []
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.settimeout(10)
    sock.connect('/var/run/frr/isisd.vty')
    for command in json.loads(sys.argv[1]):
        sock.sendall(command.encode() + b'\0')
        reply = bytearray()
        while len(reply) < 4 or reply[-4:-1] != b'\0\0\0':
            chunk = sock.recv(65536)
            if not chunk:
                raise RuntimeError('isisd closed the VTY socket: ' + command)
            reply.extend(chunk)
        results.append((command, reply[-1], reply[:-4].decode()))
        if reply[-1] != 0:
            break
print(json.dumps(results))
"""


def build_topo(tgen):
    for name in ("r1", "r2"):
        tgen.add_router(name)
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, name, "zebra.conf"))
        router.load_config(
            TopoRouter.RD_ISIS,
            os.path.join(CWD, name, "isisd.conf"),
            param="--tcli" if name == "r1" else None,
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def isis_commands(router, commands, allow_failure=False):
    commands = ["enable"] + commands
    output = router.net.cmd_raises(["python3", "-c", VTY_CLIENT, json.dumps(commands)])
    results = json.loads(output)
    assert results and results[0][1] == 0, results
    assert [item[0] for item in results] == commands[: len(results)], results
    if allow_failure:
        # Socket close discards the candidate, including failed validation.
        return results[1:]
    for command, status, reply in results:
        assert status == 0, "{}: {} returned {}:\n{}".format(
            router.name, command, status, reply
        )
    assert len(results) == len(commands), results
    return [reply for _, _, reply in results[1:]]


def configure(router, command):
    isis_commands(
        router, ["configure private", "router isis 1", command, "commit", "end"]
    )


def write_router_file(router, content, suffix):
    path = "/tmp/isis-overload-nb-{}.{}".format(uuid.uuid4().hex, suffix)
    router.net.cmd_raises(
        [
            "python3",
            "-c",
            "from pathlib import Path; import sys; "
            "Path(sys.argv[1]).write_text(sys.stdin.read())",
            path,
        ],
        stdin=content,
    )
    return path


def load_nb(router, enabled, seconds, ahm, rejected=False):
    overload = dict(zip(LEAVES, (enabled, seconds, ahm)))
    running = isis_commands(
        router, ["show configuration running json with-defaults"]
    )[0]
    vrf = instance_from_json(running)["vrf"]
    candidate = {
        "frr-isisd:isis": {
            "instance": [{"area-tag": "1", "vrf": vrf, "overload": overload}]
        }
    }
    path = write_router_file(router, json.dumps(candidate), "json")
    commands = [
        "configure private",
        "configuration load file json {}".format(path),
        "show configuration candidate json with-defaults",
        "commit",
        "end",
    ]
    try:
        replies = isis_commands(router, commands, allow_failure=rejected)
        if rejected:
            assert replies[0][1] == 0, replies
            # Candidate-show ignores validation errors; commit must reject them.
            assert replies[-1][0] in commands[1:4], replies
            assert replies[-1][1] != 0, replies
            assert VALIDATION_ERROR in "\n".join(item[2] for item in replies), replies
        else:
            assert overload_from_json(replies[2]) == overload, replies[2]
    finally:
        router.net.cmd_raises(["rm", "-f", path])


def instance_from_json(output):
    instances = [
        item
        for item in json.loads(output)["frr-isisd:isis"]["instance"]
        if item["area-tag"] == "1"
    ]
    assert len(instances) == 1, output
    return instances[0]


def overload_from_json(output):
    instance = instance_from_json(output)
    return {leaf: instance["overload"][leaf] for leaf in LEAVES}


def get_config(router):
    output = isis_commands(router, ["show configuration running json with-defaults"])
    return overload_from_json(output[0])


def get_cli(router):
    output = isis_commands(router, ["show configuration running"])[0]
    # This is a display heading, not a command accepted by the file reader.
    return re.sub(r"\AConfiguration:\s*\n", "", output, count=1)


def assert_config(router, enabled, seconds, ahm, line):
    assert get_config(router) == dict(zip(LEAVES, (enabled, seconds, ahm)))
    outputs = (get_cli(router), router.vtysh_cmd("show running-config", daemon="isisd"))
    for output in outputs:
        lines = re.findall(r"^\s*(set-overload-bit[^\n]*)$", output, re.MULTILINE)
        assert [item.strip() for item in lines] == ([line] if line else []), output


def lsp_from_json(output):
    # Query by numeric ID, but do not depend on the rendered hostname/ID.
    lsps = [
        lsp
        for area in json.loads(output).get("areas", [])
        if area["area"]["name"] == "1"
        for level in area["levels"]
        if level.get("id") == 1
        for lsp in level.get("lsps", [])
    ]
    if len(lsps) != 1:
        return None
    lsp = lsps[0]
    lsp.pop("holdtime", None)  # Ages naturally; all other LSP fields must persist.
    return lsp


def runtime_state(router):
    interface, local_lsp, timers = isis_commands(
        router,
        [
            "show isis interface detail json",
            "show isis database detail {} json".format(LSP_ID),
            "show event timers",
        ],
    )
    metrics = [
        (
            level.get("metric"),
            level.get("ipv6-metric"),
            level.get("metric-source"),
            level.get("ipv6-metric-source"),
        )
        for area in json.loads(interface).get("areas", [])
        if area["area"] == "1"
        for circuit in area["circuits"]
        if circuit.get("interface", {}).get("name") == "r1-eth0"
        for level in circuit["interface"]["levels"]
    ]
    peer_lsp = get_topogen().gears["r2"].vtysh_cmd(
        "show isis database detail {} json".format(LSP_ID), daemon="isisd"
    )
    return {
        "metrics": metrics,
        "lsps": [lsp_from_json(local_lsp), lsp_from_json(peer_lsp)],
        "timers": timers.count(TIMER) if "Showing timers for" in timers else -1,
    }


def check_state(router, bit, metric, armed, narrow=False):
    state = runtime_state(router)
    problems = []
    source = "overload" if metric != BASE_METRIC else "configured"
    expected = [(metric, metric, source, source)]
    if state["metrics"] != expected:
        problems.append("interface: {}, expected {}".format(state["metrics"], expected))
    if state["timers"] != int(armed):
        problems.append("timers: {}, expected {}".format(state["timers"], int(armed)))
    for observer, lsp in zip(("r1", "r2"), state["lsps"]):
        if lsp is None:
            problems.append("{}: missing level-1 LSP".format(observer))
            continue
        if lsp.get("attPOl", "").split("/")[-1] != str(bit):
            problems.append("{}: expected OL {}: {}".format(observer, bit, lsp))
        # extReach distinguishes standard and MT reachability.
        reach = sorted(
            (item["mtId"], item["id"], item["metric"])
            for item in lsp.get("extReach", [])
        )
        expected_reach = [("Extended", PEER_ID, metric)]
        if not narrow:
            expected_reach.append(("MT", PEER_ID, metric))
        if reach != expected_reach:
            problems.append("{} reachability: {}, LSP: {}".format(observer, reach, lsp))
        ipv6 = [(item["prefix"], item["metric"]) for item in lsp.get("ipv6Reach", [])]
        if ipv6 != [("2001:db8:12::/64", metric)]:
            problems.append("{} IPv6 reachability: {}".format(observer, ipv6))
        if narrow:
            # Transition exposes both metric arrays without a masking style change.
            old = [
                (item["isReach"], item["metric"])
                for item in lsp.get("oldReachStyle", [])
            ]
            if old != [(PEER_ID, metric)]:
                problems.append("{} narrow reachability: {}".format(observer, old))
    return problems or None


def expect_state(
    router, bit=0, metric=BASE_METRIC, armed=False, count=30, narrow=False
):
    result, problems = topotest.run_and_expect(
        lambda: check_state(router, bit, metric, armed, narrow),
        None,
        count=count,
        wait=0.5,
    )
    assert result, problems


def assert_runtime_stable(router, bit=0, metric=BASE_METRIC, narrow=False):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        problems = check_state(router, bit, metric, False, narrow)
        assert problems is None, problems
        time.sleep(0.5)


@pytest.fixture
def router():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    configure(router, "no set-overload-bit")
    configure(router, "metric-style wide")
    configure(router, "topology ipv6-unicast")
    expect_state(router)
    yield router
    configure(router, "no set-overload-bit")
    configure(router, "metric-style wide")
    configure(router, "topology ipv6-unicast")


@pytest.mark.parametrize(
    "seconds,ahm",
    [(0, True), (WINDOW, False), (WINDOW, True)],
    ids=["disabled-ahm", "disabled-startup", "disabled-ahm-startup"],
)
def test_nb_invalid_triplets_are_atomic(router, seconds, ahm):
    # Transition exposes both metric arrays in local and peer LSPs.
    configure(router, "no topology ipv6-unicast")
    configure(router, "metric-style transition")
    load_nb(router, True, 0, True)
    line = "set-overload-bit advertise-high-metrics"
    assert_config(router, True, 0, True, line)
    expect_state(router, 1, 62, narrow=True)
    assert_runtime_stable(router, 1, 62, narrow=True)
    before_config, before_cli, before_state = (
        get_config(router),
        get_cli(router),
        runtime_state(router),
    )

    load_nb(router, False, seconds, ahm, rejected=True)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        assert get_config(router) == before_config
        assert get_cli(router) == before_cli
        assert_config(router, True, 0, True, line)
        assert runtime_state(router) == before_state
        time.sleep(0.5)

    # A fresh valid commit proves the failed candidate was discarded.
    load_nb(router, True, WINDOW, True)
    assert_config(router, *FORMS[3])
    expect_state(router, narrow=True)
    assert_runtime_stable(router, narrow=True)


@pytest.mark.parametrize("enabled,seconds,ahm,line", FORMS, ids=FORM_IDS)
def test_nb_legal_roundtrip_and_startup(router, enabled, seconds, ahm, line):
    load_nb(router, enabled, seconds, ahm)
    assert_config(router, enabled, seconds, ahm, line)
    runtime_bit = int(enabled and not seconds)
    runtime_metric = MAX_WIDE if runtime_bit and ahm else BASE_METRIC
    expect_state(router, runtime_bit, runtime_metric)
    assert_runtime_stable(router, runtime_bit, runtime_metric)

    saved_cli = get_cli(router)
    assert "XFRR_start_configuration" not in saved_cli
    assert "XFRR_end_configuration" not in saved_cli
    path = write_router_file(router, saved_cli, "conf")
    try:
        router.killDaemons(["isisd"])
        router.load_config(TopoRouter.RD_ISIS, "", param="--tcli -f {}".format(path))
        started = time.monotonic()
        assert router.startDaemons(["isisd"]) == ""
        assert_config(router, enabled, seconds, ahm, line)
        startup_bit = int(enabled)
        startup_metric = MAX_WIDE if startup_bit and ahm else BASE_METRIC
        expect_state(router, startup_bit, startup_metric, bool(seconds))
        if seconds:
            assert time.monotonic() - started < WINDOW - 5
            expect_state(router, count=80)
            assert time.monotonic() - started >= WINDOW
            assert_runtime_stable(router)
        else:
            assert_runtime_stable(router, runtime_bit, runtime_metric)
        assert_config(router, enabled, seconds, ahm, line)

        # A fresh runtime commit after expiry must not re-arm the startup timer.
        configure(router, "no set-overload-bit")
        load_nb(router, enabled, seconds, ahm)
        assert_config(router, enabled, seconds, ahm, line)
        expect_state(router, runtime_bit, runtime_metric)
        assert_runtime_stable(router, runtime_bit, runtime_metric)
    finally:
        router.load_config(TopoRouter.RD_ISIS, "", param="--tcli")
        router.net.cmd_raises(["rm", "-f", path])


@pytest.mark.parametrize("enabled,seconds,ahm,line", FORMS, ids=FORM_IDS)
def test_existing_forms_override_nb_triplet(router, enabled, seconds, ahm, line):
    load_nb(router, True, WINDOW, True)
    configure(router, line or "no set-overload-bit")
    assert_config(router, enabled, seconds, ahm, line)
    bit = int(enabled and not seconds)
    metric = MAX_WIDE if bit and ahm else BASE_METRIC
    expect_state(router, bit, metric)

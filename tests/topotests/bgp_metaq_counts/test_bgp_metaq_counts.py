#!/usr/bin/env python
# SPDX-License-Identifier: ISC
"""Admin-down workload; run once per installed FRR build, compare results offline.

METAQ_EBPF=1 waits for the separate privileged collector (tools/metaq_counts.py).
Without that opt-in this is a normal functional topotest, not a counter test.
METAQ_RUN_ID optionally names a fresh counts-<id> directory for automation.
"""

import os
import re
import time
import uuid
from pathlib import Path

import pytest

from lib.common_config import step
from lib.topogen import Topogen, TopoRouter
from . import count_limits, workload

pytestmark = [pytest.mark.bgpd, pytest.mark.sharpd]
CWD = Path(__file__).resolve().parent


def build_topo(tgen):
    for name in ("r1", "r2"):
        tgen.add_router(name)
    for link in ("a", "b", "c"):
        tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1" + link, "r2" + link)


@pytest.fixture(scope="module")
def topology(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    try:
        workload.setup_kernel(tgen)
        for name, router in tgen.routers().items():
            router.load_config(TopoRouter.RD_ZEBRA, None, "-s 180000000")
            router.load_config(TopoRouter.RD_BGP, None)
            if name == "r2":
                router.load_config(TopoRouter.RD_SHARP, None)
        tgen.start_router()
        for name, router in tgen.routers().items():
            workload.configure(router, (CWD / name / "frr.conf").read_text())
        yield tgen
    finally:
        tgen.stop_topology()


def wait_collector(out, marker, timeout):
    def ready():
        assert not (out / "failed").exists(), (out / "failed").read_text()
        return None if (out / marker).exists() else "collector not " + marker

    workload.wait_for(ready, "eBPF " + marker, count=timeout)


def test_admin_down_counts(topology):
    check_counts = os.environ.get("METAQ_CHECK_COUNTS") == "1"
    stats = os.environ.get("METAQ_EBPF") == "1"
    if check_counts:
        assert stats and os.environ.get("BMQ_SMOKE") != "1", "count limits need field scale + eBPF"
        assert count_limits.fixture_digest(CWD) == count_limits.FIXTURE_SHA256, "fixture changed"
    assert not topology.routers_have_failure(), topology.errors
    r1 = topology.gears["r1"]
    run_id = os.environ.get("METAQ_RUN_ID", uuid.uuid4().hex)
    assert re.fullmatch(r"[A-Za-z0-9_-]+", run_id), "invalid METAQ_RUN_ID"
    out = Path(topology.logdir) / ("counts-" + run_id)
    out.mkdir()
    print("\nMetaQ results: " + str(out), flush=True)
    items = list(workload.contexts(os.environ.get("BMQ_SMOKE") == "1"))

    step("Prepare 134 sessions and verify every initial source/target table")
    for router in topology.routers().values():
        workload.wait_for(lambda: workload.expect_sessions(router, 134), "134 sessions")
    workload.prepare_routes(topology, items)
    workload.verify_tables(r1, items, out, "initial")
    time.sleep(3)
    if stats:
        pid = int(r1.cmd_raises("cat /var/run/frr/bgpd.pid"))
        # Publish PID, start time (in stat), and namespace together, never partially.
        (out / "ready.tmp").write_text(r1.cmd_raises(
            f"cat /proc/{pid}/stat; readlink /proc/{pid}/ns/pid"
        ).strip() + "\n")
        (out / "ready.tmp").replace(out / "ready")
        wait_collector(out, "armed", 60)

    step("Shutdown both primary links; leave the backup link up")
    for interface in ("r1a", "r1b"):
        workload.configure(r1, f"interface {interface}\n shutdown")

    step("Verify every prefix retains exactly one valid backup path")
    workload.wait_for(
        lambda: workload.expect_paths(r1, items, backup=True), "backup paths"
    )
    workload.wait_for(lambda: workload.expect_sessions(r1, 6), "six remaining sessions")
    # Tail polling is not proof of full convergence: inspect EVERY final path.
    workload.verify_tables(r1, items, out, "final", backup=True)
    assert not topology.routers_have_failure(), topology.errors
    time.sleep(3)
    if stats:
        step("Check collection integrity and MetaQ count upper limits")
        (out / "stop").touch()
        wait_collector(out, "done", 30)
        print("\n" + (out / "metrics.txt").read_text())
        if check_counts:
            count_limits.verify(CWD, out)
    else:
        print("\nMetaQ counters: disabled (functional run only)")

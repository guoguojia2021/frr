#!/usr/bin/env python3
"""Optional host-side BCC collector. Never used by an ordinary topotest run.

Requires root/BPF permissions, an unstripped ELF, and the measured HOST pid.
Counts all r1 bgpd prefixes in the fault window, not just source/target VRFs.
No event stream, stacks, user-memory reads, sampling or BGP source changes.
Pass the exact counts-<id> directory printed by the test. The collector waits
for its ready file (bgpd /proc stat and PID namespace) before attaching probes.
"""

import argparse
import ctypes
import hashlib
import os
from pathlib import Path
import re
import subprocess
import time

REQUIRED = {
    "early_route_process", "other_route_process",
    "bgp_best_selection", "bgp_process_main_one",
}


def symbols(executable):
    output = subprocess.check_output(["nm", "--defined-only", executable], text=True)
    return {line.split()[-1] for line in output.splitlines() if len(line.split()) >= 3}


def resolve(names):
    requests = sorted(
        n for n in names
        if re.fullmatch(r"bgp_process_internal(?:\.(?:constprop|isra)\.\d+)?", n)
    )
    assert requests, "No out-of-line bgp_process_internal: refuse incomplete counting"
    assert REQUIRED <= names, "Missing symbols: {}".format(REQUIRED - names)
    clones = [n for n in names if any(n.startswith(base + ".") for base in REQUIRED)]
    assert not clones, "Unsupported additional hook clones: {}".format(clones)
    return requests


def validate(values):
    request, enqueue, best, enter, errors, dequeue, eoiu = values
    assert eoiu == 0, "EOIU inline path active: incomplete enqueue coverage"
    assert errors == 0, "enqueue error returns"
    assert enter == enqueue + errors, "missing enqueue returns / unfinished calls"
    assert request >= enqueue > 0, "invalid request/enqueue coverage"
    # This unicast-only workload exercises one best-selection per dequeued dest.
    assert enqueue == dequeue == best, "not drained or unexpected selection path"


def process_identity(pid):
    proc = Path("/proc") / str(pid)
    ns_pids = next(line.split()[1:] for line in (proc / "status").read_text().splitlines()
                   if line.startswith("NSpid:"))
    start = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
    return ns_pids[-1], start, os.readlink(proc / "ns/pid")


def wait_ready(pid, out, timeout=900):
    deadline = time.monotonic() + timeout
    while True:
        assert not any((out / name).exists() for name in ("armed", "stop", "done", "failed")), (
            "stale collector markers: use a fresh run directory"
        )
        if (out / "ready").exists():
            stat, namespace = (out / "ready").read_text().splitlines()
            expected = (stat.split()[0], stat.rsplit(")", 1)[1].split()[19], namespace)
            assert process_identity(pid) == expected, "ready process identity mismatch"
            return expected
        assert time.monotonic() < deadline, "topotest ready timeout"
        time.sleep(0.1)


def collect(pid, out, coverage):
    identity = wait_ready(pid, out)
    from bcc import BPF

    executable = "/proc/{}/exe".format(pid)
    names = symbols(executable)
    requests = resolve(names)
    digest = hashlib.sha256(Path(executable).read_bytes()).hexdigest()
    audit = coverage.read_text().splitlines()
    assert audit[-1] == "COVERAGE_OK " + digest, (
        "missing/mismatched binary coverage audit"
    )
    guard = "GUARD_ZERO bgp_add_eoiu_mark" in audit
    if guard:
        assert "bgp_add_eoiu_mark" in names
        assert not any(n.startswith("bgp_add_eoiu_mark.") for n in names)
    source = r'''
#include <uapi/linux/ptrace.h>
BPF_ARRAY(enabled, u32, 1);
BPF_ARRAY(counts, u64, 7);
static __always_inline int count(u32 key) {
    u32 zero = 0; u32 *on = enabled.lookup(&zero);
    if (!on || !*on || (bpf_get_current_pid_tgid() >> 32) != TARGET) return 0;
    u64 *value = counts.lookup(&key);
    if (value) __sync_fetch_and_add(value, 1);
    return 0;
}
int request(struct pt_regs *ctx) { return count(0); }
int enqueue(struct pt_regs *ctx) { return count(PT_REGS_RC(ctx) == 0 ? 1 : 4); }
int best(struct pt_regs *ctx) { return count(2); }
int enter(struct pt_regs *ctx) { return count(3); }
int dequeue(struct pt_regs *ctx) { return PT_REGS_PARM2(ctx) ? count(5) : 0; }
int eoiu(struct pt_regs *ctx) { return count(6); }
'''.replace("TARGET", str(pid))
    bpf = BPF(text=source)

    def snapshot():
        return [bpf["counts"][ctypes.c_int(i)].value for i in range(7)]

    try:
        for name in requests:
            bpf.attach_uprobe(name=executable, sym=name, fn_name="request", pid=pid)
        for name in ("early_route_process", "other_route_process"):
            bpf.attach_uprobe(name=executable, sym=name, fn_name="enter", pid=pid)
            bpf.attach_uretprobe(name=executable, sym=name, fn_name="enqueue", pid=pid)
        bpf.attach_uprobe(name=executable, sym="bgp_best_selection", fn_name="best", pid=pid)
        bpf.attach_uprobe(name=executable, sym="bgp_process_main_one", fn_name="dequeue", pid=pid)
        if guard:
            bpf.attach_uprobe(name=executable, sym="bgp_add_eoiu_mark", fn_name="eoiu", pid=pid)
        (out / "attachments.txt").write_text(
            "host_pid={}\nsha256={}\nrequest_symbols={}\nprobes={}\n".format(
                pid, digest, requests, len(requests) + 6 + int(guard)
            )
        )
        assert process_identity(pid) == identity, "measured process changed before arming"
        bpf["enabled"][ctypes.c_int(0)] = ctypes.c_uint(1)
        (out / "armed").touch()
        deadline = time.monotonic() + 900
        while not (out / "stop").exists():
            assert time.monotonic() < deadline, "topotest stop timeout"
            assert Path(executable).exists(), "measured process exited"
            time.sleep(0.1)
        assert process_identity(pid) == identity, "measured process changed during collection"
        values = snapshot()
        time.sleep(2)
        assert values == snapshot(), "MetaQ still active after final validation"
        bpf["enabled"][ctypes.c_int(0)] = ctypes.c_uint(0)
        assert values == snapshot(), "counter changed at stop boundary"
        names = (
            "MetaQ request", "MetaQ enqueue", "best selection",
            "enqueue entry audit", "enqueue errors", "dequeue audit",
            "EOIU activity audit",
        )
        (out / "metrics.txt").write_text(
            "\n".join("{}: {}".format(k, v) for k, v in zip(names, values)) + "\n"
        )
        validate(values)
        (out / "done").touch()
    finally:
        bpf.cleanup()


def self_test():
    import tempfile
    import threading
    import unittest

    check = unittest.TestCase()
    pid = os.getpid()
    proc = Path("/proc") / str(pid)
    ready = (proc / "stat").read_text().strip() + "\n" + os.readlink(proc / "ns/pid") + "\n"
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory)
        def publish():
            (out / "ready.tmp").write_text(ready)
            (out / "ready.tmp").replace(out / "ready")
        timer = threading.Timer(0.2, publish)
        timer.start()
        try:
            assert wait_ready(pid, out, timeout=2) == process_identity(pid)
        finally:
            timer.join()
        for marker in ("armed", "stop", "done", "failed"):
            (out / marker).touch()
            with check.assertRaisesRegex(AssertionError, "stale collector markers"):
                wait_ready(pid, out, timeout=0)
            (out / marker).unlink()
        stat, namespace = ready.splitlines()
        fields = stat.rsplit(")", 1)[1].split()
        fields[19] = str(int(fields[19]) + 1)
        changed_start = stat.rsplit(")", 1)[0] + ") " + " ".join(fields)
        for wrong, ns in ((str(pid + 1) + stat[len(str(pid)):], namespace),
                          (changed_start, namespace), (stat, "pid:[wrong]")):
            (out / "ready").write_text(wrong + "\n" + ns + "\n")
            with check.assertRaisesRegex(AssertionError, "identity mismatch"):
                wait_ready(pid, out, timeout=0)
        (out / "ready").unlink()
        with check.assertRaisesRegex(AssertionError, "ready timeout"):
            wait_ready(pid, out, timeout=0)
    assert resolve(REQUIRED | {"bgp_process_internal.constprop.0"}) == [
        "bgp_process_internal.constprop.0"
    ]
    for missing in (
        REQUIRED,
        REQUIRED - {"bgp_best_selection"} | {"bgp_process_internal"},
        REQUIRED | {"bgp_process_internal", "bgp_best_selection.constprop.0"},
    ):
        try:
            resolve(missing)
        except AssertionError:
            pass
        else:
            raise AssertionError("missing hook accepted")
    validate([10, 4, 4, 4, 0, 4, 0])
    for bad in ([10, 4, 4, 5, 0, 4, 0], [10, 4, 3, 4, 0, 4, 0],
                [10, 4, 4, 5, 1, 4, 0], [10, 4, 4, 4, 0, 4, 1], [0] * 7):
        try:
            validate(bad)
        except AssertionError:
            pass
        else:
            raise AssertionError("invalid counters accepted")
    print("SELF_TEST_OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--coverage", type=Path, help="audit_elf.py output for this exact binary")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    else:
        assert args.pid and args.out and args.out.is_dir() and args.coverage
        try:
            collect(args.pid, args.out, args.coverage)
        except Exception as error:
            (args.out / "failed").write_text(str(error))
            raise

"""Fixed field-workload regression limits; not uninstrumented performance."""

import hashlib
# Frozen 2026-10-21: maxima of three dev-sonic10.3 runs at 20f7b3e503.
EXPECTED = {"MetaQ request": 2408448, "MetaQ enqueue": 1250304, "best selection": 1250304}
TOLERANCE_PERCENT = 5
# Same workload and limits; refactor verified separately on both binaries.
FIXTURE_SHA256 = "7eff28bb2ca30e771ae038a1fec63fe58cf044de0593347eea1174a5fca8c614"


def fixture_digest(directory):
    digest = hashlib.sha256()
    for name in ("r1/frr.conf", "r2/frr.conf", "workload.py", "test_bgp_metaq_counts.py"):
        digest.update(name.encode() + b"\0" + (directory / name).read_bytes())
    return digest.hexdigest()


def check(values):
    lines, failures = [], []
    for name, expected in EXPECTED.items():
        actual = values[name]
        assert type(actual) is int and actual >= 0, (name, actual)
        high = expected * (100 + TOLERANCE_PERCENT) // 100
        # Lower counts may be a real improvement; coverage is checked separately.
        ok = actual <= high
        lines.append("{}: actual={} baseline={} upper={} {}".format(
            name, actual, expected, high, "PASS" if ok else "FAIL"
        ))
        if not ok:
            failures.append(name)
    lines.append("REGRESSION_FAIL" if failures else "REGRESSION_PASS")
    return "\n".join(lines) + "\n", failures


def verify(directory, output):
    assert fixture_digest(directory) == FIXTURE_SHA256, "fixture changed: revalidate limits"
    values = {}
    for line in (output / "metrics.txt").read_text().splitlines():
        name, value = line.rsplit(": ", 1)
        assert name not in values, "duplicate metric: " + name
        values[name] = int(value)
    report, failures = check(values)
    (output / "limits.txt").write_text(report)
    print(report)
    assert not failures, "MetaQ count regression: " + ", ".join(failures)


def self_test():
    assert not check(EXPECTED)[1]
    for name, expected in EXPECTED.items():
        high = expected * (100 + TOLERANCE_PERCENT) // 100
        for value in (0, 1, expected // 2, high):
            assert not check(dict(EXPECTED, **{name: value}))[1]
        assert check(dict(EXPECTED, **{name: high + 1}))[1] == [name]
        for value in (-1, 1.5, True):
            try:
                check(dict(EXPECTED, **{name: value}))
            except AssertionError:
                pass
            else:
                raise AssertionError("invalid counter accepted")
    above = {name: value * (100 + TOLERANCE_PERCENT) // 100 + 1
             for name, value in EXPECTED.items()}
    assert check(above)[1] == list(EXPECTED)
    try:
        check({})
    except KeyError:
        pass
    else:
        raise AssertionError("missing counters accepted")
    print("COUNT_LIMITS_SELF_TEST_OK")


if __name__ == "__main__":
    self_test()

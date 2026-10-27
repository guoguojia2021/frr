# Ubuntu 22.04 (gtest only)

This builds a container that compiles FRR with `--enable-gtest` so you can run the
gtest suites by hand. It is **not** a topotest image and it does **not** start any
daemons.

`zebra/subdir.am` builds `zebra/libzebra.a` and the `zebra` daemon together: the
archive holds every zebra object except `main.o`, and the daemon is `main.o`
linked against it. The test binaries link the same archive and supply their own
`main`, so zebra is compiled once either way. The daemon binary is therefore
present in the image — it is simply never started. For topotests, use
`docker/ubuntu-ci/Dockerfile` instead.

# Build

The build context must be the repository root, because the Dockerfile copies the
whole FRR source tree plus `tests/topotests/docker/buster_dep`.

```
git clean -xdf
docker build -t frr-gtest:latest -f docker/ubuntu20-gtest/Dockerfile .
```

The `git clean -xdf` matters: `.dockerignore` does not exclude autotools
generated files, so a dirty working tree drags host-specific artifacts
(`config.status`, `libtool`, `.deps/*.Po` containing absolute build-host paths)
into the image and `make` then fails with `No rule to make target`. Either clean
first, or add those paths to `.dockerignore`.

To build on a different Ubuntu release:

```
docker build -t frr-gtest:latest --build-arg=UBUNTU_VERSION=22.04 \
    -f docker/ubuntu20-gtest/Dockerfile .
```

Stay on 22.04 or newer. googletest v1.16 requires C++17, which gcc 11 provides by
default; gcc 9 on Ubuntu 20.04 defaults to C++14 and the build will fail.

# Run

Interactive shell, dropped straight into the test directory:

```
docker run --rm -it frr-gtest:latest
```

Or keep a container around and exec into it repeatedly:

```
docker run -it -d --name frr-gtest frr-gtest:latest
docker exec -it frr-gtest bash
```

There is no `CMD`, so `/bin/bash` is inherited from the base image. `WORKDIR` is
set to `/home/frr/frr/tests/gtest`.

# Running the tests

The 8 suites are built into `tests/gtest/`, which is where you land:

| binary | covers |
|---|---|
| `gtest_srte` | SRv6 policy set/delete, RNH register/unregister, route add/del, plus all the pathd suites. The largest one, overlaps with `gtest_pathd_config`. |
| `gtest_pathd_config` | pathd config parsing: segment list, SR-TE policy, candidate path |
| `gtest_zebra_sample` | zread handling of SRv6 policy set/delete |
| `gtest_zebra_nhgs_example` | nexthop group / SR policy scenarios (`resources/zebra_nhgs_example/`) |
| `gtest_zebra_rnh_register_example` | RNH registration (`resources/zebra_rnh_examples/`) |
| `gtest_zebra_multi_step` | multi-step dplane processing (`resources/sample_multi_step.json`) |
| `gtest_zebra_route_add` | zread route add messages |
| `gtest_zebra_route_del` | zread route del messages |

Run one:

```
./gtest_zebra_route_add
```

Run all of them, stopping at the first failure:

```
for t in ./gtest_*; do [ -x "$t" ] || continue; echo "=== $t ==="; "$t" || break; done
```

Run all of them and report only at the end:

```
rc=0; for t in ./gtest_*; do [ -x "$t" ] || continue; echo "=== $t ==="; "$t" || rc=1; done; exit $rc
```

The `[ -x "$t" ]` test skips the `.cpp` sources, which sit right next to the
binaries and would otherwise be matched by `./gtest_*`.

# Running a subset

Standard googletest flags work:

```
./gtest_srte --gtest_list_tests
./gtest_srte --gtest_filter='*PolicySet*'
./gtest_srte --gtest_filter='-*NoSegment*'
./gtest_srte --gtest_repeat=10 --gtest_break_on_failure
```

# LeakSanitizer noise

The image configures FRR with `--enable-address-sanitizer`, so LeakSanitizer runs
at process exit. A suite can report `[  PASSED  ] N tests` and still exit non-zero
because of leaks found in the FRR code under test. To separate the two:

```
ASAN_OPTIONS=detect_leaks=0 ./gtest_zebra_route_add
```

# `make check` does not run these

The suites are registered as `sbin_PROGRAMS` in `tests/gtest/subdir.am`, not as
`check_PROGRAMS`, and they are not listed in `TESTS`. So neither `make check` nor
`make install`-then-run gives you anything useful — invoke the binaries directly
as shown above.

This also means the copies that `make install` puts in `/usr/lib/frr` do not
work: the tests open their fixtures through relative paths
(`resources/sample_multi_step.json`), and `resources/` is not installed. Always
run from `tests/gtest/`.

# Fixtures

Test data lives in `tests/gtest/resources/` and is loaded by relative path, which
is why `WORKDIR` is pinned. Note that `EXTRA_DIST` in `tests/gtest/subdir.am`
lists only 4 of the 37 files there, so a `make dist` tarball is missing most
fixtures — build from a git checkout, not from a release tarball.

# Stop and remove

```
docker stop frr-gtest ; docker rm frr-gtest
docker rmi frr-gtest:latest
```

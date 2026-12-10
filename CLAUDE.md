# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is **alibgp** — Alibaba's fork of FRRouting (FRR) 10.3, a routing protocol suite integrated into the SONiC network operating system. It implements BGP, OSPF, IS-IS, BFD, static routes, and other protocols. The codebase is C (daemons/libraries) and Python (topotests).

## Build Commands

### Build as deb package (primary method, also used for quick compile checks)

From the **sonic-buildimage root** directory (`/home/hanyu/code/202505/sonic-buildimage`), not this repo:
```bash
# Clean cached deb first if source changed (otherwise make skips rebuild)
rm -f target/debs/bookworm/frr_10.3-0_amd64.deb
make target/debs/bookworm/frr_10.3-0_amd64.deb
```

**IMPORTANT for Claude**: Always use this method for compilation verification — the host machine does NOT have the required build dependencies (libnftnl, libyang, etc.). Do NOT attempt `./bootstrap.sh && ./configure && make` locally.

### Local development build (requires all deps installed, NOT available on current host)

```bash
./bootstrap.sh
./configure \
    --prefix=/usr \
    --sysconfdir=/etc \
    --localstatedir=/var \
    --sbindir=/usr/lib/frr \
    --enable-dev-build \
    --enable-multipath=64 \
    --enable-user=frr \
    --enable-group=frr \
    --enable-vty-group=frrvty \
    --enable-werror
make -j$(nproc)
sudo make install
```

### Unit tests

```bash
make check
```

### Topotests (integration tests in Docker)

Build the topotest image (from repo root):
```bash
docker build --build-arg HTTP_PROXY=http://30.57.186.123:3128 --build-arg HTTPS_PROXY=http://30.57.186.123:3128 --force-rm -t ci_test/topotests:latest -f docker/ubuntu-ci/Dockerfile .
```

Run a specific topotest:
```bash
docker run --rm --privileged --user root -v /lib/modules:/lib/modules ci_test/topotests:latest bash -c '
  modprobe mpls_iptunnel; modprobe mpls_router; modprobe vrf
  sysctl -w net.mpls.platform_labels=100000
  cd /home/frr/frr/tests/topotests
  python3 -m pytest <test_dir>/test_*.py -v --tb=long -s
'
```

### Porting upstream BGP-LS topotest fixtures

This fork's output intentionally differs from upstream FRR; adapt fixtures instead of
changing branch behavior:
- Default VRF is reported as `"vrfName": "Default"` (upstream fixtures use `"default"`).
- Locally originated BGP-LS routes use `"origin": "IGP"` (upstream expects `"incomplete"`).
- Link NLRI strings include LLRI (e.g. `[l1/0]`) because IS-IS in this fork exports it.
- Prefix MT-ID string format is `[P[[t0x0002]p...]]` (upstream: `[P[t0x0002][p...]]`).

## Architecture

### Daemon Structure

Each routing protocol runs as a separate daemon with its own directory:
- `zebra/` — RIB manager, kernel route programming, interface management
- `bgpd/` — BGP daemon (the primary focus of this fork's customizations)
- `ospfd/`, `ospf6d/` — OSPF v2/v3
- `staticd/` — Static route daemon
- `bfdd/` — BFD daemon
- `isisd/` — IS-IS daemon
- `lib/` — Shared library (ZAPI, VRF, thread, vty, route-map, prefix-list)
- `vtysh/` — Unified CLI shell that connects to all daemons

### Key Subsystems in lib/

- **ZAPI** (`lib/zclient.*`) — Protocol between daemons and zebra for route install/redistribution
- **VRF** (`lib/vrf.*`) — VRF abstraction; this fork adds `aliasName` for long VRF name support
- **Thread/Event** (`lib/event.*`) — Event loop used by all daemons
- **Route-map** (`lib/routemap.*`) — Route filtering/modification framework

### Alibaba-Specific Customizations

Key differences from upstream FRR tracked via "merge MC alibgp7.2" commits:
- Long VRF name support (aliasName field in `struct vrf`)
- FIB count MAX_COUNT handling in route display
- BGP route-map in/out with VRF + address-family
- Super-net route support
- Redis-DB integration

## Code Style

- C: Use `.clang-format` (clang-format >= 11). FRR style with Linux kernel base.
- Python: flake8 with max-line-length=88, extend-ignore=E203 (black-compatible).
- Build with `--enable-werror` — all warnings are errors.

## Commit Message Convention

```
merge MC alibgp7.2 commit:<upstream_hash> ,<description>
```

For non-merge changes, use the FRR convention:
```
<subsystem>: <description>
```
e.g., `lib: add aliasName field to struct vrf for long vrf name support`

## Debian Packaging

- `debian/changelog` — Version follows pattern `10.3-0+<build_number>~<git_hash>`
- `debian/rules` — Full configure options for the deb build
- Bump the build number and add a changelog entry for each release commit

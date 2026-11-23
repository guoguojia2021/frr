# Suppress VRF-to-VPN Export When the Best Path Came From VPN

## Overview

A VRF that both learns a prefix locally (from a CE peer, or via `network` /
redistribute) and imports the same prefix from the VPN RIB ends up holding two
kinds of paths for one prefix. Before this feature, every locally sourced path
was leaked into the default instance VPN RIB unconditionally, regardless of
which path actually won best-path selection in the VRF. The result is a PE
advertising into the VPN a route it does not itself prefer, which invites the
VPN to hand that route straight back and can pull traffic toward a PE that is
not the preferred exit.

This feature adds a per-instance switch that holds back VRF-to-VPN export for a
prefix while that prefix's best path in the VRF is itself imported from VPN.
Export resumes automatically as soon as best-path selection picks a locally
sourced path again.

Key capabilities:

- **Best-path-aware export gate**: export is decided per prefix by looking at
  the path that currently holds `BGP_PATH_SELECTED`, not per path in isolation.
- **Suppression at generation time**: the VPN path is never created, so nothing
  appears in the VPN RIB and nothing is advertised to route reflectors. This is
  not an announce-time deny.
- **Re-export on best-path transition**: when the imported best path is
  withdrawn and a local path takes over, the held-back routes are leaked again
  without any operator action or `clear bgp`.
- **Zero cost when disabled**: the gate checks the instance flag before walking
  the path list.

## Motivating Case

`show ip bgp vrf ACTN_TC0 10.37.102.128/26` on a PE holding 19 paths:

```
Paths: (19 available, best #12, vrf ACTN_TC0)
  Imported from 10000:3029999:10.37.102.128/26
  4200015219 4200015076 4200001384 4200001384
    fd00:0:200:407a::5 (metric 12001) from :: (10.145.228.98) vrf Default(0)
      Origin IGP, localpref 100, weight 50, valid, sourced, local, best (AS Path)
  ...
  37963 4200015219 4200015076 4200001384 4200001384
    10.221.175.30 from 10.221.175.30 (117.49.57.133)
      Origin IGP, weight 50, valid, external
```

The best path (#12) is `Imported from 10000:3029999` with a 4-AS path, while the
locally learned eBGP paths from the CE carry a 5-AS path (`37963` prepended) and
therefore lose on AS-path length. Without this feature the two local paths are
still exported to VPN. With the feature enabled they are not, because the prefix
best is a VPN-imported path.

## CLI Commands

### Enable

```
bgp vpn export best-only
```

### Disable

```
no bgp vpn export best-only
```

Both commands live at the BGP instance node, so they apply to the whole
instance (IPv4 and IPv6 unicast together) and are configured under
`router bgp <ASN> vrf <NAME>`. They are rejected on the default instance and on
view instances: the default instance *is* the VPN instance that VRF routes are
leaked into, so enabling the knob there would leak an instance into itself.

The flag takes effect immediately: enabling it withdraws everything this
instance had leaked to VPN and re-leaks it under the new rule, so prefixes whose
best came from VPN drop out of the VPN RIB at once. Disabling it re-leaks the
prefixes that were being held back.

## Configuration Example

```
router bgp 65000 vrf ACTN_TC0
 bgp vpn export best-only
 address-family ipv4 unicast
  export vpn
  rd vpn export 10015:3039299
  route-target vpn export 10015:3000000
  label vpn export 300
 !
```

`show running-config` reproduces the command at instance level:

```
router bgp 65000 vrf ACTN_TC0
 bgp vpn export best-only
```

## Verification

```
# The prefix must no longer appear under this VRF's export RD in the VPN RIB
show bgp vpnv4 unicast rd 10015:3039299 10.37.102.128/26

# Confirm which path is best in the VRF, and that it is an imported one
show ip bgp vrf ACTN_TC0 10.37.102.128/26

# Log every skipped export, including the suppression reason
debug bgp vpn leak-from-vrf
```

With debugging on, a suppressed prefix logs:

```
vpn_leak_from_vrf_update: ACTN_TC0 skipping 10.37.102.128/26: best path is imported from vpn
```

A best-path transition logs which gate rejected the prefix, whether the best
flipped to or away from a VPN-imported path, and every path withdrawn or
re-leaked:

```
vpn_leak_from_vrf_best_changed: entry: leak-from=VRF ACTN_TC0, p=10.37.102.128/26, afi=1, safi=1, new_best from 10.0.0.2, old_best from NONE
vpn_leak_from_vrf_best_changed: 10.37.102.128/26: best path imported from vpn 0 -> 1, about to withdraw every exportable path
vpn_leak_from_vrf_best_changed: 10.37.102.128/26: withdrawing path 0x5583a0b1c000 from 10.0.0.2
vpn_leak_from_vrf_best_changed: 10.37.102.128/26: done, withdrew 1 path(s), leaked 0 path(s)
```

The three structural gates (`bgp_get_default()`, afi/safi, instance type) stay
silent: they run for every prefix of every instance, so logging them would drown
the prefixes that can actually leak.

Functional checks worth running:

1. Enable the knob while an imported path is best: the locally sourced paths
   disappear from the VPN RIB and stop being advertised to the route reflector.
2. Withdraw the imported best path: the local path becomes best and is leaked to
   VPN again, with label and RT, without any `clear`.
3. Withdraw the local path while an imported path is best: no VPN path is
   created at all.
4. Disable the knob: previously suppressed prefixes reappear in the VPN RIB.
5. Repeat for IPv6 (`show bgp vpnv6 unicast ...`).

## Implementation Details

### Why two enforcement points are needed

Export is driven per path at receive time, not at selection time:
`bgp_update()`, `bgp_static_update()`, `bgp_redistribute_add()` and the NHT
callbacks each call `vpn_leak_from_vrf_update()` for the individual path they
just touched. `bgp_process_main_one()`, where the best path is actually chosen,
contains no leak calls at all. A gate placed only at receive time would
therefore read a stale `BGP_PATH_SELECTED` and, more importantly, nothing would
ever withdraw an already exported VPN path when the best later flipped to an
imported one. The feature needs both the gate and a best-path transition hook.

### Modified files

| File | Change |
|------|--------|
| `bgpd/bgpd.h:841` | New `BGP_FLAG_VPN_EXPORT_BEST_ONLY (1 << 1)` in the `alibgp_flags` vendor block |
| `bgpd/bgp_mplsvpn.c:1950` | `vpn_leak_best_imported_from_vpn()` — returns whether the prefix best is a VPN-imported path |
| `bgpd/bgp_mplsvpn.c:2013` | Export gate in `vpn_leak_from_vrf_update()`, placed after the existing `is_route_injectable_into_vpn()` check and before `vpn_leak_to_vpn_active()` |
| `bgpd/bgp_mplsvpn.c:2494` | `vpn_leak_from_vrf_best_changed()` — re-drives the leak for one prefix when the best path's origin changes |
| `bgpd/bgp_mplsvpn.h:62` | Declaration of `vpn_leak_from_vrf_best_changed()` |
| `bgpd/bgp_route.c:4489` | Call from `bgp_process_main_one()`, right after `bgp_process_evpn_route_injection()` |
| `bgpd/bgp_vty.c:2355` | `bgp vpn export best-only` / `no` form DEFUN pair, VRF instances only |
| `bgpd/bgp_vty.c:21370` | `show running-config` output |
| `bgpd/bgp_vty.c:22246` | `install_element(BGP_NODE, ...)` for both forms |

### How "imported from VPN" is determined

There is no dedicated flag for it. The existing inline
`is_route_injectable_into_vpn()` (`bgpd/bgp_mplsvpn.h:367`) already encodes the
predicate: a path is a VPN import when its `sub_type` is `BGP_ROUTE_IMPORTED`
and the table holding its `extra->vrfleak->parent` is `AFI_IP`/`AFI_IP6` with
`SAFI_MPLS_VPN`. That is exactly the condition that makes `route_vty_out()`
print the `Imported from <RD>:<prefix>` line (`bgpd/bgp_route.c:12420`). The new
gate reuses it rather than introducing a second source of truth, so
`!is_route_injectable_into_vpn(best)` means "best came from VPN".

### Finding the best path

This fork has no `bgp_dest_get_bgp_path_info_selected()` helper, so
`vpn_leak_best_imported_from_vpn()` walks the dest's path list looking for
`BGP_PATH_SELECTED`. The instance flag is tested first, so a disabled feature
never walks anything.

### Export flow with the feature enabled

1. `vpn_leak_from_vrf_update()` is called for a locally sourced VRF path.
2. `is_route_injectable_into_vpn()` passes, as before — the path is not itself a
   VPN import.
3. `vpn_leak_best_imported_from_vpn()` looks up the prefix best. If it is a VPN
   import, the function returns without allocating a label, without building the
   export RT ecommunity and without creating any VPN dest. Nothing is generated.
4. Otherwise export proceeds unchanged through `leak_update()`.

### Best-path transition flow

`bgp_process_main_one()` calls `vpn_leak_from_vrf_best_changed()` after the
`BGP_PATH_SELECTED` flags have been updated, passing both the old and the new
best. The function:

1. Returns early unless the instance is a VRF, the SAFI is unicast, the AFI is
   IPv4 or IPv6, and the flag is set.
2. Computes whether the old and the new best are VPN imports. If both answers
   are the same, nothing has changed from the gate's point of view and it
   returns — this keeps the hook a no-op for the overwhelming majority of
   best-path changes.
3. Otherwise it walks every path of the prefix, skips the ones that are not
   exportable, and either withdraws (`vpn_leak_from_vrf_withdraw()`) or exports
   (`vpn_leak_from_vrf_update()`) each one.

The iteration is safe because neither call adds or removes paths on the VRF
dest being walked: withdrawal and creation happen on the VPN dest in the
default instance, and the loop-back into other VRFs touches their tables.

### Scope and interaction with other knobs

- Affects the VRF-to-VPN direction only. VPN-to-VRF import is untouched, and so
  is VRF-to-VRF leaking (`import vrf` / `vrf_leak_from_vrf_update()`).
- Only a best path imported from `SAFI_MPLS_VPN` triggers suppression. A best
  path imported from another VRF, or from EVPN, does not.
- The pre-existing unconditional split-horizon rule is unaffected: a
  VPN-imported path is never re-exported to VPN, with or without this knob.
- The knob does not change which paths are exported when export does happen. As
  before, every exportable path of the prefix is leaked, not just the best one.
- `vpn_leak_prechange()` / `vpn_leak_postchange()` already test
  `vpn_leak_to_vpn_active()` internally, so running them for an address family
  that has no `export vpn` configured is a no-op.

### Known risk

If every PE in the VPN enables this knob, there is a theoretical window in which
PEs suppress each other: A holds back its local route because its best is B's
import, B holds back for the same reason, and the prefix disappears from the VPN
before one of them re-selects a local best and re-exports. Normal convergence is
stable, because whichever PE prefers its own local path keeps exporting. The
window matters mainly when AS-path lengths tie across PEs, so a lab run with
equal-length paths is worth doing before wide deployment.

## Test Status

Built in the `frr-ubuntu20:latest` CI image on `vm187`
(`docker/ubuntu-ci/Dockerfile`, `--enable-werror` plus
`--enable-address-sanitizer`). The full FRR build produced no errors and no
compiler warnings, so the three modified `.c` files are clean under `-Werror`.

Topotest `tests/topotests/bgp_vpn_export_best_only/` covers the feature end to
end on a three-router CE/PE/PE topology with VRF `CUST`, over both IPv4 and
IPv6: baseline export, enabling `best-only`, re-export when the imported best
is withdrawn, a re-added local path staying held back, and disabling restoring
export. Last run: 5 passed, 0 failed, 0 errors, 0 skipped in ~21s, with no
AddressSanitizer or LeakSanitizer report and no daemon crash.

A rerun with `debug bgp vpn leak-from-vrf` enabled on the PE confirmed every
`vpn_leak_from_vrf_best_changed()` log path fires and renders correctly, in
both directions of the best-path flip.

Still unverified: behaviour against a real route reflector and on a device, and
the equal-AS-path-length tie window described above. This branch has no
`bgp_process_primary_backup()` (ARP2HOST), so the best-path hook exists only in
`bgp_process_main_one()`.

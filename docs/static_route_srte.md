# Static Route with SR-TE Color Support

## Overview

This feature enables static routes to resolve through SR-TE (Segment Routing Traffic Engineering) policies by associating an SR-TE color with the static route's nexthop. When a matching SR-TE policy exists for the {color, endpoint} pair, zebra resolves the nexthop through the SR-TE tunnel instead of the normal routing table.

Key capabilities:
- **Color-aware NHT**: Static routes with different SR-TE colors on the same nexthop prefix are tracked independently in the NHT hash.
- **IPv4 route with IPv6 gateway**: IPv4 static routes can use IPv6 nexthops for SR-TE tunnel scenarios (`ip route <v4-prefix> <v6-gateway> color <N>`).
- **Cross-AFI NHT update**: When an IPv6 NHT update is received, staticd also notifies IPv4 routes that use that IPv6 nexthop.
- **Multi-color ECMP**: Multiple static routes to the same prefix with different colors form ECMP across their respective SR-TE policies.

## CLI Commands

### IPv4 static route with IPv4 gateway + color

```
ip route <A.B.C.D/M> <A.B.C.D> color <1-4294967295>
```

### IPv4 static route with IPv6 gateway + color (SR-TE tunnel)

```
ip route <A.B.C.D/M> <X:X::X:X> color <1-4294967295>
```

### IPv6 static route with IPv6 gateway + color

```
ipv6 route <X:X::X:X/M> <X:X::X:X> color <1-4294967295>
```

All commands support optional parameters: `tag`, `distance`, `vrf`, `nexthop-vrf`, `bfd-name`.

## Configuration Example

### Static routes (staticd.conf)

```
ip route 10.10.10.10/32 1000::178 color 1
ipv6 route 1111::11/128 2000::178 color 2
```

### SR-TE policies (pathd.conf)

```
segment-routing
 traffic-eng
  segment-list sl-a
   index 1 ipv6-address 1000::179
  !
  segment-list sl-b
   index 1 ipv6-address 2000::179
  !
  policy color 1 endpoint 1000::178
   candidate-path preference 1 name cp-a explicit segment-list sl-a weight 1
  !
  policy color 2 endpoint 2000::178
   candidate-path preference 1 name cp-b explicit segment-list sl-b weight 1
  !
 exit
!
```

With this configuration:
- `10.10.10.10/32` resolves through SR-TE policy color 1 (endpoint `1000::178`), using segment-list `sl-a`.
- `1111::11/128` resolves through SR-TE policy color 2 (endpoint `2000::178`), using segment-list `sl-b`.

### Multi-color ECMP

Adding a second static route with a different color creates ECMP:

```
ip route 10.10.10.10/32 1000::178 color 1
ip route 10.10.10.10/32 2000::178 color 2
```

This results in ECMP across both SR-TE policies (color 1 and color 2).

## Verification

```
# Show route with SR-TE resolution
show ip route 10.10.10.10/32 json

# Show NHT with SR-TE status
show ip nht
```

The `show ip nht` output shows `resolved via sr-te` when the nexthop is resolved through an SR-TE policy.

## Implementation Details

### Modified files

| File | Change |
|------|--------|
| `staticd/static_zebra.c` | `static_nht_data` gains `color` field; hash/cmp include color; NHT register uses `zclient_send_rnh_color` for colored nexthops; nexthop_update callback does cross-AFI (IPv6->IPv4) update; route_add uses per-nexthop `ZAPI_NEXTHOP_FLAG_SRTE` |
| `staticd/static_nht.c/h` | `static_nht_update` gains `color` parameter; path matching filters by `nh->color` |
| `staticd/static_vty.c` | New `ip_route_v6gate` / `ip_route_v6gate_vrf` commands; `static_route_nb_run` detects IPv6 gateway and overrides nexthop type |
| `zebra/zebra_rnh.c` | `print_rnh` displays "resolved via sr-te" when `srp_status == ZEBRA_SR_POLICY_UP` |

### NHT flow

1. staticd registers colored nexthop with zebra via `zclient_send_rnh_color(NEXTHOP_REGISTER_TYPE_COLOR)`.
2. zebra creates an RNH entry with the color, looks up matching SR-TE policy via pathd.
3. When policy status changes, zebra sends `ZEBRA_NEXTHOP_UPDATE` with `srte_color` back to staticd.
4. staticd looks up `static_nht_data` by {prefix, vrf_id, safi, color} and updates matching nexthops.
5. For IPv6 NHT updates, staticd also triggers IPv4 route updates (cross-AFI) since IPv4 routes may use IPv6 gateways.

## Topotest

`tests/topotests/static_route_srte/test_static_route_srte.py`

Test cases:
1. IPv4 static route with IPv6 gateway + color resolves via SR-TE policy
2. IPv6 static route with IPv6 gateway + color resolves via SR-TE policy
3. Multi-color ECMP across two SR-TE policies for the same prefix
4. Deletion of one colored route leaves only the other color's nexthops

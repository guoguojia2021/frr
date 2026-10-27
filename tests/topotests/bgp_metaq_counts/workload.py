# SPDX-License-Identifier: ISC
"""Scale preparation and final-state assertions, not performance analysis."""

import ipaddress
import json

from lib import topotest

GROUPS = ("A", "B", "C")
COUNTS = {"A": (16384, 8192), "B": (17408, 8704), "C": (16384, 8192)}
STARTS = {
    "A": ("100.64.0.1", "2001:db8:100::1"),
    "B": ("100.65.0.1", "2001:db8:200::1"),
    "C": ("100.66.0.1", "2001:db8:300::1"),
}


def contexts(smoke=False):
    """Keep the measured address ranges and 16 primary paths per prefix."""
    for slot, group in enumerate(GROUPS, 1):
        for index, afi in enumerate(("ipv4", "ipv6")):
            count = COUNTS[group][index] // 256 if smoke else COUNTS[group][index]
            start = STARTS[group][index]
            yield {
                "source": "SRC_" + group,
                "target": "DST_" + group,
                "afi": afi,
                "start": start,
                "last": str(ipaddress.ip_address(start) + count - 1),
                "count": count,
                "backup": f"10.3.{slot}.2" if index == 0 else f"2001:db8:3:{slot}::2",
                "sharp_nh": f"10.3.{slot}.1" if index == 0 else f"2001:db8:3:{slot}::1",
            }


def setup_kernel(tgen):
    """Create VRF/VLAN devices before starting Zebra and applying frr.conf."""
    for name, router in tgen.routers().items():
        vrfs = ["SRC_" + group for group in GROUPS]
        if name == "r1":
            vrfs = [vrf for group in GROUPS for vrf in ("SRC_" + group, "DST_" + group)]
        for table, vrf in enumerate(vrfs, 1001 if name == "r1" else 2001):
            router.cmd_raises(f"ip link add {vrf} type vrf table {table}")
            router.cmd_raises(f"ip link set {vrf} up")
        for parent, suffix in enumerate(("a", "b", "c"), 1):
            router.cmd_raises(f"ip link set {name}{suffix} up")
            for slot in range(1, 4 if suffix == "c" else 33):
                vlan = 300 + slot if suffix == "c" else 100 + slot
                interface = f"{name}{suffix}.{vlan}"
                group = (
                    GROUPS[slot - 1]
                    if suffix == "c"
                    else (GROUPS[(slot - 1) // 8] if slot <= 24 else None)
                )
                router.cmd_raises(
                    f"ip link add link {name}{suffix} name {interface} type vlan id {vlan}"
                )
                if group:
                    router.cmd_raises(f"ip link set {interface} master SRC_{group}")
                host = 1 if name == "r1" else 2
                router.cmd_raises(
                    f"ip addr add 10.{parent}.{slot}.{host}/30 dev {interface}"
                )
                router.cmd_raises(
                    f"ip -6 addr add 2001:db8:{parent}:{slot}::{host}/64 dev {interface} nodad"
                )
                router.cmd_raises(f"ip link set {interface} up")


def configure(router, commands):
    """Keep the interactive VTY loader used by both supported AliBGP versions."""
    output = router.vtysh_multicmd(f"configure terminal\n{commands}\nend\n")
    errors = ("Unknown command", "Command incomplete", "Ambiguous command")
    assert not any(error in output for error in errors), output


def wait_for(check, description, count=600):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(description, result)


def sessions(router):
    data = json.loads(router.vtysh_cmd("show bgp vrf all summary json", daemon="bgpd"))
    states = [
        peer.get("state")
        for vrf in data.values()
        if isinstance(vrf, dict)
        for af in vrf.values()
        if isinstance(af, dict)
        for peer in af.get("peers", {}).values()
    ]
    return sum(state == "Established" for state in states), len(states)


def expect_sessions(router, established, total=134):
    actual = sessions(router)
    return None if actual == (established, total) else str(actual)


def expect_paths(router, items, backup=False):
    """Poll the last prefix only; verify_tables checks every prefix afterwards."""
    for item in items:
        vrfs = (item["source"], item["target"]) if backup else (item["source"],)
        for vrf in vrfs:
            command = f"show bgp vrf {vrf} {item['afi']} unicast {item['last']} json"
            data = json.loads(router.vtysh_cmd(command, daemon="bgpd"))
            paths = data.get("paths", [])
            valid = sum(bool(path.get("valid")) for path in paths)
            if valid != (1 if backup else 17) or (backup and len(paths) != 1):
                return f"{vrf} {item['last']}: paths={len(paths)}, valid={valid}"
    return None


def prepare_routes(tgen, items):
    """Install Sharp routes, then serialize advertisement to avoid startup storms."""
    r1, r2 = tgen.routers()["r1"], tgen.routers()["r2"]
    for item in items:
        r2.vtysh_cmd(
            "sharp install routes vrf {source} {start} nexthop {sharp_nh} {count}".format(
                **item
            ),
            daemon="sharpd",
        )

        def sharp_ready():
            command = "show {} route vrf {} summary json".format(
                "ip" if item["afi"] == "ipv4" else "ipv6", item["source"]
            )
            data = json.loads(r2.vtysh_cmd(command, daemon="zebra"))
            count = sum(
                int(route.get("rib", 0))
                for route in data.get("routes", [])
                if route.get("type") == "sharp"
            )
            return None if count == item["count"] else str(count)

        wait_for(sharp_ready, "Sharp installation")
    for item in items:
        configure(
            r2,
            f"router bgp 65002 vrf {item['source']}\n"
            f" address-family {item['afi']} unicast\n"
            "  redistribute sharp\n exit-address-family"
        )
        wait_for(lambda: expect_paths(r1, [item]), "17 learned paths per source prefix")


def verify_tables(router, items, directory, phase, backup=False):
    """Wait for all tables; retain one compact summary only after success."""
    rows = []

    def check():
        rows.clear()
        for item in items:
            for vrf in (item["source"], item["target"]):
                # vtysh_cmd logs the entire response (gigabytes at field scale).
                # Still use vtysh, but keep the full JSON in memory for assertions.
                response = router.cmd_raises(
                    'vtysh -d bgpd -c "show bgp vrf {} {} unicast json"'.format(
                        vrf, item["afi"]
                    )
                )
                routes = json.loads(response).get("routes", {})
                if len(routes) != item["count"]:
                    return (vrf, item["afi"], len(routes))
                for prefix, paths in routes.items():
                    if not backup:
                        if len(paths) != 17 or not all(path.get("valid") for path in paths):
                            return (vrf, prefix, "expected 17 valid paths")
                    else:
                        if len(paths) != 1 or not paths[0].get("valid"):
                            return (vrf, prefix, "residual path")
                        path = paths[0]
                        best = path.get("bestpath")
                        if not (
                            best is True or (isinstance(best, dict) and best.get("overall"))
                        ):
                            return (vrf, prefix, "backup not selected")
                        if item["backup"] != str(path.get("peerId", "")) and not any(
                            nh.get("ip") == item["backup"] for nh in path.get("nexthops", [])
                        ):
                            return (vrf, prefix, "unexpected backup")
                rows.append("{} {} prefixes={} paths={} verified\n".format(
                    vrf, item["afi"], len(routes), sum(len(paths) for paths in routes.values())
                ))
        return None

    wait_for(check, phase + " tables")
    (directory / (phase + "-tables.txt")).write_text("".join(rows))

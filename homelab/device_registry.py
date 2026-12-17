"""Persistent interface registry and conservative logical-device correlation."""
import ipaddress
import uuid
from collections import defaultdict

from router_discovery import MAC, safe_hostname


def virtual_addresses(config):
    network = config.get("network", {})
    subnets = [ipaddress.ip_network(n, strict=True) for n in network.get("subnets", [])]
    result = {}
    for name, item in network.get("virtual_ips", {}).items():
        address = str(ipaddress.IPv4Address(item["address"]))
        if not any(ipaddress.ip_address(address) in n for n in subnets):
            raise ValueError("Virtual IP outside configured LAN")
        if address in result:
            raise ValueError("Duplicate virtual IP")
        members = item.get("members", [])
        if not isinstance(members, list) or not all(isinstance(m, str) and m in config["targets"] for m in members):
            raise ValueError("Unknown virtual IP member")
        result[address] = {"name": name, "members": members}
    return result


def empty_state():
    return {"schema_version": 1, "interfaces": {}, "devices": {},
            "virtual_ips": {}, "sources": {}}


def correlate(state, config, hypervisor, batches, now):
    """Update successful source batches; never infer offline from absence."""
    if state.get("schema_version") != 1:
        raise ValueError("Unsupported registry schema")
    interfaces = state["interfaces"]
    devices = state["devices"]
    vips = virtual_addresses(config)
    subnets = [ipaddress.ip_network(n, strict=True) for n in config["network"]["subnets"]]
    events = []
    # Remove previously misclassified VIP addresses from interface history.
    for iface in interfaces.values():
        for address in vips:
            iface["addresses"].pop(address, None)
        iface["observations"] = {key: row for key, row in iface["observations"].items()
                                 if row.get("ip") not in vips}
    matches = defaultdict(set)
    target_ips = defaultdict(set)
    for name, target in config["targets"].items():
        try:
            address = str(ipaddress.IPv4Address(target.get("address", name)))
        except ValueError:
            continue
        if address not in vips:
            target_ips[address].add(name)
    for key, guest in hypervisor.get("guests", {}).items():
        # A known guest is a logical device even if it is powered off.
        device = devices.setdefault("guest:" + key, {"id": str(uuid.uuid4()), "first_seen": now})
        device.update(kind="guest", name=guest.get("name"), guest_id=key,
                      parent=guest.get("node"), policy=config.get("guests", {}).get(key, {}).get("policy", "pending"),
                      guest_status=guest.get("status"), guest_last_seen=guest.get("last_seen"))
        if device.get("lifecycle") != "retired" and not guest.get("macs_stale"):
            for mac in guest.get("macs") or []:
                if MAC.fullmatch(mac):
                    matches[mac.upper()].add(key)
    for name, target in config["targets"].items():
        parent = target.get("parent_guest")
        key = "guest:" + parent if parent else "target:" + name
        if key in state.get("archived_device_keys", []):
            continue
        device = devices.setdefault(key, {"id": str(uuid.uuid4()), "first_seen": now})
        device.setdefault("kind", "guest" if parent else "target")
        device.setdefault("name", name)
        device["target"] = name
        device["role"] = target.get("role")

    for origin, rows in batches.items():
        state["sources"][origin] = {"last_success": now, "count": len(rows)}
        for row in rows:
            mac = str(row.get("mac", "")).upper()
            if not MAC.fullmatch(mac):
                continue
            address = row.get("ip")
            if address is not None:
                address = str(ipaddress.IPv4Address(address))
                if not any(ipaddress.ip_address(address) in n for n in subnets):
                    continue
            if address in vips:
                vip = state["virtual_ips"].setdefault(address, {"first_seen": now, "owners": {}})
                vip.update(vips[address], last_seen=now)
                vip["owners"][mac] = now
                if row["source"] in ("active-arp", "local-interface"):
                    vip.setdefault("positive_owners", {})[mac] = now
                continue
            new = mac not in interfaces
            iface = interfaces.setdefault(mac, {"id": str(uuid.uuid4()), "first_seen": now,
                                                  "addresses": {}, "names": {}, "observations": {}})
            iface["last_seen"] = now
            iface["locally_administered"] = bool(int(mac[:2], 16) & 2)
            source = row["source"]
            obs_key = "|".join((origin, source, row.get("interface", ""), address or ""))
            iface["observations"][obs_key] = {**row, "observed_at": now, "origin": origin}
            if address:
                history = iface["addresses"].setdefault(address, {"first_seen": now})
                history["last_seen"] = now
                history.setdefault("sources", {})[origin + ":" + source] = now
            name = safe_hostname(row.get("hostname"))
            if name:
                iface["names"][name] = now
            if source in ("active-arp", "wifi", "local-interface") or (source == "neighbor" and row.get("neighbor_state") == "REACHABLE"):
                iface["last_positive_evidence"] = now
            if new:
                events.append("NEW_INTERFACE: " + mac)

    # Recompute links from evidence, not from stale IP/name guesses.
    for mac, iface in interfaces.items():
        guests = sorted(matches.get(mac, ()))
        iface["guest_candidates"] = guests
        current_ips = [ip for ip, data in iface["addresses"].items()
                       if data["last_seen"] == now and ip not in vips]
        candidates = sorted({name for ip in current_ips for name in target_ips.get(ip, ())})
        if current_ips:
            iface["target_candidates"] = candidates
        else:
            iface.setdefault("target_candidates", [])
        # IP matches are hints only. Hostnames never merge interfaces.
        if iface.get("lifecycle") in ("retired", "replaced", "merged"):
            continue
        if iface.get("manual_device_ref") in devices:
            iface["device_ref"] = iface["manual_device_ref"]
        elif len(guests) == 1:
            iface["device_ref"] = "guest:" + guests[0]
            iface["previous_guest_ref"] = iface["device_ref"]
            iface["guest_link_seen"] = hypervisor["guests"][guests[0]].get("last_seen")
        elif len(guests) > 1:
            iface["device_ref"] = None
        elif (iface.get("device_ref") or "").startswith("guest:"):
            iface["previous_guest_ref"] = iface["device_ref"]
        else:
            key = "interface:" + mac
            device = devices.setdefault(key, {"id": str(uuid.uuid4()), "first_seen": iface["first_seen"]})
            device.update(kind="unclassified", name=None)
            if iface["names"]:
                device["name"] = sorted(iface["names"], key=lambda n: (iface["names"][n], n), reverse=True)[0]
            iface["device_ref"] = key
    # Report all first-seen interfaces, including known infrastructure, on baseline.
    for address, item in vips.items():
        vip = state["virtual_ips"].setdefault(address, {"owners": {}})
        vip.update(item)
    state["last_run"] = now
    return events

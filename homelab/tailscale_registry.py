"""Persist Tailscale observations separately from MAC-based interfaces."""
from datetime import datetime, timezone
import json
import ipaddress
import re
import shlex

import paramiko

import tailscale_collection

TERMINAL = {"retired", "merged", "replaced"}
TAILSCALE_RANGES = (ipaddress.ip_network("100.64.0.0/10"),
                    ipaddress.ip_network("fd7a:115c:a1e0::/48"))
ADDRESS_MAX_AGE_SECONDS = 3600


def records(registry):
    return registry.setdefault("tailscale", {})


def update(registry, reports):
    """Retain previously observed identities, without inferring offline status."""
    nets = records(registry)
    for suffix, report in sorted(reports.items()):
        net = nets.setdefault(suffix, {"nodes": {}})
        stable = report["tailnet"].get("stable_id")
        if stable and net.get("stable_id") not in (None, stable):
            raise ValueError("Stored tailnet identity conflicts with current observation")
        if stable:
            net["stable_id"] = stable
        now = report["collected_at"]
        if now < net.get("last_collection", ""):
            raise ValueError("Older tailnet snapshot cannot replace newer observations")
        net["last_collection"] = now
        net["sources"] = report["sources"]
        observed = {device["id"] for device in report["devices"]}
        for identity, node in net["nodes"].items():
            node["visible_in_last_collection"] = identity in observed
        for device in report["devices"]:
            node = net["nodes"].setdefault(device["id"], {"first_seen": now})
            node.update(last_seen=now, visible_in_last_collection=True,
                        observation=device)


def resolve(registry, archive, node):
    """Resolve the UUID at display time; never redirect a merged/deleted link."""
    binding = node.get("binding")
    if not binding:
        return "unbound", None
    for status, doc in (("linked", registry), ("archived", archive)):
        for key, device in doc["devices"].items():
            if device["id"] == binding["device_uuid"]:
                return device.get("lifecycle") if device.get("lifecycle") in TERMINAL else status, key
    return "missing", None


def get_node(registry, suffix, identity):
    suffix = tailscale_collection.dns_suffix(suffix)
    node = registry.get("tailscale", {}).get(suffix, {}).get("nodes", {}).get(identity)
    if node is None:
        raise ValueError("Unknown Tailscale identity; collect with --registry first")
    return node


def bind(registry, archive, suffix, identity, identifier, replace=False):
    node = get_node(registry, suffix, identity)
    matches = [(key, d) for key, d in registry["devices"].items()
               if key == identifier or d["id"] == identifier]
    if len(matches) != 1:
        raise ValueError("Use an exact active logical device key or UUID")
    key, device = matches[0]
    if device.get("lifecycle") in TERMINAL:
        raise ValueError("Cannot bind to a retired, merged or replaced device")
    existing = node.get("binding")
    if existing and existing["device_uuid"] == device["id"]:
        return key
    if existing and not replace:
        raise ValueError("Identity already bound; explicit --replace required")
    node.pop("auto_bind_disabled", None)
    node["binding"] = {"device_uuid": device["id"], "device_key_at_binding": key,
                       "method": "operator_confirmed",
                       "bound_at": datetime.now(timezone.utc).isoformat()}
    return key


def unbind(registry, suffix, identity):
    node = get_node(registry, suffix, identity)
    node.pop("binding", None)
    node["auto_bind_disabled"] = True


def display(registry, archive):
    print("TAILNET / NODE ID / HOSTNAME / VISIBILITY / LINK")
    for suffix, net in sorted(registry.get("tailscale", {}).items()):
        for identity, node in sorted(net["nodes"].items()):
            observation = node["observation"]
            status, key = resolve(registry, archive, node)
            visible = "visible" if node["visible_in_last_collection"] else "not-seen"
            name = observation.get("hostname") or observation.get("dns_name") or "-"
            print(f"{suffix} / {identity} / {name} / {visible} / {status}: {key or '-'}")


def probe_self(client, run, timeout, container=None, sudo_password=None):
    """Read only the authenticated host's own identity; never save raw output."""
    try:
        if container is not None:
            if not isinstance(container, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", container):
                return None, "invalid configured Tailscale container"
            command = shlex.join(["docker", "exec", container, "tailscale", "status", "--json"])
            if sudo_password is not None:
                command = "sudo -S -p '' -- " + command
                rc, output = run(client, command, min(timeout, 30), sudo_password,
                                 max_output=8 * 1024 * 1024)
            else:
                rc, output = run(client, command, min(timeout, 30),
                                 max_output=8 * 1024 * 1024)
            if rc:
                return None, "configured container status unavailable"
        else:
            rc, _ = run(client, "command -v tailscale >/dev/null 2>&1", min(timeout, 5),
                        max_output=4096)
            if rc == 1 or rc == 127:
                return None, None  # CLI absent; normal on many hosts.
            if rc:
                return None, "CLI availability probe failed"
            rc, output = run(client, "tailscale status --json", min(timeout, 30),
                             max_output=8 * 1024 * 1024)
        if rc:
            return None, "client unavailable"
        if not output.strip():
            return None, "empty client status"
        raw = json.loads(output)
        if not isinstance(raw, dict):
            return None, "invalid client status"
        if raw.get("BackendState") != "Running":
            return None, "client not running"
        network = raw.get("CurrentTailnet") or {}
        if not isinstance(network, dict):
            return None, "invalid tailnet status"
        suffix = tailscale_collection.dns_suffix(
            network.get("MagicDNSSuffix") or raw.get("MagicDNSSuffix"))
        own = raw.get("Self")
        if not isinstance(own, dict) or not isinstance(own.get("ID"), str) or not own["ID"].strip():
            return None, "missing self ID"
        stable = network.get("StableID")
        identity = {"suffix": suffix, "id": own["ID"],
                    "stable_id": stable if isinstance(stable, str) and stable else None}
        if container is not None:
            identity["container"] = container
        return identity, None
    except (OSError, ValueError, TypeError, paramiko.SSHException):
        return None, "identity probe unavailable"



def overlay_address(value):
    if not isinstance(value, str):
        return None
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(addr) if any(addr in net for net in TAILSCALE_RANGES) else None


def configured_interfaces(extra):
    """Additional exact Linux interface names; standard names are always allowed."""
    if extra is None:
        return set()
    if not isinstance(extra, list) or any(
        not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", name)
        for name in extra
    ):
        raise ValueError("tailscale_interfaces must be a list of valid interface names")
    return set(extra)


def local_tunnel_addresses(raw, extra_interfaces=None):
    """Keep local overlay addresses grouped by active TUN interface."""
    if not isinstance(raw, list):
        raise ValueError("Invalid interface list")
    extra = configured_interfaces(extra_interfaces)
    result = {}
    for iface in raw:
        if not isinstance(iface, dict):
            continue
        name = iface.get("ifname")
        if not isinstance(name, str) or not (
            re.fullmatch(r"tailscale[0-9]+", name) or name in extra
        ):
            continue
        flags = iface.get("flags")
        if not isinstance(flags, list) or not {"UP", "POINTOPOINT", "NOARP"}.issubset(flags):
            continue
        if iface.get("link_type") not in (None, "none"):
            continue
        addresses = iface.get("addr_info")
        if not isinstance(addresses, list):
            continue
        found = set()
        for row in addresses:
            if not isinstance(row, dict) or row.get("scope") != "global":
                continue
            if row.get("family") not in ("inet", "inet6"):
                continue
            if row.get("tentative") or row.get("dadfailed") or row.get("deprecated"):
                continue
            addr = overlay_address(row.get("local"))
            if addr and ((row["family"] == "inet") == (":" not in addr)):
                found.add(addr)
        if found:
            result.setdefault(name, set()).update(found)
    return {name: sorted(values) for name, values in sorted(result.items())}


def probe_addresses(client, run, timeout, extra_interfaces=None):
    try:
        # Validate before issuing the read-only remote command.
        configured_interfaces(extra_interfaces)
        rc, output = run(client, "ip -j address show", min(timeout, 10),
                         max_output=2 * 1024 * 1024)
        if rc or not output.strip():
            return {}, "local interface probe unavailable"
        return local_tunnel_addresses(json.loads(output), extra_interfaces), None
    except (OSError, ValueError, TypeError, paramiko.SSHException):
        return {}, "local interface probe unavailable"


def address_set(values):
    if not isinstance(values, list):
        return set()
    return {addr for value in values if (addr := overlay_address(value)) is not None}


def match_addresses(registry, addresses, now=None, interface="tailscale0"):
    """Resolve all local tunnel addresses to exactly one freshly observed node.

    Examine all namespaces and reject contradictory observer views. Never use
    routes, hostnames, historical addresses or a prefix-only match.
    """
    now = now or datetime.now(timezone.utc)
    local = set(addresses)
    if not local:
        return None, None
    candidates = []
    for suffix, net in registry.get("tailscale", {}).items():
        for identity, node in net["nodes"].items():
            if not node.get("visible_in_last_collection"):
                continue
            observation = node["observation"]
            top = address_set(observation.get("addresses"))
            views = [address_set(v["addresses"])
                     for v in observation.get("observations", {}).values()
                     if "addresses" in v]
            all_addresses = set().union(top, *views)
            if not local.intersection(all_addresses):
                continue
            consistent = bool(top) and all(v == top for v in views)
            candidates.append((suffix, identity, node, net, top, consistent))
    if not candidates:
        return None, "no observed node matches local tunnel addresses"
    if len(candidates) != 1:
        return None, "ambiguous local tunnel address match"
    suffix, identity, node, net, top, consistent = candidates[0]
    if not consistent or not local.issubset(top):
        return None, "conflicting or incomplete tunnel address match"
    try:
        stamp = datetime.fromisoformat(node["last_seen"])
        age = (now - stamp).total_seconds()
    except (KeyError, ValueError, TypeError):
        return None, "invalid observation timestamp"
    if not 0 <= age <= ADDRESS_MAX_AGE_SECONDS:
        return None, "tailnet observation too old; refresh collect-tailscale --registry"
    return {"suffix": suffix, "id": identity, "stable_id": net.get("stable_id"),
            "local_interface": interface, "local_addresses": sorted(local)}, None



def resolve_host_identities(registry, direct, tunnels, now=None):
    """Resolve each tunnel independently; direct Self.ID wins for the same node."""
    found = {}
    issues = []
    for identity in direct:
        found.setdefault((identity["suffix"], identity["id"]), identity)
    for name, addresses in sorted(tunnels.items()):
        identity, issue = match_addresses(registry, addresses, now=now, interface=name)
        if identity:
            found.setdefault((identity["suffix"], identity["id"]), identity)
        elif issue:
            issues.append((name, issue))
    return list(found.values()), issues


def probe_host(client, run, timeout, registry, target, sudo_password=None):
    """Probe all host tunnels even when the primary native Self.ID is known."""
    direct = []
    issues = []
    native, native_issue = probe_self(client, run, timeout)
    if native is not None:
        direct.append(native)
    elif native_issue:
        issues.append(("native", native_issue))
    tunnels, address_issue = probe_addresses(
        client, run, timeout, target.get("tailscale_interfaces"))
    if address_issue:
        issues.append(("interfaces", address_issue))
    if native_issue == "client not running":
        # Retain the previous stopped-daemon guard for the default tunnel;
        # numbered/custom additional tunnels can belong to independent clients.
        tunnels.pop("tailscale0", None)
    matched, unresolved = resolve_host_identities(registry, direct, tunnels)
    container = target.get("tailscale_container")
    if container is not None and (not matched or unresolved):
        docker, docker_issue = probe_self(
            client, run, timeout, container=container, sudo_password=sudo_password)
        if docker is not None:
            direct.append(docker)
        elif docker_issue:
            issues.append(("docker", docker_issue))
    # Resolve again under the registry lock using the freshest stored snapshot.
    return direct, tunnels, issues


def bind_verified(registry, archive, identity, target, macs):
    """Called only after successful authenticated Linux inventory validation."""
    key = target["key"]
    device = registry["devices"].get(key)
    if not device or device.get("lifecycle") in TERMINAL:
        return "SKIPPED", "no active logical device"
    net = registry.get("tailscale", {}).get(identity["suffix"])
    if not net or identity["id"] not in net["nodes"]:
        return "SKIPPED", "node not in collected Tailscale registry"
    if identity.get("stable_id") and net.get("stable_id") not in (None, identity["stable_id"]):
        return "CONFLICT", "tailnet identity mismatch"
    node = net["nodes"][identity["id"]]
    existing = node.get("binding")
    if existing:
        if existing["device_uuid"] == device["id"]:
            return "LINKED", "existing binding retained"
        return "CONFLICT", "existing binding belongs to another device"
    if node.get("auto_bind_disabled"):
        return "SKIPPED", "operator disabled automatic binding"
    if key.startswith("guest:") and not set(macs).intersection(target.get("expected_macs") or ()):
        return "CONFLICT", "guest MAC evidence missing"
    # An already known MAC assigned to a different known logical host is
    # contradictory evidence. Unclassified interfaces alone are not conflicts.
    for mac in macs:
        iface = registry["interfaces"].get(mac, {})
        ref = iface.get("device_ref")
        other = registry["devices"].get(ref, {})
        if (ref and ref != key and other.get("kind") in ("target", "guest")
                and iface.get("lifecycle") not in TERMINAL):
            return "CONFLICT", "MAC linked to another known host"
    via_addresses = bool(identity.get("local_addresses"))
    node["binding"] = {
        "device_uuid": device["id"], "device_key_at_binding": key,
        "method": "verified_ssh_tunnel_addresses" if via_addresses else "verified_ssh_inventory",
        "bound_at": datetime.now(timezone.utc).isoformat(),
        "evidence": {"ssh_host_key_verified": True,
                     "guest_mac_verified": key.startswith("guest:")},
    }
    evidence = node["binding"]["evidence"]
    if via_addresses:
        evidence.update(local_interface=identity["local_interface"], local_addresses=identity["local_addresses"],
                        matched_observation_at=node["last_seen"])
        return "LINKED", f"authenticated local tunnel addresses ({identity['local_interface']})"
    evidence["remote_self_id"] = identity["id"]
    if identity.get("container"):
        node["binding"]["evidence"]["configured_container"] = identity["container"]
        return "LINKED", "authenticated self ID via configured Docker container"
    return "LINKED", "authenticated self ID"

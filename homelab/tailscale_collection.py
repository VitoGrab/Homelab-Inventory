"""Read-only inventory of peers visible to the local Tailscale client."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import yaml


def dns_suffix(value):
    if not isinstance(value, str):
        raise ValueError("Missing MagicDNS suffix")
    value = value.rstrip(".").lower()
    if len(value) > 253 or not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", value
    ) or any(len(label) > 63 for label in value.split(".")):
        raise ValueError("Invalid MagicDNS suffix")
    return value


def load_config(path):
    path = Path(path).resolve()
    cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        raise ValueError("Expected configuration mapping")
    section = cfg.get("tailscale", {})
    if not isinstance(section, dict):
        raise ValueError("Expected tailscale mapping")
    if set(section) - {"enabled", "out_dir", "timeout", "expected_magic_dns_suffix"}:
        raise ValueError("Unknown Tailscale configuration option")
    enabled = section.get("enabled", True)
    if type(enabled) is not bool:
        raise ValueError("tailscale.enabled must be boolean")
    timeout = section.get("timeout", 30)
    if type(timeout) is not int or not 1 <= timeout <= 120:
        raise ValueError("tailscale.timeout must be between 1 and 120 seconds")
    raw = cfg.get("out_dir", "../../homelab/inventory")
    if "out_dir" in section:
        raw = section["out_dir"]
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("Invalid tailscale.out_dir")
        root = (path.parent / raw).resolve()
    else:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("Invalid out_dir")
        root = (path.parent / raw / "tailscale").resolve()
    expected = section.get("expected_magic_dns_suffix")
    if expected is not None:
        expected = dns_suffix(expected)
    return enabled, timeout, root, expected


# Explicit scalar/list allowlists. No node keys, users, endpoint addresses,
# traffic statistics, capabilities, auth URLs or raw status are persisted.
STRINGS = {
    "HostName": "hostname", "DNSName": "dns_name", "OS": "os",
    "Created": "created", "LastSeen": "last_seen", "KeyExpiry": "key_expiry",
}
BOOLEANS = {
    "Online": "online", "Active": "active", "ExitNode": "selected_exit_node",
    "ExitNodeOption": "exit_node_available", "Expired": "expired",
    "InNetworkMap": "in_network_map",
}
LISTS = {
    "TailscaleIPs": "addresses", "Tags": "tags",
    "AllowedIPs": "allowed_ips", "PrimaryRoutes": "primary_routes",
}


def normalize_node(raw, suffix, is_self=False):
    if not isinstance(raw, dict):
        raise ValueError("Invalid node status")
    identity = raw.get("ID")
    if not isinstance(identity, str) or not identity.strip():
        raise ValueError("Missing stable Tailscale node ID")
    node = {"id": identity, "is_self": is_self}
    for source, target in STRINGS.items():
        value = raw.get(source)
        if isinstance(value, str) and value:
            node[target] = value
    for source, target in BOOLEANS.items():
        if type(raw.get(source)) is bool:
            node[target] = raw[source]
    for source, target in LISTS.items():
        value = raw.get(source)
        if isinstance(value, list) and all(isinstance(x, str) for x in value):
            node[target] = value
    dns_name = node.get("dns_name", "").rstrip(".").lower()
    # DNS scope is an observation, not proof of ownership or authorization.
    node["dns_scope"] = (
        "unknown" if not dns_name else
        "current_tailnet" if dns_name.endswith("." + suffix) else
        "other_suffix"
    )
    # ShareeNode means the node belongs to a recipient of a share from
    # this network. It does NOT mean an externally owned device shared in.
    node["share_recipient"] = raw.get("ShareeNode") is True
    return node


def normalize(raw, expected=None):
    if not isinstance(raw, dict) or raw.get("BackendState") != "Running":
        raise ValueError("Local Tailscale client is not running")
    current = raw.get("CurrentTailnet")
    current = current if isinstance(current, dict) else {}
    suffix = dns_suffix(current.get("MagicDNSSuffix") or raw.get("MagicDNSSuffix"))
    if expected is not None and suffix != expected:
        raise ValueError("Active tailnet does not match expected MagicDNS suffix")
    if "Peer" not in raw or (raw["Peer"] is not None and not isinstance(raw["Peer"], dict)):
        raise ValueError("Missing or invalid peer map")
    nodes = [normalize_node(raw.get("Self"), suffix, True)]
    for peer in (raw["Peer"] or {}).values():
        nodes.append(normalize_node(peer, suffix))
    ids = [node["id"] for node in nodes]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate stable Tailscale node IDs")
    network = {"magic_dns_suffix": suffix}
    if type(current.get("MagicDNSEnabled")) is bool:
        network["magic_dns_enabled"] = current["MagicDNSEnabled"]
    if isinstance(current.get("StableID"), str) and current["StableID"]:
        network["stable_id"] = current["StableID"]
    report = {
        "format": "tailscale-local-inventory-v1",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "coverage": "local_visible_peers",
        "tailnet": network,
        "observer_id": nodes[0]["id"],
        "devices": sorted(nodes, key=lambda node: node["id"]),
    }
    if isinstance(raw.get("Version"), str):
        report["observer_version"] = raw["Version"]
    return report


def collect(timeout, expected=None):
    try:
        result = subprocess.run(
            ["tailscale", "status", "--json"], capture_output=True,
            text=True, encoding="utf-8", timeout=timeout, check=True,
        )
    except FileNotFoundError:
        raise ValueError("Tailscale CLI not installed or not on PATH") from None
    except subprocess.TimeoutExpired:
        raise ValueError("Tailscale status timed out") from None
    except subprocess.CalledProcessError as exc:
        # Never log raw CLI output: it may contain an authentication URL.
        raise ValueError(f"Tailscale status failed (exit {exc.returncode})") from None
    try:
        raw = json.loads(result.stdout)
    except ValueError:
        raise ValueError("Invalid Tailscale status JSON") from None
    return normalize(raw, expected)


def publish(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".tailscale-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def run(config_path):
    enabled, timeout, root, expected = load_config(config_path)
    if not enabled:
        print("Tailscale: SKIPPED — disabled in configuration")
        return 0
    report = collect(timeout, expected)
    # A switched local profile cannot overwrite another tailnet's snapshot.
    # This is an observed network namespace, not a global device identity.
    output = root / (report["tailnet"]["magic_dns_suffix"] + ".json")
    publish(output, report)
    print(f"Tailscale: OK — {len(report['devices'])} visible devices (including self) -> {output}")
    return 0

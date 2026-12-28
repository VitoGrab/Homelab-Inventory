"""Read-only inventory from explicitly configured Tailscale observers."""
from datetime import datetime, timezone
import json
import report_normalization
import os
from pathlib import Path
import re
import subprocess
import shlex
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
    if set(section) - {"enabled", "out_dir", "timeout", "expected_magic_dns_suffix", "sources"}:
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
    sources = section.get("sources", {"local": {"transport": "local"}})
    if not isinstance(sources, dict) or not sources:
        raise ValueError("tailscale.sources must be a nonempty mapping")
    parsed = {}
    for name, source in sources.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
            raise ValueError("Invalid Tailscale source name")
        if not isinstance(source, dict) or set(source) - {
            "enabled", "transport", "address", "port", "credentials",
            "connect_timeout", "timeout", "container", "expected_magic_dns_suffix",
        }:
            raise ValueError(f"{name}: invalid source configuration")
        active = source.get("enabled", True)
        if type(active) is not bool:
            raise ValueError(f"{name}: enabled must be boolean")
        transport = source.get("transport", "local")
        if transport not in ("local", "ssh"):
            raise ValueError(f"{name}: invalid transport")
        item = {"enabled": active, "transport": transport}
        for key, default, maximum in (
            ("timeout", timeout, 120), ("connect_timeout", 5, 120),
            ("port", 22, 65535),
        ):
            value = source.get(key, default)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{name}: invalid {key}")
            item[key] = value
        suffix = source.get("expected_magic_dns_suffix", expected)
        item["expected_magic_dns_suffix"] = dns_suffix(suffix) if suffix is not None else None
        container = source.get("container")
        if container is not None:
            if not isinstance(container, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", container):
                raise ValueError(f"{name}: invalid container name")
            item["container"] = container
        if transport == "ssh":
            address = source.get("address")
            prefix = source.get("credentials", "LINUX")
            if not isinstance(address, str) or not address.strip() or any(c.isspace() for c in address):
                raise ValueError(f"{name}: missing or invalid SSH address")
            if not isinstance(prefix, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", prefix):
                raise ValueError(f"{name}: invalid credentials prefix")
            item.update(address=address, credentials=prefix)
        elif set(source) & {"address", "port", "credentials", "connect_timeout"}:
            raise ValueError(f"{name}: SSH settings require SSH transport")
        parsed[name] = item
    return enabled, root, parsed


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
            node[target] = report_normalization.sort_strings(value)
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


def command_for(source):
    args = ["tailscale", "status", "--json"]
    if source.get("container"):
        args = ["docker", "exec", source["container"], *args]
    return args


def parse_status(output, expected):
    try:
        raw = json.loads(output)
    except ValueError:
        raise ValueError("Invalid Tailscale status JSON") from None
    return normalize(raw, expected)


def collect(timeout, expected=None, container=None):
    try:
        result = subprocess.run(
            command_for({"container": container}), capture_output=True,
            text=True, encoding="utf-8", timeout=timeout, check=True,
        )
    except FileNotFoundError:
        raise ValueError("Required Tailscale or Docker executable not on PATH") from None
    except subprocess.TimeoutExpired:
        raise ValueError("Tailscale status timed out") from None
    except subprocess.CalledProcessError as exc:
        # Never log raw CLI output: it may contain an authentication URL.
        raise ValueError(f"Tailscale status failed (exit {exc.returncode})") from None
    return parse_status(result.stdout, expected)


def publish(path, report):
    report = report_normalization.normalize_report(report)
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


def collect_source(source, remote=None):
    expected = source["expected_magic_dns_suffix"]
    if source["transport"] == "local":
        if source.get("container"):
            return collect(source["timeout"], expected, source["container"])
        return collect(source["timeout"], expected)
    if remote is None:
        raise ValueError("SSH execution unavailable")
    output = remote(source, shlex.join(command_for(source)))
    return parse_status(output, expected)


def merge_reports(reports):
    """Union by observed tailnet suffix and stable node ID, not by hostname/IP."""
    groups = {}
    for name, report in sorted(reports.items()):
        suffix = report["tailnet"]["magic_dns_suffix"]
        group = groups.setdefault(suffix, [])
        group.append((name, report))
    merged = {}
    for suffix, group in groups.items():
        stable_ids = {report["tailnet"]["stable_id"] for _, report in group
                      if report["tailnet"].get("stable_id")}
        if len(stable_ids) > 1:
            raise ValueError("Conflicting stable tailnet IDs for the same DNS suffix")
        network = {"magic_dns_suffix": suffix}
        if stable_ids:
            network["stable_id"] = next(iter(stable_ids))
        nodes = {}
        sources = {}
        for name, report in group:
            metadata = {
                "observer_id": report["observer_id"],
                "collected_at": report["collected_at"],
                "device_count": len(report["devices"]),
            }
            if "observer_version" in report:
                metadata["observer_version"] = report["observer_version"]
            if "magic_dns_enabled" in report["tailnet"]:
                metadata["magic_dns_enabled"] = report["tailnet"]["magic_dns_enabled"]
            sources[name] = metadata
            for node in report["devices"]:
                observations = nodes.setdefault(node["id"], {})
                observations[name] = {k: v for k, v in node.items() if k != "id"}
        devices = []
        # Flatten only consistent identity attributes. Observer-relative status,
        # routes and conflicting values remain exclusively in observations.
        for identity, observations in sorted(nodes.items()):
            device = {"id": identity, "seen_by": sorted(observations),
                      "observations": observations}
            for field in ("hostname", "dns_name", "os", "addresses", "tags", "created", "key_expiry"):
                values = [obs[field] for obs in observations.values() if field in obs]
                if values and all(value == values[0] for value in values):
                    device[field] = values[0]
            devices.append(device)
        merged[suffix] = {
            "format": "tailscale-observer-inventory-v2",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "coverage": "configured_observer_union",
            "tailnet": network,
            "sources": sources,
            "devices": devices,
        }
    return merged


def run(config_path, remote=None, on_reports=None):
    enabled, root, sources = load_config(config_path)
    if not enabled:
        print("Tailscale: SKIPPED — disabled in configuration")
        return 0
    reports = {}
    for name, source in sources.items():
        if not source["enabled"]:
            continue
        try:
            reports[name] = collect_source(source, remote)
        except (OSError, ValueError) as exc:
            # Do not publish a smaller union when an observer has failed.
            raise ValueError(f"{name}: {exc}; existing snapshots retained") from None
        print(f"Tailscale/{name}: OK — {len(reports[name]['devices'])} visible devices")
    if not reports:
        print("Tailscale: SKIPPED — no enabled observers")
        return 0
    merged = merge_reports(reports)
    for suffix, report in sorted(merged.items()):
        output = root / (suffix + ".json")
        publish(output, report)
        print(f"Tailscale: OK — {len(report['devices'])} distinct devices from "
              f"{len(report['sources'])} observers -> {output}")
    if on_reports is not None:
        on_reports(merged)
    return 0

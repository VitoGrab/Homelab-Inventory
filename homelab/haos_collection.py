"""Read-only HAOS inventory through the Supervisor CLI, not the SSH app filesystem."""
from datetime import datetime, timezone
import json
import re
import yaml

# Explicit scalar allowlists; never publish tokens, app options, URLs or serials.
FIELDS = {
    "os": ("version", "version_latest", "update_available", "board", "boot"),
    "core": ("version", "version_latest", "update_available", "machine", "arch", "image", "boot", "port", "ssl", "watchdog"),
    "supervisor": ("version", "version_latest", "update_available", "arch", "channel", "healthy", "supported"),
    "host": ("hostname", "operating_system", "kernel", "architecture", "deployment", "disk_total", "disk_used", "disk_free", "dt_synchronized"),
}
SCALAR = (str, int, float, bool, type(None))
MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def select(row, fields):
    return {k: row[k] for k in fields if k in row and type(row[k]) in SCALAR}


def query(client, run, command, timeout):
    rc, raw = run(client, "ha " + command + " --raw-json", timeout, max_output=8 * 1024 * 1024)
    if rc:
        raise ValueError(f"HAOS {command} failed (exit {rc})")
    try:
        envelope = json.loads(raw)
    except ValueError:
        raise ValueError(f"HAOS {command} returned invalid JSON") from None
    if not isinstance(envelope, dict) or envelope.get("result") != "ok" or not isinstance(envelope.get("data"), dict):
        raise ValueError(f"HAOS {command} returned an unsuccessful response")
    return envelope["data"]


def network_summary(data):
    rows = data.get("interfaces", [])
    if not isinstance(rows, list):
        raise ValueError("Invalid HAOS network interfaces")
    output, macs = [], set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        item = select(row, ("interface", "type", "enabled", "connected", "primary"))
        mac = row.get("mac")
        if isinstance(mac, str) and MAC.fullmatch(mac):
            macs.add(mac.upper())
        for family in ("ipv4", "ipv6"):
            value = row.get(family)
            if isinstance(value, dict):
                item[family] = select(value, ("method", "gateway"))
                addresses = value.get("address")
                if isinstance(addresses, list):
                    item[family]["address"] = [a for a in addresses if isinstance(a, str)]
        output.append(item)
    return output, macs


def hardware_summary(data):
    rows = data.get("devices", [])
    if not isinstance(rows, list):
        raise ValueError("Invalid HAOS hardware devices")
    # Keep basic device types and counts, not sysfs paths or udev properties.
    counts = {}
    for row in rows:
        if isinstance(row, dict):
            kind = row.get("subsystem")
            if isinstance(kind, str) and re.fullmatch(r"[A-Za-z0-9_-]+", kind):
                counts[kind] = counts.get(kind, 0) + 1
    return {"device_count": len(rows), "subsystems": counts}


def collect(target, secrets, open_ssh, run):
    client = open_ssh(target, secrets)
    timeout = float(target.get("command_timeout", 30))
    try:
        raw = {name: query(client, run, command, timeout)
               for name, command in (("os", "os info"), ("core", "core info"),
                                     ("supervisor", "supervisor info"), ("host", "host info"),
                                     ("network", "network info"), ("hardware", "hardware info"),
                                     ("addons", "addons list"))}
        if not raw["os"].get("version") or not raw["core"].get("version"):
            raise ValueError("HAOS version fields missing")
        hostname = raw["host"].get("hostname")
        if not isinstance(hostname, str) or not HOST.fullmatch(hostname):
            raise ValueError("Invalid HAOS host identity")
        if target.get("expected_hostname") and hostname.casefold() != target["expected_hostname"].casefold():
            raise ValueError("HAOS hostname mismatch")
        interfaces, macs = network_summary(raw["network"])
        # Some Supervisor versions do not provide MACs in network info.
        # The SSH app exposes host networking in the tested deployment.
        if not macs.intersection(target.get("expected_macs", set())):
            rc, links = run(client, "ip -j link show", timeout)
            if rc == 0:
                macs.update(i["address"].upper() for i in json.loads(links)
                            if i.get("link_type") == "ether" and MAC.fullmatch(i.get("address", "")))
        expected = target.get("expected_macs", set())
        if expected and not macs.intersection(expected):
            raise ValueError("HAOS guest MAC mismatch")
        addons = raw["addons"].get("addons")
        if not isinstance(addons, list):
            raise ValueError("Invalid HAOS app list")
        report = {"schema_version": "1.0", "generator": "homelab-inventory/haos",
                  "captured_at_utc": datetime.now(timezone.utc).isoformat(),
                  "hostname": hostname, "platform": "haos",
                  "deployment": {"parent_host": target.get("parent_host", ""),
                                 "instance_id": target.get("instance_id", ""),
                                 "parent_host_source": target.get("parent_host_source", "cached_discovery")},
                  "collection_source": "supervisor_cli_via_ssh",
                  **{name: select(raw[name], fields) for name, fields in FIELDS.items()},
                  "network": {"interfaces": interfaces},
                  "hardware": hardware_summary(raw["hardware"]),
                  "addons": [select(a, ("slug", "name", "version", "version_latest", "update_available", "state", "boot"))
                             for a in addons if isinstance(a, dict)]}
        return yaml.safe_dump(report, sort_keys=False, allow_unicode=True), report, macs.intersection(expected) if expected else macs
    finally:
        client.close()

"""Deterministic, schema-aware serialization of published inventory reports.

Only explicitly enumerated unordered collections are sorted. Arbitrary lists,
configuration directives, DNS priority, route order, and opaque command output
retain their original order. This module does not remove records or redact data.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import yaml


# A '*' path element represents one list record or a dynamic mapping key.
# Fields are ordered by stable identity, with the entire record as tie-breaker.
COMMON_RECORDS = {
    "docker/containers": ("name", "id"),
    "docker/containers/*/mounts": ("target", "source", "type"),
    "docker/containers/*/networks": ("name", "ip"),
    "docker/containers/*/published_ports": ("container_port", "host_ip", "host_port"),
}
WINDOWS_RECORDS = {
    **COMMON_RECORDS,
    "hardware/processors": ("model", "cores", "logical_processors"),
    "hardware/memory_modules": ("manufacturer", "capacity_bytes", "speed_mhz"),
    "hardware/graphics": ("name",),
    "hardware/pnp_devices": ("instance_id", "bus", "name"),
    "storage/physical_disks": ("serial_number", "wwn", "device_id", "model", "interface", "size_bytes"),
    "storage/volumes": ("drive",),
    "network/adapters": ("name", "mac_address"),
    "network/addresses": ("interface", "address", "prefix_length"),
    "network/dns": ("interface",),  # Inner servers list is priority-ordered.
    "software/installed_programs": ("name", "version", "publisher"),
    "services/running": ("name",),
    "services/listening_tcp": ("port", "ip", "pid"),
    "platform_details/hyper_v_vms": ("id", "name"),
    "platform_details/hyper_v_vms/*/hard_disks": ("controller_type", "controller_number", "controller_location", "path"),
    "platform_details/hyper_v_vms/*/network_adapters": ("name", "mac_address"),
}
LINUX_RECORDS = {
    **COMMON_RECORDS,
    "hardware/pci_devices": ("address",),
    "hardware/usb_devices": ("location", "vendor_id", "product_id"),
    "platform_details/unraid_array/disks": ("slot", "device"),
    "virtualization/virtual_machines": ("id", "name"),
    "virtualization/system_containers": ("id", "name"),
    "virtualization/cluster_guest_configs/nodes": ("node",),
    "virtualization/cluster_guest_configs/nodes/*/virtual_machines": ("id",),
    "virtualization/cluster_guest_configs/nodes/*/system_containers": ("id",),
    "virtualization/resource_mappings/pci/mappings": ("id",),
    "virtualization/resource_mappings/usb/mappings": ("id",),
    "lxc/containers": ("name",),
    "backup/inventory/versions/data": ("Package", "package"),
    "backup/inventory/datastores/data": ("name",),
    "backup/inventory/prune_jobs/data": ("id", "store", "ns"),
    "backup/inventory/garbage_collection/data": ("store", "id"),
    "backup/inventory/verification_jobs/data": ("id",),
    "backup/inventory/sync_jobs/data": ("id",),
    "backup/inventory/remotes/data": ("name",),
    "backup/inventory/datastore_details": ("name",),
    "backup/inventory/datastore_details/*/namespaces/data": ("ns",),
    "backup/inventory/datastore_details/*/groups": ("namespace",),
    "backup/inventory/datastore_details/*/groups/*/data": ("backup-type", "backup-id"),
}
# Do not reorder repeated settings (e.g. LXC mount entries or hooks).
UNIQUE_SETTINGS = {
    "virtualization/virtual_machines/*/settings",
    "virtualization/system_containers/*/settings",
    "virtualization/cluster_guest_configs/nodes/*/virtual_machines/*/settings",
    "virtualization/cluster_guest_configs/nodes/*/system_containers/*/settings",
    "lxc/containers/*/settings",
}
HOST_CONFIG_RECORDS = {
    "files": ("path",),
    "package_metadata/changed_files": ("path",),
    "rom_inventory/items": ("path",),
    "runtime/driver_overrides/current/items": ("pci_address", "driver"),
    "runtime/driver_overrides/persisted/items": ("pci_address", "driver"),
    "runtime/timers/items": ("unit",),
    "runtime/watchdogs": ("device",),
}
SCHEMAS = {
    "homelab-inventory/windows": (WINDOWS_RECORDS, set()),
    "homelab-inventory/linux": (LINUX_RECORDS, {
        "lxc/containers/*/ips",
        "virtualization/cluster_guest_configs/duplicate_vmids",
        # Resource mappings can encode alternatives for the same node;
        # retain their existing priority order.
    }),
    "homelab-inventory/host-config": (HOST_CONFIG_RECORDS, {
        "files/*/packages", "rom_inventory/items/*/packages",
        "package_metadata/verified_packages", "runtime/loaded_modules",
        "runtime/lvm_diff/changed_keys",
    }),
    "homelab-inventory/haos": ({
        "network/interfaces": ("interface",),
        "addons": ("slug", "name"),
    }, {"network/interfaces/*/ipv4/address", "network/interfaces/*/ipv6/address"}),
}
TAILSCALE_RECORDS = {"devices": ("id",)}
TAILSCALE_SCALARS = {
    "devices/*/seen_by",
    *("devices/*/" + field for field in ("addresses", "tags", "allowed_ips", "primary_routes")),
    *("devices/*/observations/*/" + field for field in ("addresses", "tags", "allowed_ips", "primary_routes")),
}
TAILSCALE_FORMATS = {"tailscale-local-inventory-v1", "tailscale-observer-inventory-v2"}

# Preserve the familiar top-level report structure; other mapping keys have
# deterministic lexical order. This is presentation only, not a schema change.
ROOT_FIELDS = (
    "schema_version", "generator", "format", "captured_at_utc", "collected_at",
    "platform", "hostname", "privileges", "target_key", "deployment",
    "collection_source", "coverage", "tailnet", "observer_id", "observer_version",
    "sources", "devices", "metadata", "os", "core", "supervisor", "host",
    "hardware", "storage", "network", "software", "services", "platform_details",
    "backup", "virtualization", "docker", "lxc", "addons", "files",
    "package_metadata", "runtime", "rom_inventory",
)
ROOT_RANK = {key: i for i, key in enumerate(ROOT_FIELDS)}
# Keep identity and probe status visible at the beginning of records.
IDENTITY_FIELDS = ("id", "instance_id", "name", "path", "address", "location",
                   "slot", "drive", "interface", "slug", "key", "status", "output")
IDENTITY_RANK = {key: i for i, key in enumerate(IDENTITY_FIELDS)}


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ValueError("Inventory mapping keys must be strings")
            if key in seen:
                raise ValueError("Duplicate inventory mapping key")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


class ReportDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)

    def ignore_aliases(self, data):
        return True

    def choose_scalar_style(self):
        # PyYAML normally escapes multiline strings with trailing padding.
        # CLI tables often contain that padding; literal blocks remain valid
        # for printable text and preserve it without destroying readability.
        # The round-trip assertion in normalize_yaml guards emitter changes.
        if (self.event.style == "|" and not self.flow_level and
                not self.simple_key_context and
                all(c in "\n\t" or (" " <= c <= "~") or
                    (ord(c) >= 0xA0 and c not in "\u2028\u2029\ufeff" and
                     not 0xD800 <= ord(c) <= 0xDFFF)
                    for c in self.event.value)):
            return "|"
        return super().choose_scalar_style()


def _represent_string(dumper, value):
    return dumper.represent_scalar("tag:yaml.org,2002:str", value,
                                   style="|" if "\n" in value else None)


ReportDumper.add_representer(str, _represent_string)


def _mapping_keys(value, path):
    rank = ROOT_RANK if not path else IDENTITY_RANK
    return sorted(value, key=lambda key: (rank.get(key, len(rank)), key))


def _canonical(value):
    # JSON's deterministic representation resolves equal identity keys without
    # deduplication. YAML-generated timestamps are normally strings; default
    # also covers historical YAML date scalars.
    return json.dumps(value, sort_keys=True, ensure_ascii=True, default=str)


def natural_key(value):
    """Case-insensitive natural order with a deterministic exact-value tie."""
    if value is None:
        return (0, (), "")
    text = str(value)
    try:
        addr = ipaddress.ip_interface(text)
        if "." in text or ":" in text:
            return (1, (addr.version, int(addr.ip), addr.network.prefixlen), text)
    except ValueError:
        pass
    parts = tuple((0, int(p)) if p.isascii() and p.isdigit() else (1, p.casefold())
                  for p in re.split(r"([0-9]+)", text))
    return (2, parts, text)


def sort_strings(items):
    return sorted(items, key=natural_key)


def _match(rules, path):
    for pattern in rules:
        parts = pattern.split("/")
        if len(parts) == len(path) and all(a == "*" or a == b for a, b in zip(parts, path)):
            return pattern
    return None


def _sort_records(rows, fields):
    if not all(isinstance(row, dict) for row in rows):
        return rows
    return sorted(rows, key=lambda row: (
        tuple(natural_key(row.get(key)) for key in fields), _canonical(row)))


def _strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON mapping key")
            result[key] = value
        return result
    def invalid_constant(value):
        raise ValueError("Invalid JSON constant")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def _block_device_json(raw):
    """Sort siblings, not the topology or an ordered list of mountpoints."""
    try:
        value = _strict_json(raw)
        if not isinstance(value, dict) or not isinstance(value.get("blockdevices"), list):
            return raw
        def devices(rows):
            if not all(isinstance(row, dict) and isinstance(row.get("name"), str)
                       for row in rows):
                raise ValueError("Unexpected block device row")
            items = []
            for row in rows:
                entry = {k: row[k] for k in sorted(row)}
                if "children" in entry:
                    if not isinstance(entry["children"], list):
                        raise ValueError("Invalid block device children")
                    entry["children"] = devices(entry["children"])
                items.append(entry)
            return _sort_records(items, ("name", "type"))
        value["blockdevices"] = devices(value["blockdevices"])
        return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False,
                          allow_nan=False) + ("\n" if raw.endswith("\n") else "")
    except (ValueError, TypeError):
        return raw  # Preserve an unsupported/malformed probe verbatim.


# Only known one-row-per-record command outputs, with conservative shape
# checks. Never sort arbitrary logs, configurations, mount trees or routes.
FLAT_ROWS = {
    "hardware/pci": r"[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]\s+.+",
    "hardware/usb": r"Bus \d+ Device \d+: ID [0-9a-fA-F]{4}:[0-9a-fA-F]{4}.*",
    "network/interfaces": r"\S+\s+(?:UP|DOWN|UNKNOWN|LOWERLAYERDOWN|DORMANT|NOTPRESENT|TESTING)(?:\s.*)?",
    "software/system_packages_manual": r"[A-Za-z0-9][A-Za-z0-9+.:_-]*",
    "software/all_debian_packages": r"\S+\s+\S+.*",
    "software/all_unraid_packages": r"\S+",
    "platform_details/installed_plugins": r"\S+",
    "services/systemd_running": r"(?:●\s+)?\S+\.service\s+\S+\s+\S+\s+\S+.*",
    "services/systemd_enabled": r"\S+\.service\s+\S+.*",
}
TABLE_HEADERS = {
    "storage/filesystem_usage": ("Filesystem", lambda row: len(row.split(maxsplit=6)) == 7 and
                                 bool(re.fullmatch(r"\d+%|-", row.split(maxsplit=6)[5])),
                                 lambda row: row.split(maxsplit=6)[6].strip()),
    "storage/zfs_pools": ("NAME", lambda row: len(row.split()) == 5, lambda row: row.split()[0]),
    "storage/zfs_datasets": ("NAME", lambda row: len(row.split()) >= 6, lambda row: row.split()[0]),
    "platform_details/pve_storage": ("Name", lambda row: len(row.split()) == 7, lambda row: row.split()[0]),
    "platform_details/replication_jobs": ("JobID", lambda row: bool(re.match(r"\d+-\d+\s", row)), lambda row: row.split()[0]),
    "network/listening_tcp": ("State", lambda row: row.startswith("LISTEN ") and len(row.split()) >= 5, lambda row: row.split()[3]),
    "network/listening_udp": ("State", lambda row: row.startswith("UNCONN ") and len(row.split()) >= 5, lambda row: row.split()[3]),
}


def _line_output(path, raw):
    if not isinstance(raw, str) or not raw or "\r" in raw:
        return raw
    final_newline = raw.endswith("\n")
    lines = raw[:-1].split("\n") if final_newline else raw.split("\n")
    if path in FLAT_ROWS:
        if not all(re.fullmatch(FLAT_ROWS[path], line) for line in lines):
            return raw
        def identity(line):
            return line.split()[1] if line.startswith("● ") else line.split()[0]
        # lsusb's first token is always Bus, so use the complete row.
        if path == "hardware/usb":
            identity = lambda line: line
        result = sorted(lines, key=lambda line: (natural_key(identity(line)), natural_key(line)))
    elif path in TABLE_HEADERS:
        header, valid, identity = TABLE_HEADERS[path]
        if not lines[0].startswith(header + " ") or not all(valid(line) for line in lines[1:]):
            return raw
        result = [lines[0], *sorted(lines[1:], key=lambda line: (natural_key(identity(line)), natural_key(line)))]
    else:
        return raw
    return "\n".join(result) + ("\n" if final_newline else "")


def normalize_report(report):
    """Return a normalized copy; input values and unknown list ordering survive."""
    if not isinstance(report, dict):
        raise ValueError("Inventory report must be a mapping")
    generator = report.get("generator")
    if generator in SCHEMAS:
        records, scalars = SCHEMAS[generator]
    elif report.get("format") in TAILSCALE_FORMATS and generator is None:
        records, scalars = TAILSCALE_RECORDS, TAILSCALE_SCALARS
    else:
        raise ValueError("Unsupported inventory report format")

    def walk(value, path=()):
        if isinstance(value, dict):
            result = {key: walk(value[key], (*path, key)) for key in _mapping_keys(value, path)}
            if generator == "homelab-inventory/linux" and result.get("status") == "ok" and isinstance(result.get("output"), str):
                section = "/".join(path)
                if section == "storage/block_devices_json":
                    result["output"] = _block_device_json(result["output"])
                else:
                    result["output"] = _line_output(section, result["output"])
            return result
        if not isinstance(value, list):
            return value
        result = [walk(item, (*path, "*")) for item in value]
        rule = _match(records, path)
        if rule is not None:
            return _sort_records(result, records[rule])
        if _match(scalars, path) and all(isinstance(item, str) for item in result):
            return sort_strings(result)
        if generator == "homelab-inventory/linux" and _match(UNIQUE_SETTINGS, path):
            if all(isinstance(row, dict) and isinstance(row.get("key"), str) for row in result):
                keys = [row["key"] for row in result]
                if len(keys) == len(set(keys)):
                    return _sort_records(result, ("key",))
        return result
    return walk(report)


def normalize_yaml(raw):
    report = yaml.load(raw, Loader=StrictLoader)
    normalized = normalize_report(report)
    output = yaml.dump(normalized, Dumper=ReportDumper, sort_keys=False,
                       allow_unicode=True, width=4096, default_flow_style=False)
    if yaml.load(output, Loader=StrictLoader) != normalized:
        raise ValueError("Inventory YAML round-trip changed data")
    return output


def normalize_json(raw):
    report = _strict_json(raw)
    normalized = normalize_report(report)
    if normalized.get("format") not in TAILSCALE_FORMATS:
        raise ValueError("Unsupported JSON inventory format")
    return json.dumps(normalized, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def _report_files(root):
    for directory in ("servers", "workstations", "vms_lxcs", "host-config", "tailscale"):
        folder = root / directory
        if folder.is_symlink():
            raise ValueError(f"Refusing symlink directory: {folder}")
        for path in sorted(folder.rglob("*.json" if directory == "tailscale" else "*.yaml")):
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                raise ValueError(f"Refusing unsafe report path: {path}")
            if path.is_file():
                yield path


def _replace(path, content):
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, temp = tempfile.mkstemp(prefix=".normalize-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def migrate(root, apply=False):
    """Preflight every saved report before optional atomic per-file migration."""
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Inventory root must be a directory")
    changed = []
    count = 0
    for path in _report_files(root):
        count += 1
        raw = path.read_bytes().decode("utf-8")
        result = normalize_json(raw) if path.suffix == ".json" else normalize_yaml(raw)
        if result != raw:
            changed.append((path, raw, result))
    if not count:
        raise ValueError("No inventory reports found")
    for path, raw, result in changed:
        if apply:
            if path.read_bytes().decode("utf-8") != raw:
                raise ValueError(f"Report changed during migration: {path}")
            _replace(path, result)
        print(f"{'NORMALIZED' if apply else 'WOULD NORMALIZE'} {path.relative_to(root)}")
    print(f"{len(changed)}/{count} reports {'normalized' if apply else 'would change'}")
    return len(changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="published inventory directory")
    parser.add_argument("--apply", action="store_true", help="rewrite reports; default is dry-run")
    args = parser.parse_args()
    migrate(args.root, args.apply)


if __name__ == "__main__":
    main()

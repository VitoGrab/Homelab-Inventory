"""Remote host configuration collection, independent of architecture reports."""
import json
import hashlib
import os
import tempfile
from pathlib import Path
import shlex

import yaml

import linux_collection
from host_config_probe import DEFAULT_SCRIPT_ROOTS, safe_path, MAX_SCRIPT_REVIEW
from router_discovery import MAC

SUPPORTED = {"proxmox", "pbs", "debian"}
GENERATOR = "homelab-inventory/host-config"


def eligible(target):
    return (target.get("enabled", True) and target.get("transport", "ssh") == "ssh"
            and target.get("role") not in {"router", "access-point", "switch"}
            and target.get("collector", "linux") == "linux"
            and target.get("platform") in SUPPORTED | {None}
            and target.get("collect_config", True) is not False)


def select_plans(config, targets, hv, registry, selector=None, include_guests=False):
    """Reuse established target/guest identity selection without discovery or starts."""
    if selector:
        direct = [t for name, t in targets.items()
                  if not t.get("parent_guest") and selector in (name, "target:" + name)]
        if direct:
            target = direct[0]
            return [{**target, "key": "target:" + target["name"]}] if (
                eligible(target) and target.get("collect", True)) else []
    if not selector and not include_guests:
        return [{**t, "key": "target:" + name} for name, t in targets.items()
                if not t.get("parent_guest") and eligible(t) and t.get("collect", True)]
    if not selector:
        return [t for t in linux_collection.plans(config, targets, hv, registry) if eligible(t)]
    # Only managed, already observed running guests; never start or discover one.
    aliases = {key for key, guest in hv.get("guests", {}).items()
               if selector in (key, "guest:" + key, guest.get("name"))}
    aliases.update(key for key, guest in config.get("guests", {}).items()
                   if selector in (key, "guest:" + key, guest.get("name"), guest.get("address")))
    aliases.update(t["parent_guest"] for name, t in targets.items()
                   if t.get("parent_guest") and selector == name)
    if len(aliases) != 1:
        return []
    key = next(iter(aliases))
    observed = hv.get("guests", {}).get(key)
    if not observed:
        return []
    return [t for t in linux_collection.plans(config, targets, {"guests": {key: observed}}, registry)
            if t["key"] == "guest:" + key and eligible(t)]


def path_list(value):
    if not isinstance(value, (list, tuple)) or len(value) > 32:
        raise ValueError("Script paths must be an explicit list (max 32)")
    result = []
    for path in value:
        if not safe_path(path) or not path.startswith("/") or path == "/" or str(Path(path)) != path or any(part.startswith(".") for part in Path(path).parts):
            raise ValueError("Unsafe script path")
        if path not in result:
            result.append(path)
    return result


def script_options(config, target, review=False, config_path=None):
    section = config.get("host_config", {})
    if not isinstance(section, dict):
        raise ValueError("host_config must be a mapping")
    roots = path_list(target.get("script_roots", section.get("script_roots", DEFAULT_SCRIPT_ROOTS)))
    allow = section.get("script_content_allowlist", {})
    if not isinstance(allow, dict):
        raise ValueError("script_content_allowlist must be a target-to-paths mapping")
    requested = allow.get(target["key"], allow.get(target["name"], [])) if review else []
    if not isinstance(requested, (list, tuple)) or len(requested) > 32:
        raise ValueError("Script paths must be an explicit list (max 32)")
    exports = {}
    destination_files = set()
    for entry in requested:
        if isinstance(entry, str):
            path, target_dir = entry, None
        elif isinstance(entry, dict) and set(entry) == {"path", "target_dir"}:
            path, target_dir = entry["path"], entry["target_dir"]
            if (not isinstance(target_dir, str) or not target_dir.strip()
                    or any(ord(c) < 32 for c in target_dir) or config_path is None):
                raise ValueError("Invalid local script target_dir")
            # Resolve relative to the selected YAML, not the current directory.
            target_dir = Path(os.path.abspath(Path(config_path).parent / target_dir))
        else:
            raise ValueError("Allowlist entries must be paths or path/target_dir mappings")
        path_list([path])
        if path in exports:
            if exports[path] != target_dir:
                raise ValueError("Conflicting script destinations for one source")
            continue
        if target_dir is not None:
            destination = target_dir / Path(path).name
            if destination in destination_files:
                raise ValueError("Multiple scripts have the same local destination")
            destination_files.add(destination)
        exports[path] = target_dir
    paths = list(exports)
    if review and not paths:
        raise ValueError("No explicitly allowed script content for this target")
    if any(not any(Path(p).is_relative_to(Path(r)) and p != r for r in roots) for p in paths):
        raise ValueError("Script content allowlist must be within configured roots")
    return roots, exports


def checked_report(raw, target, hostname, review_paths=()):
    if len(raw.encode("utf-8")) > linux_collection.MAX_REPORT:
        raise ValueError("Host configuration report exceeds size limit")
    report = json.loads(raw)
    if not isinstance(report, dict) or report.get("generator") != GENERATOR or report.get("hostname") != hostname:
        raise ValueError("Unexpected configuration report identity")
    if report.get("status") == "unsupported":
        return None
    if report.get("schema_version") != "1.1" or report.get("privileges") != "root":
        raise ValueError("Unexpected or unprivileged configuration report")
    if report.get("platform") not in SUPPORTED or not report.get("captured_at_utc"):
        raise ValueError("Invalid configuration report platform or timestamp")
    if target.get("platform") and report["platform"] != target["platform"]:
        raise ValueError("Unexpected configuration report platform")
    for section, kind in (("sources", dict), ("files", list), ("package_metadata", dict),
                          ("runtime", dict), ("rom_inventory", dict)):
        if not isinstance(report.get(section), kind):
            raise ValueError("Missing or invalid configuration section: " + section)
    if any(status not in ("ok", "absent") for status in report["sources"].values()):
        raise ValueError("Incomplete file scan; retaining previous report")
    if report["package_metadata"].get("conffiles_status") != "ok" or report["package_metadata"].get("ownership_status") != "ok":
        raise ValueError("Package metadata unavailable; retaining previous report")
    if report["rom_inventory"].get("package_list_status") not in ("ok", "not_applicable"):
        raise ValueError("ROM package listing unavailable; retaining previous report")
    sources = report.get("script_sources", [])
    if not isinstance(sources, list) or not all(isinstance(x, dict) for x in sources) or set(x.get("path") for x in sources) != set(review_paths) or len(sources) != len(review_paths):
        raise ValueError("Unexpected script content response")
    for item in sources:
        if item.get("status") == "ok":
            data = item.get("content")
            if not isinstance(data, str) or len(data.encode("utf-8")) > MAX_SCRIPT_REVIEW or hashlib.sha256(data.encode("utf-8")).hexdigest() != item.get("sha256"):
                raise ValueError("Invalid script content response")
        elif "content" in item:
            raise ValueError("Unexpected content in failed script response")
    report["target_key"] = target["key"]
    report["deployment"] = {key: target.get(key, "") for key in ("parent_host", "instance_id")}
    return report


def collect(target, secrets, source, open_ssh, run, script_roots=DEFAULT_SCRIPT_ROOTS, review_paths=()):
    """Run the trusted stdlib probe without creating remote files or changing hosts."""
    client = open_ssh(target, secrets)
    timeout = float(target["command_timeout"])
    report_timeout = float(target.get("config_collection_timeout", max(240, timeout)))
    password = None
    prefix = []
    try:
        if target.get("escalation") == "sudo":
            credentials = target["credentials"]
            password = secrets.get(credentials + "_SUDO_PASSWORD") or secrets.get(credentials + "_PASSWORD")
            if not password or any(c in password for c in "\r\n"):
                raise ValueError("Invalid sudo password")
            prefix = ["sudo", "-S", "-p", "", "--"]
        rc, uid = run(client, shlex.join(prefix + ["id", "-u"]), timeout, password)
        if rc or uid != "0":
            raise ValueError("Root privilege probe failed")
        rc, hostname = run(client, "hostname -s", timeout)
        if rc or not linux_collection.SAFE.fullmatch(hostname):
            raise ValueError("Hostname probe failed")
        expected = target.get("expected_hostname") or target["name"]
        if hostname.casefold() != expected.casefold():
            raise ValueError("Remote hostname mismatch")
        if target["key"].startswith("guest:"):
            rc, links = run(client, "ip -j link show", timeout)
            if rc:
                raise ValueError("Guest network identity probe failed")
            macs = {i["address"].upper() for i in json.loads(links)
                    if i.get("link_type") == "ether" and MAC.fullmatch(i.get("address", ""))}
            if not target.get("expected_macs") or not macs.intersection(target["expected_macs"]):
                raise ValueError("Guest MAC mismatch; refusing collection")
        cmd = shlex.join(prefix + ["python3", "-I", "-c", source, "--hostname", hostname,
                                   "--script-roots", json.dumps(script_roots), "--review-paths", json.dumps(review_paths)])
        rc, raw = run(client, cmd, report_timeout, password, max_output=linux_collection.MAX_REPORT)
        if rc:
            raise ValueError(f"Configuration probe failed (exit {rc})")
        return checked_report(raw, target, hostname, review_paths)
    finally:
        client.close()


def report_path(root, target, report):
    folder = root / "host-config"
    if target["key"].startswith("guest:"):
        folder /= "vms_lxcs"
    if target.get("external"):
        folder /= "external"
    name = target.get("report_file") or f"{report['hostname']}-{report['platform']}.yaml"
    if not isinstance(name, str) or not linux_collection.SAFE.fullmatch(name) or not name.endswith(".yaml"):
        raise ValueError("report_file must be a YAML basename")
    path = folder / name
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Configuration report path escapes out_dir")
    return path


def save_report(path, report):
    if "script_sources" in report:
        raise ValueError("Raw script content must never enter the inventory report")
    if path.exists():
        previous = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(previous, dict) or any(previous.get(key) != report.get(key)
               for key in ("generator", "target_key", "hostname", "platform")):
            raise ValueError("Existing configuration report identity mismatch")
    linux_collection.atomic_report(path, yaml.safe_dump(report, sort_keys=False, allow_unicode=True))

def save_script_review(state_dir, target, report, items):
    """Write opt-in source only to gitignored local state, not inventory."""
    base = state_dir / "host-config-script-review" / (report["hostname"] + "-" + report["platform"])
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    if base.is_symlink() or not base.resolve().is_relative_to(state_dir.resolve()):
        raise ValueError("Unsafe script review directory")
    for item in items:
        if item["status"] != "ok":
            continue
        name = item["path"]
        if not safe_path(name) or not name.startswith("/"):
            raise ValueError("Unsafe script review path")
        path = base / name.lstrip("/")
        if not path.resolve().is_relative_to(base.resolve()):
            raise ValueError("Script review path escapes directory")
        # No original executable mode; private text for manual review only.
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".script-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(item["content"].encode("utf-8"))
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return base


def save_script_exports(state_dir, target, report, items, exports, overwrite=False):
    """Export exact allowlisted source; keep legacy and conflicting copies in state."""
    results = []
    for item in items:
        name = item["path"]
        if item["status"] != "ok":
            results.append((name, item["status"], None))
            continue
        target_dir = exports[name]
        if target_dir is None:
            base = save_script_review(state_dir, target, report, [item])
            results.append((name, "review", base / name.lstrip("/")))
            continue
        destination = target_dir / Path(name).name
        # A local path is authorized by YAML only; never use a remote path as
        # a directory, nor follow links into another checkout or system path.
        if target_dir.resolve() != target_dir or destination.is_symlink():
            raise ValueError("Unsafe local script destination")
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        content = item["content"].encode("utf-8")
        if destination.exists():
            if not destination.is_file():
                raise ValueError("Script destination is not a regular file")
            if destination.stat().st_size == len(content) and destination.read_bytes() == content:
                results.append((name, "unchanged", destination))
                continue
            if not overwrite:
                base = save_script_review(state_dir, target, report, [item])
                results.append((name, "conflict", base / name.lstrip("/")))
                continue
        # New source copies are private text, never automatically executable.
        # os.link installs the fully written temporary file without replacing
        # a destination created concurrently.
        fd, temporary = tempfile.mkstemp(prefix=".script-", dir=target_dir)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                if overwrite and destination.exists():
                    if destination.is_symlink() or not destination.is_file():
                        raise ValueError("Unsafe local script destination")
                    os.fchmod(stream.fileno(), destination.stat().st_mode & 0o777)
            if overwrite:
                os.replace(temporary, destination)
            else:
                try:
                    os.link(temporary, destination)
                except FileExistsError:
                    base = save_script_review(state_dir, target, report, [item])
                    results.append((name, "conflict", base / name.lstrip("/")))
                    continue
            results.append((name, "exported", destination))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return results

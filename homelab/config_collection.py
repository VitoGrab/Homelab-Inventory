"""Remote host configuration collection, independent of architecture reports."""
import json
from pathlib import Path
import shlex

import yaml

import linux_collection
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


def checked_report(raw, target, hostname):
    if len(raw.encode("utf-8")) > linux_collection.MAX_REPORT:
        raise ValueError("Host configuration report exceeds size limit")
    report = json.loads(raw)
    if not isinstance(report, dict) or report.get("generator") != GENERATOR or report.get("hostname") != hostname:
        raise ValueError("Unexpected configuration report identity")
    if report.get("status") == "unsupported":
        return None
    if report.get("schema_version") != "1.0" or report.get("privileges") != "root":
        raise ValueError("Unexpected or unprivileged configuration report")
    if report.get("platform") not in SUPPORTED or not report.get("captured_at_utc"):
        raise ValueError("Invalid configuration report platform or timestamp")
    if target.get("platform") and report["platform"] != target["platform"]:
        raise ValueError("Unexpected configuration report platform")
    for section, kind in (("sources", dict), ("files", list), ("package_metadata", dict),
                          ("runtime", dict), ("rom_references", dict)):
        if not isinstance(report.get(section), kind):
            raise ValueError("Missing or invalid configuration section: " + section)
    if any(status not in ("ok", "absent") for status in report["sources"].values()):
        raise ValueError("Incomplete file scan; retaining previous report")
    if report["package_metadata"].get("conffiles_status") != "ok" or report["package_metadata"].get("ownership_status") != "ok":
        raise ValueError("Package metadata unavailable; retaining previous report")
    if report["platform"] == "proxmox" and report["rom_references"].get("status") != "ok":
        raise ValueError("Cluster guest configuration unavailable; retaining previous report")
    report["target_key"] = target["key"]
    report["deployment"] = {key: target.get(key, "") for key in ("parent_host", "instance_id")}
    return report


def collect(target, secrets, source, open_ssh, run):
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
        cmd = shlex.join(prefix + ["python3", "-I", "-c", source, "--hostname", hostname])
        rc, raw = run(client, cmd, report_timeout, password, max_output=linux_collection.MAX_REPORT)
        if rc:
            raise ValueError(f"Configuration probe failed (exit {rc})")
        return checked_report(raw, target, hostname)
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
    if path.exists():
        previous = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(previous, dict) or any(previous.get(key) != report.get(key)
               for key in ("generator", "target_key", "hostname", "platform")):
            raise ValueError("Existing configuration report identity mismatch")
    linux_collection.atomic_report(path, yaml.safe_dump(report, sort_keys=False, allow_unicode=True))

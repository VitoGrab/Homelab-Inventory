"""Read-only Linux collection over verified SSH, with stable local reports."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import tempfile

import yaml
import report_normalization
from router_discovery import MAC

SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
MAX_REPORT = 16 * 1024 * 1024


def output_root(config, config_path):
    raw = config.get("out_dir", "../../homelab/inventory")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("out_dir must be a nonempty path")
    return (config_path.parent / raw).resolve()


def plans(config, targets, hv, registry, since=None, manual=False, transport="ssh"):
    """Select cached guests, optionally requiring fresh discovery observations."""
    result = []
    nested = {t["parent_guest"]: t for t in targets.values() if t.get("parent_guest")}
    vip_addresses = {v["address"] for v in config.get("network", {}).get("virtual_ips", {}).values()}
    for name, target in targets.items():
        if target.get("parent_guest"):
            continue
        if target["enabled"] and target["transport"] == transport and target.get("role") not in ("router", "access-point", "switch"):
            if target.get("collect", True):
                node = hv.get("nodes", {}).get(name, {})
                status = str(node.get("status", "")).upper()
                # Skip only a failure observed during this refresh, never an
                # old cached failure: the host may have returned since then.
                if (since is not None and node.get("last_attempt", "") >= since
                        and status in ("UNREACHABLE", "TIMEOUT", "AUTH_ERROR",
                                       "HOST_KEY_ERROR", "DISCOVERY_ERROR")):
                    print(f"target:{name}: SKIPPED — discovery {status}; retaining last report")
                    continue
                result.append({**target, "key": "target:" + name})
    for key, guest in hv["guests"].items():
        override = config.get("guests", {}).get(key, {})
        if override.get("policy") != "managed" or override.get("collect", True) is False:
            continue
        if since is not None and guest.get("last_seen", "") < since:
            continue
        if (not manual or since is not None) and guest.get("status", "").lower() not in ("running", "started"):
            continue
        if guest.get("macs_stale") or not guest.get("macs"):
            print(f"{key}: SKIPPED — no verified guest MAC configuration")
            continue
        target = {**config.get("defaults", {}), **nested.get(key, {}), **override}
        if target.get("transport", "ssh") != transport or not target.get("enabled", True):
            continue
        name = override.get("name") or guest["name"]
        macs = {m.upper() for m in guest["macs"]}
        nested_target = nested.get(key, {})
        nested_config = config.get("targets", {}).get(nested_target.get("name"), {})
        address = (override.get("address") or nested_config.get("address")
                   or override.get("name") or nested_target.get("name")
                   or guest.get("name"))
        if not address:
            candidates = {}
            for mac in macs:
                iface = registry["interfaces"].get(mac, {})
                for ip, history in iface.get("addresses", {}).items():
                    try:
                        parsed = ipaddress.IPv4Address(ip)
                    except ValueError:
                        continue
                    if not any(parsed in ipaddress.ip_network(n) for n in config["network"]["subnets"]):
                        continue
                    if ip in vip_addresses:
                        continue
                    candidates[ip] = max(candidates.get(ip, ""), history.get("last_seen", ""))
            # Do not silently choose between multiple equally recent addresses.
            ranked = sorted(candidates, key=candidates.get, reverse=True)
            if not ranked or (len(ranked) > 1 and candidates[ranked[0]] == candidates[ranked[1]]):
                print(f"{key}: SKIPPED — no unambiguous address; configure address explicitly")
                continue
            address = ranked[0]
        target.update(name=name, address=address, key="guest:" + key, parent_host=guest["node"],
                      instance_id=key, expected_macs=macs, transport=transport, target_name=nested.get(key, {}).get("name"),
                      parent_host_source="refreshed_discovery" if since is not None else "cached_discovery")
        result.append(target)
    return result


def checked_report(raw, target):
    if len(raw.encode("utf-8")) > MAX_REPORT:
        raise ValueError("Report exceeds size limit")
    report = yaml.safe_load(raw)
    if not isinstance(report, dict) or report.get("generator") != "homelab-inventory/linux" or str(report.get("schema_version")) != "1.4":
        raise ValueError("Unexpected report format")
    for section in ("metadata", "hardware", "storage", "network", "software", "services", "deployment", "virtualization", "docker", "lxc"):
        if not isinstance(report.get(section), dict):
            raise ValueError("Missing report section: " + section)
    if report.get("privileges") != "root" or not report.get("captured_at_utc"):
        raise ValueError("Incomplete or unprivileged report")
    if report["deployment"].get("instance_id", "") != target.get("instance_id", "") or report["deployment"].get("parent_host", "") != target.get("parent_host", ""):
        raise ValueError("Report deployment identity mismatch")
    for field in ("hostname", "platform"):
        if not isinstance(report.get(field), str) or not SAFE.fullmatch(report[field]):
            raise ValueError("Invalid report identity")
    expected = target.get("platform")
    if expected and report["platform"] != {"truenas": "truenas_scale"}.get(expected, expected):
        raise ValueError("Unexpected report platform")
    if report["platform"] == "pbs":
        backup = report.get("backup")
        if not isinstance(backup, dict) or backup.get("status") != "ok":
            raise ValueError("PBS backup inventory missing or failed")
        inventory = backup.get("inventory")
        if not isinstance(inventory, dict) or inventory.get("datastores", {}).get("status") != "ok":
            raise ValueError("PBS datastore inventory missing or failed")
    return report


def report_path(root, target, report):
    folder = root / ("vms_lxcs" if target["key"].startswith("guest:") else "servers")
    if target.get("external"):
        folder /= "external"
    filename = target.get("report_file") or f"{report['hostname']}-{report['platform']}.yaml"
    return select_report_path(root, folder, filename)


def select_report_path(root, folder, filename):
    """Reuse the spelling of an existing case-insensitive basename.

    Never choose between duplicate variants, follow a report symlink, or
    change the spelling of unrelated reports.
    """
    if not isinstance(filename, str) or not SAFE.fullmatch(filename) or not filename.endswith(".yaml"):
        raise ValueError("report_file must be a YAML basename")
    path = folder / filename
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Report path escapes out_dir")
    if folder.is_dir():
        matches = [p for p in folder.iterdir() if p.name.casefold() == filename.casefold()]
        if len(matches) > 1:
            raise ValueError("Case-insensitive report filename collision; reconcile duplicate reports")
        if matches:
            path = matches[0]
            if path.is_symlink() or not path.is_file():
                raise ValueError("Existing report path is not a regular file")
    return path


def same_report_path(first, second):
    if not first:
        return False
    a, b = Path(first), Path(second)
    return a.parent.resolve() == b.parent.resolve() and a.name.casefold() == b.name.casefold()


def verify_power_report_owner(old, target, report, macs):
    """Allow a proven legacy numeric VMID to migrate to a scoped identity.

    The caller has already checked hostname/platform, report path ownership,
    and live placement before publication. A numeric VMID alone is never
    globally unique: require the same recorded node and VMID, and the
    authenticated guest's intersection with its configured live MACs.
    """
    deployment = old.get("deployment") if isinstance(old, dict) else None
    incoming = report.get("deployment")
    scoped = target.get("instance_id")
    parent = target.get("parent_host")
    if (not isinstance(deployment, dict) or not isinstance(incoming, dict)
            or not isinstance(scoped, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*:[1-9][0-9]*", scoped)
            or target.get("key") != "guest:" + scoped
            or incoming.get("instance_id") != scoped
            or not parent or incoming.get("parent_host") != parent):
        raise ValueError("Existing report belongs to another or unscoped guest")
    old_id = deployment.get("instance_id")
    if old_id == scoped:
        # A scoped identity survives legitimate migration between nodes.
        return
    if (type(old_id) not in (str, int) or str(old_id) != scoped.split(":", 1)[1]
            or deployment.get("parent_host") != parent
            or not report.get("generator") or old.get("generator") != report["generator"]
            or not set(macs).intersection(target.get("expected_macs") or ())):
        raise ValueError("Existing report belongs to another or unscoped guest")
    # The next successful atomic publication writes the fully scoped ID;
    # neither the old report nor the registry is changed by this check.


def atomic_report(path, raw):
    # Normalize only verified inventory at the publication boundary. A failure
    # must leave the previous report untouched.
    normalized = report_normalization.normalize_yaml(raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".inventory-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(normalized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def collect(target, secrets, script, open_ssh, run, on_verified=None):
    include_qemu_args = target.get("include_qemu_args", False)
    if type(include_qemu_args) is not bool:
        raise ValueError("include_qemu_args must be boolean")
    client = open_ssh(target, secrets)
    timeout = float(target.get("command_timeout", 30))
    report_timeout = float(target.get("collection_timeout", max(180, timeout)))
    remote = None
    password = None
    prefix = ""
    if target.get("escalation") == "sudo":
        credentials = target["credentials"]
        password = secrets.get(credentials + "_SUDO_PASSWORD") or secrets.get(credentials + "_PASSWORD")
        if not password or any(c in password for c in "\r\n"):
            client.close()
            raise ValueError("Invalid sudo password")
        prefix = "sudo -S -p '' -- "
    try:
        rc, uid = run(client, prefix + "id -u", timeout, password)
        if rc or uid != "0":
            raise ValueError("Root privilege probe failed")
        rc, links = run(client, "ip -j link show", timeout)
        if rc:
            raise ValueError("Network identity probe failed")
        interfaces = json.loads(links)
        macs = {i["address"].upper() for i in interfaces if i.get("link_type") == "ether" and MAC.fullmatch(i.get("address", ""))}
        if target.get("expected_macs") and not macs.intersection(target["expected_macs"]):
            raise ValueError("Guest MAC mismatch; refusing collection")
        rc, host = run(client, "hostname -s", timeout)
        if rc or not SAFE.fullmatch(host):
            raise ValueError("Hostname probe failed")
        expected_host = target.get("expected_hostname")
        if expected_host is None and not target["key"].startswith("guest:"):
            expected_host = target["name"]
        if expected_host and host.casefold() != expected_host.casefold():
            raise ValueError("Remote hostname mismatch")
        rc, remote = run(client, "umask 077; mktemp -d /tmp/homelab-inventory.XXXXXXXX", timeout)
        if rc or not re.fullmatch(r"/tmp/homelab-inventory\.[A-Za-z0-9]+", remote):
            remote = None
            raise ValueError("Remote temporary directory creation failed")
        with client.open_sftp() as sftp:
            sftp.put(str(script), remote + "/collector.sh")
        args = ["bash", remote + "/collector.sh", "--out-dir", remote,
                "--parent-host", target.get("parent_host", ""), "--instance-id", target.get("instance_id", "")]
        if target.get("lxc_path"):
            args += ["--lxc-path", target["lxc_path"]]
        if target.get("full_packages"):
            args.append("--full-packages")
        if target.get("no_docker"):
            args.append("--no-docker")
        if include_qemu_args:
            args.append("--include-qemu-args")
        # No shell interpolation of configuration values; only one generated YAML.
        command = "set -eu; d=" + shlex.quote(remote) + "; trap 'rm -f -- \"$d\"/*.yaml' EXIT; " + shlex.join(args) + " >&2; set -- \"$d\"/*.yaml; [ \"$#\" -eq 1 ] && [ -f \"$1\" ]; cat -- \"$1\""
        rc, raw = run(client, prefix + "bash -c " + shlex.quote(command), report_timeout, password, max_output=MAX_REPORT)
        if rc:
            raise ValueError(f"Collector failed (exit {rc})")
        report = checked_report(raw, target)
        if report["hostname"] != host:
            raise ValueError("Report hostname mismatch")
        if target.get("parent_host_source"):
            source = target["parent_host_source"]
            raw = raw.replace("deployment:\n", f'deployment:\n  parent_host_source: "{source}"\n', 1)
            report["deployment"]["parent_host_source"] = source
        if on_verified is not None:
            on_verified(client, run, timeout)
        return raw, report, macs
    finally:
        if remote:
            try:
                run(client, "rm -f -- " + shlex.quote(remote + "/collector.sh") + "; rmdir -- " + shlex.quote(remote), timeout)
            except Exception:
                pass
        client.close()


def correlate_host(registry, target, macs):
    key = target["key"]
    device = registry["devices"].get(key)
    if not device or device.get("lifecycle") in ("retired", "merged", "replaced"):
        return
    for mac in macs:
        iface = registry["interfaces"].get(mac)
        if not iface or iface.get("lifecycle") in ("retired", "replaced", "merged"):
            continue
        old = iface.get("device_ref")
        if old != key and old is not None and registry["devices"].get(old, {}).get("kind") != "unclassified":
            continue
        iface.update(device_ref=key, manual_device_ref=key)
        if old != key and old in registry["devices"] and not any(i.get("device_ref") == old for i in registry["interfaces"].values()):
            registry["devices"][old].update(lifecycle="merged", merged_into=key)

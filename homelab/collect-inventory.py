#!/usr/bin/env python3
"""Read-only SSH checks and hypervisor discovery."""
import argparse
import fcntl
import json
from datetime import datetime, timezone
import shlex
import os
from pathlib import Path
import re
import socket
import sys
import time

import paramiko
import yaml
from dotenv import dotenv_values
import router_discovery
import arp_discovery
import device_registry
import registry_lifecycle as lifecycle
import state_store
import linux_collection
import windows_collection
import config_collection
import haos_collection
import tailscale_collection
import tailscale_registry
import sqlite3
import subprocess

BASE = Path(__file__).resolve().parent


def load_config(path):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        raise ValueError("Expected a targets mapping")
    defaults = data.get("defaults", {})
    targets = {}
    for name, overrides in data["targets"].items():
        target = {**defaults, **overrides}
        target["address"] = overrides.get("address", name)
        target["name"] = name
        target.setdefault("transport", "ssh")
        target.setdefault("enabled", True)
        if target["transport"] == "winrm":
            target["credentials"] = overrides.get("credentials", "WINDOWS")
            target = windows_collection.normalized_target(target, path, overrides.get("port"))
        if not isinstance(target["address"], str) or not target["address"].strip():
            raise ValueError(f"{name}: invalid address")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", target["credentials"]):
            raise ValueError(f"{name}: invalid credentials prefix")
        if target.get("escalation") not in ("none", "sudo"):
            raise ValueError(f"{name}: unsupported escalation")
        if not 1 <= int(target["port"]) <= 65535:
            raise ValueError(f"{name}: invalid port")
        for key in ("connect_timeout", "command_timeout"):
            if float(target[key]) <= 0:
                raise ValueError(f"{name}: invalid {key}")
        if type(target.get("external", False)) is not bool:
            raise ValueError(f"{name}: external must be boolean")
        if target.get("external"):
            for key, fallback in (("connect_timeout", 20), ("command_timeout", 90)):
                if key not in overrides:
                    target[key] = max(float(target[key]), fallback)
        target["name"] = name
        target.setdefault("transport", "ssh")
        target.setdefault("enabled", True)
        targets[name] = target
    return targets


def read_secrets(path):
    if path.exists():
        if path.stat().st_mode & 0o077:
            raise ValueError("Credentials file must have mode 0600 or stricter")
        return {**dotenv_values(path, interpolate=False), **os.environ}
    return dict(os.environ)


def run_command(client, command, timeout, password=None, max_output=1024 * 1024):
    """Run a bounded command, draining both output streams."""
    channel = client.get_transport().open_session(timeout=timeout)
    try:
        channel.settimeout(timeout)
        channel.exec_command(command)
        if password is not None:
            channel.sendall((password + "\n").encode())
        channel.shutdown_write()
        end = time.monotonic() + timeout
        out, err = bytearray(), bytearray()
        while True:
            if time.monotonic() >= end:
                raise TimeoutError("Command timed out")
            if channel.recv_ready():
                out.extend(channel.recv(32768))
            if channel.recv_stderr_ready():
                err.extend(channel.recv_stderr(32768))
            if len(out) + len(err) > max_output:
                raise ValueError("Diagnostic output exceeded limit")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                return channel.recv_exit_status(), out.decode(errors="replace").strip()
            time.sleep(0.02)
    finally:
        channel.close()


def check_target(target, secrets):
    if not target["enabled"]:
        return "SKIPPED", "Disabled in configuration"
    if target["transport"] == "winrm":
        try:
            hostname, _ = windows_collection.probe({**target, "key": "target:" + target["name"]}, secrets)
            return "OK", f"hostname={hostname!r}, administrator=True; WinRM"
        except windows_collection.WindowsError as exc:
            return exc.status, str(exc)
        except (ValueError, KeyError, TypeError, OSError):
            return "CONFIG_ERROR", "Invalid WinRM configuration or worker failed"
    if target["transport"] != "ssh":
        return "SKIPPED", "Transport not implemented yet: " + target["transport"]
    prefix = target["credentials"]
    username = secrets.get(prefix + "_USERNAME")
    password = secrets.get(prefix + "_PASSWORD")
    if not username or not password:
        return "UNCONFIGURED", "Missing credentials"
    if "\n" in password or "\r" in password:
        return "CONFIG_ERROR", "Multiline passwords are not supported"
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    timeout = float(target["connect_timeout"])
    try:
        client.connect(target["address"], port=int(target["port"]),
                       username=username, password=password,
                       look_for_keys=False, allow_agent=False,
                       timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
        limit = float(target["command_timeout"])
        hostname = None
        for probe in ("hostname", "cat /proc/sys/kernel/hostname", "uname -n"):
            rc, value = run_command(client, probe, limit)
            if rc == 0 and value:
                hostname = value
                break
        escalation = target["escalation"]
        network_device = target.get("role") in ("router", "access-point", "switch")
        if escalation == "sudo":
            rc, uid = run_command(client, "sudo -S -p '' -- id -u", limit,
                                  secrets.get(prefix + "_SUDO_PASSWORD") or password)
        else:
            rc, uid = run_command(client, "id -u", limit)
        if rc != 0 or not uid.isdecimal():
            if not network_device or escalation == "sudo":
                return "PRIVILEGE_ERROR", "UID probe failed"
            uid = "unknown"
        if target.get("role") == "hypervisor" and uid != "0":
            return "PRIVILEGE_ERROR", "Root privileges required"
        if hostname is None:
            if not network_device:
                return "COMMAND_ERROR", "All hostname probes failed"
            hostname = target["name"]
            source = "configured"
        else:
            source = "remote"
        detail = f"hostname={hostname!r}, effective_uid={uid!r}"
        if source == "configured" or uid == "unknown":
            return "OK", detail + f" (SSH authenticated; hostname_source={source}; limited probes)"
        return "OK", detail
    except paramiko.BadHostKeyException:
        return "HOST_KEY_ERROR", "Host key mismatch"
    except paramiko.AuthenticationException:
        return "AUTH_ERROR", "Authentication failed"
    except paramiko.ssh_exception.NoValidConnectionsError:
        return "UNREACHABLE", "SSH connection refused or unavailable"
    except (TimeoutError, socket.timeout):
        return "TIMEOUT", "Connection or command timed out"
    except OSError:
        return "UNREACHABLE", "Network or DNS error"
    except paramiko.SSHException:
        return "SSH_ERROR", "SSH negotiation or host key verification failed"
    finally:
        client.close()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def proxmox_probe(target, secrets):
    """Read local VM/LXC lists and only allowlisted guest network fields."""
    prefix = target["credentials"]
    username = secrets.get(prefix + "_USERNAME")
    password = secrets.get(prefix + "_PASSWORD")
    if not username or not password:
        raise ValueError("Missing credentials")
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    timeout = float(target["connect_timeout"])
    limit = float(target["command_timeout"])
    try:
        client.connect(target["address"], port=int(target["port"]),
                       username=username, password=password,
                       look_for_keys=False, allow_agent=False,
                       timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
        rc, node = run_command(client, "hostname -s", limit)
        if rc != 0 or node != target["name"]:
            raise ValueError("Unexpected Proxmox node name")
        found = {}
        for kind in ("qemu", "lxc"):
            path = shlex.quote(f"/nodes/{node}/{kind}")
            rc, raw = run_command(client, f"pvesh get {path} --output-format json", limit)
            if rc != 0:
                raise ValueError(f"{kind} list failed")
            rows = json.loads(raw)
            if not isinstance(rows, list):
                raise ValueError(f"Invalid {kind} list")
            for row in rows:
                vmid = str(row["vmid"])
                if not vmid.isdecimal() or not row.get("status"):
                    raise ValueError("Invalid guest identity or state")
                key = f"{target['scope']}:{vmid}"
                if key in found:
                    raise ValueError("Duplicate guest ID")
                guest = {"scope": target["scope"], "vmid": int(vmid),
                         "node": node, "kind": kind, "name": row.get("name") or "",
                         "status": row["status"], "last_seen": utc_now()}
                # Filter on the remote side so unrelated config values never leave the host.
                tool = "qm" if kind == "qemu" else "pct"
                command = f"{tool} config {vmid}"
                # Only read network lines after a successful config command.
                # No guest agent, start, stop, or in-guest execution.
                rc, lines = run_command(client,
                    f"cfg=$({command}) || exit $?; printf '%s\\n' \"$cfg\" | sed -n '/^net[0-9][0-9]*:/p'",
                    limit)
                if rc == 0:
                    macs = []
                    for line in lines.splitlines():
                        for mac in re.findall(r"(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", line):
                            macs.append(mac.upper())
                    guest["macs"] = sorted(set(macs))
                else:
                    guest["macs"] = None
                found[key] = guest
        return found
    finally:
        client.close()


def open_discovery_ssh(target, secrets):
    prefix = target["credentials"]
    username = secrets.get(prefix + "_USERNAME")
    password = secrets.get(prefix + "_PASSWORD")
    if not username or not password:
        raise ValueError("Missing credentials")
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    timeout = float(target["connect_timeout"])
    try:
        client.connect(target["address"], port=int(target["port"]),
                       username=username, password=password,
                       look_for_keys=False, allow_agent=False,
                       timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
    except Exception:
        client.close()
        raise
    return client


def guest_record(target, kind, name, status, macs):
    return {"scope": target["name"], "node": target["name"], "kind": kind,
            "name": name, "status": status, "macs": macs, "last_seen": utc_now()}


def extract_macs(text):
    return sorted(set(mac.upper() for mac in re.findall(
        r"(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", text)))


def unraid_probe(target, secrets):
    """Discover libvirt domains and native LXC without entering guests."""
    client = open_discovery_ssh(target, secrets)
    limit = float(target["command_timeout"])
    found, issues = {}, []
    try:
        rc, raw = run_command(client, "LC_ALL=C virsh list --all --uuid", limit)
        if rc != 0:
            issues.append("libvirt list unavailable")
        else:
            for uuid in raw.splitlines():
                uuid = uuid.strip().lower()
                if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uuid):
                    issues.append("Invalid libvirt UUID")
                    continue
                rc1, name = run_command(client, f"LC_ALL=C virsh domname {uuid}", limit)
                rc2, status = run_command(client, f"LC_ALL=C virsh domstate {uuid}", limit)
                rc3, nets = run_command(client, f"LC_ALL=C virsh domiflist {uuid}", limit)
                if rc1 or rc2 or not name or not status:
                    issues.append("Incomplete libvirt domain observation")
                    continue
                key = f"{target['name']}:libvirt:{uuid}"
                state = {"shut off": "stopped"}.get(status.lower(), status.lower())
                found[key] = guest_record(target, "libvirt", name, state,
                                          extract_macs(nets) if rc3 == 0 else None)
        path = target.get("lxc_path")
        path_arg = f" -P {shlex.quote(path)}" if path else ""
        rc, raw = run_command(client, f"LC_ALL=C lxc-ls -1{path_arg}", limit)
        if rc:
            issues.append("LXC list unavailable")
        else:
            for name in raw.splitlines():
                name = name.strip()
                if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or name in (".", ".."):
                    issues.append("Invalid LXC name")
                    continue
                rc, state = run_command(client,
                    f"LC_ALL=C lxc-info -n {shlex.quote(name)}{path_arg} -s", limit)
                match = re.search(r"(?m)^State:\s*(\S+)", state)
                if rc or not match:
                    issues.append("Incomplete LXC state observation")
                    continue
                macs = None
                if path:
                    config = shlex.quote(f"{path}/{name}/config")
                    rc, net = run_command(client,
                        f"test -r {config} && sed -n '/^[[:space:]]*lxc\\.net\\.[0-9][0-9]*\\.hwaddr[[:space:]]*=/p' {config}", limit)
                    if rc == 0:
                        macs = extract_macs(net)
                key = f"{target['name']}:lxc:{name}"
                found[key] = guest_record(target, "lxc", name, match.group(1).lower(), macs)
        return found, issues
    finally:
        client.close()


# Executed on TrueNAS; only selected identity/status/MAC fields leave the host.
TRUENAS_FILTER = """import json, sys
rows = json.load(sys.stdin)
if not isinstance(rows, list):
    raise ValueError("Expected list")
result = []
for row in rows:
    if not isinstance(row, dict):
        raise ValueError("Expected object")
    item = {key: row.get(key) for key in ("id", "name", "type", "uuid")}
    status = row.get("status")
    if isinstance(status, dict):
        status = status.get("state") or status.get("status")
    item["status"] = status
    macs = []
    devices = row.get("devices")
    if isinstance(devices, dict):
        devices = list(devices.values())
    if isinstance(devices, list):
        for device in devices:
            if not isinstance(device, dict):
                continue
            attrs = device.get("attributes") or {}
            for obj in (device, attrs):
                if isinstance(obj, dict):
                    for key in ("mac", "hwaddr"):
                        if isinstance(obj.get(key), str):
                            macs.append(obj[key])
    item["macs"] = macs or None
    result.append(item)
print(json.dumps(result))
"""


def truenas_probe(target, secrets):
    """Support legacy VM middleware and newer instance middleware independently."""
    client = open_discovery_ssh(target, secrets)
    limit = float(target["command_timeout"])
    prefix = target["credentials"]
    sudo_password = secrets.get(prefix + "_SUDO_PASSWORD") or secrets.get(prefix + "_PASSWORD")
    found, issues, successful = {}, [], 0
    try:
        if target["escalation"] == "sudo":
            if not sudo_password or any(c in sudo_password for c in "\r\n"):
                raise ValueError("Invalid sudo password")
            rc, uid = run_command(client, "sudo -S -p '' -- id -u", limit, sudo_password)
            if rc or uid != "0":
                raise ValueError(f"TrueNAS sudo privilege probe failed (exit {rc})")
        for method, kind in (("vm.query", "vm"), ("virt.instance.query", "instance")):
            # Capture only the filtered response, with middleware errors kept remote.
            cmd = ("set -o pipefail; midclt call " + method +
                   " | python3 -c " + shlex.quote(TRUENAS_FILTER))
            cmd = "bash -c " + shlex.quote(cmd)
            password = None
            if target["escalation"] == "sudo":
                if not sudo_password or any(c in sudo_password for c in "\r\n"):
                    raise ValueError("Invalid sudo password")
                cmd = "sudo -S -p '' -- " + cmd
                password = sudo_password
            try:
                rc, raw = run_command(client, cmd, limit, password)
            except TimeoutError:
                issues.append(method + " timed out")
                continue
            if rc:
                issues.append(f"{method} failed (exit {rc})")
                continue
            try:
                rows = json.loads(raw)
            except json.JSONDecodeError:
                issues.append(method + " returned invalid JSON")
                continue
            if not isinstance(rows, list):
                issues.append(method + " returned invalid response type")
                continue
            successful += 1
            for row in rows:
                identity = row.get("id")
                name = row.get("name") or identity
                if not isinstance(identity, (str, int)) or not isinstance(name, str) or not name:
                    issues.append("Invalid TrueNAS guest identity")
                    continue
                status = str(row.get("status") or "unknown").lower()
                macs = row.get("macs")
                guest = guest_record(target, kind, name, status,
                                     extract_macs(" ".join(macs)) if macs else None)
                guest["instance_type"] = row.get("type")
                guest["instance_id"] = str(identity)
                key = f"{target['name']}:{kind}:{identity}"
                if key in found:
                    raise ValueError("Duplicate TrueNAS guest identity")
                found[key] = guest
        if not successful:
            raise ValueError("No TrueNAS virtualization endpoint succeeded: " + "; ".join(issues))
        return found, issues
    finally:
        client.close()


def discover_hypervisors(targets, secrets, config_path):
    """Persist observations without interpreting offline nodes as deletions."""
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    known = config.get("guests", {})
    state_dir = BASE / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    state_path = state_dir / "inventory.sqlite3"
    with (state_dir / "discovery.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Discovery already running", file=sys.stderr)
            return 1
        try:
            state, _, _ = state_store.load(state_dir)
            previous = state["guests"]
            nodes = state["nodes"]
            if not isinstance(previous, dict) or not isinstance(nodes, dict):
                raise ValueError("Invalid discovery state")
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            print(f"Discovery state is unreadable; refusing to overwrite: {exc}", file=sys.stderr)
            return 2
        observations = {}
        conflicts = set()
        failures = False
        adapters = {"proxmox": proxmox_probe, "unraid": unraid_probe, "truenas": truenas_probe}
        for name, target in targets.items():
            adapter = adapters.get(target.get("platform"))
            if not target["enabled"] or adapter is None or target["transport"] != "ssh":
                continue
            try:
                result = adapter(target, secrets)
                guests, issues = (result, []) if isinstance(result, dict) else result
                status = "PARTIAL" if issues else "OK"
                nodes[name] = {"status": status.lower(), "last_success": utc_now(),
                               "guest_count": len(guests), "issues": issues}
                print(f"{name}: {status} — {len(guests)} guests")
                for issue in issues:
                    print(f"  {name}: {issue}")
                if issues and target["platform"] == "unraid":
                    failures = True
                for key, guest in guests.items():
                    if key in observations:
                        conflicts.add(key)
                    observations[key] = guest
            except paramiko.AuthenticationException:
                nodes.setdefault(name, {}).update(status="AUTH_ERROR", last_attempt=utc_now())
                print(f"{name}: AUTH_ERROR")
                failures = True
            except paramiko.BadHostKeyException:
                nodes.setdefault(name, {}).update(status="HOST_KEY_ERROR", last_attempt=utc_now())
                print(f"{name}: HOST_KEY_ERROR")
                failures = True
            except (TimeoutError, socket.timeout):
                nodes.setdefault(name, {}).update(status="TIMEOUT", last_attempt=utc_now())
                print(f"{name}: TIMEOUT — retaining last observations")
                failures = True
            except OSError as exc:
                nodes.setdefault(name, {}).update(status="UNREACHABLE", last_attempt=utc_now())
                print(f"{name}: UNREACHABLE ({type(exc).__name__}) — retaining last observations")
            except (paramiko.SSHException, ValueError, KeyError, TypeError) as exc:
                # Do not expose raw remote output or credentials in diagnostics.
                detail = str(exc) if type(exc) is ValueError and str(exc).startswith(("No TrueNAS virtualization endpoint succeeded", "Invalid sudo password", "Missing credentials", "TrueNAS sudo privilege probe failed")) else type(exc).__name__
                nodes.setdefault(name, {}).update(status="DISCOVERY_ERROR", last_attempt=utc_now(), diagnostic=detail)
                print(f"{name}: DISCOVERY_ERROR ({detail}) — retaining last observations")
                failures = True
        events = []
        for key in sorted(conflicts):
            observations.pop(key, None)
            print(f"CONFLICT: {key} observed on multiple nodes; not updating")
            failures = True
        for key, guest in sorted(observations.items()):
            old = previous.get(key)
            policy = known.get(key, {}).get("policy", "pending")
            guest["policy"] = policy
            if guest["macs"] is None and old:
                guest["macs"] = old.get("macs")
                guest["macs_stale"] = True
            guest["first_seen"] = old.get("first_seen", guest["last_seen"]) if old else guest["last_seen"]
            if old is None and key not in known:
                events.append(f"NEW: {key} {guest['name']} on {guest['node']} ({guest['kind']}, {guest['status']})")
            elif old and old["node"] != guest["node"]:
                events.append(f"MOVED: {key} {old['node']} -> {guest['node']}")
            elif old and old["name"] != guest["name"]:
                events.append(f"RENAMED: {key} {old['name']} -> {guest['name']}")
            previous[key] = guest
            print(f"  {key} {guest['name']} [{guest['kind']}/{guest['status']}/{policy}]")
        # No missing guest is deleted or classified as stopped merely because it was not observed.
        state["last_run"] = utc_now()
        state_store.save_hypervisor(state_dir, state)
        for event in events:
            print(event)
        print(f"Discovery complete: {len(observations)} observed, {len(events)} changes; state={state_path}")
        return int(failures)


def discover_routers(targets, secrets, config_path, collect_clients=False):
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    failed = False
    for name, target in targets.items():
        if not target["enabled"] or not router_discovery.platform_for(target):
            continue
        client = None
        try:
            if collect_clients:
                router_discovery.validated_scope(target, config.get("network", {}))
            client = open_discovery_ssh(target, secrets)
            def run(command):
                return run_command(client, command, float(target["command_timeout"]))
            if collect_clients:
                observations, issues = router_discovery.clients(target, config.get("network", {}), run)
                observations.extend(router_discovery.reverse_dns_observations(observations))
                print(f"{name}: {'PARTIAL' if issues else 'OK'} — {len(observations)} observations")
                print(json.dumps(observations, indent=2))
                for issue in issues:
                    print(f"  {issue}")
                failed |= bool(issues)
            else:
                print(f"{name}: topology diagnostics")
                for key, result in router_discovery.topology(target, run).items():
                    print(f"  [{key}] {result['status']}")
                    if result.get("output"):
                        print(result["output"])
        except (OSError, TimeoutError):
            print(f"{name}: UNREACHABLE or TIMEOUT")
        except paramiko.AuthenticationException:
            print(f"{name}: AUTH_ERROR")
            failed = True
        except paramiko.SSHException:
            print(f"{name}: SSH_ERROR")
            failed = True
        except (ValueError, KeyError, TypeError) as exc:
            print(f"{name}: CONFIG_OR_PROBE_ERROR — {exc}")
            failed = True
        finally:
            if client is not None:
                client.close()
    return int(failed)


def update_registry(targets, secrets, config_path, active=False):
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    network = config.get("network", {})
    device_registry.virtual_addresses(config)
    state_dir = BASE / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    path = state_dir / "inventory.sqlite3"
    with (state_dir / "registry.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Registry already running", file=sys.stderr)
            return 1
        hypervisor, state, archive = state_store.load(state_dir)
        if state.get("schema_version") != 1 or any(not isinstance(state.get(k), dict) for k in ("interfaces", "devices", "virtual_ips", "sources")):
            raise ValueError("Invalid registry state; refusing to overwrite")
        batches = {}
        failed = False
        for name, target in targets.items():
            if not target["enabled"] or not router_discovery.platform_for(target):
                continue
            client = None
            try:
                router_discovery.validated_scope(target, network)
                client = open_discovery_ssh(target, secrets)
                def run(command):
                    return run_command(client, command, float(target["command_timeout"]))
                rows, issues = router_discovery.clients(target, network, run)
                rows.extend(router_discovery.reverse_dns_observations(rows))
                batches["router:" + name] = rows
                print(f"{name}: {'PARTIAL' if issues else 'OK'} — {len(rows)} observations")
                for issue in issues:
                    print("  " + issue)
                failed |= bool(issues)
            except (OSError, TimeoutError, paramiko.SSHException, ValueError, KeyError, TypeError):
                print(f"{name}: PROBE_ERROR — retaining previous observations")
                failed = True
            finally:
                if client is not None:
                    client.close()
        if active:
            interface = network.get("scan_interface")
            try:
                rows = arp_discovery.discover(network, interface)
                batches["active-arp:" + interface] = rows
                print(f"Active ARP: OK — {len(rows)} observations")
            except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                print(f"Active ARP: ERROR — {exc}")
                failed = True
        # The controller cannot reliably observe itself with ARP.
        if network.get("scan_interface"):
            try:
                interface = network["scan_interface"]
                if not router_discovery.IFACE.fullmatch(interface) or interface.startswith("-"):
                    raise ValueError("Invalid local LAN interface")
                links = json.loads(arp_discovery.command(["ip", "-j", "link", "show", "dev", interface]))
                addresses = json.loads(arp_discovery.command(["ip", "-j", "-4", "addr", "show", "dev", interface]))
                mac = links[0]["address"]
                if links[0].get("link_type") != "ether" or not router_discovery.MAC.fullmatch(mac):
                    raise ValueError("Invalid local LAN link")
                batches["controller"] = [{"source": "local-interface", "mac": mac.upper(),
                                            "ip": a["local"], "interface": interface}
                                           for a in addresses[0].get("addr_info", []) if a.get("family") == "inet"]
            except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.TimeoutExpired):
                print("Controller: PROBE_ERROR")
                failed = True
        if not batches:
            print("No network observations collected; registry unchanged")
            return 1
        now = utc_now()
        events = lifecycle.returning(state, archive, batches, now, device_registry.virtual_addresses(config))
        # Restore configured or observed guests from archive only explicitly,
        # not merely because the hypervisor cache retains their old records.
        suppressed = set(archive["devices"])
        hypervisor = {**hypervisor, "guests": {k: v for k, v in hypervisor.get("guests", {}).items()
                                                if "guest:" + k not in suppressed}}
        state["archived_device_keys"] = sorted(suppressed)
        events.extend(device_registry.correlate(state, config, hypervisor, batches, now))
        events.extend(lifecycle.refresh(state, hypervisor, now, config))
        state_store.save_registry(state_dir, state, archive)
        for event in events:
            print(event)
        print(f"Registry: {len(state['interfaces'])} interfaces, {len(state['devices'])} logical records, {len(state['virtual_ips'])} VIPs; state={path}")
        return int(failed)


def registry_command(args):
    config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    state_dir = BASE / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    with (state_dir / "registry.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _, state, archive = state_store.load(state_dir)
        now = utc_now()
        if state.get("schema_version") != 1 or any(not isinstance(state.get(k), dict) for k in ("interfaces", "devices", "sources", "virtual_ips")):
            raise ValueError("Invalid registry state")
        action = args.action
        if action == "registry-list":
            lifecycle.display(archive if args.archive else state, now, config)
            return 0
        if action == "registry-show":
            try:
                kind, key, record = lifecycle.locate(state, args.identifier)
            except ValueError:
                kind, key, record = lifecycle.locate(archive, args.identifier)
            print(json.dumps({"key": key, "kind": kind, **record}, indent=2))
            return 0
        if action == "registry-prune":
            items = lifecycle.candidates(state, config, now)
            for kind, key, reason in items:
                print(f"{kind}: {key} — {reason}")
            print(f"{len(items)} archival candidates")
            if not args.apply:
                print("Preview only. Run registry-prune --apply to archive these records.")
                return 0
            lifecycle.archive_records(state, archive, items, now)
            state_store.save_registry(state_dir, state, archive)
            print(f"Archived {len(items)} records")
            return 0
        if action == "registry-delete" and not args.apply:
            raise ValueError("Permanent deletion requires --apply")
        lifecycle.manual(state, archive, action, args.identifier,
                         getattr(args, "other", None), now, getattr(args, "reason", None))
        state_store.save_registry(state_dir, state, archive)
        print(f"{action}: OK")
        return 0


def collect_linux(args, targets, secrets):
    config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    root = linux_collection.output_root(config, args.config)
    state_dir = BASE / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    with (state_dir / "collection.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        since = utc_now() if args.refresh else None
        hv, registry, archive = state_store.load(state_dir)
        failed = False
        if not args.host:
            if args.refresh:
                failed = bool(discover_hypervisors(targets, secrets, args.config))
                hv, registry, archive = state_store.load(state_dir)
            plans = linux_collection.plans(config, targets, hv, registry, since)
        else:
            selector = args.host
            physical = [t for name, t in targets.items()
                        if not t.get("parent_guest") and selector in (name, "target:" + name)]
            if physical:
                chosen = physical[0]
                if args.refresh:
                    failed = bool(discover_hypervisors({chosen["name"]: chosen}, secrets, args.config))
                    hv, registry, archive = state_store.load(state_dir)
                plans = linux_collection.plans(config, {chosen["name"]: chosen},
                                               {"guests": {}}, registry, since)
            else:
                aliases = {key for key, guest in hv["guests"].items()
                           if selector in (key, "guest:" + key, guest.get("name"))}
                aliases.update(key for key, guest in config.get("guests", {}).items()
                               if selector in (key, "guest:" + key, guest.get("name")))
                aliases.update(key for key, guest in config.get("guests", {}).items()
                               if selector == guest.get("address"))
                aliases.update(t["parent_guest"] for name, t in targets.items()
                               if t.get("parent_guest") and selector == name)
                if len(aliases) != 1:
                    print("Unknown or ambiguous guest selector; use a scoped guest ID")
                    return 1
                key = next(iter(aliases))
                cached = hv["guests"].get(key, {})
                node = cached.get("node")
                if node not in targets:
                    print("Guest owner unknown; run discover first")
                    return 1
                if args.refresh:
                    failed = bool(discover_hypervisors({node: targets[node]}, secrets, args.config))
                    hv, registry, archive = state_store.load(state_dir)
                observed = hv["guests"].get(key)
                if not observed or (since is not None and observed.get("last_seen", "") < since):
                    print("Guest not confirmed on last known owner; run discover if it migrated")
                    return 1
                plans = linux_collection.plans(config, targets, {"guests": {key: observed}}, registry, since, manual=True)
                plans = [p for p in plans if p["key"] == "guest:" + key]
            if not plans:
                print("No eligible running Linux target matched")
                return 1
        completed = 0
        for target in plans:
            key = target["key"]
            if key in archive["devices"] or registry["devices"].get(key, {}).get("lifecycle") == "retired":
                print(f"{key}: SKIPPED — retired or archived")
                continue
            try:
                collector = target.get("collector", "linux")
                ts_direct, ts_tunnels = [], {}
                def probe_tailscale(client, run, timeout):
                    nonlocal ts_direct, ts_tunnels
                    password = None
                    if target.get("tailscale_container") is not None and target.get("escalation") == "sudo":
                        prefix = target["credentials"]
                        password = secrets.get(prefix + "_SUDO_PASSWORD") or secrets.get(prefix + "_PASSWORD")
                    ts_direct, ts_tunnels, issues = tailscale_registry.probe_host(
                        client, run, timeout, registry, target, sudo_password=password)
                    for source, issue in issues:
                        print(f"{key}: Tailscale {source} SKIPPED — {issue}")
                if collector == "haos":
                    raw, report, macs = haos_collection.collect(target, secrets, open_discovery_ssh, run_command)
                elif collector == "linux":
                    raw, report, macs = linux_collection.collect(
                        target, secrets, BASE / "homelab-inventory-linux.sh", open_discovery_ssh, run_command,
                        on_verified=probe_tailscale if args.tailscale else None)
                else:
                    raise ValueError("Unsupported collector: " + str(collector))
                path = linux_collection.report_path(root, target, report)
                with (state_dir / "registry.lock").open("a") as registry_lock:
                    fcntl.flock(registry_lock, fcntl.LOCK_EX)
                    _, registry, archive = state_store.load(state_dir)
                    if key in archive["devices"] or registry["devices"].get(key, {}).get("lifecycle") == "retired":
                        raise ValueError("Device retired during collection")
                    for doc in (registry, archive):
                        for other, device in doc["devices"].items():
                            if other != key and device.get("report_path") == str(path):
                                raise ValueError("Report path belongs to another device")
                    if path.exists():
                        old = yaml.safe_load(path.read_text(encoding="utf-8"))
                        if not isinstance(old, dict) or old.get("hostname") != report["hostname"] or old.get("platform") != report["platform"]:
                            raise ValueError("Existing report identity mismatch")
                    linux_collection.atomic_report(path, raw)
                    ts_identities, ts_issues = tailscale_registry.resolve_host_identities(
                        registry, ts_direct, ts_tunnels)
                    for interface, issue in ts_issues:
                        print(f"{key}: Tailscale {interface} SKIPPED — {issue}")
                    for identity in ts_identities:
                        ts_status, ts_detail = tailscale_registry.bind_verified(
                            registry, archive, identity, target, macs)
                        namespace = f"{identity['suffix']}/{identity['id']}"
                        print(f"{key}: Tailscale {ts_status} — {ts_detail} [{namespace}]")
                    linux_collection.correlate_host(registry, target, macs)
                    if key in registry["devices"]:
                        registry["devices"][key]["report_path"] = str(path)
                        registry["devices"][key]["report_last_success"] = utc_now()
                    state_store.save_registry(state_dir, registry, archive)
                print(f"{key}: OK — {path}")
                completed += 1
            except (OSError, ValueError, KeyError, TypeError, paramiko.SSHException, yaml.YAMLError, sqlite3.Error) as exc:
                if isinstance(exc, paramiko.BadHostKeyException):
                    detail = "HOST_KEY_ERROR — host key mismatch"
                elif isinstance(exc, paramiko.AuthenticationException):
                    detail = "AUTH_ERROR — authentication failed"
                elif isinstance(exc, paramiko.SSHException):
                    message = str(exc)
                    if "not found in known_hosts" in message:
                        detail = "HOST_KEY_ERROR — host not in known_hosts"
                    else:
                        detail = f"SSH_ERROR — {message[:300]}"
                elif isinstance(exc, TimeoutError):
                    detail = "TIMEOUT"
                elif isinstance(exc, OSError):
                    detail = f"{type(exc).__name__}: {str(exc)[:300]}"
                else:
                    detail = str(exc) if type(exc) is ValueError else type(exc).__name__
                print(f"{key}: COLLECTION_ERROR — {target['address']}:{target['port']} — {detail}; retaining last report")
                failed = True
        print(f"Linux collection: {completed}/{len(plans)} reports updated")
        return int(failed)



def collect_windows(args, targets, secrets, check_only=False):
    config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    root = linux_collection.output_root(config, args.config)
    state_dir = BASE / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    with (state_dir / "collection.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        hv, registry, archive = state_store.load(state_dir)
        physical = args.host and any(not t.get("parent_guest") and args.host in (name, "target:" + name)
                                     for name, t in targets.items())
        since = utc_now() if args.refresh and not physical else None
        failed = False
        if since:
            failed = bool(discover_hypervisors(targets, secrets, args.config))
            hv, registry, archive = state_store.load(state_dir)
        plans = windows_collection.select_plans(config, targets, hv, registry, args.config, args.host, since)
        if not plans:
            print("No eligible running Windows target matched; discover running guests first")
            return 1
        completed = 0
        for target in plans:
            key = target["key"]
            if key in archive["devices"] or registry["devices"].get(key, {}).get("lifecycle") in ("retired", "merged", "replaced"):
                print(f"{key}: SKIPPED — retired or archived")
                continue
            try:
                if check_only:
                    hostname, _ = windows_collection.probe(target, secrets)
                    print(f"{key}: OK — hostname={hostname!r}, administrator=True")
                else:
                    raw, report, macs = windows_collection.collect(
                        target, secrets, BASE / "homelab-inventory-windows.ps1")
                    path = windows_collection.report_path(root, target, report)
                    with (state_dir / "registry.lock").open("a") as registry_lock:
                        fcntl.flock(registry_lock, fcntl.LOCK_EX)
                        _, registry, archive = state_store.load(state_dir)
                        if key in archive["devices"] or registry["devices"].get(key, {}).get("lifecycle") in ("retired", "merged", "replaced"):
                            raise ValueError("Device retired during collection")
                        for doc in (registry, archive):
                            for other, device in doc["devices"].items():
                                if other != key and device.get("report_path") == str(path):
                                    raise ValueError("Report path belongs to another device")
                        windows_collection.verify_existing_report(path, report)
                        linux_collection.atomic_report(path, raw)
                        linux_collection.correlate_host(registry, target, macs)
                        if key in registry["devices"]:
                            registry["devices"][key]["report_path"] = str(path)
                            registry["devices"][key]["report_last_success"] = utc_now()
                        state_store.save_registry(state_dir, registry, archive)
                    print(f"{key}: OK — {path}")
                completed += 1
            except windows_collection.WindowsError as exc:
                print(f"{key}: {exc.status} — {exc}; retaining last report")
                failed = True
            except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError, sqlite3.Error) as exc:
                detail = str(exc) if type(exc) is ValueError else type(exc).__name__
                print(f"{key}: COLLECTION_ERROR — {detail}; retaining last report")
                failed = True
        print(f"Windows {'check' if check_only else 'collection'}: {completed}/{len(plans)} successful")
        return int(failed or not completed)


def collect_config(args, targets, secrets):
    """Collect selected host configurations without modifying the device registry."""
    config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    if args.include_script_content and (not args.host or args.include_guests):
        raise ValueError("Script content requires one explicit host selector")
    if args.overwrite_script_content and not args.include_script_content:
        raise ValueError("--overwrite-script-content requires --include-script-content")
    root = linux_collection.output_root(config, args.config)
    state_dir = BASE / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    with (state_dir / "config-collection.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        hv, registry, archive = state_store.load(state_dir)
        plans = config_collection.select_plans(config, targets, hv, registry, args.host, args.include_guests)
        if not plans:
            print("No eligible Debian/Proxmox target matched")
            return 1
        source = (BASE / "host_config_probe.py").read_text(encoding="utf-8")
        completed = failed = 0
        for target in plans:
            key = target["key"]
            if key in archive["devices"] or registry["devices"].get(key, {}).get("lifecycle") == "retired":
                print(f"{key}: SKIPPED — retired or archived")
                continue
            try:
                roots, exports = config_collection.script_options(
                    config, target, args.include_script_content, args.config)
                report = config_collection.collect(target, secrets, source, open_discovery_ssh, run_command, roots, list(exports))
                if report is None:
                    print(f"{key}: SKIPPED — unsupported platform")
                    continue
                review = report.pop("script_sources", [])
                if review:
                    results = config_collection.save_script_exports(
                        state_dir, target, report, review, exports, args.overwrite_script_content)
                    for name, status, destination in results:
                        suffix = f" -> {destination}" if destination else ""
                        if status == "conflict":
                            suffix += " (existing export preserved; incoming copy in state)"
                        print(f"{key}: SCRIPT {status} — {name}{suffix}")
                path = config_collection.report_path(root, target, report)
                config_collection.save_report(path, report)
                completed += 1
                print(f"{key}: OK — {path}")
                roms = report["rom_inventory"]
                for rom in roms["items"]:
                    print(f"{key}: ROM {rom['classification']} — {rom['path']}")
            except (OSError, ValueError, KeyError, TypeError, paramiko.SSHException, yaml.YAMLError) as exc:
                # Do not log raw remote content, commands or exception payloads.
                failed += 1
                print(f"{key}: COLLECTION_ERROR — {type(exc).__name__}; retaining last report")
        print(f"Host configuration collection: {completed}/{len(plans)} reports updated")
        return int(bool(failed))

def archive_reports(args):
    config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    root = linux_collection.output_root(config, args.config)
    state_dir = BASE / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    with (state_dir / "collection.lock").open("a") as lock, (state_dir / "registry.lock").open("a") as registry_lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(registry_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _, registry, archive = state_store.load(state_dir)
        for doc in (registry, archive):
            for key, device in doc["devices"].items():
                if device.get("lifecycle") != "retired" or not device.get("report_path"):
                    continue
                source = Path(device["report_path"]).resolve()
                if not source.is_relative_to(root) or not source.is_file():
                    continue
                relative = source.relative_to(root)
                if relative.parts[0] not in ("servers", "vms_lxcs"):
                    continue
                destination = root / "archive" / relative
                print(f"{key}: {source} -> {destination}")
                if args.apply:
                    if destination.exists():
                        raise ValueError("Archive destination exists: " + str(destination))
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    os.rename(source, destination)
                    device["report_path"] = str(destination)
                    state_store.save_registry(state_dir, registry, archive)
        if not args.apply:
            print("Preview only. Run report-archive --apply to move reports.")
        return 0


def collect_tailscale(args):
    # Reuse the same SSH credentials, verified host keys and bounded command
    # runner as infrastructure discovery. Read credentials only for SSH sources.
    secrets = None

    def remote(source, command):
        nonlocal secrets
        if secrets is None:
            secrets = read_secrets(args.env)
        client = None
        try:
            client = open_discovery_ssh(source, secrets)
            rc, output = run_command(client, command, source["timeout"],
                                     max_output=32 * 1024 * 1024)
            if rc:
                raise ValueError(f"Remote Tailscale command failed (exit {rc})")
            return output
        except paramiko.BadHostKeyException:
            raise ValueError("SSH host key mismatch") from None
        except paramiko.AuthenticationException:
            raise ValueError("SSH authentication failed") from None
        except paramiko.SSHException:
            raise ValueError("SSH connection failed; check known_hosts and connectivity") from None
        finally:
            if client is not None:
                client.close()

    def persist(reports):
        state_dir = BASE / "state"
        state_dir.mkdir(mode=0o700, exist_ok=True)
        with (state_dir / "registry.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with state_store.transaction(state_dir, write=True) as conn:
                hv, registry, archive = state_store.read(conn)
                tailscale_registry.update(registry, reports)
                state_store.validate(hv, registry, archive)
                state_store.write_registry(conn, registry, archive)
        print(f"Tailscale registry: OK — {sum(len(r['devices']) for r in reports.values())} observations stored")

    return tailscale_collection.run(args.config, remote=remote,
                                    on_reports=persist if args.registry else None)


def tailscale_registry_command(args):
    state_dir = BASE / "state"
    if args.action == "registry-tailscale-list":
        _, registry, archive = state_store.load(state_dir)
        tailscale_registry.display(registry, archive)
        return 0
    state_dir.mkdir(mode=0o700, exist_ok=True)
    with (state_dir / "registry.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with state_store.transaction(state_dir, write=True) as conn:
            hv, registry, archive = state_store.read(conn)
            if args.action == "registry-tailscale-bind":
                key = tailscale_registry.bind(registry, archive, args.tailnet,
                                              args.node_id, args.device, args.replace)
                print(f"Tailscale binding: {args.node_id} -> {key}")
            else:
                tailscale_registry.unbind(registry, args.tailnet, args.node_id)
                print(f"Tailscale unbinding: {args.node_id}")
            if args.apply:
                state_store.validate(hv, registry, archive)
                state_store.write_registry(conn, registry, archive)
            else:
                print("Preview only; use --apply to persist.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=BASE / "inventory-targets.yaml")
    parser.add_argument("--env", type=Path, default=BASE / ".env")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("check", "list", "discover", "router-check", "router-discover"):
        sub.add_parser(action).add_argument("--host")
    sub.add_parser("arp-discover").add_argument("--interface", required=True)
    sub.add_parser("registry-update").add_argument("--active", action="store_true")
    sub.add_parser("registry-list").add_argument("--archive", action="store_true")
    sub.add_parser("registry-prune").add_argument("--apply", action="store_true")
    for action in ("registry-show", "registry-retire", "registry-restore", "registry-delete", "registry-replace-mac", "registry-merge"):
        command = sub.add_parser(action)
        command.add_argument("identifier")
        if action in ("registry-replace-mac", "registry-merge"):
            command.add_argument("other")
        if action in ("registry-retire", "registry-replace-mac", "registry-merge"):
            command.add_argument("--reason")
        if action == "registry-delete":
            command.add_argument("--apply", action="store_true")
    collection = sub.add_parser("collect-linux")
    collection.add_argument("--host")
    collection.add_argument("--refresh", action="store_true")
    ts_options = collection.add_mutually_exclusive_group()
    ts_options.add_argument("--tailscale", dest="tailscale", action="store_true",
                            help="Link observed Tailscale self IDs (default)")
    ts_options.add_argument("--no-tailscale", dest="tailscale", action="store_false",
                            help="Disable the Tailscale identity probe and binding")
    collection.set_defaults(tailscale=True)
    for action in ("winrm-check", "collect-windows"):
        command = sub.add_parser(action)
        command.add_argument("--host")
        command.add_argument("--refresh", action="store_true", help="Refresh hypervisor discovery before selecting running guests")
    config_scan = sub.add_parser("collect-config", help="Collect selected local configuration and package drift")
    config_scan.add_argument("--host")
    config_scan.add_argument("--include-guests", action="store_true", help="Include cached, managed running Linux guests")
    config_scan.add_argument("--include-script-content", action="store_true", help="Copy explicitly allowlisted source to configured destinations or gitignored state; requires --host")
    config_scan.add_argument("--overwrite-script-content", action="store_true", help="Allow replacing differing files at explicit script target_dir destinations; requires --include-script-content")
    sub.add_parser("report-archive").add_argument("--apply", action="store_true")
    sub.add_parser("state-migrate")
    sub.add_parser("state-check")
    sub.add_parser("registry-export")
    sub.add_parser("collect-tailscale").add_argument("--registry", action="store_true")
    sub.add_parser("registry-tailscale-list")
    for action in ("registry-tailscale-bind", "registry-tailscale-unbind"):
        command = sub.add_parser(action)
        command.add_argument("tailnet")
        command.add_argument("node_id")
        if action == "registry-tailscale-bind":
            command.add_argument("device")
            command.add_argument("--replace", action="store_true")
        command.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.action.startswith("registry-tailscale-"):
        try:
            return tailscale_registry_command(args)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            print(f"Tailscale registry: ERROR — {exc}", file=sys.stderr)
            return 1
    if args.action == "collect-tailscale":
        try:
            return collect_tailscale(args)
        except (OSError, ValueError, yaml.YAMLError, sqlite3.Error) as exc:
            print(f"Tailscale: ERROR — {exc}", file=sys.stderr)
            return 1
    if args.action in ("state-migrate", "state-check", "registry-export"):
        try:
            if args.action == "registry-export":
                hv, registry, archive = state_store.load(BASE / "state")
                print(json.dumps({"hypervisor": hv, "registry": registry, "archive": archive}, indent=2))
            else:
                print(json.dumps(state_store.verify(BASE / "state"), indent=2))
            return 0
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            print(f"State: ERROR — {exc}", file=sys.stderr)
            return 1
    if args.action.startswith("registry-") and args.action != "registry-update":
        try:
            return registry_command(args)
        except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError, sqlite3.Error) as exc:
            print(f"Registry: ERROR — {exc}", file=sys.stderr)
            return 1
    if args.action == "report-archive":
        try:
            return archive_reports(args)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, yaml.YAMLError) as exc:
            print(f"Archive: ERROR — {exc}", file=sys.stderr)
            return 1
    if args.action == "arp-discover":
        try:
            config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
            observations = arp_discovery.discover(config.get("network", {}), args.interface)
            print(f"Active ARP: OK — {len(observations)} observations")
            print(json.dumps(observations, indent=2))
            return 0
        except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError, TimeoutError, subprocess.TimeoutExpired) as exc:
            print(f"Active ARP: ERROR — {exc}", file=sys.stderr)
            return 1
    try:
        targets = load_config(args.config)
        if getattr(args, "host", None) and args.action not in ("collect-linux", "collect-config", "collect-windows", "winrm-check"):
            if args.host not in targets:
                parser.error("Unknown target: " + args.host)
            targets = {args.host: targets[args.host]}
        if args.action == "list":
            for name, target in targets.items():
                print(f"{name}: {target['address']}:{target['port']} ({target['role']})")
            return 0
        secrets = read_secrets(args.env)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError, sqlite3.Error):
        print("Invalid configuration or credentials file permissions", file=sys.stderr)
        return 2
    if args.action in ("collect-windows", "winrm-check"):
        try:
            return collect_windows(args, targets, secrets, args.action == "winrm-check")
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, yaml.YAMLError) as exc:
            detail = str(exc) if type(exc) is ValueError else type(exc).__name__
            print(f"Windows collection: ERROR — {detail}", file=sys.stderr)
            return 1
    if args.action == "collect-config":
        try:
            return collect_config(args, targets, secrets)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, yaml.YAMLError) as exc:
            print(f"Host configuration collection: ERROR — {type(exc).__name__}", file=sys.stderr)
            return 1
    if args.action == "collect-linux":
        try:
            return collect_linux(args, targets, secrets)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, yaml.YAMLError) as exc:
            print(f"Collection: ERROR — {exc}", file=sys.stderr)
            return 1
    if args.action == "registry-update":
        try:
            return update_registry(targets, secrets, args.config, args.active)
        except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError, sqlite3.Error) as exc:
            print(f"Registry: ERROR — {exc}", file=sys.stderr)
            return 1
    if args.action in ("router-check", "router-discover"):
        return discover_routers(targets, secrets, args.config, args.action == "router-discover")
    if args.action == "discover":
        try:
            return discover_hypervisors(targets, secrets, args.config)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            print(f"Discovery: ERROR — {exc}", file=sys.stderr)
            return 1
    failed = False
    for name, target in targets.items():
        status, detail = check_target(target, secrets)
        print(f"{name}: {status} — {detail}", flush=True)
        if status not in ("OK", "UNREACHABLE", "TIMEOUT", "SKIPPED"):
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

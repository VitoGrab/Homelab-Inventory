"""Explicit graceful shutdown, separate from ordinary inventory and auto refresh."""
import json
import re
import shlex
import socket
import time

import paramiko

import guest_power
import inventory_config
import host_wake
import host_wait
import linux_collection
import windows_collection


class UnverifiedShutdown(Exception):
    """The request may have been delivered; never automatically redispatch it."""


def enabled(config):
    policy = inventory_config.power_section(config, "host_shutdown")
    if not isinstance(policy, dict) or set(policy) - {"enabled", "timeout"}:
        raise ValueError("Invalid host_shutdown policy")
    if type(policy.get("enabled", False)) is not bool:
        raise ValueError("power.host_shutdown_enabled must be boolean")
    host_wait.timeout_value(policy.get("timeout"), 180)
    if not policy.get("enabled", False):
        raise ValueError("power.host_shutdown_enabled is false; no shutdown permitted")


def physical_target(config, targets, name, via, registry, archive):
    enabled(config)
    if name not in targets:
        raise ValueError("Unknown shutdown target; use an exact physical key or scoped Proxmox guest ID")
    target = targets[name]
    if (target.get("enabled") is not True or target.get("parent_guest")
            or target.get("role") in ("router", "access-point", "switch")):
        raise ValueError("Shutdown target must be an enabled direct OS host")
    key = "target:" + name
    if key in archive.get("devices", {}) or registry.get("devices", {}).get(key, {}).get("lifecycle") in guest_power.TERMINAL:
        raise ValueError("Retired or archived device")
    policy = target.get("shutdown", {})
    if not isinstance(policy, dict) or set(policy) - {"enabled", "timeout"} or policy.get("enabled") is not True:
        raise ValueError("Physical shutdown requires target shutdown.enabled: true")
    transport = target.get("transport")
    if transport not in ("ssh", "winrm") or via not in (None, transport):
        raise ValueError("Physical shutdown requires the target's configured SSH or WinRM transport")
    if target.get("platform") == "proxmox" and transport != "ssh":
        raise ValueError("Proxmox host shutdown requires SSH")
    expected = target.get("expected_hostname") or target["name"]
    prevent_controller_shutdown(expected)
    target = {**target, "key": key, "expected_hostname": expected,
              "shutdown_timeout": host_wait.timeout_value(policy.get("timeout"),
                  host_wait.timeout_value(inventory_config.power_section(config, "host_shutdown").get("timeout"), 180))}
    # Reuse the explicitly verified wired MAC when a WOL policy exists.
    if "wake" in target:
        wake = target["wake"]
        if not isinstance(wake, dict) or wake.get("method") != "wol":
            raise ValueError("Invalid WOL identity for shutdown target")
        target["expected_macs"] = {host_wake.normalize_mac(wake.get("mac"))}
    return target


def prevent_controller_shutdown(*names):
    local = socket.gethostname().split(".")[0].casefold()
    if any(isinstance(n, str) and n.split(".")[0].casefold() == local for n in names):
        raise ValueError("Refusing to shut down the inventory controller itself")


def expected_macs(target):
    raw = target.get("expected_macs", set())
    if not isinstance(raw, (list, tuple, set)) or any(not isinstance(m, str) or not host_wake.MAC.fullmatch(m) for m in raw):
        raise ValueError("Invalid shutdown MAC identity")
    return {host_wake.normalize_mac(m) for m in raw}


def windows_shutdown(target, secrets, run=None, probe=None, force=False):
    """Authenticate first, and re-check identity inside the mutating PS script."""
    run = run or windows_collection.execute
    probe = probe or windows_collection.probe
    macs = expected_macs(target)
    hostname, observed = probe({**target, "expected_macs": macs}, secrets)
    prevent_controller_shutdown(hostname)
    if macs and not macs.intersection(observed):
        raise ValueError("Shutdown target MAC mismatch")
    literal = windows_collection.ps_literal
    expected = ", ".join(literal(m) for m in sorted(macs))
    script = r"""
$ErrorActionPreference = 'Stop'
$p = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'BLOCKED_PRIVILEGE'; return
}
""" + f"""
if ($env:COMPUTERNAME -ine {literal(hostname)}) {{
    Write-Output 'BLOCKED_IDENTITY'; return
}}
$expectedMacs = @({expected})
""" + r"""
if ($expectedMacs.Count -gt 0) {
    $observedMacs = @(Get-NetAdapter -ErrorAction Stop | ForEach-Object {
        ([string]$_.MacAddress).Replace('-', ':').ToUpperInvariant()
    })
    if (-not @($expectedMacs | Where-Object { $observedMacs -contains $_ }).Count) {
        Write-Output 'BLOCKED_IDENTITY'; return
    }
}
# Invoke the local native shutdown executable through PowerShell. A zero
# timeout is essential: nonzero Windows shutdown timeout implies /f.
$shutdownArgs = '/s /t 0'
""" + ("$shutdownArgs += ' /f'\n" if force else "") + r"""
$process = $null
try {
    # Capture native streams without PowerShell turning stderr into PSRP
    # error records (which would discard the diagnostic output).
    $si = [System.Diagnostics.ProcessStartInfo]::new()
    $si.FileName = [IO.Path]::Combine($env:SystemRoot, 'System32', 'shutdown.exe')
    $si.Arguments = $shutdownArgs
    $si.UseShellExecute = $false
    $si.CreateNoWindow = $true
    $si.RedirectStandardOutput = $true
    $si.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $si
    if (-not $process.Start()) {
        Write-Output 'SHUTDOWN_NOT_EXECUTED'; return
    }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(15000)) {
        Write-Output 'SHUTDOWN_RESULT_UNKNOWN'; return
    }
    $code = $process.ExitCode
    if ($code -eq 0) {
        Write-Output 'SHUTDOWN_REQUESTED'
    } else {
        # Windows often includes a numeric system error at the end of its
        # localized message. Export codes only, not text or session details.
        $nativeText = $stdoutTask.Result + "`n" + $stderrTask.Result
        $match = [regex]::Match($nativeText, '\((\d{1,5})\)\s*$')
        $win32 = if ($match.Success) { $match.Groups[1].Value } else { $code }
        Write-Output ("SHUTDOWN_REJECTED exit={0} win32={1}" -f $code, $win32)
    }
} catch {
    Write-Output 'SHUTDOWN_RESULT_UNKNOWN'
} finally {
    if ($null -ne $process) { $process.Dispose() }
}
"""
    try:
        result = run(target, secrets, script, float(target["command_timeout"])).strip()
    except windows_collection.WindowsError as exc:
        # A dropped session may indicate shutdown, not a failed request.
        if exc.status in ("AUTH_ERROR", "TLS_ERROR", "UNCONFIGURED", "CONFIG_ERROR"):
            raise
        raise UnverifiedShutdown("WinRM did not confirm the shutdown request") from None
    if result in ("BLOCKED_IDENTITY", "BLOCKED_PRIVILEGE", "SHUTDOWN_REJECTED", "SHUTDOWN_NOT_EXECUTED"):
        raise ValueError(result)
    rejected = re.fullmatch(r"SHUTDOWN_REJECTED exit=(-?\d{1,10}) win32=(-?\d{1,10})", result)
    if rejected:
        code = int(rejected[2])
        hints = {
            1191: "other users are logged on; use --force only after checking unsaved work",
            5: "access denied; inspect the shutdown user right",
            1314: "required shutdown privilege not held",
            1115: "shutdown already in progress",
            1190: "shutdown already scheduled",
        }
        detail = hints.get(code, "Windows rejected the request")
        raise ValueError(f"SHUTDOWN_REJECTED (exit={rejected[1]}, Win32={code}): {detail}")
    if result != "SHUTDOWN_REQUESTED":
        raise UnverifiedShutdown("Unexpected WinRM shutdown response")


# Standalone helper executed only on the already authenticated PVE node.
# Check local guest status and vote arithmetic immediately before shutdown.
# No quorum changes, forced stops, or implicit guest shutdown/migration.
PVE_GUARD = r'''
import json, os, re, socket, subprocess, sys
from pathlib import Path

def fail(reason):
    print("BLOCKED: " + reason, flush=True)
    sys.exit(2)

def run(argv):
    return subprocess.check_output(argv, stderr=subprocess.DEVNULL, timeout=30, env={**os.environ, "LC_ALL": "C"}).decode()

def get(path):
    data = json.loads(run(["pvesh", "get", path, "--output-format", "json"]))
    if not isinstance(data, list):
        fail("invalid PVE status response")
    return data

def check_quorum(raw):
    def one(pattern):
        found = re.findall(pattern, raw, re.MULTILINE)
        if len(found) != 1:
            fail("cannot verify cluster vote count")
        return int(found[0])
    if not re.search(r"^Quorate:\s+Yes\s*$", raw, re.MULTILINE):
        fail("cluster is not quorate")
    if re.search(r"\bQdevice\b", raw, re.IGNORECASE):
        fail("qdevice vote change requires manual quorum review")
    total = one(r"^Total votes:\s+(\d+)\s*$")
    required = one(r"^Quorum:\s+(\d+)\s*$")
    votes = one(r"^\s*0x[0-9a-fA-F]+\s+(\d+)\s+.+?\s+\(local\)\s*$")
    if required <= 0 or votes <= 0 or total < votes or total - votes < required:
        fail("shutdown would remove cluster quorum")

def preflight(node):
    if os.geteuid() != 0 or socket.gethostname().split(".")[0] != node:
        fail("PVE node identity or privileges mismatch")
    local = set()
    for kind, prefix in (("qemu", "vm"), ("lxc", "ct")):
        for row in get("/nodes/" + node + "/" + kind):
            vmid = row.get("vmid")
            if type(vmid) is not int or vmid < 100:
                fail("invalid local guest identity")
            local.add("%s:%d" % (prefix, vmid))
            if row.get("status") != "stopped" or row.get("lock"):
                fail("local guest %d is not confirmed stopped and unlocked" % vmid)
    if any(row.get("sid") in local for row in get("/cluster/ha/resources")):
        fail("local HA guest requires manual review")
    if Path("/etc/pve/corosync.conf").exists():
        check_quorum(run(["pvecm", "status"]))
    elif len(get("/nodes")) != 1:
        fail("cannot confirm standalone PVE host")

if __name__ == "__main__":
    try:
        preflight(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        fail("cannot verify local guests or quorum")
    # shutdown returns an acknowledgement, not physical power state.
    sys.exit(subprocess.run(["shutdown", "-h", "now"], stderr=subprocess.DEVNULL,
                            timeout=30).returncode)
'''


def ssh_shutdown(target, secrets, connect, run):
    """Use one verified SSH transport; no commands are taken from YAML."""
    macs = expected_macs(target)
    expected = target.get("expected_hostname")
    if not expected and not target["key"].startswith("guest:"):
        expected = target["name"]
    if expected and not linux_collection.SAFE.fullmatch(expected):
        raise ValueError("Invalid expected SSH hostname")
    if target["key"].startswith("guest:") and not macs:
        raise ValueError("No verified guest MAC configuration")
    if target.get("collector", "linux") != "linux" or target.get("platform") == "windows":
        raise ValueError("SSH shutdown currently supports Linux hosts; use hypervisor for other guests")
    password = None
    prefix = []
    if target.get("escalation", "none") == "sudo":
        credentials = target["credentials"]
        password = secrets.get(credentials + "_SUDO_PASSWORD") or secrets.get(credentials + "_PASSWORD")
        if not password or any(c in password for c in "\r\n"):
            raise ValueError("Invalid SSH sudo credentials")
        prefix = ["sudo", "-S", "-p", "", "--"]
    elif target.get("escalation", "none") != "none":
        raise ValueError("Unsupported SSH escalation")
    timeout = float(target["command_timeout"])
    client = connect(target, secrets)
    try:
        rc, hostname = run(client, "hostname -s", timeout)
        if rc or not linux_collection.SAFE.fullmatch(hostname) or (expected and hostname.casefold() != expected.casefold()):
            raise ValueError("Shutdown target hostname mismatch")
        prevent_controller_shutdown(hostname)
        if macs:
            rc, raw = run(client, "ip -j link show", timeout)
            if rc:
                raise ValueError("Shutdown target network identity unavailable")
            observed = {m["address"].upper() for m in json.loads(raw)
                        if m.get("link_type") == "ether" and host_wake.MAC.fullmatch(m.get("address", ""))}
            if not macs.intersection(observed):
                raise ValueError("Shutdown target MAC mismatch")
        rc, uid = run(client, shlex.join(prefix + ["id", "-u"]), timeout, password)
        if rc or uid != "0":
            raise ValueError("Root privilege is required for shutdown")
        pve = target.get("platform") == "proxmox"
        argv = ["python3", "-I", "-c", PVE_GUARD, hostname] if pve else ["shutdown", "-h", "now"]
        try:
            rc, raw = run(client, shlex.join(prefix + argv), max(180, timeout) if pve else max(30, timeout), password)
        except (OSError, paramiko.SSHException, EOFError):
            raise UnverifiedShutdown("SSH disconnected before confirming the shutdown request") from None
        if pve and rc == 2 and raw.startswith("BLOCKED: "):
            raise ValueError(raw)
        if rc == -1:
            raise UnverifiedShutdown("SSH channel closed before acknowledging the shutdown request")
        if rc:
            raise ValueError("Graceful SSH shutdown command failed")
    finally:
        client.close()


def reverse_dependents(key, dependencies):
    """All transitive consumers, even if a direct dependency is stopped."""
    found = {key}
    while True:
        expanded = found | {k for k, deps in dependencies.items() if found.intersection(deps)}
        if expanded == found:
            return found - {key}
        found = expanded


def confirm_guest_stopped(adapter, key, initial, timeout):
    deadline = time.monotonic() + timeout
    while True:
        after = adapter.snapshot().get(key)
        if not after or not guest_power.same_identity(initial, after):
            raise UnverifiedShutdown("Guest identity or ownership changed after shutdown request")
        if after["state"] == "stopped":
            return
        if after["state"] != "running" or after.get("token") != initial.get("token"):
            raise UnverifiedShutdown("Guest runtime changed after shutdown request")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise UnverifiedShutdown("Hypervisor did not confirm stopped state before deadline")
        time.sleep(min(2, remaining))

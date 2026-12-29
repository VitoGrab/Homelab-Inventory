"""Read-only Windows inventory over WinRM (PowerShell Remoting Protocol)."""
import ipaddress
import json
import math
import multiprocessing
from pathlib import Path
import re

import yaml

import linux_collection
from router_discovery import MAC


IDENTITY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$p = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
[ordered]@{
    hostname = $env:COMPUTERNAME
    administrator = $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    macs = @(Get-NetAdapter -ErrorAction Stop | ForEach-Object { [string]$_.MacAddress })
} | ConvertTo-Json -Compress
"""


class WindowsError(Exception):
    """Fixed status and detail; never expose raw authentication exceptions."""
    def __init__(self, status, detail):
        self.status = status
        super().__init__(detail)


def host_certificate(directory, hostname, config_path):
    if not isinstance(directory, str) or not directory.strip():
        raise ValueError("Invalid WinRM certs_dir")
    if not hostname:
        raise ValueError("WinRM certs_dir requires an expected hostname; configure expected_hostname")
    folder = (Path(config_path).parent / Path(directory).expanduser()).resolve()
    name = hostname + "-winrm.pem"
    # Preserve the exact existing spelling; reject ambiguous case variants.
    matches = ([p for p in folder.iterdir() if p.name.casefold() == name.casefold()]
               if folder.is_dir() else [])
    if len(matches) > 1:
        raise ValueError("Ambiguous WinRM host certificate filename")
    return str(matches[0] if matches else folder / name)


def normalized_target(target, config_path, explicit_port=None, global_options=None):
    target = dict(target)
    options = target.get("winrm", {})
    shared = {} if global_options is None else global_options
    if not isinstance(shared, dict) or set(shared) - {"scheme", "certs_dir"}:
        raise ValueError("Invalid global winrm options")
    if not isinstance(options, dict) or set(options) - {"scheme", "port", "account", "ca_cert"}:
        raise ValueError("Invalid winrm options")
    if "certs_dir" in shared and (not isinstance(shared["certs_dir"], str) or not shared["certs_dir"].strip()):
        raise ValueError("Invalid WinRM certs_dir")
    scheme = options.get("scheme", shared.get("scheme", "https"))
    account = options.get("account", "explicit")
    if scheme not in ("https", "http") or account not in ("explicit", "local", "microsoft"):
        raise ValueError("Invalid WinRM scheme or account")
    if scheme == "http" and account == "microsoft":
        raise ValueError("Microsoft account requires verified WinRM HTTPS")
    port = options.get("port", explicit_port if explicit_port is not None else (5986 if scheme == "https" else 5985))
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid WinRM port")
    address = target["address"]
    if not isinstance(address, str) or not address:
        raise ValueError("Invalid WinRM target address")
    try:
        ipaddress.ip_address(address)
    except ValueError:
        if not linux_collection.SAFE.fullmatch(address):
            raise ValueError("Invalid WinRM target address")
    cert = options.get("ca_cert")
    if cert is not None:
        if scheme != "https" or not isinstance(cert, str) or not cert.strip():
            raise ValueError("Invalid WinRM CA certificate path")
        cert = str((Path(config_path).parent / Path(cert).expanduser()).resolve())
    elif "ca_cert" not in options and scheme == "https" and "certs_dir" in shared:
        cert = host_certificate(shared["certs_dir"], expected_hostname(target), config_path)
    target.update(port=port, winrm={"scheme": scheme, "port": port, "account": account, "ca_cert": cert},
                  platform="windows")
    if target.get("escalation", "none") != "none":
        raise ValueError("WinRM does not support sudo or interactive elevation")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", target["credentials"]):
        raise ValueError("Invalid WinRM credentials prefix")
    for field in ("connect_timeout", "command_timeout", "collection_timeout"):
        if field in target and (not math.isfinite(float(target[field])) or float(target[field]) <= 0):
            raise ValueError("Invalid WinRM timeout")
    return target


def expected_hostname(target):
    value = target.get("expected_hostname")
    if value is None:
        if not target.get("key", "").startswith("guest:"):
            value = target["name"]
        else:
            addr = target["address"]
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                value = addr.split(".")[0]
    if value is not None and (not isinstance(value, str) or not linux_collection.SAFE.fullmatch(value)):
        raise ValueError("Invalid expected Windows hostname")
    return value


def connection_options(target, secrets):
    prefix = target["credentials"]
    username = secrets.get(prefix + "_USERNAME")
    password = secrets.get(prefix + "_PASSWORD")
    if not username or not password:
        raise WindowsError("UNCONFIGURED", "Missing WinRM credentials")
    if not isinstance(username, str) or not isinstance(password, str) or any(c in username + password for c in "\r\n\x00"):
        raise WindowsError("CONFIG_ERROR", "Invalid WinRM credentials format")
    options = target["winrm"]
    # New configurations use the exact qualified username stored with the
    # credentials. Retain the old YAML account mode only for compatibility.
    account = options["account"]
    if account == "microsoft":
        if username.casefold().startswith("microsoftaccount\\"):
            username = username.split("\\", 1)[1]
        if not re.fullmatch(r"[^\s@\\]+@[^\s@\\]+", username):
            raise WindowsError("CONFIG_ERROR", "Microsoft account needs an email address")
        username = "MicrosoftAccount\\" + username
    elif account == "local" and "\\" not in username:
        hostname = expected_hostname(target)
        if not hostname or "@" in username:
            raise WindowsError("CONFIG_ERROR", "Local account requires a known hostname and username")
        username = hostname + "\\" + username
    ssl = options["scheme"] == "https"
    if not ssl:
        hostname = expected_hostname(target)
        domain, _, user = username.partition("\\")
        if not hostname or not user or "@" in user or domain.casefold() not in (hostname.casefold(), "."):
            raise WindowsError("CONFIG_ERROR", "HTTP WinRM is restricted to local accounts")
    cert = options.get("ca_cert")
    if cert is not None and not Path(cert).is_file():
        raise WindowsError("CONFIG_ERROR", "Configured WinRM CA certificate not found")
    return {"username": username, "password": password, "ssl": ssl, "port": target["port"],
            "auth": "ntlm", "cert_validation": cert or True, "encryption": "auto" if ssl else "always",
            "no_proxy": True, "reconnection_retries": 0,
            "connection_timeout": max(1, math.ceil(float(target["connect_timeout"]))),
            "operation_timeout": 20, "read_timeout": 30}


def _worker(connection, address, options, script):
    try:
        from pypsrp.client import Client
        from pypsrp.exceptions import AuthenticationError, WSManFaultError
        from requests.exceptions import SSLError, Timeout, ConnectionError
        try:
            with Client(address, **options) as client:
                raw, _, had_errors = client.execute_ps(script)
            if had_errors:
                result = ("COMMAND_ERROR", "Remote PowerShell reported an error")
            elif not isinstance(raw, str) or len(raw.encode("utf-8")) > linux_collection.MAX_REPORT:
                result = ("COMMAND_ERROR", "Invalid or oversized remote output")
            else:
                result = ("OK", raw)
        except AuthenticationError:
            result = ("AUTH_ERROR", "WinRM authentication rejected")
        except SSLError:
            result = ("TLS_ERROR", "WinRM TLS certificate or handshake failed")
        except Timeout:
            result = ("TIMEOUT", "WinRM connection or response timed out")
        except ConnectionError:
            result = ("UNREACHABLE", "WinRM connection unavailable")
        except WSManFaultError:
            result = ("WINRM_ERROR", "WinRM rejected the operation; check session authorization")
        except Exception:
            result = ("WINRM_ERROR", "WinRM or PowerShell session failed")
    except ImportError:
        result = ("UNCONFIGURED", "Install the shared requirements (pypsrp)")
    try:
        connection.send(result)
    finally:
        connection.close()


def execute(target, secrets, script, timeout):
    options = connection_options(target, secrets)
    # WSMan operation timeout alone is not a total command deadline.
    context = multiprocessing.get_context("spawn")
    receive, send = context.Pipe(duplex=False)
    worker = context.Process(target=_worker, args=(send, target["address"], options, script))
    worker.start()
    send.close()
    try:
        if not receive.poll(timeout):
            raise WindowsError("TIMEOUT", "WinRM command deadline exceeded")
        try:
            status, value = receive.recv()
        except EOFError:
            raise WindowsError("WINRM_ERROR", "WinRM worker ended unexpectedly") from None
        if status != "OK":
            raise WindowsError(status, value)
        return value
    finally:
        receive.close()
        worker.join(timeout=1)
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=2)
        if worker.is_alive():
            worker.kill()
            worker.join()


def macs_from(values):
    result = set()
    for value in values:
        if isinstance(value, str):
            value = value.replace("-", ":").upper()
            if MAC.fullmatch(value) and value != "00:00:00:00:00:00":
                result.add(value)
    return result


def verify_identity(target, hostname, macs):
    if not isinstance(hostname, str) or not linux_collection.SAFE.fullmatch(hostname):
        raise WindowsError("IDENTITY_ERROR", "Invalid Windows hostname")
    expected = expected_hostname(target)
    if expected and expected.casefold() != hostname.casefold():
        raise WindowsError("IDENTITY_ERROR", "Windows hostname mismatch; refusing collection")
    if target["key"].startswith("guest:") and not target.get("expected_macs"):
        raise WindowsError("IDENTITY_ERROR", "No verified guest MAC configuration")
    if target.get("expected_macs") and not macs.intersection(target["expected_macs"]):
        raise WindowsError("IDENTITY_ERROR", "Guest MAC mismatch; refusing collection")


def probe(target, secrets, run=execute):
    raw = run(target, secrets, IDENTITY_SCRIPT, float(target["command_timeout"]))
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or type(data.get("administrator")) is not bool or not isinstance(data.get("macs"), list):
            raise ValueError
        macs = macs_from(data["macs"])
        verify_identity(target, data.get("hostname"), macs)
    except (ValueError, TypeError):
        raise WindowsError("COMMAND_ERROR", "Unexpected Windows identity response") from None
    if not data["administrator"]:
        raise WindowsError("PRIVILEGE_ERROR", "WinRM authenticated, but remote token is not elevated")
    return data["hostname"], macs


def ps_literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def checked_report(raw, target, hostname, probe_macs):
    if len(raw.encode("utf-8")) > linux_collection.MAX_REPORT:
        raise WindowsError("REPORT_ERROR", "Windows report exceeds size limit")
    raw = raw.replace("\r\n", "\n")
    try:
        report = yaml.safe_load(raw)
    except yaml.YAMLError:
        raise WindowsError("REPORT_ERROR", "Invalid Windows inventory YAML") from None
    if (not isinstance(report, dict) or report.get("generator") != "homelab-inventory/windows"
            or str(report.get("schema_version")) != "1.3" or report.get("platform") != "windows"
            or report.get("privileges") != "administrator" or not report.get("captured_at_utc")):
        raise WindowsError("REPORT_ERROR", "Unexpected or unprivileged Windows inventory")
    for section in ("metadata", "hardware", "storage", "network", "software", "services", "deployment", "platform_details", "docker"):
        if not isinstance(report.get(section), dict):
            raise WindowsError("REPORT_ERROR", "Incomplete Windows inventory")
    if (not report["metadata"].get("windows_name") or not report["metadata"].get("windows_version")
            or not report["hardware"].get("processors")):
        raise WindowsError("REPORT_ERROR", "Core Windows OS or CPU probes failed")
    if report.get("hostname") != hostname:
        raise WindowsError("IDENTITY_ERROR", "Windows report hostname differs from preflight")
    if any(report["deployment"].get(k, "") != target.get(k, "") for k in ("parent_host", "instance_id")):
        raise WindowsError("IDENTITY_ERROR", "Windows deployment identity mismatch")
    adapters = report["network"].get("adapters")
    if not isinstance(adapters, list) or not all(isinstance(a, dict) for a in adapters):
        raise WindowsError("REPORT_ERROR", "Windows adapter inventory missing")
    macs = macs_from([a.get("mac_address") for a in adapters])
    verify_identity(target, hostname, macs)
    if not macs or not macs.intersection(probe_macs):
        raise WindowsError("IDENTITY_ERROR", "Windows network identity changed after preflight")
    if target.get("parent_host_source"):
        report["deployment"]["parent_host_source"] = target["parent_host_source"]
        raw = yaml.safe_dump(report, sort_keys=False, allow_unicode=True)
    return raw, report, macs


def collect(target, secrets, script, run=execute):
    hostname, macs = probe(target, secrets, run)
    # PSRP fragments the script; no 32K Windows process command-line limit.
    args = ["-OutputToStdout", "-ParentHost", ps_literal(target.get("parent_host", "")),
            "-InstanceId", ps_literal(target.get("instance_id", ""))]
    if target.get("no_docker"):
        args.append("-NoDocker")
    if target.get("include_programs"):
        args.append("-IncludePrograms")
    command = "& {\n" + script.read_text(encoding="utf-8-sig") + "\n} " + " ".join(args)
    timeout = float(target.get("collection_timeout", max(180, float(target["command_timeout"]))))
    raw = run(target, secrets, command, timeout)
    return checked_report(raw, target, hostname, macs)


def select_plans(config, targets, hv, registry, config_path, selector=None, since=None):
    """Use cached guest correlation; never start a guest."""
    if selector:
        physical = [t for name, t in targets.items()
                    if not t.get("parent_guest") and selector in (name, "target:" + name)]
        if physical:
            target = physical[0]
            return [{**target, "key": "target:" + target["name"]}] if (
                target["enabled"] and target["transport"] == "winrm" and target.get("collect", True)) else []
        aliases = {key for key, guest in hv["guests"].items()
                   if selector in (key, "guest:" + key, guest.get("name"))}
        aliases.update(key for key, guest in config.get("guests", {}).items()
                       if selector in (key, "guest:" + key, guest.get("name"), guest.get("address")))
        aliases.update(t["parent_guest"] for name, t in targets.items()
                       if t.get("parent_guest") and selector == name)
        if len(aliases) != 1:
            raise ValueError("Unknown or ambiguous guest selector; use a scoped guest ID")
        selected = next(iter(aliases))
    else:
        selected = None
    candidates = linux_collection.plans(config, targets, hv, registry, since, transport="winrm")
    result = []
    for target in candidates:
        if not target["key"].startswith("guest:"):
            if selected is None:
                result.append(target)
            continue
        key = target["instance_id"]
        if selected is not None and key != selected:
            continue
        override = config.get("guests", {}).get(key, {})
        nested = next((t for t in targets.values() if t.get("parent_guest") == key), None)
        target["credentials"] = override.get("credentials", (nested or {}).get("credentials", "WINDOWS"))
        port = override.get("port", (nested or {}).get("port") if nested else None)
        result.append(normalized_target(target, config_path, port, config.get("winrm", {})))
    return result


def report_path(root, target, report):
    if target["key"].startswith("guest:"):
        folder = root / "vms_lxcs"
    elif target.get("role") == "workstation":
        folder = root / "workstations"
    else:
        folder = root / "servers"
    if target.get("external"):
        folder /= "external"
    name = target.get("report_file") or f"{report['hostname']}-windows.yaml"
    return linux_collection.select_report_path(root, folder, name)


def verify_existing_report(path, report):
    if not path.exists():
        return
    old = yaml.safe_load(path.read_text(encoding="utf-8"))
    if (not isinstance(old, dict) or old.get("platform") != "windows"
            or old.get("generator") != "homelab-inventory/windows"
            or str(old.get("hostname", "")).casefold() != report["hostname"].casefold()
            or not isinstance(old.get("deployment"), dict)):
        raise ValueError("Existing report identity mismatch")
    old_id = str(old["deployment"].get("instance_id", ""))
    new_id = str(report["deployment"].get("instance_id", ""))
    # Old standalone Windows reports used only the numeric VMID.
    if old_id != new_id and not (old_id.isdecimal() and new_id.rsplit(":", 1)[-1] == old_id):
        raise ValueError("Existing Windows deployment identity mismatch")

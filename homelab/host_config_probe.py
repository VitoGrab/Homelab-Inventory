#!/usr/bin/env python3
"""Read-only, standard-library host configuration probe for Debian-derived hosts.

Only selected settings and file metadata leave the host; never emit raw files,
command arguments from cron, credentials, environment variables or ROM data.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
from datetime import datetime, timezone
from urllib.parse import urlsplit

MAX_FILE = 2 * 1024 * 1024
MAX_HASH = 64 * 1024 * 1024
MAX_ENTRIES = 4000
SAFE_NAME = re.compile(r"[A-Za-z0-9_./+@:-]+\Z")
SECRET_NAME = re.compile(r"(^|[._-])(passwords?|passwd|secret[s]?|credentials?|tokens?|private|sasl_passwd|shadow|authorized_keys|id_rsa|id_ed25519|env)([._-]|$)", re.I)
SCRIPT_SUFFIXES = {".sh", ".bash", ".py", ".pl", ".rb", ".ps1", ".lua", ".awk"}
BOOT_KEYS = {"quiet", "splash", "iommu", "intel_iommu", "amd_iommu", "iommu.strict",
             "i915.enable_gvt", "i915.enable_guc", "i915.force_probe", "acpi_enforce_resources",
             "console", "nomodeset", "modprobe.blacklist", "module_blacklist",
             "vfio-pci.ids", "video", "pcie_acs_override", "systemd.unified_cgroup_hierarchy",
             "mitigations", "noapic", "nointremap", "intel_pstate", "initcall_blacklist"}
MODULE_OPTIONS = {"ids", "disable_vga", "disable_idle_d3", "enable_gvt", "enable_guc",
                  "force_probe", "ignore_resource_conflict", "softdep", "enable", "modeset",
                  "reset", "force_id", "poll_interval", "allow_unsafe_interrupts"}
POSTFIX_KEYS = {"myhostname", "mydomain", "mydestination", "mynetworks", "inet_interfaces",
                "inet_protocols", "relayhost", "smtp_tls_security_level", "smtp_use_tls",
                "smtp_sasl_auth_enable", "smtp_sasl_security_options", "smtp_sasl_password_maps",
                "smtp_tls_CAfile", "smtpd_relay_restrictions", "smtpd_recipient_restrictions",
                "compatibility_level", "alias_maps", "alias_database"}
SCOPES = (
    ("/etc/default/grub", False, "boot"), ("/etc/default/grub.d", True, "boot"),
    ("/etc/kernel/cmdline", False, "boot"), ("/etc/modules", False, "modules"),
    ("/etc/modules-load.d", True, "modules"), ("/etc/modprobe.d", True, "modprobe"),
    ("/etc/initramfs-tools/modules", False, "modules"),
    ("/etc/initramfs-tools/conf.d", True, "configuration"),
    ("/etc/default/pve-ha-manager", False, "watchdog"),
    ("/etc/default/watchdog", False, "watchdog"),
    ("/etc/postfix/main.cf", False, "postfix"), ("/etc/postfix/master.cf", False, "configuration"),
    ("/etc/keepalived", True, "keepalived"),
    ("/etc/sysctl.conf", False, "sysctl"), ("/etc/sysctl.d", True, "sysctl"),
    ("/etc/udev/rules.d", True, "udev"),
    ("/etc/systemd/system", True, "systemd"),
    ("/etc/driverctl.d", True, "configuration"),
    ("/etc/apt/sources.list", False, "apt"), ("/etc/apt/sources.list.d", True, "apt"),
    ("/etc/crontab", False, "cron_system"), ("/etc/cron.d", True, "cron_system"),
    ("/var/spool/cron/crontabs", True, "cron_user"),
    ("/etc/cron.hourly", True, "scripts"), ("/etc/cron.daily", True, "scripts"),
    ("/etc/cron.weekly", True, "scripts"), ("/etc/cron.monthly", True, "scripts"),
    ("/etc/cron.yearly", True, "scripts"),
    ("/usr/local/bin", True, "scripts"), ("/usr/local/sbin", True, "scripts"),
    ("/root", False, "scripts"), ("/root/scripts", True, "scripts"),
    ("/etc/pve/scripts", True, "scripts"), ("/usr/share/kvm", True, "rom"),
    ("/etc/pve/storage.cfg", False, "pve_storage"),
    ("/etc/pve/corosync.conf", False, "configuration"),
    ("/etc/pve/datacenter.cfg", False, "configuration"),
    ("/etc/network/interfaces", False, "configuration"),
    ("/etc/network/interfaces.d", True, "configuration"),
    ("/etc/hosts", False, "configuration"), ("/etc/fstab", False, "configuration"),
    ("/etc/sensors3.conf", False, "configuration"), ("/etc/sensors.d", True, "configuration"),
    ("/etc/systemd/network", True, "configuration"),
    ("/etc/systemd/timesyncd.conf", False, "configuration"),
    ("/etc/systemd/timesyncd.conf.d", True, "configuration"),
)


def safe_path(value):
    return isinstance(value, str) and bool(SAFE_NAME.fullmatch(value)) and not any(
        p in ("..", ".") or SECRET_NAME.search(p) for p in value.split("/") if p)


def run(args, timeout=30):
    """Return no stderr or partial output to the report."""
    if not shutil.which(args[0]):
        return "unavailable", ""
    try:
        proc = subprocess.run(args, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env={**os.environ, "LC_ALL": "C"})
        if len(proc.stdout) > 16 * 1024 * 1024:
            return "limit", ""
        return ("ok" if proc.returncode == 0 else f"exit_{proc.returncode}"), proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return "error", ""


def read_text(path):
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
            return None
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            data = stream.read(MAX_FILE + 1)
        if len(data) > MAX_FILE or b"\x00" in data:
            return None
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None


def digest(path, algorithm):
    try:
        if not stat.S_ISREG(path.lstat().st_mode) or path.lstat().st_size > MAX_HASH:
            return None
        h = hashlib.new(algorithm)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            size = 0
            for block in iter(lambda: stream.read(65536), b""):
                size += len(block)
                if size > MAX_HASH:
                    return None
                h.update(block)
        return h.hexdigest()
    except OSError:
        return None


def boot_args(value):
    result = []
    try:
        for arg in shlex.split(value):
            if arg.split("=", 1)[0] in BOOT_KEYS and re.fullmatch(r"[A-Za-z0-9_.=,:/+@-]+", arg):
                result.append(arg)
    except ValueError:
        pass
    return result


def cron_entries(data, system):
    jobs = []
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or re.match(r"[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        fields = line.split()
        n = 1 if fields[0].startswith("@") else 5
        if len(fields) <= n + int(system):
            continue
        schedule = " ".join(fields[:n])
        if n == 1 and schedule not in {"@reboot", "@yearly", "@annually", "@monthly",
                                       "@weekly", "@daily", "@midnight", "@hourly"}:
            continue
        if n == 5 and not all(re.fullmatch(r"[0-9A-Za-z*/,-]+", x) for x in fields[:n]):
            continue
        user = fields[n] if system else None
        command = " ".join(fields[n + int(system):])
        # Do not expose shell arguments, environment assignments, URLs or inline code.
        executable = None
        script = None
        try:
            words = shlex.split(command)
            if words and re.fullmatch(r"(?:/[\w./+-]+|[\w.+-]+)", words[0]) and safe_path(words[0]):
                executable = words[0]
                if Path(executable).name in {"bash", "sh", "python", "python3", "perl"} and len(words) > 1:
                    candidate = words[1]
                    if candidate.startswith("/") and safe_path(candidate) and Path(candidate).suffix in SCRIPT_SUFFIXES:
                        script = candidate
        except ValueError:
            pass
        item = {"schedule": schedule, "executable": executable}
        if user and re.fullmatch(r"[a-zA-Z0-9_-]+", user):
            item["user"] = user
        if script:
            item["script"] = script
        jobs.append(item)
    return jobs


def settings(kind, path, data):
    if data is None:
        return None
    if kind.startswith("cron_"):
        return cron_entries(data, kind == "cron_system")
    if kind == "boot" and path == "/etc/kernel/cmdline":
        return {"kernel_arguments": boot_args(data)}
    result = {}
    if kind == "udev":
        # No serial numbers, RUN commands, or general environment variables.
        rules = []
        for line in data.splitlines():
            if line.lstrip().startswith("#"):
                continue
            fields = {}
            for match in re.finditer(r'(ATTRS?\{idVendor\}|ATTRS?\{idProduct\}|SUBSYSTEMS?|MODE|GROUP)\s*(?:==|:=|=)\s*"([A-Za-z0-9_-]+)"', line):
                fields[match[1]] = match[2]
            if fields:
                rules.append(fields)
        return rules
    if kind == "pve_storage":
        items = []
        current = None
        for line in data.splitlines():
            header = re.fullmatch(r"cifs:\s+([A-Za-z0-9_.-]+)", line)
            if header:
                current = {"storage_id": header[1], "options": []}
                items.append(current)
            elif line and not line[0].isspace():
                current = None
            elif current and line.strip().startswith("options "):
                current["options"] = [v for v in line.strip()[8:].split(",")
                                      if v in ("serverino", "noserverino")]
        return items
    if kind == "apt":
        # Repository origin, not raw URLs (which may contain private credentials).
        origins = set()
        for line in data.splitlines():
            if line.lstrip().startswith("#"):
                continue
            for word in line.split():
                if word.startswith(("http://", "https://")):
                    try:
                        url = urlsplit(word)
                        if url.hostname and re.fullmatch(r"[A-Za-z0-9.-]+", url.hostname):
                            origins.add(url.scheme + "://" + url.hostname)
                    except ValueError:
                        pass
        return sorted(origins)
    if kind == "modules":
        return [line for line in (x.split("#", 1)[0].strip() for x in data.splitlines())
                if re.fullmatch(r"[A-Za-z0-9_-]+", line)]
    if kind == "modprobe":
        entries = []
        for line in data.splitlines():
            words = line.split("#", 1)[0].split()
            if len(words) < 2 or not re.fullmatch(r"[A-Za-z0-9_-]+", words[1]):
                continue
            if words[0] in ("blacklist", "options", "softdep", "install", "remove"):
                item = {"directive": words[0], "module": words[1]}
                if words[0] == "options":
                    item["option_names"] = [w.split("=", 1)[0] for w in words[2:]
                                            if "=" in w and re.fullmatch(r"[A-Za-z0-9_-]+", w.split("=", 1)[0])]
                    item["known_options"] = [w for w in words[2:]
                                             if w.split("=", 1)[0] in MODULE_OPTIONS and
                                             re.fullmatch(r"[\w.,:=+-]+", w)]
                if words[0] == "softdep":
                    item["dependencies"] = [w for w in words[2:] if re.fullmatch(r"[\w:-]+", w)]
                entries.append(item)
        return entries
    if kind == "keepalived":
        # Explicit directives and IP address lists only; never auth_pass or scripts.
        entries = []
        for raw in data.splitlines():
            line = raw.split("#", 1)[0].strip()
            if re.fullmatch(r"(?:vrrp_instance|state|interface|virtual_router_id|priority|advert_int|unicast_src_ip|max_auto_priority|auth_type) [\w.:/-]+\s*\{?", line):
                entries.append(line)
            elif re.fullmatch(r"(?:unicast_peer|virtual_ipaddress)\s*\{", line):
                entries.append(line)
            elif re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?", line):
                entries.append(line)
            elif re.fullmatch(r"[0-9A-Fa-f:]+:[0-9A-Fa-f:]+(?:/\d{1,3})?", line):
                entries.append(line)
        return entries
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        key, value = (x.strip() for x in line.split("=", 1))
        if kind == "boot" and key in ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"):
            try:
                inner = shlex.split(value)
                result[key] = boot_args(" ".join(inner))
            except ValueError:
                pass
        elif kind == "boot" and key in ("GRUB_DEFAULT", "GRUB_TIMEOUT", "GRUB_TERMINAL"):
            if re.fullmatch(r'[\w "]+', value):
                result[key] = value.strip('"')
        elif kind == "boot" and key == "GRUB_SERIAL_COMMAND":
            if re.fullmatch(r'"?serial(?: --(?:speed|unit|word|parity|stop)=[\w]+)+"?', value):
                result[key] = value.strip('"')
        elif kind == "watchdog" and key == "WATCHDOG_MODULE" and re.fullmatch(r"[\w-]+", value):
            result[key] = value
        elif kind == "sysctl" and re.fullmatch(r"[\w.-]+", key) and re.fullmatch(r"[-\d \t]+", value):
            result[key] = value
        elif kind == "systemd" and key in ("OnCalendar", "OnBootSec", "OnUnitActiveSec",
                                            "OnUnitInactiveSec", "Persistent", "Unit", "WantedBy"):
            if re.fullmatch(r"[A-Za-z0-9 .,*~:/_@+-]+", value):
                result[key] = value
        elif kind == "systemd" and key.startswith("Exec"):
            # Only executable/script identity, not arguments or inline commands.
            jobs = cron_entries("@reboot " + value.lstrip("-+!:@"), False)
            if jobs:
                result[key] = {k: v for k, v in jobs[0].items() if k != "schedule"}
    return result or None


def package_conffiles():
    status, data = run(["dpkg-query", "-W", "-f=${binary:Package}\t${db:Status-Abbrev}\n${Conffiles}\n"])
    conffiles = {}
    package = None
    installed = set()
    if status != "ok":
        return status, conffiles, installed
    for line in data.splitlines():
        if "\t" in line:
            name, state = line.split("\t", 1)
            package = name if len(state) >= 2 and state[1] == "i" else None
            if package:
                installed.add(package)
        elif package:
            match = re.fullmatch(r"\s+(/\S+)\s+([0-9a-f]{32})(?:\s+obsolete)?", line)
            if match and not line.endswith(" obsolete"):
                conffiles[match[1]] = (package, match[2])
    return status, conffiles, installed


def package_owners(paths):
    owners = {}
    good = True
    paths = sorted(paths)
    for offset in range(0, len(paths), 100):
        batch = paths[offset:offset+100]
        status, data = run(["dpkg-query", "-S", "--", *batch])
        if status not in ("ok", "exit_1"):
            good = False
            continue
        for line in data.splitlines():
            package, sep, path = line.partition(": /")
            if sep and "/" + path in batch and not package.startswith(("diversion ", "local diversion")):
                owners["/" + path] = package.split(", ")
    return good, owners


def discover_platform(root):
    if (root / "etc/unraid-version").exists() or (root / "etc/truenas-release").exists():
        return "unsupported"
    if (root / "etc/pve/.version").exists() or shutil.which("pveversion"):
        return "proxmox"
    if shutil.which("proxmox-backup-manager"):
        return "pbs"
    os_release = read_text(root / "etc/os-release") or read_text(root / "usr/lib/os-release") or ""
    if re.search(r'^ID="?debian"?$', os_release, re.M):
        return "debian"
    return "unsupported"


def enumerate_scope(root, scope, recursive, kind):
    base = root / scope.lstrip("/")
    if not base.exists() and not base.is_symlink():
        return "absent", []
    if not base.is_dir() or base.is_symlink():
        return "ok", [base]
    files = []
    try:
        # Never traverse symlinked directories or hidden home trees.
        if recursive:
            def failed(exc):
                raise exc
            for directory, dirs, names in os.walk(base, followlinks=False, onerror=failed):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and
                                 safe_path(d) and not (Path(directory) / d).is_symlink())
                for name in sorted(names):
                    files.append(Path(directory) / name)
                    if len(files) > MAX_ENTRIES:
                        return "limit", []
        else:
            files = sorted(base.iterdir())
            if len(files) > MAX_ENTRIES:
                return "limit", []
        return "ok", files
    except OSError:
        return "error", []


def script_candidate(path):
    try:
        mode = path.lstat().st_mode
        if not stat.S_ISREG(mode) and not stat.S_ISLNK(mode):
            return False
        return path.suffix in SCRIPT_SUFFIXES or bool(mode & 0o111) or (
            not path.is_symlink() and (read_text(path) or "").startswith("#!"))
    except OSError:
        return False


def inventory_files(root):
    entries, sources = {}, {}
    for scope, recursive, kind in SCOPES:
        status, paths = enumerate_scope(root, scope, recursive, kind)
        sources[scope] = status
        for path in paths:
            name = "/" + path.relative_to(root).as_posix()
            if not safe_path(name) or any(p.startswith(".") for p in path.relative_to(root).parts):
                continue
            # /root is intentionally top-level plus the explicit /root/scripts tree.
            if kind == "scripts" and not script_candidate(path):
                continue
            if kind == "apt" and path.suffix not in (".list", ".sources"):
                continue
            if kind == "keepalived" and path.suffix != ".conf":
                continue
            try:
                st = path.lstat()
            except OSError:
                sources[scope] = "error"
                continue
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
                continue
            entry = {"path": name, "category": kind, "type": "symlink" if stat.S_ISLNK(st.st_mode) else "file",
                     "mode": f"{stat.S_IMODE(st.st_mode):04o}", "size_bytes": st.st_size}
            if entry["type"] == "file":
                if kind in {"scripts", "rom"}:
                    entry["sha256"] = digest(path, "sha256")
                elif kind in {"boot", "modules", "modprobe", "watchdog", "sysctl", "systemd", "cron_system", "cron_user", "keepalived", "udev", "apt", "pve_storage"}:
                    entry["settings"] = settings(kind, name, read_text(path))
            entries[name] = entry
    return entries, sources


def package_file_checksums(root, owners):
    checksums = {}
    packages = sorted({pkg for items in owners.values() for pkg in items})
    for package in packages:
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?", package):
            continue
        data = read_text(root / "var/lib/dpkg/info" / (package + ".md5sums"))
        if data is None and ":" in package:
            data = read_text(root / "var/lib/dpkg/info" / (package.split(":")[0] + ".md5sums"))
        for line in (data or "").splitlines():
            match = re.fullmatch(r"([0-9a-f]{32})\s+(.+)", line)
            if match:
                key = "/" + match[2].lstrip("/")
                if package in owners.get(key, []):
                    checksums[key] = (package, match[1])
    return checksums


def classify(root, entries, sources, conffiles, owners, ownership_ok):
    package_checksums = package_file_checksums(root, owners)
    for name, info in entries.items():
        package = conffiles.get(name) or package_checksums.get(name)
        info["packages"] = [package[0]] if package else owners.get(name, [])
        if package and info["type"] == "file":
            checksum = digest(root / name.lstrip("/"), "md5")
            info["classification"] = ("UNKNOWN" if checksum is None else
                                      "PACKAGE_DEFAULT" if checksum == package[1] else "PACKAGE_MODIFIED")
        elif info["packages"]:
            info["classification"] = "PACKAGE_OWNED"
        else:
            info["classification"] = "UNOWNED" if ownership_ok else "UNKNOWN"
    for path, (package, _) in conffiles.items():
        if path in entries or not safe_path(path):
            continue
        if any((path == scope or recursive and path.startswith(scope + "/")) and
               sources.get(scope) in ("ok", "absent") and kind != "scripts"
               for scope, recursive, kind in SCOPES):
            target = root / path.lstrip("/")
            if not target.exists() and not target.is_symlink():
                entries[path] = {"path": path, "packages": [package], "classification": "PACKAGE_FILE_MISSING"}


def additional_conffile_drift(root, entries, conffiles):
    """Report changed package-managed /etc files outside explicit scan scopes.
    Compare locally; never emit the contents, checksums or mode of these files.
    """
    for name, (package, expected) in sorted(conffiles.items()):
        if name in entries or not name.startswith("/etc/") or not safe_path(name):
            continue
        if name.startswith(("/etc/ssl/private/", "/etc/pve/priv/", "/etc/ssh/ssh_host_")):
            continue
        try:
            path = root / name.lstrip("/")
            st = path.lstat()
        except FileNotFoundError:
            entries[name] = {"path": name, "packages": [package], "classification": "PACKAGE_FILE_MISSING"}
            continue
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            actual = digest(path, "md5")
            if actual is not None and actual != expected:
                entries[name] = {"path": name, "packages": [package], "category": "additional_conffile",
                                 "classification": "PACKAGE_MODIFIED"}


def timer_units():
    status, data = run(["systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager"])
    items = []
    for line in data.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].endswith(".timer") and safe_path(fields[0]) and re.fullmatch(r"[a-z-]+", fields[1]):
            items.append({"unit": fields[0], "state": fields[1]})
    return {"status": status, "items": sorted(items, key=lambda x: x["unit"]) if status == "ok" else None}


def driver_overrides():
    result = {}
    for name, cmd in (("current", "list-overrides"), ("persisted", "list-persisted")):
        status, data = run(["driverctl", cmd])
        values = []
        for line in data.splitlines():
            match = re.match(r"^([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])\s+([\w-]+)(?:\s|$)", line, re.I)
            if match:
                values.append({"pci_address": match[1], "driver": match[2]})
        result[name] = {"status": status, "items": values if status == "ok" else None}
    return result


def postfix():
    status, data = run(["postconf", "-n"])
    values = {}
    if status == "ok":
        for line in data.splitlines():
            key, sep, value = line.partition(" = ")
            # No credentials, URI auth, email addresses, or arbitrary macro commands.
            if not sep or key not in POSTFIX_KEYS:
                continue
            if key.endswith("_maps") or key == "alias_database":
                if not re.fullmatch(r"(?:hash|lmdb|btree|texthash|cdb|dbm|proxy:hash):/etc/[A-Za-z0-9_./-]+", value):
                    continue
            elif key in ("smtpd_relay_restrictions", "smtpd_recipient_restrictions"):
                allowed = {"permit_mynetworks", "permit_sasl_authenticated", "reject_unauth_destination",
                           "defer_unauth_destination", "permit", "reject", "defer", "reject_non_fqdn_recipient",
                           "reject_unknown_recipient_domain", "reject_unlisted_recipient"}
                value = ", ".join(word for word in re.split(r"[,\s]+", value) if word in allowed)
            elif not re.fullmatch(r"[A-Za-z0-9_ .,$:/\[\]()-]+", value):
                continue
            values[key] = value
    return {"status": status, "settings": values if status == "ok" else None}


def rom_references(root, hostname, entries):
    base = root / "etc/pve/nodes"
    refs = []
    mapping = {}
    map_data = read_text(root / "etc/pve/mapping/pci.cfg") or ""
    current = None
    for line in map_data.splitlines():
        m = re.fullmatch(r"pci:\s+([\w.-]+)", line)
        if m:
            current = m[1]
        elif current and line.strip().startswith("map "):
            m = re.search(r"(?:^|,)node=([\w.-]+)(?:,|$)", line.strip()[4:])
            if m:
                mapping.setdefault(current, set()).add(m[1])
    try:
        files = sorted(base.glob("*/qemu-server/*.conf"))
    except OSError:
        return {"status": "error", "items": []}
    failed = False
    for path in files:
        if not path.stem.isdigit() or not safe_path(path.parent.parent.name):
            continue
        data = read_text(path)
        if data is None:
            failed = True
            continue
        for line in data.splitlines():
            if line.startswith("["):
                break
            match = re.match(r"^(hostpci\d+):\s*(.*)$", line)
            if not match:
                continue
            props = dict(x.split("=", 1) for x in match[2].split(",") if "=" in x)
            rom = props.get("romfile")
            if not rom or rom.startswith("/") or not safe_path(rom):
                continue
            key = "/usr/share/kvm/" + rom
            vm_host = path.parent.parent.name
            mapping_id = props.get("mapping")
            candidates = sorted(mapping.get(mapping_id, set()))
            role = "owner" if vm_host == hostname else "mapping_candidate" if hostname in candidates else "other_node"
            file = root / key.lstrip("/")
            refs.append({"vmid": int(path.stem), "vm_host": vm_host, "device": match[1],
                         "mapping": mapping_id if mapping_id and safe_path(mapping_id) else None,
                         "mapping_nodes": candidates, "rom": key, "local_role": role,
                         "local_present": file.is_file(), "local_sha256": entries.get(key, {}).get("sha256")})
    return {"status": "error" if failed else "ok" if base.is_dir() else "unavailable", "items": refs}


def probe(root, hostname, platform):
    entries, sources = inventory_files(root)
    status, conffiles, packages = package_conffiles()
    ownership_ok, owners = package_owners(entries) if status == "ok" else (False, {})
    classify(root, entries, sources, conffiles, owners, ownership_ok)
    additional_conffile_drift(root, entries, conffiles)
    # Verify a small PVE package allowlist to detect GUI modifications outside /etc.
    selected = sorted({"pve-manager", "proxmox-widget-toolkit"} & packages)
    verify_status, verify_data = run(["dpkg", "--verify", "--verify-format", "rpm", *selected], 90) if selected else ("not_applicable", "")
    modified = []
    for line in verify_data.splitlines():
        match = re.match(r"^(missing|[?.A-Za-z0-9]{9})\s+(?:c\s+)?(/\S+)", line)
        if match and safe_path(match[2]):
            modified.append({"path": match[2], "result": match[1]})
    cmdline = read_text(root / "proc/cmdline")
    modules = read_text(root / "proc/modules")
    module_names = sorted({x.split()[0] for x in (modules or "").splitlines()
                           if x.split() and re.fullmatch(r"[\w-]+", x.split()[0])})
    identities = []
    for path in sorted((root / "sys/class/watchdog").glob("watchdog*/identity")):
        # sysfs entries are kernel-generated; only a short identity string.
        value = (read_text(path) or "").strip()
        if re.fullmatch(r"[a-zA-Z0-9 _.-]+", value):
            identities.append({"device": path.parent.name, "identity": value})
    return {"generator": "homelab-inventory/host-config", "schema_version": "1.0",
            "hostname": hostname, "platform": platform, "privileges": "root",
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "sources": sources, "files": [entries[p] for p in sorted(entries)],
            "package_metadata": {"conffiles_status": status, "ownership_status": "ok" if ownership_ok else "error",
                                 "verified_packages": selected, "verify_status": verify_status,
                                 "changed_files": modified},
            "runtime": {"kernel_arguments": boot_args(cmdline or ""), "loaded_modules": module_names,
                        "watchdogs": identities, "driver_overrides": driver_overrides(), "postfix": postfix(),
                        "timers": timer_units()},
            "rom_references": rom_references(root, hostname, entries) if platform == "proxmox" else {"status": "not_applicable", "items": []}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        return 2
    root = Path("/")
    platform = discover_platform(root)
    if platform == "unsupported":
        print(json.dumps({"generator": "homelab-inventory/host-config", "status": "unsupported",
                          "hostname": args.hostname}))
        return 0
    print(json.dumps(probe(root, args.hostname, platform), ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

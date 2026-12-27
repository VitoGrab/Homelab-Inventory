#!/usr/bin/env python3
"""Read-only, standard-library host configuration probe for Debian-derived hosts.

Only selected settings and file metadata leave the host by default. Exact,
bounded text sources require explicit review paths; never emit arbitrary raw
files, command arguments from cron, credentials, environment variables or ROM data.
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
MAX_ENTRIES = 12000
DEFAULT_SCRIPT_ROOTS = ("/root", "/etc/pve/scripts", "/usr/local/bin", "/usr/local/sbin")
SCRIPT_SKIP_DIRS = {"node_modules", "venv", "__pycache__", "site-packages", "dist", "build"}
MAX_SCRIPT_REVIEW = 256 * 1024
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
                  "reset", "force_id", "poll_interval", "allow_unsafe_interrupts", "nested", "ignore_msrs",
                  "report_ignored_msrs", "zfs_arc_max", "zfs_arc_min", "s5wol", "quirks"}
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
    ("/usr/share/kvm", True, "rom"),
    ("/etc/pve/storage.cfg", False, "pve_storage"),
    ("/etc/pve/corosync.conf", False, "configuration"),
    ("/etc/pve/datacenter.cfg", False, "configuration"),
    ("/etc/network/interfaces", False, "configuration"),
    ("/etc/network/interfaces.d", True, "configuration"),
    ("/etc/hosts", False, "configuration"), ("/etc/fstab", False, "configuration"),
    ("/etc/sensors3.conf", False, "configuration"), ("/etc/sensors.d", True, "configuration"),
    ("/etc/systemd/network", True, "network_link"),
    ("/etc/vzdump.conf", False, "vzdump"), ("/etc/tlp.conf", False, "tlp"),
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
        # Find literal local helper paths even in shell wrappers, without exporting args.
        references = sorted({m for m in re.findall(r"/(?:root/|etc/pve/scripts/|usr/local/(?:s?bin)/)[A-Za-z0-9_./+-]+", command)
                             if safe_path(m)})
        if references:
            item["script_references"] = references
    return jobs


def apt_settings(data, path):
    def public_url(word):
        try:
            url = urlsplit(word)
            if url.scheme not in ("http", "https") or not url.hostname or not re.fullmatch(r"[A-Za-z0-9.-]+", url.hostname):
                return None
            origin = url.scheme + "://" + url.hostname
            # Only known public distro endpoints get path detail. Never userinfo/query.
            if (url.hostname in {"download.proxmox.com", "enterprise.proxmox.com", "deb.debian.org", "security.debian.org"}
                    and not url.username and not url.password and not url.query and not url.fragment
                    and re.fullmatch(r"/[A-Za-z0-9_./-]*", url.path)):
                return origin + url.path
            return origin
        except ValueError:
            return None

    def words(value):
        return [v for v in value.split() if re.fullmatch(r"[A-Za-z0-9_.+-]+", v)]

    entries = []
    if path.endswith(".sources"):
        for paragraph in re.split(r"\n\s*\n", data):
            fields = {}
            for line in paragraph.splitlines():
                if not line.startswith(("#", " ", "	")) and ":" in line:
                    k, v = line.split(":", 1)
                    fields[k.lower()] = v.strip()
            urls = [u for u in (public_url(w) for w in fields.get("uris", "").split()) if u]
            if urls:
                entries.append({"uris": urls, "enabled": fields.get("enabled", "yes").lower() != "no",
                                "types": words(fields.get("types", "")), "suites": words(fields.get("suites", "")),
                                "components": words(fields.get("components", ""))})
    else:
        for line in data.splitlines():
            match = re.match(r"^\s*(#\s*)?(deb(?:-src)?)\s+(?:\[[^\]]+\]\s+)?(\S+)\s+(\S+)(.*)$", line)
            if match:
                url = public_url(match[3])
                if url:
                    entries.append({"uris": [url], "enabled": not bool(match[1]), "types": [match[2]],
                                    "suites": words(match[4]), "components": words(match[5].split("#", 1)[0])})
    return entries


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
            for match in re.finditer(r'(ATTRS?\{idVendor\}|ATTRS?\{idProduct\}|ATTRS?\{address\}|SUBSYSTEMS?|ACTION|KERNELS?|NAME|MODE|GROUP)\s*(?:==|:=|=)\s*"([A-Za-z0-9_:.*-]+)"', line):
                fields[match[1]] = match[2]
            refs = sorted({m for m in re.findall(r"/(?:root/|etc/pve/scripts/|usr/local/(?:s?bin)/)[A-Za-z0-9_./+-]+", line) if safe_path(m)})
            if refs:
                fields["script_references"] = refs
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
        return apt_settings(data, path)
    if kind == "network_link":
        section = None
        for line in data.splitlines():
            line = line.strip()
            if line in ("[Match]", "[Link]"):
                section = line[1:-1]
            elif line.startswith("["):
                section = None
            elif section and "=" in line and not line.startswith(("#", ";")):
                key, value = (x.strip() for x in line.split("=", 1))
                if key in {"OriginalName", "Name", "NamePolicy", "Path", "Driver", "Type",
                           "MACAddress", "PermanentMACAddress", "MACAddressPolicy"} and re.fullmatch(r"[A-Za-z0-9_:. +@/-]+", value):
                    result.setdefault(section, {})[key] = value
        return result or None
    if kind == "vzdump":
        for line in data.splitlines():
            key, sep, value = line.partition(":")
            if sep and key.strip() in {"bwlimit", "compress", "mode", "tmpdir", "ionice", "pigz", "zstd", "performance", "fleecing", "stopwait", "maxfiles", "prune-backups", "lockwait"}:
                if re.fullmatch(r"[A-Za-z0-9_./,= -]+", value.strip()):
                    result[key.strip()] = value.strip()
        return result or None
    if kind == "tlp":
        for line in data.splitlines():
            key, sep, value = line.partition("=")
            if sep and re.fullmatch(r"(?:TLP_ENABLE|CPU_[A-Z0-9_]+|PCIE_ASPM_[A-Z0-9_]+|RUNTIME_PM_[A-Z0-9_]+|SATA_LINKPWR_[A-Z0-9_]+)", key.strip()):
                if re.fullmatch(r'[A-Za-z0-9_ .,"-]+', value.strip()):
                    result[key.strip()] = value.strip('"')
        return result or None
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
                    known, unparsed = [], []
                    for word in words[2:]:
                        name, sep, _ = word.partition("=")
                        if not sep or not re.fullmatch(r"[A-Za-z0-9_-]+", name):
                            continue
                        if name in MODULE_OPTIONS and re.fullmatch(r"[\w.,:=+-]+", word):
                            known.append(word)
                        elif name not in unparsed:
                            unparsed.append(name)
                    if known:
                        item["known_options"] = known
                    if unparsed:
                        item["unparsed_options"] = unparsed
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
                                            "OnUnitInactiveSec", "Persistent", "Unit", "WantedBy", "Type", "RemainAfterExit",
                                            "After", "Before", "Wants", "Requires", "Restart", "RestartSec"):
            if re.fullmatch(r"[A-Za-z0-9 .,*~:/_@+-]+", value):
                result[key] = value
        elif kind == "systemd" and key.startswith("Exec"):
            # Only executable/script identity, not arguments or inline commands.
            jobs = cron_entries("@reboot " + value.lstrip("-+!:@"), False)
            if jobs:
                result[key] = {k: v for k, v in jobs[0].items() if k != "schedule"}
                # ethtool -K/-G style commands can contain important NIC settings.
                try:
                    words = shlex.split(value.lstrip("-+!:@"))
                    if len(words) >= 4 and Path(words[0]).name == "ethtool" and words[1] in ("-K", "--offload", "--features") and re.fullmatch(r"[A-Za-z0-9_.-]+", words[2]):
                        options = words[3:]
                        if len(options) % 2 == 0 and all(re.fullmatch(r"[a-z0-9_-]+", k) and v in ("on", "off") for k, v in zip(options[::2], options[1::2])):
                            result[key]["ethtool_offload"] = {"interface": words[2], "features": dict(zip(options[::2], options[1::2]))}
                except ValueError:
                    pass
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
            base_dev = base.stat().st_dev
            for directory, dirs, names in os.walk(base, followlinks=False, onerror=failed):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and
                                 safe_path(d) and not (Path(directory) / d).is_symlink()
                                 and (kind != "scripts" or (d not in SCRIPT_SKIP_DIRS and
                                      (Path(directory) / d).stat().st_dev == base_dev)))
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
        if path.suffix in SCRIPT_SUFFIXES or bool(mode & 0o111):
            return True
        if stat.S_ISREG(mode):
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                return stream.read(2) == b"#!"
        return False
    except OSError:
        return False


def inventory_files(root, script_roots=DEFAULT_SCRIPT_ROOTS, review_paths=()):
    entries, sources = {}, {}
    scopes = (*SCOPES, *((path, True, "scripts") for path in script_roots))
    for scope, recursive, kind in scopes:
        status, paths = enumerate_scope(root, scope, recursive, kind)
        sources[scope] = status
        for path in paths:
            name = "/" + path.relative_to(root).as_posix()
            if not safe_path(name) or any(p.startswith(".") for p in path.relative_to(root).parts):
                continue
            # Supporting configuration is collected only for exact opt-in
            # paths, not by scanning every .conf in /root.
            requested_config = name in review_paths and path.suffix == ".conf"
            if (kind == "scripts" and scope != "/etc/pve/scripts"
                    and not script_candidate(path) and not requested_config):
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
                if kind == "scripts":
                    entry["sha256"] = digest(path, "sha256")
                elif kind in {"boot", "modules", "modprobe", "watchdog", "sysctl", "systemd", "cron_system", "cron_user", "keepalived", "udev", "apt", "pve_storage", "network_link", "vzdump", "tlp"}:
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


def driver_overrides(root=Path("/")):
    result = {}
    for name, cmd in (("current", "list-overrides"), ("persisted", "list-persisted")):
        status, data = run(["driverctl", cmd])
        values = []
        for line in data.splitlines():
            match = re.match(r"^([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])\s+([\w-]+|\(none\))(?:\s|$)", line, re.I)
            if match:
                values.append({"pci_address": match[1], "driver": match[2]})
        result[name] = {"status": status, "items": values if status == "ok" else None}
    # driverctl list-overrides returns 1 for an empty list in some Debian
    # versions; sysfs is authoritative for the actual override, not bound driver.
    sysfs = root / "sys/bus/pci/devices"
    devices = sorted(sysfs.glob("*/driver_override"))
    if devices:
        values = []
        complete = True
        for path in devices:
            value = read_text(path)
            if value is None:
                complete = False
                continue
            value = value.strip()
            if value not in ("", "(null)"):
                if re.fullmatch(r"[A-Za-z0-9_-]+", value):
                    values.append({"pci_address": path.parent.name, "driver": value})
                else:
                    complete = False
        if complete:
            result["current"] = {"status": "ok", "source": "sysfs",
                                 "driverctl_status": result["current"]["status"], "items": values}
    return result


def module_parameters(root):
    selected = {"kvm": ("ignore_msrs", "report_ignored_msrs"), "kvm_intel": ("nested",),
                "zfs": ("zfs_arc_max", "zfs_arc_min"), "r8169": ("s5wol",),
                "usb_storage": ("quirks",), "vfio_iommu_type1": ("allow_unsafe_interrupts",)}
    result = {}
    for module, keys in selected.items():
        values = {}
        for key in keys:
            value = read_text(root / "sys/module" / module / "parameters" / key)
            if value is not None and re.fullmatch(r"[A-Za-z0-9_,:.-]*", value.strip()):
                values[key] = value.strip()
        if values:
            result[module] = values
    return result


def lvm_diff():
    status, data = run(["lvmconfig", "--type", "diff"])
    sections = []
    keys = []
    values = {}
    if status == "ok":
        for raw in data.splitlines():
            line = raw.strip()
            if re.fullmatch(r"[A-Za-z0-9_]+\s*\{", line):
                sections.append(line.split("{")[0].strip())
            elif line == "}" and sections:
                sections.pop()
            else:
                key, sep, value = line.partition("=")
                if sep and re.fullmatch(r"[A-Za-z0-9_]+", key.strip()):
                    key = "/".join([*sections, key.strip()])
                    keys.append(key)
                    value = value.strip()
                    if re.fullmatch(r"[-0-9.]+", value):
                        values[key] = value
                    elif key in ("devices/filter", "devices/global_filter", "activation/volume_list", "activation/auto_activation_volume_list") and re.fullmatch(r'[A-Za-z0-9_./"\[\], |^$*+?()!:-]+', value):
                        values[key] = value
    return {"status": status, "changed_keys": sorted(set(keys)), "settings": values}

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


def rom_inventory(root, entries, packages):
    """Compare local QEMU data with package file lists, independently of VM configs."""
    expected = set()
    status = "not_applicable"
    if "pve-qemu-kvm" in packages:
        status, data = run(["dpkg-query", "-L", "pve-qemu-kvm"])
        if status == "ok":
            paths = {p for p in data.splitlines() if p.startswith("/usr/share/kvm/") and safe_path(p)}
            # Package file lists include directories; do not report those as missing files.
            expected = {p for p in paths if not any(other.startswith(p + "/") for other in paths)
                        and not (root / p.lstrip("/")).is_dir()}
    roms = {name: entry for name, entry in entries.items() if entry.get("category") == "rom"}
    deviations = []
    counts = {"package_default": 0, "package_owned_unverified": 0, "local_or_modified": 0, "package_missing": 0}
    for path, entry in sorted(roms.items()):
        classification = entry["classification"]
        if classification == "PACKAGE_DEFAULT":
            counts["package_default"] += 1
        elif classification == "PACKAGE_OWNED":
            counts["package_owned_unverified"] += 1
        else:
            counts["local_or_modified"] += 1
            if entry["type"] == "file":
                entry["sha256"] = digest(root / path.lstrip("/"), "sha256")
            deviations.append(entry)
        entries.pop(path)
    for path in sorted(expected - roms.keys()):
        if not (root / path.lstrip("/")).exists() and not (root / path.lstrip("/")).is_symlink():
            counts["package_missing"] += 1
            deviations.append({"path": path, "category": "rom", "packages": ["pve-qemu-kvm"],
                               "classification": "PACKAGE_FILE_MISSING"})
    return {"package_list_status": status, "baseline_package": "pve-qemu-kvm" if status != "not_applicable" else None,
            "counts": counts, "items": deviations}


def review_scripts(root, entries, requested):
    """Only explicit reviewed paths, never symlinks, never binaries, bounded size."""
    result = []
    for name in requested:
        item = entries.get(name)
        if not item or item.get("category") != "scripts" or item.get("type") != "file":
            result.append({"path": name, "status": "not_discovered"})
            continue
        path = root / name.lstrip("/")
        if path.resolve() != root.resolve() / name.lstrip("/"):
            result.append({"path": name, "status": "not_discovered"})
            continue
        if item.get("size_bytes", 0) > MAX_SCRIPT_REVIEW:
            result.append({"path": name, "status": "too_large"})
            continue
        data = read_text(path)
        # Exact UTF-8 bytes must match discovered hash; no partial or binary files.
        if data is None or hashlib.sha256(data.encode("utf-8")).hexdigest() != item.get("sha256"):
            result.append({"path": name, "status": "unreadable_or_changed"})
            continue
        result.append({"path": name, "status": "ok", "content": data, "sha256": item["sha256"]})
    return result


def probe(root, hostname, platform, script_roots=DEFAULT_SCRIPT_ROOTS, review_paths=()):
    entries, sources = inventory_files(root, script_roots, review_paths)
    status, conffiles, packages = package_conffiles()
    ownership_ok, owners = package_owners(entries) if status == "ok" else (False, {})
    classify(root, entries, sources, conffiles, owners, ownership_ok)
    additional_conffile_drift(root, entries, conffiles)
    roms = rom_inventory(root, entries, packages)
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
    report = {"generator": "homelab-inventory/host-config", "schema_version": "1.1",
            "hostname": hostname, "platform": platform, "privileges": "root",
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "sources": sources, "files": [entries[p] for p in sorted(entries)],
            "package_metadata": {"conffiles_status": status, "ownership_status": "ok" if ownership_ok else "error",
                                 "verified_packages": selected, "verify_status": verify_status,
                                 "changed_files": modified},
            "runtime": {"kernel_arguments": boot_args(cmdline or ""), "loaded_modules": module_names,
                        "watchdogs": identities, "driver_overrides": driver_overrides(root), "postfix": postfix(),
                        "lvm_diff": lvm_diff(), "module_parameters": module_parameters(root),
                        "timers": timer_units()},
            "rom_inventory": roms}
    if review_paths:
        report["script_sources"] = review_scripts(root, entries, review_paths)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--script-roots", default=json.dumps(DEFAULT_SCRIPT_ROOTS))
    parser.add_argument("--review-paths", default="[]")
    args = parser.parse_args()
    if os.geteuid() != 0:
        return 2
    root = Path("/")
    platform = discover_platform(root)
    if platform == "unsupported":
        print(json.dumps({"generator": "homelab-inventory/host-config", "status": "unsupported",
                          "hostname": args.hostname}))
        return 0
    script_roots, review_paths = json.loads(args.script_roots), json.loads(args.review_paths)
    for paths in (script_roots, review_paths):
        if not isinstance(paths, list) or len(paths) > 32 or any(not safe_path(p) or not p.startswith("/") or p == "/" or str(Path(p)) != p or any(x.startswith(".") for x in Path(p).parts) for p in paths):
            return 2
    if any(not any(Path(p).is_relative_to(Path(r)) and p != r for r in script_roots)
           for p in review_paths):
        return 2
    print(json.dumps(probe(root, args.hostname, platform, script_roots, review_paths), ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

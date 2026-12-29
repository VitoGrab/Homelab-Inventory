"""Fresh cluster-wide, allowlisted power evidence and guarded Proxmox actions."""
import hashlib
import json
import re
import shlex
from pathlib import Path

import paramiko

NODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
MAC = re.compile(r"(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
PCI = re.compile(r"(?i)(?:([0-9a-f]{4}):)?([0-9a-f]{2}:[0-9a-f]{2})(?:\.[0-7])?")
USB_ID = re.compile(r"(?i)[0-9a-f]{4}:[0-9a-f]{4}")
USB_PORT = re.compile(r"[0-9]+-[0-9]+(?:\.[0-9]+)*")


# Execute on the verified node. Never export full guest configuration,
# arbitrary command lines, cloud-init values, or hardware serials.
PROBE = Path(__file__).with_name('qemu_args.py').read_text(encoding='utf-8') + r'''
import glob, json, os, re, socket, subprocess, sys
from pathlib import Path

def get(path, *args):
    return json.loads(subprocess.check_output(
        ["pvesh", "get", path, "--output-format", "json", *args],
        stderr=subprocess.DEVNULL, timeout=30))

def has_quorum(nodes):
    status = get("/cluster/status")
    assert isinstance(status, list)
    clusters = [row for row in status if row.get("type") == "cluster"]
    # A standalone PVE host has no corosync cluster row. For a cluster,
    # even with one online member, require affirmative quorum evidence.
    if not clusters:
        return len(nodes) == 1 and not Path("/etc/pve/corosync.conf").exists()
    return len(clusters) == 1 and clusters[0].get("quorate") in (1, True)

def selected(config):
    keys = re.compile(r"^(?:net\d+|hostpci\d+|usb\d+|dev\d+|mp\d+|lock|digest|args|lxc|lxc\..*|hookscript)$")
    return {k: (classify_qemu_args(v) if k == "args" else
                (True if k in ("hookscript", "lxc") or k.startswith("lxc.") else
                 (v.split(",", 1)[0] if re.fullmatch(r"mp\d+", k) else v)))
            for k, v in config.items() if keys.fullmatch(k)}

def token(kind, vmid, status):
    if status.get("status") != "running":
        return None
    try:
        if kind == "lxc":
            pid = int(subprocess.check_output(["lxc-info", "-n", str(vmid), "-pH"],
                                            stderr=subprocess.DEVNULL, timeout=10))
        else:
            pid = int(status.get("pid") or Path("/run/qemu-server/%s.pid" % vmid).read_text())
        if pid <= 1:
            return None
        # /proc stat field 22 is the process start time, not the PID alone.
        start = Path("/proc/%d/stat" % pid).read_text().rsplit(")", 1)[1].split()[19]
        return "%s:%d:%s" % (Path("/proc/sys/kernel/random/boot_id").read_text().strip(), pid, start)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None

node = socket.gethostname().split(".")[0]
assert os.geteuid() == 0 and node == sys.argv[1]
nodes = get("/nodes")
rows = get("/cluster/resources", "--type", "vm")
ha = get("/cluster/ha/resources")
assert all(isinstance(x, list) for x in (nodes, rows, ha))
quorate = has_quorum(nodes)
maps = {}
for k in ("pci", "usb"):
    try:
        maps[k] = [{f: m[f] for f in ("id", "map", "mdev") if f in m}
                   for m in get("/cluster/mapping/" + k)]
    except (ValueError, KeyError, TypeError, subprocess.SubprocessError):
        maps[k] = None
pci = {}
for path in glob.glob("/sys/bus/pci/devices/*"):
    group = os.path.join(path, "iommu_group")
    pci[os.path.basename(path)] = os.path.basename(os.path.realpath(group)) if os.path.exists(group) else None
usb = {}
for path in glob.glob("/sys/bus/usb/devices/*"):
    try:
        usb[os.path.basename(path)] = (Path(path, "idVendor").read_text().strip() + ":" +
                                      Path(path, "idProduct").read_text().strip()).lower()
    except OSError:
        pass
guests = []
for row in rows:
    if row.get("type") not in ("qemu", "lxc") or row.get("node") != node:
        continue
    kind, vmid = row["type"], int(row["vmid"])
    path = "/nodes/%s/%s/%d" % (node, kind, vmid)
    status = get(path + "/status/current")
    current = selected(get(path + "/config", "--current", "1"))
    pending = selected(get(path + "/config"))
    # PVE reports the overall status and, for QEMU, the actual QMP state.
    # A frozen container is not an interruption candidate.
    lxc_state = None
    if kind == "lxc" and status.get("status") == "running":
        lxc_state = subprocess.check_output(["lxc-info", "-n", str(vmid), "-sH"],
                                            stderr=subprocess.DEVNULL, timeout=10).decode().strip()
    guests.append({"vmid": vmid, "kind": kind, "name": row.get("name", ""),
                   "status": status.get("status"), "qmpstatus": status.get("qmpstatus"),
                   "lxc_state": lxc_state, "lock": status.get("lock"),
                   "token": token(kind, vmid, status), "current": current, "pending": pending})
print(json.dumps({"node": node, "quorate": quorate, "nodes": [{"node": n["node"], "status": n["status"]} for n in nodes],
                  "placements": [{"vmid": r["vmid"], "node": r["node"], "kind": r["type"]}
                                 for r in rows if r.get("type") in ("qemu", "lxc")],
                  "ha": [h["sid"] for h in ha], "maps": maps, "pci": pci, "usb": usb, "guests": guests}))
'''


# Re-read the target on its owning node immediately before dispatch. Proxmox
# still cannot provide a distributed compare-and-swap lease for operator/UI
# changes; the controller also verifies the complete cluster before/after.
GUARDED_CHANGE = PROBE.split('node = socket.gethostname()', 1)[0] + r"""
import hashlib
expected = json.loads(sys.argv[1])
desired, limit = sys.argv[2], int(sys.argv[3])
node = socket.gethostname().split(".")[0]
assert os.geteuid() == 0 and node == expected["node"]
nodes = get("/nodes")
assert has_quorum(nodes) and any(n["node"] == node and n["status"] == "online" for n in nodes)
kind, vmid = expected["kind"], expected["vmid"]
assert kind in ("qemu", "lxc") and type(vmid) is int and vmid >= 100
rows = get("/cluster/resources", "--type", "vm")
matches = [r for r in rows if r.get("type") in ("qemu", "lxc") and int(r["vmid"]) == vmid]
assert len(matches) == 1 and matches[0]["node"] == node and matches[0]["type"] == kind
assert not any(h["sid"] == ("%s:%d" % ("vm" if kind == "qemu" else "ct", vmid))
               for h in get("/cluster/ha/resources"))
path = "/nodes/%s/%s/%d" % (node, kind, vmid)
status = get(path + "/status/current")
cfg = selected(get(path + "/config", "--current", "1"))
pending = selected(get(path + "/config"))
assert not status.get("lock") and not cfg.get("lock") and cfg == pending
assert hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest() == expected["fingerprint"]
assert status["status"] == expected["state"] and token(kind, vmid, status) == expected["token"]
if kind == "qemu":
    assert status.get("qmpstatus") in ((None, "stopped") if desired == "running" else ("running",))
elif desired == "stopped":
    assert subprocess.check_output(["lxc-info", "-n", str(vmid), "-sH"],
                                   stderr=subprocess.DEVNULL, timeout=10).decode().strip() == "RUNNING"
tool = "qm" if kind == "qemu" else "pct"
if desired == "running":
    argv = [tool, "start", str(vmid)]
elif desired == "stopped":
    argv = [tool, "shutdown", str(vmid), "--timeout", str(limit), "--forceStop", "0"]
else:
    raise ValueError("Invalid desired state")
# No remote command output, config, or exception text is persisted.
sys.exit(subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        timeout=limit + 10).returncode)
"""


def properties(value):
    """Parse PVE's comma-separated property string with a default first key."""
    if not isinstance(value, str):
        raise ValueError("Invalid resource property")
    result = {}
    for i, part in enumerate(value.split(",")):
        key, sep, val = part.partition("=")
        if not sep:
            if i:
                raise ValueError("Invalid resource property")
            key, val = "host", key
        if key in result or not val:
            raise ValueError("Invalid resource property")
        result[key] = val
    return result


def hardware_resources(config, node, scope, maps, pci, usb):
    """Return physical conflict tokens and explicit unresolved evidence."""
    tokens, unknown = set(), []
    prefix = f"{scope}/{node}/"

    def physical(kind, value):
        if kind == "pci":
            for entry in value.split(";"):
                match = PCI.fullmatch(entry)
                if not match:
                    raise ValueError("Invalid PCI reference")
                slot = (match[1] or "0000").lower() + ":" + match[2].lower()
                # Whole slot is conservative for distinct multifunction devices.
                matches = [p for p in pci if p.lower().startswith(slot + ".")]
                if not matches:
                    raise ValueError("PCI device absent")
                tokens.add(prefix + "pci:" + slot)
                for p in matches:
                    if pci[p] is not None:
                        tokens.add(prefix + "iommu:" + str(pci[p]))
        else:
            if USB_PORT.fullmatch(value):
                matches = [value] if value in usb else []
            elif USB_ID.fullmatch(value):
                matches = [port for port, identity in usb.items() if identity == value.lower()]
            else:
                raise ValueError("Invalid USB reference")
            for port in matches:
                tokens.add(prefix + "usb:" + port)
            if len(matches) != 1:
                raise ValueError("USB allocation ambiguous or absent")

    for slot, value in config.items():
        kind = "pci" if re.fullmatch(r"hostpci\d+", slot) else "usb" if re.fullmatch(r"usb\d+", slot) else None
        if kind:
            try:
                opts = properties(value)
                if kind == "usb" and opts.get("host") == "spice":
                    continue
                if opts.get("mdev"):
                    raise ValueError("Mediated PCI resource")
                if "mapping" in opts:
                    if "host" in opts:
                        raise ValueError("Conflicting direct and mapped resource")
                    entries = [m for m in (maps.get(kind) or []) if m.get("id") == opts["mapping"]]
                    if len(entries) != 1 or entries[0].get("mdev"):
                        raise ValueError("Mapping unavailable or mediated")
                    candidates = [m for m in map(properties, entries[0]["map"]) if m.get("node") == node]
                    # Union known alternative resources, but never assume which is allocated.
                    for candidate in candidates:
                        physical(kind, candidate.get("path") or candidate["id"])
                        if kind == "usb" and candidate.get("path") and candidate.get("id") != usb.get(candidate["path"]):
                            raise ValueError("USB mapping identity changed")
                    if len(candidates) != 1:
                        raise ValueError("Mapping has zero or multiple node alternatives")
                else:
                    physical(kind, opts["host"])
            except (ValueError, KeyError, TypeError, AttributeError):
                unknown.append(slot)
        elif slot == "args":
            # The remote classifier returns only normalized device references,
            # fixed unresolved categories, and a digest; never the actual args.
            if not isinstance(value, dict):
                unknown.append("args")
                continue
            unresolved = list(value.get("unknown", []))
            for kind in ("pci", "usb"):
                for reference in value.get(kind, []):
                    try:
                        physical(kind, reference)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        unresolved.append(kind + "-device")
            if unresolved:
                unknown.append("args:" + ",".join(sorted(set(unresolved))))
        elif (re.fullmatch(r"dev\d+", slot) or slot in ("hookscript", "lxc")
              or slot.startswith(("lxc.mount", "lxc.cgroup", "lxc.hook"))
              or (re.fullmatch(r"mp\d+", slot) and str(value).startswith("/dev/"))):
            unknown.append(slot)
    return sorted(tokens), sorted(unknown)


def guest_evidence(scope, node, row, evidence):
    current, pending = row["current"], row["pending"]
    state = row["status"]
    if (row.get("lock") or current.get("lock") or pending.get("lock")
            or f"{'vm' if row['kind'] == 'qemu' else 'ct'}:{row['vmid']}" in evidence["ha"]):
        state = "protected"
    elif state == "running":
        if (row["kind"] == "qemu" and row.get("qmpstatus") != "running"
                or row["kind"] == "lxc" and row.get("lxc_state") != "RUNNING"
                or not row.get("token")):
            state = "unknown"
    elif state == "stopped":
        if row.get("qmpstatus") not in (None, "stopped"):
            state = "unknown"
    else:
        state = "unknown"
    resources, unknown = hardware_resources(current, node, scope, evidence["maps"], evidence["pci"], evidence["usb"])
    next_resources, next_unknown = hardware_resources(pending, node, scope, evidence["maps"], evidence["pci"], evidence["usb"])
    # Do not silently apply pending networking or passthrough changes on start.
    if current != pending:
        state = "protected"
    macs = sorted({m.upper() for k, v in current.items() if re.fullmatch(r"net\d+", k)
                   for m in MAC.findall(str(v))})
    # Digests can change with PVE runtime locks; compare stable relevant config
    # (including digest when provided) and separately check fresh lock/state.
    return {"scope": scope, "node": node, "vmid": row["vmid"], "kind": row["kind"],
            "name": row["name"], "state": state, "status": row["status"],
            "token": row.get("token") if state == "running" else None, "macs": macs,
            "resources": sorted(set(resources + next_resources)), "unknown": sorted(set(unknown + next_unknown)),
            "fingerprint": hashlib.sha256(json.dumps(current, sort_keys=True).encode()).hexdigest()}


class ProxmoxPower:
    def __init__(self, targets, secrets, open_ssh, run, probe_timeout=300, node_limit=None):
        self.members = {name: t for name, t in targets.items() if t.get("platform") == "proxmox"}
        self.targets = {name: t for name, t in self.members.items()
                        if t.get("enabled") and t.get("transport") == "ssh"}
        self.recent_nodes = set()
        self.node_diagnostics = {}
        self.secrets, self.open_ssh, self.run = secrets, open_ssh, run
        self.probe_timeout = probe_timeout
        self.node_limit = node_limit
        if node_limit is not None and node_limit not in self.targets:
            raise ValueError("Selected node is not an enabled Proxmox SSH target")
        if not self.targets:
            raise ValueError("No enabled Proxmox SSH targets")
        for name, target in self.members.items():
            if not NODE.fullmatch(name) or not isinstance(target.get("scope"), str) or not NODE.fullmatch(target["scope"]):
                raise ValueError("Invalid Proxmox node or scope")

    def command(self, node, argv, timeout):
        target = self.targets[node]
        client = self.open_ssh(target, self.secrets)
        try:
            rc, host = self.run(client, "hostname -s", float(target["command_timeout"]))
            if rc or host != node:
                raise ValueError("Unexpected Proxmox node identity")
            # Existing discovery requires root; only verified root or explicit sudo.
            password = None
            if target.get("escalation") == "sudo":
                prefix = target["credentials"]
                password = self.secrets.get(prefix + "_SUDO_PASSWORD") or self.secrets.get(prefix + "_PASSWORD")
                if not password or any(c in password for c in "\r\n"):
                    raise ValueError("Invalid Proxmox sudo credentials")
                argv = ["sudo", "-S", "-p", "", "--", *argv]
            return self.run(client, shlex.join(argv), timeout, password, max_output=8 * 1024 * 1024)
        finally:
            client.close()

    def _probe_node(self, node):
        try:
            rc, raw = self.command(node, ["python3", "-I", "-c", PROBE, node], self.probe_timeout)
        except (paramiko.BadHostKeyException, paramiko.AuthenticationException):
            # An identity or authentication failure is not an offline node.
            raise
        except (paramiko.ssh_exception.NoValidConnectionsError, OSError):
            return None
        if rc:
            raise ValueError(f"{node}: live power evidence failed")
        return json.loads(raw)

    def _diagnostic(self, node, status):
        if self.node_diagnostics.get(node) != status:
            self.node_diagnostics[node] = status
            if status != "observed":
                print(f"{node}: SKIPPED — {status}; guests remain unobserved", flush=True)

    def snapshot(self):
        output = {}
        for scope in sorted({t["scope"] for t in self.targets.values()}):
            members = {n for n, t in self.members.items() if t["scope"] == scope}
            eligible = members & set(self.targets)
            # Prefer a recently reachable seed, but always read current cluster
            # membership. Do not retry every known offline peer on every action.
            order = ([self.node_limit] if self.node_limit else
                     sorted(eligible, key=lambda n: (n not in self.recent_nodes, n)))
            results, unreachable = {}, set()
            seed = None
            for node in order:
                data = self._probe_node(node)
                if data is None:
                    unreachable.add(node)
                    self._diagnostic(node, "SSH unavailable")
                    continue
                if data.get("quorate") is not True:
                    unreachable.add(node)
                    self._diagnostic(node, "no confirmed cluster quorum")
                    continue
                seed = data
                results[node] = data
                break
            if seed is None:
                raise ValueError(f"{scope}: no reachable node with confirmed cluster quorum")
            membership = {r["node"]: r["status"] for r in seed["nodes"]}
            if set(membership) != members or len(membership) != len(seed["nodes"]):
                raise ValueError(f"{scope}: incomplete cluster membership; configure every known PVE node")
            if not self.node_limit:
                for node in sorted(members):
                    if node in results:
                        continue
                    if node not in eligible:
                        self._diagnostic(node, "target disabled or not configured for SSH")
                    elif membership[node] != "online":
                        self._diagnostic(node, f"cluster status {membership[node]}")
                    elif node not in unreachable:
                        data = self._probe_node(node)
                        if data is None:
                            self._diagnostic(node, "SSH unavailable despite cluster online status")
                        else:
                            results[node] = data
            placement, shared_evidence = None, None
            for node, data in sorted(results.items()):
                shared = (data["maps"], sorted(data["ha"]))
                if shared_evidence is not None and shared != shared_evidence:
                    raise ValueError(f"{scope}: cluster resource mappings or HA policy changed during snapshot")
                shared_evidence = shared
                observed_membership = {r["node"]: r["status"] for r in data["nodes"]}
                if (data["node"] != node or observed_membership != membership
                        or observed_membership.get(node) != "online"):
                    raise ValueError(f"{scope}: cluster membership/status changed during snapshot")
                if data.get("quorate") is not True:
                    raise ValueError(f"{scope}: no confirmed cluster quorum")
                seen = {(str(r["vmid"]), r["node"], r["kind"]) for r in data["placements"]}
                if (len(seen) != len(data["placements"]) or len({vmid for vmid, _, _ in seen}) != len(seen)
                        or any(n not in members for _, n, _ in seen)):
                    raise ValueError(f"{scope}: invalid cluster guest placement")
                if placement is not None and seen != placement:
                    raise ValueError(f"{scope}: cluster placement changed during snapshot")
                placement = seen
                local = {(str(r["vmid"]), node, r["kind"]) for r in data["guests"]}
                if local != {r for r in seen if r[1] == node} or len(local) != len(data["guests"]):
                    raise ValueError(f"{node}: incomplete local status evidence")
                for row in data["guests"]:
                    vmid = str(row["vmid"])
                    if not vmid.isdecimal() or int(vmid) < 100 or row["kind"] not in ("qemu", "lxc"):
                        raise ValueError("Invalid Proxmox VMID or kind")
                    key = f"{scope}:{vmid}"
                    if key in output:
                        raise ValueError(f"{key}: duplicate guest ownership")
                    output[key] = guest_evidence(scope, node, row, data)
                self._diagnostic(node, "observed")
            self.recent_nodes.difference_update(members)
            self.recent_nodes.update(results)
            for vmid, owner, kind in sorted(placement):
                if owner in results:
                    continue
                if not vmid.isdecimal() or int(vmid) < 100 or kind not in ("qemu", "lxc"):
                    raise ValueError("Invalid unobserved guest identity")
                key = f"{scope}:{vmid}"
                if key in output:
                    raise ValueError(f"{key}: duplicate guest ownership")
                # Placement is quorum-backed, but power and resource ownership
                # remain unknown. Physical PCI/USB conflicts are node-local;
                # cross-node manually declared groups/dependencies still block.
                output[key] = {"scope": scope, "node": owner, "vmid": int(vmid),
                               "kind": kind, "name": "", "state": "unknown", "status": "unknown",
                               "token": None, "macs": [], "resources": [],
                               "unknown": ["unobserved-node"], "fingerprint": None}
        return output

    def change(self, guest, desired, timeout):
        """No force, no unlock, no device changes, no HA changes."""
        if self.node_limit and guest["node"] != self.node_limit:
            raise ValueError("Node-limited run cannot change another node's guests")
        tool = {"qemu": "qm", "lxc": "pct"}[guest["kind"]]
        vmid = str(guest["vmid"])
        if not vmid.isdecimal():
            raise ValueError("Invalid VMID")
        if desired not in ("running", "stopped"):
            raise ValueError("Invalid desired power state")
        expected = {k: guest[k] for k in ("node", "kind", "vmid", "state", "token", "fingerprint")}
        argv = ["python3", "-I", "-c", GUARDED_CHANGE, json.dumps(expected), desired, str(int(timeout))]
        rc, _ = self.command(guest["node"], argv, timeout + 90)
        if rc:
            raise ValueError(f"{tool} guarded {desired} transition failed (exit {rc})")

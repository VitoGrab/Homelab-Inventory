"""Stage 7b: opt-in stopped guest refresh, deterministic planning and journaling."""
from copy import deepcopy
from contextlib import contextmanager
import signal
from datetime import datetime, timezone, timedelta
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time

import yaml
import inventory_config

GUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*:[1-9][0-9]*$")
GROUP_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
TERMINAL = {"retired", "archived", "merged", "replaced"}
DEFAULTS = {"enabled": False, "max_age_days": 30, "boot_timeout": 300,
            "shutdown_timeout": 120, "collection_timeout": 300, "probe_timeout": 300}
OPTIONS = {"allow_start", "allow_interrupt", "max_age_days", "depends_on",
           "requires_running", "reviewed_resources"}


def now():
    return datetime.now(timezone.utc)


def timestamp(value):
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError("Invalid successful report timestamp")
    if result.tzinfo is None:
        raise ValueError("Timestamp must have a timezone")
    return result.astimezone(timezone.utc)


def number(value, name):
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive")
    return value


def ids(value, name):
    if (not isinstance(value, list) or not all(isinstance(k, str) and GUEST_ID.fullmatch(k) for k in value)
            or len(set(value)) != len(value)):
        raise ValueError(f"{name} must contain unique scoped Proxmox guest IDs")
    return value


def topology(config):
    raw = inventory_config.power_section(config, "guest_power")
    if not isinstance(raw, dict) or set(raw) - (set(DEFAULTS) | {"exclusive_groups"}):
        raise ValueError("Invalid guest refresh power settings")
    settings = {**DEFAULTS, **raw}
    if type(settings["enabled"]) is not bool:
        raise ValueError("power.guest_refresh_enabled must be boolean")
    for option in set(DEFAULTS) - {"enabled"}:
        number(settings[option], option)
    if any(settings[k] < 1 for k in ("boot_timeout", "shutdown_timeout", "collection_timeout", "probe_timeout")):
        raise ValueError("Power timeouts must be at least one second")
    if settings["max_age_days"] > 36500:
        raise ValueError("max_age_days exceeds 100 years")
    guests = config.get("guests", {})
    if not isinstance(guests, dict):
        raise ValueError("Invalid guests mapping")
    policies = {}
    groups = settings.get("exclusive_groups", {})
    if not isinstance(groups, dict):
        raise ValueError("exclusive_groups must be a mapping")
    for group, members in groups.items():
        if not isinstance(group, str) or not GROUP_ID.fullmatch(group) or len(ids(members, group)) < 2:
            raise ValueError("Exclusive groups must identify at least two unique guests")
    for key, guest in guests.items():
        if not isinstance(guest, dict):
            raise ValueError("Invalid guest configuration")
        options = guest.get("power", {})
        if options == {}:
            continue
        if not isinstance(key, str) or not GUEST_ID.fullmatch(key) or not isinstance(options, dict) or set(options) - OPTIONS:
            raise ValueError(f"{key}: invalid power policy")
        for flag in ("allow_start", "allow_interrupt", "reviewed_resources"):
            if flag in options and type(options[flag]) is not bool:
                raise ValueError(f"{key}: {flag} must be boolean")
        if "max_age_days" in options:
            number(options["max_age_days"], key + ": max_age_days")
            if options["max_age_days"] > 36500:
                raise ValueError(f"{key}: max_age_days exceeds 100 years")
        for relation in ("depends_on", "requires_running"):
            ids(options.get(relation, []), key + ": " + relation)
        policies[key] = options
    dependencies = {k: set(p.get("depends_on", []) + p.get("requires_running", [])) for k, p in policies.items()}
    active, done = set(), set()

    def visit(key):
        if key in active:
            raise ValueError(f"Dependency cycle at {key}")
        if key not in done:
            active.add(key)
            for dep in sorted(dependencies.get(key, ())):
                visit(dep)
            active.remove(key)
            done.add(key)
    for key in dependencies:
        visit(key)
    return settings, policies, groups, dependencies


def retired(key, registry, archive):
    key = "guest:" + key
    return (key in archive.get("devices", {}) or
            registry.get("devices", {}).get(key, {}).get("lifecycle") in TERMINAL)


def authorized(key, config, policies, registry, archive, action):
    guest = config.get("guests", {}).get(key, {})
    nested = next((v for v in config.get("targets", {}).values() if v.get("parent_guest") == key), {})
    guest = {**config.get("defaults", {}), **nested, **guest}
    policy = policies.get(key, {})
    if (retired(key, registry, archive) or guest.get("policy") in TERMINAL
            or guest.get("enabled", True) is not True):
        return False
    managed = guest.get("policy") == "managed"
    if action == "start":
        return managed and guest.get("collect", True) is True and policy.get("allow_start", True)
    return policy.get("allow_interrupt", managed and guest.get("collect", True) is True)


def report_index(root):
    """Index only recognizable scoped internal inventory reports, once per run."""
    folder = root / "vms_lxcs"
    records = {}
    paths = sorted(folder.glob("*.yaml")) + sorted((folder / "external").glob("*.yaml"))
    for path in paths:
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            continue
        try:
            if path.stat().st_size > 16 * 1024 * 1024:
                continue
            report = yaml.load(path.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
            if not isinstance(report, dict) or not isinstance(report.get("deployment"), dict):
                continue
            key = report["deployment"].get("instance_id")
            if not isinstance(key, str) or not GUEST_ID.fullmatch(key):
                continue
            generator = report.get("generator")
            if generator == "homelab-inventory/linux":
                required = ("metadata", "hardware", "storage", "network", "software", "services", "deployment", "virtualization", "docker", "lxc")
                valid = str(report.get("schema_version")) == "1.4" and report.get("privileges") == "root"
            elif generator == "homelab-inventory/windows":
                required = ("metadata", "hardware", "storage", "network", "software", "services", "deployment", "platform_details", "docker")
                valid = (str(report.get("schema_version")) == "1.3" and report.get("privileges") == "administrator"
                         and report.get("platform") == "windows")
            elif generator == "homelab-inventory/haos":
                required = ("os", "core", "supervisor", "host", "network", "hardware", "deployment")
                valid = str(report.get("schema_version")) == "1.0" and report.get("platform") == "haos"
            else:
                continue
            if (not valid or not report.get("hostname") or not report.get("platform")
                    or not all(isinstance(report.get(k), dict) for k in required)):
                continue
            records.setdefault(key, []).append((path, timestamp(report.get("captured_at_utc"))))
        except (OSError, ValueError, TypeError, yaml.YAMLError):
            continue
    return records


def stale(key, config, policies, settings, registry, root, at=None, index=None):
    """Controller-success timestamp, never hypervisor last_seen or file mtime.

    Existing scoped reports without registry metadata are accepted only if
    their generator/identity, schema and captured timestamp are recognizable.
    """
    at = at or now()
    device = registry.get("devices", {}).get("guest:" + key, {})
    if index is None:
        index = report_index(root)
    stamps = []
    for path, captured in index.get(key, []):
        try:
            if device.get("report_path") and Path(device["report_path"]).resolve() == path.resolve():
                captured = timestamp(device.get("report_last_success") or captured)
        except (ValueError, TypeError, OSError):
            pass
        # A future timestamp is uncertain; do not wake based on clock skew.
        stamps.append(min(at, captured))
    days = policies.get(key, {}).get("max_age_days", settings["max_age_days"])
    return not stamps or at - max(stamps) >= timedelta(days=days)


def decorate(snapshot, policies, groups):
    result = deepcopy(snapshot)
    for key, guest in result.items():
        guest["resources"] = sorted(set(guest["resources"]) | {
            "manual:" + group for group, members in groups.items() if key in members})
        if policies.get(key, {}).get("reviewed_resources", False) and "unobserved-node" not in guest["unknown"]:
            guest["unknown"] = []
    return result


def same_identity(first, second):
    return all(first.get(k) == second.get(k) for k in
               ("scope", "node", "vmid", "kind", "fingerprint", "macs", "resources", "unknown"))


def same_state(first, second):
    return (same_identity(first, second) and first["state"] == second["state"]
            and first.get("token") == second.get("token"))


def occupied(guest):
    # Protected/unknown status may still own an exclusive device.
    return guest["state"] != "stopped" and guest.get("status", guest["state"]) != "stopped"


def conflicts(key, snapshot):
    target = snapshot[key]
    if target["unknown"]:
        raise ValueError(f"{key}: unresolved exclusive resource allocation ({', '.join(target['unknown'])})")
    result = set()
    for other, guest in snapshot.items():
        if key == other or not occupied(guest):
            continue
        if guest["node"] == target["node"] and guest["scope"] == target["scope"] and guest["unknown"]:
            # Unknown owner may conflict with any hardware workload on the node.
            if target["resources"]:
                raise ValueError(f"{other}: unresolved live resource owner")
        if set(target["resources"]).intersection(guest["resources"]):
            result.add(other)
    return result


def affected(key, snapshot, dependencies):
    """Running dependents first, recursively, including unselected guests."""
    result = []
    seen = set()

    def visit(item):
        if item in seen:
            return
        seen.add(item)
        for other, deps in sorted(dependencies.items()):
            if item in deps and other in snapshot and occupied(snapshot[other]):
                visit(other)
        result.append(item)
    visit(key)
    return result


def build_plan(snapshot, candidates, config, policies, groups, dependencies,
               registry, archive, no_interruptions=False):
    """Simulate all eligible stale stopped guests; reject unsafe branches atomically."""
    work = deepcopy(snapshot)
    steps, blocked, interrupted = [], {}, []
    # Missing declared owners/dependents cannot safely be assumed stopped.
    declared = set().union(*(set(v) for v in groups.values()), *dependencies.values(), dependencies.keys())
    missing = declared - set(work)
    if missing:
        raise ValueError("Declared power topology absent from live Proxmox inventory: " + ", ".join(sorted(missing)))

    def step(local, actions, key, desired, reason):
        actions.append({"action": desired, "key": key, "reason": reason})
        local[key].update(state=desired, status=desired, token=None)

    for candidate in sorted(candidates):
        if candidate not in work:
            blocked[candidate] = "Guest is absent from live Proxmox inventory"
            continue
        local, actions, new_interruptions, temporary = deepcopy(work), [], [], []
        needed = set()

        def keep(key):
            if key in needed:
                return
            needed.add(key)
            for dep in dependencies.get(key, ()):
                keep(dep)

        def stop_owner(owner):
            for key in affected(owner, local, dependencies):
                if key in needed:
                    raise ValueError(f"{key}: resource conflict with a required-running guest")
                if local[key]["state"] != "running":
                    raise ValueError(f"{key}: unsafe interruption state")
                if no_interruptions or not authorized(key, config, policies, registry, archive, "interrupt"):
                    raise ValueError(f"{key}: protected running resource owner/dependent")
                step(local, actions, key, "stopped", f"interrupt for {candidate}")
                new_interruptions.append(key)

        def ensure(key, allow_boot):
            guest = local[key]
            if guest["state"] not in ("running", "stopped"):
                raise ValueError(f"{key}: unsafe or protected power state")
            for dep in sorted(dependencies.get(key, ())):
                ensure(dep, dep in policies.get(key, {}).get("depends_on", []))
            if guest["state"] == "running":
                if conflicts(key, local):
                    raise ValueError(f"{key}: incompatible live resource occupancy")
                return
            if (not allow_boot or key in interrupted
                    or not authorized(key, config, policies, registry, archive, "start")):
                raise ValueError(f"{key}: required guest is stopped or start is excluded")
            for owner in sorted(conflicts(key, local)):
                if occupied(local[owner]):
                    stop_owner(owner)
            if conflicts(key, local):
                raise ValueError(f"{key}: exclusive resource is still occupied")
            step(local, actions, key, "running", f"temporary start for {candidate}")
            temporary.append(key)

        try:
            if local[candidate]["state"] != "stopped":
                raise ValueError("Not a safely stopped guest")
            keep(candidate)
            ensure(candidate, True)
            actions.append({"action": "collect", "key": candidate, "reason": "stale or missing internal report"})
            for key in reversed(temporary):
                if any(other != key for other in affected(key, local, dependencies)):
                    raise ValueError(f"{key}: dependent would remain running after cleanup")
                step(local, actions, key, "stopped", "restore originally stopped guest")
            # Preflight restoration now as well as after all candidates.
            preview = deepcopy(local)
            for key in reversed(interrupted + new_interruptions):
                if any(preview[d]["state"] != "running" for d in dependencies.get(key, ())):
                    raise ValueError(f"{key}: original running dependency cannot be restored")
                if conflicts(key, preview):
                    raise ValueError(f"{key}: original running guest cannot be restored safely")
                preview[key].update(state="running", status="running")
        except ValueError as exc:
            blocked[candidate] = str(exc)
            continue
        work, steps = local, steps + actions
        interrupted.extend(new_interruptions)
    for key in reversed(interrupted):
        step(work, steps, key, "running", "restore originally running guest")
    return steps, blocked


def durable_json(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".guest-power-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def policy_digest(config):
    # Relevant private config is hashed, never persisted in the operation log.
    return hashlib.sha256(json.dumps(config, sort_keys=True, default=str).encode()).hexdigest()


@contextmanager
def bounded(seconds, label):
    """Controller-wide deadline for synchronous readiness/collection on Linux."""
    def expired(signum, frame):
        raise TimeoutError(label + " deadline exceeded")
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class PowerRun:
    """Write-ahead intent + verified completion. No automatic replay of ambiguous actions."""
    def __init__(self, path, adapter, config, settings, policies, groups, dependencies,
                 registry_loader, collector, readiness):
        self.path, self.adapter, self.config = path, adapter, config
        self.settings, self.policies, self.groups, self.dependencies = settings, policies, groups, dependencies
        self.registry_loader, self.collector, self.readiness = registry_loader, collector, readiness
        self.journal = None

    def snapshot(self):
        return decorate(self.adapter.snapshot(), self.policies, self.groups)

    def save(self):
        durable_json(self.path, self.journal)

    def begin(self, snapshot, steps):
        self.journal = {"version": 1, "created_at": now().isoformat(),
                        "config_digest": policy_digest(self.config), "status": "active",
                        "node_limit": getattr(self.adapter, "node_limit", None),
                        "original": {k: snapshot[k] for k in sorted({s["key"] for s in steps})},
                        "actions": [], "collections": [], "readiness": []}
        self.save()

    def load(self, allow_config_change=False):
        self.journal = json.loads(self.path.read_text(encoding="utf-8"))
        if self.journal.get("version") != 1:
            raise ValueError("Unsupported journal version; manual reconciliation required")
        changed = self.journal.get("config_digest") != policy_digest(self.config)
        if changed and not allow_config_change:
            raise ValueError("Deployment configuration changed; manual reconciliation required")
        return changed

    def expected(self, key):
        current = self.journal["original"][key]
        for action in self.journal["actions"]:
            if action["key"] == key and action["status"] == "confirmed":
                current = action["after"]
        return current

    def outstanding(self):
        # Reverse confirmed changes; if already restored, no second action.
        pending = []
        for action in reversed(self.journal["actions"]):
            key = action["key"]
            if key in pending or action["status"] != "confirmed":
                continue
            original, expected = self.journal["original"][key], self.expected(key)
            if original["state"] != expected["state"]:
                pending.append(key)
        return pending

    def ambiguous(self):
        return {a["key"] for a in self.journal["actions"] if a["status"] != "confirmed"}

    def preflight(self, key, desired, live, restoration=False):
        if key not in live:
            raise ValueError(f"{key}: live ownership missing")
        guest, expected = live[key], self.expected(key)
        if key in self.ambiguous() or not same_state(guest, expected):
            raise ValueError(f"{key}: concurrent/manual state, ownership or config change; manual intervention required")
        if guest["state"] not in ("running", "stopped") or guest["state"] == desired:
            raise ValueError(f"{key}: incompatible live state")
        reg, arc = self.registry_loader()
        if retired(key, reg, arc):
            raise ValueError(f"{key}: device retired or archived during operation")
        if not restoration:
            action = "start" if desired == "running" else "interrupt"
            # Shutdown of a guest started by this run is cleanup, not interruption.
            if not authorized(key, self.config, self.policies, reg, arc, action):
                raise ValueError(f"{key}: live policy forbids {action}")
        declared = set().union(*(set(v) for v in self.groups.values()), *self.dependencies.values(), self.dependencies.keys())
        if declared - set(live):
            raise ValueError("Declared resource/dependency owner disappeared during workflow")
        if desired == "running":
            if conflicts(key, live):
                raise ValueError(f"{key}: exclusive resource still occupied")
            for dep in self.dependencies.get(key, ()):
                if dep not in live or live[dep]["state"] != "running":
                    raise ValueError(f"{key}: dependency {dep} not safely running")
        elif len(affected(key, live, self.dependencies)) != 1:
            raise ValueError(f"{key}: running dependents prevent shutdown")
        return guest

    def transition(self, key, desired, restoration=False, interrupt_allowed=True):
        live = self.snapshot()
        guest = self.preflight(key, desired, live, restoration)
        if not restoration and desired == "stopped" and not interrupt_allowed:
            raise ValueError(f"{key}: interruptions disabled")
        action = {"key": key, "before": guest, "desired": desired, "status": "intent",
                  "at": now().isoformat(), "restoration": restoration}
        self.journal["actions"].append(action)
        self.save()  # must reach disk before dispatch
        print(f"{key}: POWER_INTENT — {guest['state']} -> {desired}", flush=True)
        timeout = self.settings["boot_timeout" if desired == "running" else "shutdown_timeout"]
        try:
            self.adapter.change(guest, desired, timeout)
            deadline = time.monotonic() + timeout
            while True:
                after = self.snapshot().get(key)
                if not after or not same_identity(guest, after):
                    raise ValueError(f"{key}: ownership or configuration changed during transition")
                if after["state"] == desired:
                    action.update(status="confirmed", after=after, completed_at=now().isoformat())
                    self.save()
                    print(f"{key}: POWER_CONFIRMED — {desired}", flush=True)
                    return
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{key}: power transition not confirmed")
                time.sleep(min(2, max(0, deadline - time.monotonic())))
        except BaseException:
            action["status"] = "ambiguous"
            self.save()
            raise

    def cleanup(self):
        failures = []
        for key in self.outstanding():
            if key in self.ambiguous():
                failures.append(key)
                continue
            try:
                self.transition(key, self.journal["original"][key]["state"], restoration=True)
            except Exception as exc:
                print(f"{key}: RESTORATION_ERROR — {type(exc).__name__}: {exc}")
                failures.append(key)
        failures = sorted(set(failures) | self.ambiguous() | set(self.outstanding()))
        self.journal.update(status="manual_intervention" if failures else "complete",
                            incomplete=failures, finished_at=now().isoformat())
        self.save()
        return not failures

    def execute(self, steps, snapshot, no_interruptions=False):
        self.begin(snapshot, steps)
        failed = False
        try:
            for step in steps:
                key, desired = step["key"], step["action"]
                if desired == "collect":
                    outcome = {"key": key, "status": "in_progress", "at": now().isoformat()}
                    self.journal["collections"].append(outcome)
                    self.save()
                    phase = "READINESS"
                    try:
                        print(f"{key}: READINESS_WAIT — timeout {self.settings['boot_timeout']}s", flush=True)
                        with bounded(self.settings["boot_timeout"], "Guest readiness"):
                            self.readiness(key, self.expected(key), self.settings["boot_timeout"])
                        print(f"{key}: READINESS_CONFIRMED", flush=True)
                        phase = "COLLECTION"
                        live = self.snapshot()
                        if key not in live or not same_state(live[key], self.expected(key)):
                            raise ValueError(f"{key}: state changed before collection")
                        def verify():
                            current = self.snapshot()
                            if key not in current or not same_state(current[key], self.expected(key)):
                                raise ValueError(f"{key}: state changed during collection")
                            if conflicts(key, current) or any(
                                    current.get(d, {}).get("state") != "running"
                                    for d in self.dependencies.get(key, ())):
                                raise ValueError(f"{key}: resource occupancy or dependency changed")
                        verify()
                        def verified_publish():
                            verify()
                            # The deadline governs probes and verification, not
                            # the local atomic publication/registry transaction.
                            signal.setitimer(signal.ITIMER_REAL, 0)
                        print(f"{key}: COLLECTION_STARTED — timeout {self.settings['collection_timeout']}s", flush=True)
                        with bounded(self.settings["collection_timeout"], "Guest collection"):
                            self.collector(key, live[key], verified_publish)
                        outcome["status"] = "success"
                        print(f"{key}: COLLECTION_COMPLETED", flush=True)
                    except Exception as exc:
                        print(f"{key}: {phase}_ERROR — {type(exc).__name__}: {exc}; retaining last report", flush=True)
                        outcome["status"] = "failed"
                        failed = True
                    finally:
                        self.save()
                else:
                    # An action returning this guest to its original state is
                    # restoration, not a new opt-in interruption/start.
                    restoration = desired == self.journal["original"][key]["state"]
                    self.transition(key, desired, restoration, not no_interruptions)
                    # Explicitly started dependencies must be reachable before
                    # their dependent can boot; a power-state restoration alone
                    # does not promise service readiness.
                    if desired == "running" and not restoration and not any(
                            x["action"] == "collect" and x["key"] == key for x in steps):
                        result = {"key": key, "status": "in_progress", "at": now().isoformat()}
                        self.journal["readiness"].append(result)
                        self.save()
                        try:
                            print(f"{key}: DEPENDENCY_READINESS_WAIT — timeout {self.settings['boot_timeout']}s", flush=True)
                            with bounded(self.settings["boot_timeout"], "Dependency readiness"):
                                self.readiness(key, self.expected(key), self.settings["boot_timeout"])
                            result["status"] = "success"
                            print(f"{key}: DEPENDENCY_READINESS_CONFIRMED", flush=True)
                        except BaseException:
                            result["status"] = "failed"
                            raise
                        finally:
                            self.save()
        except (Exception, KeyboardInterrupt) as exc:
            print(f"Power workflow aborted: {type(exc).__name__}: {exc}")
            failed = True
        finally:
            restored = self.cleanup()
            self.journal["run_result"] = "success" if not failed and restored else "failed"
            self.save()
        return not failed and restored

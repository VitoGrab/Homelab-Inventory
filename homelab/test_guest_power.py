"""Deployment-free Stage 7b tests: fake PVE, real planner and durable journal."""
from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO
from datetime import datetime, timezone, timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import guest_power as power
import proxmox_power as pve
import yaml

A, B, C, D = ("lab:100", "lab:101", "lab:102", "lab:103")
GPU = "lab/pve-a/pci:0000:01:00"
EMPTY = {"devices": {}, "interfaces": {}}


def guest(key, state="stopped", resources=(), unknown=(), node="pve-a", kind="qemu"):
    scope, vmid = key.split(":")
    return {"scope": scope, "vmid": int(vmid), "node": node, "kind": kind, "name": key,
            "state": state, "status": state, "token": "original:" + key if state == "running" else None,
            "macs": ["BC:24:11:12:34:56"], "fingerprint": key,
            "resources": list(resources), "unknown": list(unknown)}


def config(**overrides):
    return {"guest_power": {"enabled": True}, "guests": {
        A: {"policy": "managed"}, B: {"policy": "managed"},
        C: {"policy": "managed"}, D: {"policy": "managed"}, **overrides}}


def plan(snapshot, candidates, cfg=None, no_interrupt=False, reg=EMPTY, arc=EMPTY):
    cfg = cfg or config()
    settings, policies, groups, dependencies = power.topology(cfg)
    snapshot = power.decorate(snapshot, policies, groups)
    return power.build_plan(snapshot, candidates, cfg, policies, groups, dependencies, reg, arc, no_interrupt)


def actions(steps):
    return [(s["key"], s["action"]) for s in steps]


class PolicyTests(unittest.TestCase):
    def test_default_off_and_positive_ages(self):
        self.assertFalse(power.topology({})[0]["enabled"])
        for bad in (False, -1, 0, float("inf"), "30"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                power.topology({"guest_power": {"max_age_days": bad}})

    def test_freshness_uses_success_not_discovery_or_mtime(self):
        at = datetime(2026, 12, 29, tzinfo=timezone.utc)
        cfg = config()
        settings, policies, _, _ = power.topology(cfg)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "vms_lxcs" / "test.yaml"
            path.parent.mkdir()
            registry = {"devices": {"guest:" + A: {"last_seen": at.isoformat(),
                                                  "report_path": str(path),
                                                  "report_last_success": at.isoformat()}}}
            self.assertTrue(power.stale(A, cfg, policies, settings, registry, root, at))
            report = {k: {} for k in ("metadata", "hardware", "storage", "network", "software", "services", "virtualization", "docker", "lxc")}
            report.update(generator="homelab-inventory/linux", deployment={"instance_id": A},
                          schema_version="1.4", privileges="root", platform="debian", hostname="test",
                          captured_at_utc=(at - timedelta(days=100)).isoformat())
            path.write_text(yaml.safe_dump(report))
            self.assertFalse(power.stale(A, cfg, policies, settings, registry, root, at))
            registry["devices"]["guest:" + A]["report_last_success"] = (at - timedelta(days=30)).isoformat()
            self.assertTrue(power.stale(A, cfg, policies, settings, registry, root, at))
            cfg["guests"][A]["power"] = {"max_age_days": 60}
            settings, policies, _, _ = power.topology(cfg)
            self.assertFalse(power.stale(A, cfg, policies, settings, registry, root, at))
            report["deployment"]["instance_id"] = B
            path.write_text(yaml.safe_dump(report))
            self.assertTrue(power.stale(A, cfg, policies, settings, registry, root, at))

    def test_start_exclusions(self):
        for record in ({"policy": "host-only"}, {"policy": "pending"}, {"policy": "retired"},
                       {"policy": "managed", "enabled": False}, {"policy": "managed", "collect": False},
                       {"policy": "managed", "power": {"allow_start": False}}):
            cfg = config(**{A: record})
            _, policies, _, _ = power.topology(cfg)
            self.assertFalse(power.authorized(A, cfg, policies, EMPTY, EMPTY, "start"))
        self.assertFalse(power.authorized(A, config(), {}, EMPTY, {"devices": {"guest:" + A: {}}}, "start"))

    def test_dependency_cycle(self):
        cfg = config(**{A: {"policy": "managed", "power": {"depends_on": [B]}},
                        B: {"policy": "managed", "power": {"requires_running": [A]}}})
        with self.assertRaisesRegex(ValueError, "cycle"):
            power.topology(cfg)


class PlannerTests(unittest.TestCase):
    def test_direct_gpu_batch_interrupt_once(self):
        snapshot = {A: guest(A, "running", [GPU]), B: guest(B, resources=[GPU]), C: guest(C, resources=[GPU])}
        steps, blocked = plan(snapshot, [C, B])
        self.assertFalse(blocked)
        self.assertEqual(actions(steps), [(A, "stopped"), (B, "running"), (B, "collect"), (B, "stopped"),
                                         (C, "running"), (C, "collect"), (C, "stopped"), (A, "running")])

    def test_protected_owner_and_no_interruptions(self):
        snap = {A: guest(A, "running", [GPU]), B: guest(B, resources=[GPU])}
        for cfg in (config(**{A: {"policy": "host-only"}}),
                    config(**{A: {"policy": "managed", "power": {"allow_interrupt": False}}})):
            steps, blocked = plan(snap, [B], cfg)
            self.assertFalse(steps)
            self.assertIn("protected", blocked[B])
        self.assertFalse(plan(snap, [B], no_interrupt=True)[0])
        steps, blocked = plan(snap, [B], config(**{A: {"policy": "host-only", "power": {"allow_interrupt": True}}}))
        self.assertFalse(blocked)
        self.assertEqual(steps[0]["key"], A)

    def test_dependents_stop_and_restore_reverse(self):
        snap = {A: guest(A, "running", [GPU]), B: guest(B, resources=[GPU]),
                C: guest(C, "running"), D: guest(D, "running")}
        cfg = config(**{C: {"policy": "managed", "power": {"requires_running": [A]}},
                        D: {"policy": "managed", "power": {"depends_on": [C]}}})
        steps, blocked = plan(snap, [B], cfg)
        self.assertFalse(blocked)
        self.assertEqual(actions(steps)[:3], [(D, "stopped"), (C, "stopped"), (A, "stopped")])
        self.assertEqual(actions(steps)[-3:], [(A, "running"), (C, "running"), (D, "running")])
        cfg["guests"][D]["power"]["allow_interrupt"] = False
        self.assertFalse(plan(snap, [B], cfg)[0])

    def test_declared_dependency_can_start_but_require_running_cannot(self):
        snap = {A: guest(A), B: guest(B, kind="lxc")}
        cfg = config(**{B: {"policy": "managed", "power": {"depends_on": [A]}}})
        steps, blocked = plan(snap, [B], cfg)
        self.assertFalse(blocked)
        self.assertEqual(actions(steps), [(A, "running"), (B, "running"), (B, "collect"), (B, "stopped"), (A, "stopped")])
        cfg["guests"][B]["power"] = {"requires_running": [A]}
        self.assertFalse(plan(snap, [B], cfg)[0])

    def test_locked_unknown_and_unresolved_owner(self):
        snap = {A: guest(A, "running", [GPU]), B: guest(B, resources=[GPU])}
        for state in ("unknown", "protected", "paused", "suspended"):
            snap[A]["state"] = state
            self.assertFalse(plan(snap, [B])[0])
        snap[A].update(state="running", resources=[], unknown=["dev0"])
        self.assertIn("unresolved live", plan(snap, [B])[1][B])
        cfg = config(**{A: {"policy": "managed", "power": {"reviewed_resources": True}}})
        cfg["guest_power"]["exclusive_groups"] = {"gpu": [A, B]}
        steps, blocked = plan(snap, [B], cfg)
        self.assertFalse(blocked)
        self.assertEqual(steps[0]["key"], A)

    def test_fail_closed_missing_declared_owner(self):
        cfg = config()
        cfg["guest_power"]["exclusive_groups"] = {"gpu": [A, B]}
        with self.assertRaisesRegex(ValueError, "absent"):
            plan({B: guest(B)}, [B], cfg)

    def test_no_interruption_when_target_requires_blocker(self):
        snap = {A: guest(A, "running", [GPU]), B: guest(B, resources=[GPU])}
        cfg = config(**{B: {"policy": "managed", "power": {"requires_running": [A]}}})
        self.assertFalse(plan(snap, [B], cfg)[0])


class ResourceTests(unittest.TestCase):
    def test_mapping_direct_and_iommu_evidence(self):
        pci = {"0000:01:00.0": "7", "0000:01:00.1": "7", "0000:02:00.0": "7"}
        maps = {"pci": [{"id": "GPU", "map": ["node=pve-a,path=0000:01:00.0,id=1234:5678",
                                               "node=pve-b,path=0000:09:00.0,id=1234:5678"]}], "usb": []}
        direct, unknown = pve.hardware_resources({"hostpci0": "01:00,pcie=1"}, "pve-a", "lab", maps, pci, {})
        mapped, uncertain = pve.hardware_resources({"hostpci0": "mapping=GPU"}, "pve-a", "lab", maps, pci, {})
        self.assertEqual(direct, mapped)
        self.assertIn(GPU, direct)
        self.assertFalse(unknown or uncertain)
        sibling, _ = pve.hardware_resources({"hostpci0": "0000:02:00.0"}, "pve-a", "lab", maps, pci, {})
        self.assertTrue(set(sibling) & set(direct))
        other, _ = pve.hardware_resources({"hostpci0": "01:00"}, "pve-a", "else", maps, pci, {})
        self.assertFalse(set(other) & set(direct))

    def test_usb_port_and_id_resolve_same_device(self):
        usb = {"1-2": "1234:5678", "1-3": "0000:1111"}
        maps = {"usb": [{"id": "dongle", "map": ["node=pve-a,path=1-2,id=1234:5678"]}]}
        values = [pve.hardware_resources({"usb0": v}, "pve-a", "lab", maps, {}, usb)
                  for v in ("host=1234:5678", "host=1-2", "mapping=dongle")]
        self.assertEqual(values[0], values[1])
        self.assertEqual(values[0], values[2])
        usb["1-4"] = "1234:5678"
        self.assertEqual(pve.hardware_resources({"usb0": "host=1234:5678"}, "pve-a", "lab", maps, {}, usb)[1], ["usb0"])

    def test_alternatives_and_lxc_device_require_review(self):
        pci = {"0000:01:00.0": "1", "0000:02:00.0": "2"}
        maps = {"pci": [{"id": "GPU", "map": ["node=pve-a,path=0000:01:00.0", "node=pve-a,path=0000:02:00.0"]}]}
        resources, unknown = pve.hardware_resources({"hostpci0": "mapping=GPU", "dev0": "/dev/dri"}, "pve-a", "lab", maps, pci, {})
        self.assertIn(GPU, resources)
        self.assertEqual(unknown, ["dev0", "hostpci0"])

    def test_frozen_ha_and_pending_protected(self):
        data = {"maps": {}, "pci": {}, "usb": {}, "ha": []}
        row = {"vmid": 100, "kind": "qemu", "name": "vm", "status": "running",
               "qmpstatus": "paused", "token": "t", "current": {}, "pending": {}}
        self.assertEqual(pve.guest_evidence("lab", "pve-a", row, data)["state"], "unknown")
        row["qmpstatus"] = "running"
        data["ha"] = ["vm:100"]
        self.assertEqual(pve.guest_evidence("lab", "pve-a", row, data)["state"], "protected")
        data["ha"] = []
        row["pending"] = {"hostpci0": "01:00"}
        self.assertEqual(pve.guest_evidence("lab", "pve-a", row, data)["state"], "protected")

    def test_guarded_remote_source_compiles_and_no_force_stop(self):
        compile(pve.PROBE, "<remote probe>", "exec")
        compile(pve.GUARDED_CHANGE, "<remote guard>", "exec")
        self.assertIn('"--forceStop", "0"', pve.GUARDED_CHANGE)
        self.assertNotIn('[tool, "stop"', pve.GUARDED_CHANGE)


class FakePVE:
    def __init__(self, snapshot, path):
        self.live = deepcopy(snapshot)
        self.calls = []
        self.path = path
        self.fail = set()

    def snapshot(self):
        return deepcopy(self.live)

    def change(self, guest, desired, timeout):
        key = f"{guest['scope']}:{guest['vmid']}"
        action = json.loads(self.path.read_text())["actions"][-1]
        assert action["status"] == "intent" and action["key"] == key
        self.calls.append((key, desired))
        if (key, desired) in self.fail:
            raise TimeoutError("mock graceful transition failure")
        self.live[key].update(state=desired, status=desired,
                              token=f"new:{len(self.calls)}" if desired == "running" else None)


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "journal.json"
        self.snapshot = {A: guest(A, "running", [GPU]), B: guest(B, resources=[GPU])}
        self.cfg = config()
        self.settings, self.policies, self.groups, self.dependencies = power.topology(self.cfg)
        self.adapter = FakePVE(self.snapshot, self.path)
        self.collect = Mock(side_effect=lambda key, live, verify: verify())
        self.ready = Mock()
        self.steps, _ = plan(self.snapshot, [B])

    def runner(self):
        return power.PowerRun(self.path, self.adapter, self.cfg, self.settings, self.policies,
                              self.groups, self.dependencies, lambda: (EMPTY, EMPTY), self.collect, self.ready)

    def test_success_and_durable_restoration(self):
        run = self.runner()
        self.assertTrue(run.execute(self.steps, self.snapshot))
        self.assertEqual(self.adapter.calls, [(A, "stopped"), (B, "running"), (B, "stopped"), (A, "running")])
        self.assertEqual(run.journal["collections"][0]["status"], "success")
        self.assertEqual(run.journal["status"], "complete")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_progress_distinguishes_readiness_and_collection(self):
        run = self.runner()
        output = StringIO()
        with redirect_stdout(output):
            self.assertTrue(run.execute(self.steps, self.snapshot))
        lines = output.getvalue()
        markers = ("POWER_CONFIRMED — running", "READINESS_WAIT", "READINESS_CONFIRMED",
                   "COLLECTION_STARTED", "COLLECTION_COMPLETED")
        positions = [lines.index(f"{B}: {marker}") for marker in markers]
        self.assertEqual(positions, sorted(positions))

    def test_readiness_failure_is_distinguished_and_restored(self):
        self.ready.side_effect = TimeoutError("no SSH")
        run = self.runner()
        output = StringIO()
        with redirect_stdout(output):
            self.assertFalse(run.execute(self.steps, self.snapshot))
        self.assertIn(f"{B}: READINESS_ERROR", output.getvalue())
        self.assertNotIn(f"{B}: COLLECTION_STARTED", output.getvalue())
        self.collect.assert_not_called()
        self.assertEqual(self.adapter.live[B]["state"], "stopped")
        self.assertEqual(run.journal["status"], "complete")

    def test_collection_failure_restores_both(self):
        self.collect.side_effect = ValueError("mock collection failure")
        run = self.runner()
        self.assertFalse(run.execute(self.steps, self.snapshot))
        self.assertEqual(run.journal["collections"][0]["status"], "failed")
        self.assertEqual(run.journal["status"], "complete")
        self.assertEqual(self.adapter.live[A]["state"], "running")
        self.assertEqual(self.adapter.live[B]["state"], "stopped")

    def test_shutdown_failure_never_starts_conflicting_guest(self):
        self.adapter.fail.add((A, "stopped"))
        run = self.runner()
        self.assertFalse(run.execute(self.steps, self.snapshot))
        self.assertEqual(self.adapter.calls, [(A, "stopped")])
        self.assertEqual(run.journal["status"], "manual_intervention")
        self.assertEqual(run.ambiguous(), {A})

    def test_restoration_failure_is_not_replayed(self):
        self.adapter.fail.add((A, "running"))
        run = self.runner()
        self.assertFalse(run.execute(self.steps, self.snapshot))
        self.assertEqual(run.journal["incomplete"], [A])
        recovered = self.runner()
        recovered.load()
        before = list(self.adapter.calls)
        self.assertFalse(recovered.cleanup())
        self.assertEqual(self.adapter.calls, before)

    def test_interrupted_run_reconciles_confirmed_changes(self):
        run = self.runner()
        run.begin(self.snapshot, self.steps)
        run.transition(A, "stopped")
        run.transition(B, "running")
        recovered = self.runner()
        recovered.load()
        self.assertEqual(recovered.outstanding(), [B, A])
        self.assertTrue(recovered.cleanup())
        self.assertEqual(self.adapter.calls[-2:], [(B, "stopped"), (A, "running")])

    def test_interrupted_intent_not_replayed(self):
        run = self.runner()
        run.begin(self.snapshot, self.steps)
        run.journal["actions"].append({"key": A, "desired": "stopped", "status": "intent"})
        run.save()
        recovered = self.runner()
        recovered.load()
        self.assertFalse(recovered.cleanup())
        self.assertFalse(self.adapter.calls)

    def test_operator_restart_detected_by_process_token(self):
        run = self.runner()
        run.begin(self.snapshot, self.steps)
        run.transition(A, "stopped")
        run.transition(B, "running")
        self.adapter.live[B]["token"] = "operator-restarted"
        self.assertFalse(run.cleanup())
        self.assertEqual(self.adapter.calls, [(A, "stopped"), (B, "running")])
        self.assertEqual(set(run.journal["incomplete"]), {A, B})

    def test_concurrent_new_owner_blocks_start(self):
        run = self.runner()
        run.begin(self.snapshot, self.steps)
        run.transition(A, "stopped")
        self.adapter.live[C] = guest(C, "running", [GPU])
        with self.assertRaisesRegex(ValueError, "occupied"):
            run.transition(B, "running")
        self.assertFalse(run.cleanup())
        self.assertNotIn((B, "running"), self.adapter.calls)

    def test_manual_stop_no_blind_restoration(self):
        run = self.runner()
        run.begin(self.snapshot, self.steps)
        self.adapter.live[A].update(state="stopped", status="stopped", token=None)
        with self.assertRaisesRegex(ValueError, "concurrent"):
            run.transition(A, "stopped")
        self.assertTrue(run.cleanup())  # No change made by this run.
        self.assertFalse(self.adapter.calls)


class AdapterTests(unittest.TestCase):
    def test_cluster_coverage_and_live_ownership(self):
        targets = {node: {"platform": "proxmox", "enabled": True, "transport": "ssh", "scope": "lab"}
                   for node in ("pve-a", "pve-b")}
        adapter = pve.ProxmoxPower(targets, {}, Mock(), Mock())
        nodes = [{"node": node, "status": "online"} for node in targets]
        placements = [{"node": "pve-a", "vmid": 100, "kind": "qemu"}]
        data = {"nodes": nodes, "quorate": True, "placements": placements, "ha": [], "maps": {"pci": [], "usb": []},
                "pci": {}, "usb": {}, "guests": []}
        first = {**data, "node": "pve-a", "guests": [
            {"vmid": 100, "kind": "qemu", "name": "a", "status": "stopped",
             "current": {"net0": "virtio=BC:24:11:12:34:56"}, "pending": {"net0": "virtio=BC:24:11:12:34:56"}}]}
        second = {**data, "node": "pve-b"}
        adapter.command = Mock(side_effect=[(0, json.dumps(first)), (0, json.dumps(second))])
        live = adapter.snapshot()
        self.assertEqual(live[A]["node"], "pve-a")
        self.assertEqual(live[A]["macs"], ["BC:24:11:12:34:56"])
        # A partial scan or an inconsistent cluster placement is never trusted.
        second["placements"] = [{"node": "pve-b", "vmid": 100, "kind": "qemu"}]
        adapter.command = Mock(side_effect=[(0, json.dumps(first)), (0, json.dumps(second))])
        with self.assertRaisesRegex(ValueError, "placement changed"):
            adapter.snapshot()
        incomplete = pve.ProxmoxPower({"pve-a": targets["pve-a"]}, {}, Mock(), Mock())
        incomplete.command = Mock(return_value=(0, json.dumps(first)))
        with self.assertRaisesRegex(ValueError, "incomplete cluster membership"):
            incomplete.snapshot()

    def test_scope_keeps_working_with_offline_peer_and_unreachable_first_seed(self):
        import paramiko
        targets = {node: {"platform": "proxmox", "enabled": True, "transport": "ssh", "scope": "lab"}
                   for node in ("pve-a", "pve-b", "pve-c")}
        adapter = pve.ProxmoxPower(targets, {}, Mock(), Mock())
        data = {"node": "pve-b", "quorate": True,
                "nodes": [{"node": "pve-a", "status": "offline"}, {"node": "pve-b", "status": "online"},
                          {"node": "pve-c", "status": "offline"}],
                "placements": [{"vmid": 100, "node": "pve-b", "kind": "qemu"},
                               {"vmid": 101, "node": "pve-a", "kind": "qemu"},
                               {"vmid": 102, "node": "pve-c", "kind": "lxc"}],
                "ha": [], "maps": {"pci": [], "usb": []}, "pci": {}, "usb": {},
                "guests": [{"vmid": 100, "kind": "qemu", "name": "a", "status": "stopped",
                            "current": {}, "pending": {}}]}
        unavailable = paramiko.ssh_exception.NoValidConnectionsError(
            {("192.0.2.1", 22): ConnectionRefusedError()})
        adapter.command = Mock(side_effect=[unavailable, (0, json.dumps(data))])
        live = adapter.snapshot()
        self.assertEqual(adapter.command.call_count, 2)
        self.assertEqual(live[A]["state"], "stopped")
        self.assertEqual(live[B]["state"], "unknown")
        self.assertEqual(live[C]["state"], "unknown")
        adapter.command = Mock(return_value=(0, json.dumps(data)))
        self.assertEqual(adapter.snapshot()[A]["node"], "pve-b")
        self.assertEqual(adapter.command.call_count, 1)
        cfg = config()
        self.assertFalse(plan(live, [A], cfg)[1])
        cfg["guest_power"]["exclusive_groups"] = {"shared": [A, C]}
        self.assertFalse(plan(live, [A], cfg)[0])
        data["quorate"] = False
        adapter.command = Mock(return_value=(0, json.dumps(data)))
        with self.assertRaisesRegex(ValueError, "quorum"):
            adapter.snapshot()

    def test_online_peer_ssh_unavailable_and_authentication_not_swallowed(self):
        import paramiko
        targets = {node: {"platform": "proxmox", "enabled": True, "transport": "ssh", "scope": "lab"}
                   for node in ("pve-a", "pve-b")}
        adapter = pve.ProxmoxPower(targets, {}, Mock(), Mock())
        data = {"node": "pve-a", "quorate": True,
                "nodes": [{"node": node, "status": "online"} for node in targets],
                "placements": [{"vmid": 100, "node": "pve-a", "kind": "qemu"},
                               {"vmid": 101, "node": "pve-b", "kind": "qemu"}],
                "ha": [], "maps": {"pci": [], "usb": []}, "pci": {}, "usb": {},
                "guests": [{"vmid": 100, "kind": "qemu", "name": "a", "status": "stopped",
                            "current": {}, "pending": {}}]}
        adapter.command = Mock(side_effect=[(0, json.dumps(data)), TimeoutError()])
        self.assertEqual(adapter.snapshot()[B]["state"], "unknown")
        adapter.command = Mock(side_effect=[(0, json.dumps(data)), paramiko.AuthenticationException()])
        with self.assertRaises(paramiko.AuthenticationException):
            adapter.snapshot()

    def test_node_limited_offline_peer_and_quorum(self):
        targets = {node: {"platform": "proxmox", "enabled": True, "transport": "ssh", "scope": "lab"}
                   for node in ("pve-a", "pve-b", "pve-c")}
        adapter = pve.ProxmoxPower(targets, {}, Mock(), Mock(), node_limit="pve-a")
        row = {"vmid": 100, "kind": "qemu", "name": "a", "status": "stopped",
               "current": {}, "pending": {}}
        data = {"node": "pve-a", "quorate": True,
                "nodes": [{"node": "pve-a", "status": "online"}, {"node": "pve-b", "status": "online"},
                          {"node": "pve-c", "status": "offline"}],
                "placements": [{"vmid": 100, "node": "pve-a", "kind": "qemu"},
                               {"vmid": 101, "node": "pve-c", "kind": "qemu"}],
                "ha": [], "maps": {"pci": [], "usb": []}, "pci": {}, "usb": {}, "guests": [row]}
        adapter.command = Mock(return_value=(0, json.dumps(data)))
        live = adapter.snapshot()
        self.assertEqual(adapter.command.call_count, 1)
        self.assertEqual(live[A]["state"], "stopped")
        self.assertEqual(live[B]["state"], "unknown")
        self.assertEqual(live[B]["node"], "pve-c")
        with self.assertRaisesRegex(ValueError, "another node"):
            adapter.change(live[B], "running", 15)
        cfg = config()
        steps, blocked = plan(live, [A], cfg, no_interrupt=True)
        self.assertFalse(blocked)
        self.assertEqual(actions(steps), [(A, "running"), (A, "collect"), (A, "stopped")])
        cfg["guest_power"]["exclusive_groups"] = {"shared": [A, B]}
        steps, blocked = plan(live, [A], cfg, no_interrupt=True)
        self.assertFalse(steps)
        self.assertIn(A, blocked)
        data["quorate"] = False
        adapter.command = Mock(return_value=(0, json.dumps(data)))
        with self.assertRaisesRegex(ValueError, "quorum"):
            adapter.snapshot()



class CLIIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("controller", Path(__file__).with_name("collect-inventory.py"))
        cls.controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.controller)

    def test_preview_global_opt_in_and_apply_through_existing_collector(self):
        from argparse import Namespace
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = config()
            cfg["defaults"] = {"credentials": "LINUX", "port": 22, "escalation": "none",
                               "connect_timeout": 5, "command_timeout": 30}
            cfg["targets"] = {"pve-a": {"scope": "lab", "platform": "proxmox",
                                        "enabled": True, "transport": "ssh"}}
            cfg["guests"] = {A: {"name": "a", "policy": "managed"}}
            cfg["out_dir"] = "reports"
            path = base / "config.yaml"
            path.write_text(yaml.safe_dump(cfg))
            args = Namespace(config=path, host=A, scope=None, apply=False, recover=False,
                             acknowledge=False, no_power_management=False, no_interruptions=True, tailscale=False)
            secrets = {"LINUX_USERNAME": "root", "LINUX_PASSWORD": "fake"}
            adapter = FakePVE({A: guest(A)}, base / "state" / "guest-power-journal.json")
            with patch.object(self.controller, "BASE", base), patch.object(
                    self.controller.proxmox_power, "ProxmoxPower", return_value=adapter), patch.object(
                    self.controller, "power_guest_ready") as ready, patch.object(
                    self.controller, "collect_linux_target",
                    side_effect=lambda *v: v[-1]()) as collect:
                self.assertEqual(self.controller.refresh_guests(args, cfg["targets"], secrets), 0)
                self.assertFalse(adapter.calls)
                self.assertFalse(collect.called)
                args.apply = True
                cfg["guest_power"]["enabled"] = False
                path.write_text(yaml.safe_dump(cfg))
                with self.assertRaisesRegex(ValueError, "enabled is false"):
                    self.controller.refresh_guests(args, cfg["targets"], secrets)
                self.assertFalse(adapter.calls)
                cfg["guest_power"]["enabled"] = True
                path.write_text(yaml.safe_dump(cfg))
                self.assertEqual(self.controller.refresh_guests(args, cfg["targets"], secrets), 0)
                self.assertEqual(adapter.calls, [(A, "running"), (A, "stopped")])
                self.assertTrue(ready.called and collect.called)
                self.assertEqual(collect.call_args.args[0]["expected_macs"], {"BC:24:11:12:34:56"})
                self.assertEqual(collect.call_args.args[0]["parent_host"], "pve-a")

    def test_policy_change_allows_preview_and_verified_manual_ack_not_automatic_recovery(self):
        from argparse import Namespace
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = config()
            cfg["targets"] = {"pve-a": {"scope": "lab", "platform": "proxmox",
                                        "enabled": True, "transport": "ssh"}}
            cfg["guests"] = {A: {"name": "a", "policy": "managed"}}
            cfg["out_dir"] = "reports"
            path = base / "config.yaml"
            state = base / "state"
            state.mkdir()
            journal_path = state / "guest-power-journal.json"
            original = {A: guest(A)}
            adapter = FakePVE(original, journal_path)
            settings, policies, groups, dependencies = power.topology(cfg)
            run = power.PowerRun(journal_path, adapter, cfg, settings, policies, groups,
                                 dependencies, lambda: (EMPTY, EMPTY), Mock(), Mock())
            run.begin(original, [{"key": A, "action": "running"}])
            run.transition(A, "running")
            run.journal["actions"].append({"key": A, "desired": "stopped", "status": "ambiguous"})
            run.journal["status"] = "manual_intervention"
            run.save()
            original_digest = run.journal["config_digest"]
            cfg["guests"][A]["policy"] = "host-only"
            path.write_text(yaml.safe_dump(cfg))
            args = Namespace(config=path, host=None, scope=None, apply=False, recover=True,
                             acknowledge=False, no_power_management=False, no_interruptions=True, tailscale=False)
            with patch.object(self.controller, "BASE", base), patch.object(
                    self.controller.proxmox_power, "ProxmoxPower", return_value=adapter):
                initial_calls = list(adapter.calls)
                output = StringIO()
                with redirect_stdout(output):
                    self.assertEqual(self.controller.refresh_guests(args, cfg["targets"], {}), 0)
                self.assertIn("CONFIG_CHANGED", output.getvalue())
                self.assertIn("original=stopped expected=running live=running", output.getvalue())
                args.apply = True
                with self.assertRaisesRegex(ValueError, "automatic recovery blocked"):
                    self.controller.refresh_guests(args, cfg["targets"], {})
                args.recover, args.acknowledge = False, True
                with self.assertRaisesRegex(ValueError, "not restored"):
                    self.controller.refresh_guests(args, cfg["targets"], {})
                adapter.live[A] = guest(A, "stopped")
                adapter.live[A]["fingerprint"] = "changed"
                with self.assertRaisesRegex(ValueError, "not restored"):
                    self.controller.refresh_guests(args, cfg["targets"], {})
                adapter.live[A] = guest(A, "stopped")
                self.assertEqual(self.controller.refresh_guests(args, cfg["targets"], {}), 0)
                journal = json.loads(journal_path.read_text())
                self.assertEqual(journal["status"], "complete")
                self.assertEqual(journal["config_digest"], original_digest)
                self.assertEqual(journal["acknowledged_config_digest"], power.policy_digest(cfg))
                self.assertEqual(adapter.calls, initial_calls)

    def test_scope_preview_skips_offline_guest_without_failure(self):
        from argparse import Namespace
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = config()
            cfg["defaults"] = {"credentials": "LINUX", "port": 22, "escalation": "none",
                               "connect_timeout": 5, "command_timeout": 30}
            cfg["targets"] = {n: {"scope": "lab", "platform": "proxmox",
                                  "enabled": True, "transport": "ssh"} for n in ("pve-a", "pve-b")}
            cfg["guests"] = {A: {"name": "a", "policy": "managed"},
                             B: {"name": "b", "policy": "managed"}}
            cfg["out_dir"] = "reports"
            path = base / "config.yaml"
            path.write_text(yaml.safe_dump(cfg))
            args = Namespace(config=path, host=None, scope="lab", apply=False, recover=False,
                             acknowledge=False, no_power_management=False, no_interruptions=True, tailscale=False)
            secrets = {"LINUX_USERNAME": "root", "LINUX_PASSWORD": "fake"}
            offline = guest(B, "unknown", unknown=["unobserved-node"], node="pve-b")
            offline.update(macs=[], fingerprint=None)
            adapter = FakePVE({A: guest(A), B: offline}, base / "state" / "guest-power-journal.json")
            with patch.object(self.controller, "BASE", base), patch.object(
                    self.controller.proxmox_power, "ProxmoxPower", return_value=adapter):
                self.assertEqual(self.controller.refresh_guests(args, cfg["targets"], secrets), 0)
                self.assertFalse(adapter.calls)
                args.host = B
                self.assertEqual(self.controller.refresh_guests(args, cfg["targets"], secrets), 1)


if __name__ == "__main__":
    unittest.main()

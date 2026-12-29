"""Manual shutdown tests: no live power commands or network operations."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

import host_shutdown as sd
import windows_collection as win


HOST = "pve-test"
MAC = "12:34:56:78:9A:BC"
KEY = "lab:100"
CFG = {"host_shutdown": {"enabled": True}}
PHYSICAL = {
    "name": HOST, "enabled": True, "transport": "ssh", "role": "server",
    "credentials": "SSH", "command_timeout": 30, "shutdown": {"enabled": True},
}
CONTROLLER = Path(__file__).with_name("collect-inventory.py")


def load_controller():
    spec = importlib.util.spec_from_file_location("shutdown_controller", CONTROLLER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def guest(**overrides):
    return {"scope": "lab", "node": HOST, "vmid": 100, "kind": "qemu", "name": "guest-test",
            "state": "running", "status": "running", "token": "boot:1:2", "fingerprint": "digest",
            "macs": [MAC], "resources": [], "unknown": ["args"], **overrides}


def guest_config(**overrides):
    return {**CFG, "guests": {KEY: {"policy": "managed", "enabled": True}}, **overrides}


class ShutdownPolicyTests(unittest.TestCase):
    def test_physical_opt_in_required(self):
        for config, target, via in (
            ({}, PHYSICAL, None), (CFG, {**PHYSICAL, "shutdown": {}}, None),
            (CFG, {**PHYSICAL, "shutdown": {"enabled": "true"}}, None),
            (CFG, {**PHYSICAL, "enabled": False}, None),
            (CFG, {**PHYSICAL, "parent_guest": KEY}, None),
            (CFG, PHYSICAL, "hypervisor"), (CFG, PHYSICAL, "winrm"),
        ):
            with self.subTest(config=config, target=target, via=via), self.assertRaises(ValueError):
                sd.physical_target(config, {HOST: target}, HOST, via, {}, {})
        wake = {"method": "wol", "mac": MAC}
        t = sd.physical_target(CFG, {HOST: {**PHYSICAL, "wake": wake}}, HOST, "ssh", {}, {})
        self.assertEqual(t["expected_macs"], {MAC})
        self.assertEqual(t["key"], "target:" + HOST)
        with self.assertRaises(ValueError):
            sd.physical_target(CFG, {HOST: PHYSICAL}, HOST, None, {},
                               {"devices": {"target:" + HOST: {}}})

    def test_controller_self_protected(self):
        with patch.object(sd.socket, "gethostname", return_value=HOST), self.assertRaises(ValueError):
            sd.physical_target(CFG, {HOST: PHYSICAL}, HOST, None, {}, {})

    def test_reverse_dependencies_transitive(self):
        self.assertEqual(sd.reverse_dependents(KEY, {"lab:101": {KEY}, "other:103": {"lab:101"}}),
                         {"lab:101", "other:103"})


class TransportTests(unittest.TestCase):
    def test_ssh_graceful_same_connection_after_identity_and_root(self):
        target = {**PHYSICAL, "key": "target:" + HOST, "expected_macs": {MAC}, "escalation": "sudo"}
        connect = Mock()
        runner = Mock(side_effect=[(0, HOST), (0, json.dumps([{"link_type": "ether", "address": MAC}])),
                                   (0, "0"), (0, "")])
        sd.ssh_shutdown(target, {"SSH_SUDO_PASSWORD": "fake"}, connect, runner)
        self.assertEqual(connect.call_count, 1)
        self.assertEqual(runner.call_args.args[1], "sudo -S -p '' -- shutdown -h now")
        self.assertEqual(runner.call_args.args[3], "fake")
        self.assertEqual(runner.call_count, 4)
        connect.return_value.close.assert_called_once()

    def test_ssh_identity_mac_root_fail_before_dispatch(self):
        t = {**PHYSICAL, "key": "target:" + HOST, "expected_macs": {MAC}}
        for responses in ([(0, "wrong")], [(0, HOST), (0, "[]")],
                          [(0, HOST), (0, json.dumps([{"link_type": "ether", "address": MAC}])), (0, "1000")]):
            runner = Mock(side_effect=responses)
            with self.subTest(responses=responses), self.assertRaises(ValueError):
                sd.ssh_shutdown(t, {}, Mock(), runner)
            self.assertEqual(runner.call_count, len(responses))
            self.assertNotIn("shutdown -h now", str(runner.call_args_list))

    def test_ssh_disconnect_is_unverified_no_retry(self):
        runner = Mock(side_effect=[(0, HOST), (0, "0"), TimeoutError()])
        with self.assertRaises(sd.UnverifiedShutdown):
            sd.ssh_shutdown({**PHYSICAL, "key": "target:" + HOST}, {}, Mock(), runner)
        self.assertEqual(runner.call_count, 3)

    def test_windows_graceful_with_in_session_guard(self):
        t = {"key": "target:desktop", "name": "desktop", "expected_macs": {MAC}, "command_timeout": 30}
        runner = Mock(return_value="SHUTDOWN_REQUESTED")
        probe = Mock(return_value=("DESKTOP", {MAC}))
        sd.windows_shutdown(t, {}, runner, probe)
        probe.assert_called_once()
        script = runner.call_args.args[2]
        self.assertIn("shutdown.exe", script)
        self.assertIn("$shutdownArgs = '/s /t 0'", script)
        self.assertNotIn("$shutdownArgs += ' /f'", script)
        self.assertIn("$env:COMPUTERNAME -ine 'DESKTOP'", script)
        self.assertIn(MAC, script)
        self.assertLess(script.index("BLOCKED_IDENTITY"), script.index("shutdown.exe"))

    def test_windows_force_is_explicit_and_native_error_diagnostic(self):
        t = {"key": "target:desktop", "name": "desktop", "command_timeout": 30}
        probe = Mock(return_value=("DESKTOP", set()))
        runner = Mock(return_value="SHUTDOWN_REQUESTED")
        sd.windows_shutdown(t, {}, runner, probe, force=True)
        self.assertIn("$shutdownArgs += ' /f'", runner.call_args.args[2])
        runner.return_value = "SHUTDOWN_REJECTED exit=1191 win32=1191"
        with self.assertRaisesRegex(ValueError, "1191.*other users are logged on"):
            sd.windows_shutdown(t, {}, runner, probe)
        self.assertNotIn("$shutdownArgs += ' /f'", runner.call_args.args[2])

    def test_windows_disconnected_and_guard_rejection(self):
        t = {"key": "target:desktop", "name": "desktop", "command_timeout": 30}
        probe = Mock(return_value=("DESKTOP", set()))
        runner = Mock(side_effect=win.WindowsError("UNREACHABLE", "mock"))
        with self.assertRaises(sd.UnverifiedShutdown):
            sd.windows_shutdown(t, {}, runner, probe)
        runner.assert_called_once()
        with self.assertRaises(ValueError):
            sd.windows_shutdown(t, {}, Mock(return_value="BLOCKED_IDENTITY"), probe)
        failed_probe = Mock(side_effect=win.WindowsError("AUTH_ERROR", "mock"))
        runner.reset_mock()
        with self.assertRaises(win.WindowsError):
            sd.windows_shutdown(t, {}, runner, failed_probe)
        runner.assert_not_called()


class PVEGuardTests(unittest.TestCase):
    def setUp(self):
        self.ns = {"__name__": "test_only"}
        exec(compile(sd.PVE_GUARD, "<pve_guard>", "exec"), self.ns)

    def check(self, total, required, local, flags="Quorate", quorate="Yes"):
        return self.ns["check_quorum"](f"""Quorate: {quorate}
Total votes: {total}
Quorum: {required}
Flags: {flags}
Membership information
    0x00000002 {local} 192.0.2.1 (local)
""")

    def test_weighted_quorum_and_block_loss(self):
        self.check(4, 3, 1)
        with contextlib.redirect_stdout(io.StringIO()):
            for values in ((4, 3, 3), (3, 3, 1), (2, 3, 1)):
                with self.subTest(values=values), self.assertRaises(SystemExit):
                    self.check(*values)
            with self.assertRaises(SystemExit):
                self.check(4, 3, 1, flags="Quorate Qdevice")
            with self.assertRaises(SystemExit):
                self.check(4, 3, 1, quorate="No")
            with self.assertRaises(SystemExit):
                self.ns["check_quorum"]("bad")

    def test_running_guest_blocks_even_if_quorum_ok(self):
        self.ns.update(get=Mock(return_value=[{"vmid": 100, "status": "running"}]),
                       os=SimpleNamespace(geteuid=lambda: 0),
                       socket=SimpleNamespace(gethostname=lambda: HOST))
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            self.ns["preflight"](HOST)

    def test_stopped_guests_and_quorate_weighted_node(self):
        self.ns.update(get=Mock(side_effect=[[{"vmid": 100, "status": "stopped"}], [], []]),
                       os=SimpleNamespace(geteuid=lambda: 0),
                       socket=SimpleNamespace(gethostname=lambda: HOST),
                       Path=lambda _: SimpleNamespace(exists=lambda: True),
                       run=Mock(return_value="Quorate: Yes\nTotal votes: 4\nQuorum: 3\n0x00000002 1 node (local)\n"))
        self.ns["preflight"](HOST)
        self.ns["run"].assert_called_once_with(["pvecm", "status"])


class ShutdownControllerTests(unittest.TestCase):
    def setUp(self):
        self.ctrl = load_controller()
        self.target = {**PHYSICAL, "platform": "proxmox", "scope": "lab"}
        self.targets = {HOST: self.target}
        self.args = SimpleNamespace(host=KEY, via="hypervisor", config=Path("config.yaml"))
        self.running = guest()
        self.stopped = guest(state="stopped", status="stopped", token=None)

    def test_hypervisor_shutdown_no_guest_credentials_no_force(self):
        adapter = Mock()
        adapter.snapshot.side_effect = [{KEY: self.running}, {KEY: self.running}, {KEY: self.stopped}]
        with patch.object(self.ctrl.proxmox_power, "ProxmoxPower", return_value=adapter), \
                patch.object(self.ctrl, "power_guest_target") as os_target:
            self.assertEqual(self.ctrl.shutdown_guest(self.args, guest_config(), self.targets, {}, {}, {}), 0)
        os_target.assert_not_called()
        adapter.change.assert_called_once_with(self.running, "stopped", 120)

    def test_guest_os_shutdown_confirmed_by_hypervisor(self):
        self.args.via = None
        adapter = Mock()
        adapter.snapshot.side_effect = [{KEY: self.running}, {KEY: self.running}, {KEY: self.stopped}]
        t = {"transport": "winrm"}
        with patch.object(self.ctrl.proxmox_power, "ProxmoxPower", return_value=adapter), \
                patch.object(self.ctrl, "power_guest_target", return_value=t), \
                patch.object(sd, "windows_shutdown", side_effect=sd.UnverifiedShutdown("mock")) as call:
            self.assertEqual(self.ctrl.shutdown_guest(self.args, guest_config(), self.targets, {}, {}, {}), 0)
        call.assert_called_once_with(t, {}, force=False)
        adapter.change.assert_not_called()

    def test_guest_protected_or_unobserved_dependent_blocks(self):
        for config, snap in (
            (guest_config(guests={KEY: {"policy": "managed", "power": {"allow_interrupt": False}}}), {KEY: self.running}),
            (guest_config(), {KEY: guest(state="protected")}),
            (guest_config(guests={KEY: {"policy": "managed"}, "lab:101": {
                "power": {"requires_running": [KEY]}}}), {KEY: self.running}),
        ):
            with self.subTest(config=config, snap=snap):
                adapter = Mock()
                adapter.snapshot.return_value = snap
                with patch.object(self.ctrl.proxmox_power, "ProxmoxPower", return_value=adapter), self.assertRaises(ValueError):
                    self.ctrl.shutdown_guest(self.args, config, self.targets, {}, {}, {})
                adapter.change.assert_not_called()

    def test_physical_journal_blocks_and_no_implicit_shutdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "config.yaml"
            config.write_text(yaml.safe_dump(CFG))
            self.args.host, self.args.via, self.args.config = HOST, None, config
            (root / "state").mkdir()
            journal = root / "state" / "guest-power-journal.json"
            journal.write_text('{"status":"running"}')
            with patch.object(self.ctrl, "BASE", root), \
                    patch.object(sd, "ssh_shutdown") as call, \
                    patch.object(self.ctrl.state_store, "load", return_value=({}, {}, {})):
                with self.assertRaises(ValueError):
                    self.ctrl.shutdown_host(self.args, self.targets, {})
                call.assert_not_called()
                journal.write_text('{"status":"complete"}')
                self.assertEqual(self.ctrl.shutdown_host(self.args, self.targets, {}), 0)
                call.assert_called_once()


    def test_physical_wait_handles_disconnect_and_requires_three_silent_samples(self):
        from host_wait import Observation
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config.yaml"
            cfg.write_text(yaml.safe_dump(CFG))
            self.args.host, self.args.via, self.args.config = HOST, None, cfg
            self.args.wait, self.args.timeout = True, 30
            network = Mock()
            network.sample.side_effect = [Observation("reply", "open"),
                                          *[Observation("silent", "silent")] * 3]
            with patch.object(self.ctrl, "BASE", root), patch.object(
                    self.ctrl.state_store, "load", return_value=({}, {}, {})), patch.object(
                    self.ctrl.host_wait, "NetworkProbe", return_value=network), patch.object(
                    self.ctrl.host_wait.time, "sleep"), patch.object(
                    sd, "ssh_shutdown", side_effect=sd.UnverifiedShutdown("mock")) as call:
                self.assertEqual(self.ctrl.shutdown_host(self.args, self.targets, {}), 0)
                self.assertEqual(network.sample.call_count, 4)
                call.assert_called_once()

    def test_shutdown_wait_preflight_and_force_never_mutate_on_bad_policy(self):
        from host_wait import Observation
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config.yaml"
            cfg.write_text(yaml.safe_dump(CFG))
            self.args.host, self.args.via, self.args.config = HOST, None, cfg
            self.args.wait, self.args.timeout = True, 30
            network = Mock()
            network.sample.return_value = Observation("unresolved", "unresolved")
            with patch.object(self.ctrl, "BASE", root), patch.object(
                    self.ctrl.state_store, "load", return_value=({}, {}, {})), patch.object(
                    self.ctrl.host_wait, "NetworkProbe", return_value=network), patch.object(
                    sd, "ssh_shutdown") as call:
                with self.assertRaisesRegex(ValueError, "pre-shutdown"):
                    self.ctrl.shutdown_host(self.args, self.targets, {})
                self.args.force = True
                with self.assertRaisesRegex(ValueError, "only for Windows"):
                    self.ctrl.shutdown_host(self.args, self.targets, {})
                call.assert_not_called()


if __name__ == "__main__":
    unittest.main()

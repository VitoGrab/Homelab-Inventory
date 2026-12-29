"""No real network sends: policy, directed broadcast and magic packet tests."""
import importlib.util
import io
import json
from pathlib import Path
from contextlib import redirect_stdout
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import host_wake
import yaml

MAC = "12:34:56:78:9A:BC"


def config():
    return {"host_wake": {"enabled": False}, "targets": {
        "desktop": {"name": "desktop", "enabled": True, "transport": "winrm",
                    "credentials": "WIN", "wake": {"method": "wol", "mac": MAC,
                    "broadcast": "192.0.2.255", "relay": "relay"}},
        "relay": {"name": "relay", "enabled": True, "transport": "ssh",
                  "credentials": "LINUX", "command_timeout": 30}}}


class HostWakeTests(unittest.TestCase):
    def test_explicit_config_and_global_opt_in(self):
        cfg = config()
        self.assertFalse(host_wake.settings(cfg, cfg["targets"], "desktop")["enabled"])
        cfg["host_wake"]["enabled"] = True
        plan = host_wake.settings(cfg, cfg["targets"], "desktop")
        self.assertTrue(plan["enabled"])
        self.assertEqual(plan["mac"], MAC)
        self.assertEqual(plan["port"], 9)
        self.assertEqual(plan["timeout"], 300)
        cfg["targets"]["desktop"]["parent_guest"] = "lab:100"
        with self.assertRaisesRegex(ValueError, "direct"):
            host_wake.settings(cfg, cfg["targets"], "desktop")

    def test_global_timeout_and_target_override(self):
        cfg = config()
        cfg["host_wake"]["timeout"] = 360
        self.assertEqual(host_wake.settings(cfg, cfg["targets"], "desktop")["timeout"], 360)
        cfg["targets"]["desktop"]["wake"]["timeout"] = 90
        self.assertEqual(host_wake.settings(cfg, cfg["targets"], "desktop")["timeout"], 90)
        cfg["host_wake"]["timeout"] = 0
        with self.assertRaises(ValueError):
            host_wake.settings(cfg, cfg["targets"], "desktop")

    def test_reject_invalid_mac_broadcast_and_relay(self):
        for mac in ["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:11:22:33:44:55", "invalid"]:
            with self.subTest(mac=mac), self.assertRaises(ValueError):
                host_wake.normalize_mac(mac)
        for key, value in [("broadcast", "255.255.255.255"), ("broadcast", "224.1.2.3"),
                           ("relay", "desktop"), ("relay", "unconfigured"), ("port", 123)]:
            cfg = config()
            cfg["targets"]["desktop"]["wake"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                host_wake.settings(cfg, cfg["targets"], "desktop")

    def simulate(self, send, broadcast="192.0.2.255"):
        options = {"mac": MAC, "broadcast": broadcast, "interface": None, "port": 9, "send": send}
        interfaces = [{"ifname": "eth0", "addr_info": [{"family": "inet", "scope": "global",
                       "local": "192.0.2.10", "prefixlen": 24}]}]
        out = io.StringIO()
        with patch.object(sys, "argv", ["probe", json.dumps(options)]), patch(
                "subprocess.check_output", return_value=json.dumps(interfaces).encode()), patch(
                "socket.socket") as sock, patch("time.sleep"), redirect_stdout(out):
            exec(compile(host_wake.RELAY, "<relay>", "exec"), {})
            return sock, json.loads(out.getvalue())

    def test_preview_never_opens_socket(self):
        sock, result = self.simulate(False)
        self.assertFalse(sock.called)
        self.assertFalse(result["sent"])
        self.assertEqual(result["interface"], "eth0")

    def test_magic_packet_exact_bytes_and_target(self):
        sock, result = self.simulate(True)
        udp = sock.return_value.__enter__.return_value
        self.assertEqual(udp.sendto.call_count, 3)
        packet, address = udp.sendto.call_args.args
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet, b"\xff" * 6 + bytes.fromhex(MAC.replace(":", "")) * 16)
        self.assertEqual(address, ("192.0.2.255", 9))
        self.assertTrue(result["sent"])

    def test_unattached_broadcast_rejected_before_send(self):
        with self.assertRaisesRegex(ValueError, "directly connected"):
            self.simulate(True, "198.51.100.255")

    def test_relay_hostname_mismatch_prevents_command(self):
        cfg = config()
        plan = host_wake.settings(cfg, cfg["targets"], "desktop")
        run = Mock(return_value=(0, "wrong-host"))
        with self.assertRaisesRegex(ValueError, "hostname mismatch"):
            host_wake.relay_command(plan, cfg["targets"], {}, Mock(), run, send=True)
        self.assertEqual(run.call_count, 1)

    def test_cli_wake_disabled_then_send_without_target_credentials(self):
        from argparse import Namespace
        spec = importlib.util.spec_from_file_location("controller", Path(__file__).with_name("collect-inventory.py"))
        controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controller)
        cfg = config()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            path = base / "config.yaml"
            path.write_text(yaml.safe_dump(cfg))
            args = Namespace(config=path, host="desktop", wait=False)
            relay = Mock(return_value={"interface": "eth0", "source": "192.0.2.10", "sent": True})
            with patch.object(controller, "BASE", base), patch.object(
                    controller.windows_collection, "connection_options", side_effect=AssertionError("not allowed")) as opts, patch.object(
                    controller.host_wake, "relay_command", relay), patch.object(
                    controller, "physical_wake_probe", side_effect=AssertionError("not allowed")) as probe:
                with self.assertRaisesRegex(ValueError, "disabled"):
                    controller.wake_host(args, cfg["targets"], {})
                self.assertFalse(relay.called)
                cfg["host_wake"]["enabled"] = True
                path.write_text(yaml.safe_dump(cfg))
                self.assertEqual(controller.wake_host(args, cfg["targets"], {}), 0)
                self.assertEqual(relay.call_count, 1)
                self.assertTrue(relay.call_args.kwargs["send"])
                self.assertFalse(probe.called or opts.called)
                # A WOL-only record does not need an OS collection transport.
                cfg["targets"]["desktop"].pop("transport")
                path.write_text(yaml.safe_dump(cfg))
                self.assertEqual(controller.wake_host(args, cfg["targets"], {}), 0)

    def test_default_wait_uses_network_without_target_credentials(self):
        from argparse import Namespace
        from host_wait import Observation
        spec = importlib.util.spec_from_file_location("controller", Path(__file__).with_name("collect-inventory.py"))
        controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controller)
        cfg = config()
        cfg["host_wake"]["enabled"] = True
        cfg["targets"]["desktop"].update(address="192.0.2.10", port=5986)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            path = base / "config.yaml"
            path.write_text(yaml.safe_dump(cfg))
            args = Namespace(config=path, host="desktop", wait=True, timeout=30, wait_for=None)
            relay = Mock(return_value={"interface": "eth0", "source": "192.0.2.1", "sent": True})
            network = Mock()
            network.sample.return_value = Observation("reply", "silent")
            with patch.object(controller, "BASE", base), patch.object(
                    controller.host_wake, "relay_command", relay), patch.object(
                    controller.host_wait, "NetworkProbe", return_value=network), patch.object(
                    controller, "physical_wake_probe", side_effect=AssertionError("not allowed")):
                self.assertEqual(controller.wake_host(args, cfg["targets"], {}), 0)
                network.sample.assert_called_once()
                self.assertTrue(relay.call_args.kwargs["send"])
                args.timeout = 0
                with self.assertRaises(ValueError):
                    controller.wake_host(args, cfg["targets"], {})
                self.assertEqual(relay.call_count, 1)

    def test_optional_readiness_is_after_send_even_with_missing_credentials(self):
        from argparse import Namespace
        spec = importlib.util.spec_from_file_location("controller", Path(__file__).with_name("collect-inventory.py"))
        controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controller)
        cfg = config()
        cfg["host_wake"]["enabled"] = True
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            path = base / "config.yaml"
            path.write_text(yaml.safe_dump(cfg))
            args = Namespace(config=path, host="desktop", wait=True, wait_for="authenticated", timeout=30)
            relay = Mock(return_value={"interface": "eth0", "source": "192.0.2.10", "sent": True})
            def verify(*a):
                self.assertTrue(relay.call_args.kwargs["send"])
                self.assertGreater(a[3], 10)  # no former ten-second per-probe cap
                raise controller.windows_collection.WindowsError("UNCONFIGURED", "Missing credentials")
            with patch.object(controller, "BASE", base), patch.object(
                    controller.host_wake, "relay_command", relay), patch.object(
                    controller, "physical_wake_probe", side_effect=verify):
                self.assertEqual(controller.wake_host(args, cfg["targets"], {}), 1)
                self.assertEqual(relay.call_count, 1)

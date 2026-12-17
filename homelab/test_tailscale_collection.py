"""Offline tests using synthetic Tailscale status fixtures."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import tailscale_collection as ts


def status():
    return {
        "BackendState": "Running",
        "Version": "1.90.0",
        "CurrentTailnet": {"Name": "not-exported@example.com",
                           "MagicDNSSuffix": "lab.example",
                           "MagicDNSEnabled": True},
        "Self": {"ID": "node-self", "HostName": "controller",
                 "DNSName": "controller.lab.example.", "PublicKey": "excluded",
                 "TailscaleIPs": ["100.64.0.1"]},
        "Peer": {
            "nodekey:excluded": {"ID": "node-remote",
                                 "DNSName": "nas.remote.example.",
                                 "Online": False,
                                 "ExitNodeOption": True,
                                 "PrimaryRoutes": ["192.0.2.0/24"],
                                 "UserID": 123, "CurAddr": "excluded"},
            "nodekey:excluded2": {"ID": "node-recipient", "ShareeNode": True},
        },
        "User": {"123": {"LoginName": "excluded"}},
        "AuthURL": "excluded",
    }


class TailscaleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg = self.root / "inventory.yaml"
        self.cfg.write_text("out_dir: reports\n")

    def test_normalization_and_privacy(self):
        report = ts.normalize(status())
        nodes = {d["id"]: d for d in report["devices"]}
        self.assertEqual(report["coverage"], "local_visible_peers")
        self.assertEqual(report["observer_id"], "node-self")
        self.assertEqual(nodes["node-remote"]["dns_scope"], "other_suffix")
        self.assertFalse(nodes["node-remote"]["online"])
        self.assertTrue(nodes["node-recipient"]["share_recipient"])
        self.assertTrue(nodes["node-self"]["is_self"])
        serialized = json.dumps(report)
        self.assertNotIn("excluded", serialized)
        self.assertNotIn("not-exported@", serialized)

    def test_offline_and_wrong_tailnet_rejected(self):
        for state in ("Stopped", "NeedsLogin"):
            raw = status()
            raw["BackendState"] = state
            with self.assertRaises(ValueError):
                ts.normalize(raw)
        with self.assertRaisesRegex(ValueError, "does not match"):
            ts.normalize(status(), "other.example")

    def test_duplicate_ids_rejected(self):
        raw = status()
        raw["Self"]["ID"] = "node-remote"
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            ts.normalize(raw)

    def test_empty_peer_map(self):
        raw = status()
        raw["Peer"] = None
        self.assertEqual(len(ts.normalize(raw)["devices"]), 1)

    def test_missing_peer_map_rejected(self):
        raw = status()
        del raw["Peer"]
        with self.assertRaises(ValueError):
            ts.normalize(raw)

    def test_collect_and_publish(self):
        with patch.object(ts.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, json.dumps(status()), "")) as run:
            self.assertEqual(ts.run(self.cfg), 0)
        run.assert_called_once_with(["tailscale", "status", "--json"],
                                    capture_output=True, text=True, encoding="utf-8",
                                    timeout=30, check=True)
        path = self.root / "reports/tailscale/lab.example.json"
        self.assertEqual(json.loads(path.read_text())["tailnet"]["magic_dns_suffix"], "lab.example")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_failure_retains_report(self):
        path = self.root / "reports/tailscale/lab.example.json"
        path.parent.mkdir(parents=True)
        path.write_text("previous")
        with patch.object(ts.subprocess, "run", side_effect=subprocess.CalledProcessError(
                1, [], stderr="private auth URL")):
            with self.assertRaisesRegex(ValueError, "exit 1"):
                ts.run(self.cfg)
        self.assertEqual(path.read_text(), "previous")

    def test_disabled_no_command(self):
        self.cfg.write_text("tailscale: {enabled: false}\n")
        with patch.object(ts.subprocess, "run") as run:
            self.assertEqual(ts.run(self.cfg), 0)
        run.assert_not_called()

    def test_switched_tailnet_separate_reports(self):
        with patch.object(ts, "collect", return_value=ts.normalize(status())):
            ts.run(self.cfg)
        second = status()
        second["CurrentTailnet"]["MagicDNSSuffix"] = "second.example"
        with patch.object(ts, "collect", return_value=ts.normalize(second)):
            ts.run(self.cfg)
        self.assertTrue((self.root / "reports/tailscale/lab.example.json").exists())
        self.assertTrue((self.root / "reports/tailscale/second.example.json").exists())

    def test_path_traversal_rejected(self):
        raw = status()
        raw["CurrentTailnet"]["MagicDNSSuffix"] = "../../escape"
        with self.assertRaises(ValueError):
            ts.normalize(raw)


if __name__ == "__main__":
    unittest.main()

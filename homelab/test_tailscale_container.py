"""Tests for explicitly configured host-level Tailscale Docker probes."""
import json
import unittest
from unittest.mock import Mock

import tailscale_registry as tr


def status():
    return json.dumps({"BackendState": "Running",
                       "CurrentTailnet": {"MagicDNSSuffix": "lab.example"},
                       "Self": {"ID": "node-one"}})


class ContainerTests(unittest.TestCase):
    def test_explicit_container(self):
        client = object()
        run = Mock(return_value=(0, status()))
        identity, issue = tr.probe_self(client, run, 60, container="tailscale")
        self.assertIsNone(issue)
        self.assertEqual(identity["container"], "tailscale")
        self.assertEqual(identity["id"], "node-one")
        run.assert_called_once_with(client, "docker exec tailscale tailscale status --json",
                                    30, max_output=8 * 1024 * 1024)

    def test_configured_sudo(self):
        client = object()
        run = Mock(return_value=(0, status()))
        identity, issue = tr.probe_self(client, run, 60, container="tailscale",
                                        sudo_password="test-password")
        self.assertIsNone(issue)
        self.assertEqual(identity["id"], "node-one")
        run.assert_called_once_with(
            client, "sudo -S -p '' -- docker exec tailscale tailscale status --json",
            30, "test-password", max_output=8 * 1024 * 1024)

    def test_invalid_container_never_executed(self):
        run = Mock()
        identity, issue = tr.probe_self(object(), run, 30, container="bad; command")
        self.assertIsNone(identity)
        self.assertTrue(issue)
        run.assert_not_called()

    def test_unavailable_container_nonfatal(self):
        run = Mock(return_value=(1, ""))
        identity, issue = tr.probe_self(object(), run, 30, container="tailscale")
        self.assertIsNone(identity)
        self.assertTrue(issue)
        self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()

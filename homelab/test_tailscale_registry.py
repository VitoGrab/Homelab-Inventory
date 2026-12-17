"""Offline tests for persistent Tailscale observations and explicit bindings."""
import tempfile
import json
from unittest.mock import Mock, call
import unittest

import state_store
import tailscale_registry as tr


def report(ids, stamp="2026-01-01T00:00:00+00:00"):
    return {"lab.example": {"tailnet": {"magic_dns_suffix": "lab.example"},
                            "collected_at": stamp, "sources": {},
                            "devices": [{"id": i, "hostname": "same-name"} for i in ids]}}


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.hv, self.reg, self.arc = state_store.initial()
        self.reg["devices"]["target:host"] = {"id": "uuid-one", "kind": "target"}
        self.reg["devices"]["target:other"] = {"id": "uuid-two", "kind": "target"}
        tr.update(self.reg, report(["node-one", "node-two"]))

    def test_no_automatic_binding_or_new_devices(self):
        self.assertEqual(len(self.reg["devices"]), 2)
        node = tr.get_node(self.reg, "lab.example", "node-one")
        self.assertEqual(tr.resolve(self.reg, self.arc, node), ("unbound", None))

    def test_binding_and_retained_missing_observation(self):
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:host")
        tr.update(self.reg, report(["node-two"], "2026-01-02T00:00:00+00:00"))
        node = tr.get_node(self.reg, "lab.example", "node-one")
        self.assertFalse(node["visible_in_last_collection"])
        self.assertEqual(tr.resolve(self.reg, self.arc, node), ("linked", "target:host"))

    def test_no_implicit_rebinding(self):
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:host")
        with self.assertRaisesRegex(ValueError, "replace"):
            tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:other")
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:other", replace=True)
        node = tr.get_node(self.reg, "lab.example", "node-one")
        self.assertEqual(tr.resolve(self.reg, self.arc, node), ("linked", "target:other"))

    def test_reused_key_does_not_inherit_binding(self):
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:host")
        self.reg["devices"]["target:host"]["id"] = "new-uuid"
        node = tr.get_node(self.reg, "lab.example", "node-one")
        self.assertEqual(tr.resolve(self.reg, self.arc, node), ("missing", None))

    def test_retired_device_not_reactivated(self):
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:host")
        self.reg["devices"]["target:host"]["lifecycle"] = "retired"
        tr.update(self.reg, report(["node-one"]))
        node = tr.get_node(self.reg, "lab.example", "node-one")
        self.assertEqual(tr.resolve(self.reg, self.arc, node), ("retired", "target:host"))
        with self.assertRaises(ValueError):
            tr.bind(self.reg, self.arc, "lab.example", "node-two", "target:host")

    def test_sqlite_roundtrip_without_schema_change(self):
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:host")
        with tempfile.TemporaryDirectory() as state:
            state_store.save_registry(state, self.reg, self.arc)
            _, reg, arc = state_store.load(state)
            self.assertEqual(reg, self.reg)
            self.assertEqual(state_store.verify(state)["schema_version"], 1)
            node = tr.get_node(reg, "lab.example", "node-one")
            self.assertEqual(tr.resolve(reg, arc, node), ("linked", "target:host"))

    def test_older_observations_rejected(self):
        with self.assertRaisesRegex(ValueError, "Older"):
            tr.update(self.reg, report(["node-one"], "2025-01-01T00:00:00+00:00"))

    def test_unbind(self):
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:host")
        tr.unbind(self.reg, "lab.example", "node-one")
        self.assertEqual(tr.resolve(self.reg, self.arc, tr.get_node(
            self.reg, "lab.example", "node-one")), ("unbound", None))


    def test_verified_self_binding(self):
        target = {"key": "target:host"}
        identity = {"suffix": "lab.example", "id": "node-one"}
        status, _ = tr.bind_verified(self.reg, self.arc, identity, target, set())
        self.assertEqual(status, "LINKED")
        node = tr.get_node(self.reg, "lab.example", "node-one")
        self.assertEqual(node["binding"]["method"], "verified_ssh_inventory")
        self.assertEqual(tr.resolve(self.reg, self.arc, node), ("linked", "target:host"))

    def test_verified_binding_never_overwrites(self):
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:other")
        status, _ = tr.bind_verified(self.reg, self.arc,
                                     {"suffix": "lab.example", "id": "node-one"},
                                     {"key": "target:host"}, set())
        self.assertEqual(status, "CONFLICT")
        node = tr.get_node(self.reg, "lab.example", "node-one")
        self.assertEqual(tr.resolve(self.reg, self.arc, node), ("linked", "target:other"))

    def test_unbind_suppresses_automatic_rebinding(self):
        tr.unbind(self.reg, "lab.example", "node-one")
        status, _ = tr.bind_verified(self.reg, self.arc,
                                     {"suffix": "lab.example", "id": "node-one"},
                                     {"key": "target:host"}, set())
        self.assertEqual(status, "SKIPPED")
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:host")
        self.assertNotIn("auto_bind_disabled", tr.get_node(self.reg, "lab.example", "node-one"))

    def test_guest_requires_expected_mac(self):
        self.reg["devices"]["guest:lab:100"] = {"id": "uuid-guest", "kind": "guest"}
        target = {"key": "guest:lab:100", "expected_macs": {"00:11:22:33:44:55"}}
        identity = {"suffix": "lab.example", "id": "node-one"}
        self.assertEqual(tr.bind_verified(self.reg, self.arc, identity, target, set())[0], "CONFLICT")
        self.assertEqual(tr.bind_verified(self.reg, self.arc, identity, target,
                                         {"00:11:22:33:44:55"})[0], "LINKED")

    def test_conflicting_mac(self):
        self.reg["interfaces"]["00:11:22:33:44:55"] = {"device_ref": "target:other"}
        self.assertEqual(tr.bind_verified(
            self.reg, self.arc, {"suffix": "lab.example", "id": "node-one"},
            {"key": "target:host"}, {"00:11:22:33:44:55"})[0], "CONFLICT")

    def test_unknown_node_not_created(self):
        self.assertEqual(tr.bind_verified(
            self.reg, self.arc, {"suffix": "lab.example", "id": "unknown"},
            {"key": "target:host"}, set())[0], "SKIPPED")
        self.assertEqual(len(self.reg["tailscale"]["lab.example"]["nodes"]), 2)

    def test_probe_uses_self_only(self):
        run = Mock(side_effect=[(0, ""), (0, json.dumps({
            "BackendState": "Running",
            "CurrentTailnet": {"MagicDNSSuffix": "lab.example"},
            "Self": {"ID": "node-one", "PublicKey": "excluded"},
            "Peer": {"other": {"ID": "node-two"}},
        }))])
        client = object()
        identity, issue = tr.probe_self(client, run, 60)
        self.assertIsNone(issue)
        self.assertEqual(identity, {"suffix": "lab.example", "id": "node-one", "stable_id": None})
        self.assertEqual(run.call_args_list, [
            call(client, "command -v tailscale >/dev/null 2>&1", 5, max_output=4096),
            call(client, "tailscale status --json", 30, max_output=8 * 1024 * 1024),
        ])

    def test_probe_failure_nonfatal(self):
        for result in ((127, ""), (0, ""), (0, "invalid"), (0, '{"BackendState":"Stopped"}')):
            identity, issue = tr.probe_self(object(), Mock(side_effect=[(0, ""), result]), 30)
            self.assertIsNone(identity)
            self.assertTrue(issue)


    def test_absent_cli_silent_and_no_status_call(self):
        for rc in (1, 127):
            client = object()
            run = Mock(return_value=(rc, ""))
            self.assertEqual(tr.probe_self(client, run, 30), (None, None))
            run.assert_called_once_with(client, "command -v tailscale >/dev/null 2>&1",
                                        5, max_output=4096)

    def test_failed_availability_probe_nonfatal(self):
        client = object()
        run = Mock(return_value=(2, ""))
        identity, issue = tr.probe_self(client, run, 30)
        self.assertIsNone(identity)
        self.assertTrue(issue)
        self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()

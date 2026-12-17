"""Offline tests for persistent Tailscale observations and explicit bindings."""
import tempfile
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


if __name__ == "__main__":
    unittest.main()

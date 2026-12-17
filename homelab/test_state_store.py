"""Offline SQLite migration and transaction regression tests."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
import state_store as store


class StateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.hv, self.reg, self.arc = store.initial()
        self.hv["guests"]["cluster:101"] = {"name": "guest", "macs": ["BC:24:11:00:00:01"]}
        self.hv["nodes"]["node"] = {"status": "ok"}
        self.reg["devices"]["guest:cluster:101"] = {"id": "device-1", "kind": "guest"}
        self.reg["interfaces"]["BC:24:11:00:00:01"] = {
            "id": "interface-1", "device_ref": "guest:cluster:101",
            "addresses": {"192.0.2.1": {"first_seen": "example"}},
            "observations": {"arp": {"source": "active-arp"}},
            "names": {"guest": "example"}}
        self.arc["interfaces"]["02:00:00:00:00:01"] = {
            "id": "interface-2", "device_ref": "guest:cluster:101",
            "addresses": {}, "observations": {}, "names": {}, "lifecycle": "replaced"}
        self.reg["virtual_ips"]["192.0.2.250"] = {"owners": {}}
        for name, doc in zip(store.LEGACY, (self.hv, self.reg, self.arc)):
            (self.path / name).write_text(json.dumps(doc))

    def test_round_trip(self):
        self.assertEqual(store.load(self.path), (self.hv, self.reg, self.arc))
        self.assertEqual(store.verify(self.path)["archived_interfaces"], 1)
        for name, doc in zip(store.LEGACY, (self.hv, self.reg, self.arc)):
            self.assertEqual(json.loads((self.path / name).read_text()), doc)

    def test_archive_atomic(self):
        store.load(self.path)
        reg, arc = copy.deepcopy((self.reg, self.arc))
        mac = "BC:24:11:00:00:01"
        arc["interfaces"][mac] = reg["interfaces"].pop(mac)
        store.save_registry(self.path, reg, arc)
        self.assertEqual(store.load(self.path), (self.hv, reg, arc))
        self.assertEqual(store.verify(self.path)["archived_interfaces"], 2)

    def test_invalid_update_preserves_state(self):
        before = store.load(self.path)
        reg = copy.deepcopy(self.reg)
        reg["interfaces"]["BC:24:11:00:00:01"]["device_ref"] = "missing"
        with self.assertRaises(ValueError):
            store.save_registry(self.path, reg, self.arc)
        self.assertEqual(store.load(self.path), before)

    def test_independent_hypervisor_write(self):
        store.load(self.path)
        hv = copy.deepcopy(self.hv)
        hv["nodes"]["node"]["status"] = "TIMEOUT"
        store.save_hypervisor(self.path, hv)
        store.save_registry(self.path, self.reg, self.arc)
        self.assertEqual(store.load(self.path), (hv, self.reg, self.arc))

    def test_migration_idempotent(self):
        before = store.load(self.path)
        (self.path / store.LEGACY[0]).write_text("{}")
        self.assertEqual(store.load(self.path), before)


if __name__ == "__main__":
    unittest.main()

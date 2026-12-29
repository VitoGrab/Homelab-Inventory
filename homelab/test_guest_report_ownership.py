"""Regression tests for scoped publication over legacy guest reports."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml


MAC = "BC:24:11:12:34:56"
TARGET = {"key": "guest:lab:100", "instance_id": "lab:100", "parent_host": "pve-a",
          "expected_macs": {MAC}, "name": "test", "report_file": "test.yaml"}


class GuestReportOwnershipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "ownership_controller", Path(__file__).with_name("collect-inventory.py"))
        cls.controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.controller)

    def publish(self, transport, old_deployment, *, macs=None, old_changes=None,
                blocked=False, path_owner=None, collector_failure=False, old_filename=None,
                new_filename=None, registry_filename=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            state = Path(tmp) / "state"
            state.mkdir()
            path = root / "vms_lxcs" / (old_filename or "test.yaml")
            path.parent.mkdir(parents=True)
            report = {"generator": "homelab-inventory/" + transport,
                      "schema_version": "1.4" if transport == "linux" else "1.3",
                      "hostname": "test", "platform": "debian" if transport == "linux" else "windows",
                      "deployment": {"parent_host": "pve-a", "instance_id": "lab:100"},
                      "captured_at_utc": "2026-01-02T00:00:00Z"}
            old = deepcopy(report)
            old["deployment"] = old_deployment
            old["captured_at_utc"] = "2026-01-01T00:00:00Z"
            if old_changes:
                old.update(old_changes)
            previous = yaml.safe_dump(old)
            path.write_text(previous)
            _, registry, archive = self.controller.state_store.initial()
            if path_owner:
                archive["devices"][path_owner] = {"id": "test-archive-id", "report_path": str(path.with_name(registry_filename or path.name))}
                self.controller.state_store.save_registry(state, registry, archive)
            before = Mock(side_effect=ValueError("Guest changed") if collector_failure else None)
            module = (self.controller.linux_collection if transport == "linux"
                      else self.controller.windows_collection)
            with patch.object(module, "collect", return_value=(
                    yaml.safe_dump(report), report, {MAC} if macs is None else macs)):
                def run():
                    if transport == "linux":
                        return self.controller.collect_linux_target(
                            dict(TARGET, report_file=new_filename or TARGET["report_file"]), {}, root, state, registry, False, before)
                    return self.controller.collect_windows_target(
                        dict(TARGET, report_file=new_filename or TARGET["report_file"]), {}, root, state, before)
                if blocked or collector_failure:
                    with self.assertRaises(ValueError):
                        run()
                    self.assertEqual(path.read_text(), previous)
                else:
                    run()
                    self.assertEqual(yaml.safe_load(path.read_text())["deployment"], report["deployment"])
                    self.assertEqual(yaml.safe_load(path.read_text())["captured_at_utc"], report["captured_at_utc"])
                before.assert_called_once_with()
                self.assertEqual(list(path.parent.iterdir()), [path])

    def test_numeric_legacy_identity_is_upgraded_for_both_collectors(self):
        for transport in ("linux", "windows"):
            for vmid in ("100", 100):
                with self.subTest(transport=transport, vmid=vmid):
                    self.publish(transport, {"parent_host": "pve-a", "instance_id": vmid})

    def test_scoped_report_remains_valid_after_migration(self):
        for transport in ("linux", "windows"):
            with self.subTest(transport=transport):
                self.publish(transport, {"parent_host": "pve-b", "instance_id": "lab:100"})

    def test_reject_ambiguous_legacy_or_other_scoped_identity(self):
        for transport in ("linux", "windows"):
            for deployment in (
                {"parent_host": "pve-a", "instance_id": "other:100"},
                {"parent_host": "pve-a", "instance_id": "101"},
                {"parent_host": "pve-b", "instance_id": "100"},
                {"instance_id": "100"},
                {"parent_host": "pve-a"},
                {"parent_host": "pve-a", "instance_id": "0100"},
                None,
            ):
                with self.subTest(transport=transport, deployment=deployment):
                    self.publish(transport, deployment, blocked=True)

    def test_legacy_requires_verified_mac_and_generator(self):
        for transport in ("linux", "windows"):
            for changes in ({"macs": set()}, {"macs": {"BC:24:11:00:00:01"}},
                            {"old_changes": {"generator": "unrecognized"}}):
                with self.subTest(transport=transport, changes=changes):
                    self.publish(transport, {"parent_host": "pve-a", "instance_id": "100"},
                                 blocked=True, **changes)

    def test_archive_path_conflict_remains_blocked(self):
        for transport in ("linux", "windows"):
            with self.subTest(transport=transport):
                self.publish(transport, {"parent_host": "pve-a", "instance_id": "100"},
                             path_owner="guest:other:100", blocked=True)

    def test_case_only_filename_reuses_existing_path(self):
        for transport in ("linux", "windows"):
            with self.subTest(transport=transport):
                self.publish(transport, {"parent_host": "pve-a", "instance_id": "100"},
                             old_filename="test.yaml", new_filename="Test.yaml")

    def test_case_only_registry_conflict_is_blocked(self):
        for transport in ("linux", "windows"):
            with self.subTest(transport=transport):
                self.publish(transport, {"parent_host": "pve-a", "instance_id": "100"},
                             path_owner="guest:other:100", registry_filename="TEST.yaml", blocked=True)

    def test_case_variants_are_not_automatically_reconciled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "vms_lxcs"
            folder.mkdir()
            for filename in ("test.yaml", "Test.yaml"):
                (folder / filename).write_text(filename)
            with self.assertRaisesRegex(ValueError, "filename collision"):
                self.controller.linux_collection.select_report_path(root, folder, "test.yaml")
            self.assertEqual({p.name: p.read_text() for p in folder.iterdir()},
                             {"test.yaml": "test.yaml", "Test.yaml": "Test.yaml"})

    def test_live_recheck_failure_preserves_legacy_report(self):
        for transport in ("linux", "windows"):
            with self.subTest(transport=transport):
                self.publish(transport, {"parent_host": "pve-a", "instance_id": "100"},
                             collector_failure=True)


if __name__ == "__main__":
    unittest.main()

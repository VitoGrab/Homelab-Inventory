"""Replicated config collection is independent of guest and node runtime."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

import report_normalization
from test_proxmox_vm_config import SCRIPT, RAW_ARGS


def collect(root, enabled=True):
    source = SCRIPT.read_text(encoding="utf-8")
    helpers = source[source.index("yaml_string() {"):source.index("# Write captured text")]
    settings = source[source.index("write_config_items() {"):source.index("# Native LXC")]
    writer = source[source.index("write_proxmox_cluster_guest_configs() {"):
                    source.index("# Read-only host-level VM inventories.")]
    result = subprocess.run(
        ["bash", "-uc", helpers + settings + writer +
         '\necho "virtualization:"; write_proxmox_cluster_guest_configs "$NODES_ROOT"'],
        env={**os.environ, "NODES_ROOT": str(root),
             "INCLUDE_QEMU_ARGS": "true" if enabled else "false"},
        capture_output=True, text=True, check=True, timeout=10)
    return yaml.safe_load(result.stdout)


class ProxmoxClusterConfigsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "nodes"
        for node in ("node-online", "node-offline", "node-empty"):
            for kind in ("qemu-server", "lxc"):
                (self.root / node / kind).mkdir(parents=True)
        self.vm = self.root / "node-offline/qemu-server/101.conf"
        self.vm.write_text(
            f'name: test\nargs: {RAW_ARGS}\naudio0: device=ich9-intel-hda\n'
            'cipassword: secret\nhookscript: omitted\n[PENDING]\n'
            'name: not-current\nhostpci0: pending-device\n[snapshot]\n'
            'name: not-current-either\n', encoding="utf-8")
        (self.root / "node-online/qemu-server/100.conf").write_text("name: local\n")
        (self.root / "node-offline/lxc/200.conf").write_text(
            "hostname: remote-ct\nmp0: local:volume,mp=/data\nlxc.hook.start: secret\n"
            "[snapshot]\nmp1: not-current\n")

    def get_data(self, enabled=True):
        return collect(self.root, enabled)["virtualization"]["cluster_guest_configs"]

    def test_all_nodes_without_runtime_or_snapshot_settings(self):
        data = self.get_data()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["source"], "pmxcfs")
        self.assertEqual(data["config_layer"], "current_top_level")
        self.assertEqual(data["runtime_state"], "not_collected")
        self.assertEqual(data["duplicate_vmids"], [])
        nodes = {n["node"]: n for n in data["nodes"]}
        self.assertEqual(set(nodes), {"node-online", "node-offline", "node-empty"})
        self.assertEqual(nodes["node-empty"]["virtual_machines"], [])
        self.assertEqual(nodes["node-empty"]["virtual_machines_status"], "ok")
        vm = nodes["node-offline"]["virtual_machines"][0]
        self.assertEqual(vm["id"], "101")
        self.assertEqual(vm["config_status"], "ok")
        self.assertNotIn("state", vm)
        cfg = {x["key"]: x["value"] for x in vm["settings"]}
        self.assertEqual(cfg, {"name": "test", "args": RAW_ARGS,
                              "audio0": "device=ich9-intel-hda"})
        ct = nodes["node-offline"]["system_containers"][0]
        self.assertNotIn("state", ct)
        self.assertEqual({x["key"]: x["value"] for x in ct["settings"]},
                         {"hostname": "remote-ct", "mp0": "local:volume,mp=/data"})
        self.assertNotIn("secret", yaml.safe_dump(data))

    def test_args_opt_in_applies_to_replicated_config(self):
        data = self.get_data(False)
        nodes = {n["node"]: n for n in data["nodes"]}
        self.assertNotIn("args", {x["key"] for x in
                                nodes["node-offline"]["virtual_machines"][0]["settings"]})

    def test_partial_duplicate_unavailable_and_invalid_entries(self):
        (self.root / "node-online/lxc/101.conf").write_text("hostname: duplicate\n")
        (self.root / "node-online/qemu-server/105.conf").touch()
        (self.root / "node-online/qemu-server/bad.conf").write_text("name: invalid\n")
        (self.root / "node-online/qemu-server/106.conf").symlink_to(self.vm)
        (self.root / "node-empty/lxc").rmdir()
        data = self.get_data()
        self.assertEqual(data["status"], "partial")
        self.assertEqual(data["duplicate_vmids"], ["101"])
        nodes = {n["node"]: n for n in data["nodes"]}
        self.assertIsNone(nodes["node-empty"]["system_containers"])
        self.assertEqual(nodes["node-empty"]["system_containers_status"], "unavailable")
        self.assertEqual(nodes["node-online"]["virtual_machines_status"], "partial")
        vms = {x["id"]: x for x in nodes["node-online"]["virtual_machines"]}
        self.assertEqual(set(vms), {"100", "105"})
        self.assertEqual(vms["105"]["config_status"], "unreadable_or_empty")

    def test_unavailable_root_is_not_an_empty_inventory(self):
        data = collect(self.root / "missing")["virtualization"]["cluster_guest_configs"]
        self.assertEqual(data["status"], "unavailable")
        self.assertIsNone(data["nodes"])

    def test_normalization_is_stable_across_enumeration_order(self):
        report = {"generator": "homelab-inventory/linux", **collect(self.root)}
        expected = report_normalization.normalize_yaml(yaml.safe_dump(report))
        data = report["virtualization"]["cluster_guest_configs"]
        data["nodes"].reverse()
        for node in data["nodes"]:
            for guest in node["virtual_machines"] + node["system_containers"]:
                guest["settings"].reverse()
        self.assertEqual(report_normalization.normalize_yaml(yaml.safe_dump(report)), expected)


if __name__ == "__main__":
    unittest.main()

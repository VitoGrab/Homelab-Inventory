import copy
import json
from pathlib import Path
import tempfile
import unittest

import yaml

import linux_collection
import report_normalization as n
import tailscale_collection as ts


def report(platform, **sections):
    return {"schema_version": "1.0", "generator": "homelab-inventory/" + platform,
            "captured_at_utc": "2026-01-01T00:00:00Z", "hostname": "test", **sections}


def rendered(value):
    return n.normalize_yaml(yaml.safe_dump(value))


def reverse_mappings(value):
    if isinstance(value, dict):
        return {key: reverse_mappings(item) for key, item in reversed(list(value.items()))}
    if isinstance(value, list):
        return [reverse_mappings(item) for item in value]
    return value


class ReportNormalizationTests(unittest.TestCase):
    def test_windows_permutation_and_ties(self):
        rows = [{"instance_id": "PCI\\B", "name": "B"}, {"instance_id": "PCI\\A", "name": "A"}]
        programs = [{"name": "App", "version": "2", "publisher": "Z"},
                    {"name": "App", "version": "2", "publisher": "A"},
                    {"name": "App", "version": "2", "publisher": "A"}]
        original = report("windows", hardware={"pnp_devices": rows},
                          storage={"volumes": [{"drive": "Z:"}, {"drive": "C:"}],
                                   "physical_disks": [{"model": "Z"}, {"model": "A"}]},
                          software={"installed_programs": programs},
                          network={"addresses": [{"interface": "eth", "address": "10.0.0.10"},
                                                 {"interface": "eth", "address": "10.0.0.2"}]})
        changed = reverse_mappings(original)
        for group, name in (("hardware", "pnp_devices"), ("storage", "volumes"), ("storage", "physical_disks"),
                            ("software", "installed_programs"), ("network", "addresses")):
            changed[group][name].reverse()
        self.assertEqual(rendered(original), rendered(changed))
        normalized = n.normalize_report(original)
        self.assertEqual(len(normalized["software"]["installed_programs"]), 3)
        self.assertEqual(normalized["software"]["installed_programs"][0]["publisher"], "A")
        self.assertEqual(normalized["network"]["addresses"][0]["address"], "10.0.0.2")
        self.assertEqual(original["hardware"]["pnp_devices"], rows)

    def test_order_sensitive_fields_preserved(self):
        dns = ["9.9.9.9", "1.1.1.1"]
        routes = [{"interface": "b", "gateway": "2"}, {"interface": "a", "gateway": "1"}]
        unknown = [{"name": "b"}, {"name": "a"}]
        data = report("windows", network={"dns": [{"interface": "eth", "servers": dns}],
                                         "default_routes": routes}, future=unknown)
        normalized = n.normalize_report(data)
        self.assertEqual(normalized["network"]["dns"][0]["servers"], dns)
        self.assertEqual(normalized["network"]["default_routes"], routes)
        self.assertEqual(normalized["future"], unknown)
        self.assertNotEqual(rendered(data), rendered(report("windows", network={
            "dns": [{"interface": "eth", "servers": dns[::-1]}], "default_routes": routes}, future=unknown)))

    def test_proxmox_settings_and_mappings(self):
        repeated = [{"key": "lxc.mount.entry", "value": "Z"}, {"key": "lxc.mount.entry", "value": "A"}]
        mapping_choices = ["node=pve,path=0000:03:00.0", "node=pve,path=0000:02:00.0"]
        data = report("linux", virtualization={
            "virtual_machines": [{"id": "100", "settings": [
                {"key": "net0", "value": "x"}, {"key": "boot", "value": "order=scsi1;scsi0"}]},
                {"id": "20", "settings": []}],
            "resource_mappings": {"pci": {"mappings": [{"id": "Z", "map": mapping_choices}, {"id": "A"}]}}},
            lxc={"containers": [{"name": "a", "settings": repeated}]})
        normalized = n.normalize_report(data)
        self.assertEqual([x["id"] for x in normalized["virtualization"]["virtual_machines"]], ["20", "100"])
        self.assertEqual(normalized["virtualization"]["virtual_machines"][1]["settings"][0],
                         {"key": "boot", "value": "order=scsi1;scsi0"})
        self.assertEqual(normalized["virtualization"]["resource_mappings"]["pci"]["mappings"][1]["map"], mapping_choices)
        self.assertEqual(normalized["lxc"]["containers"][0]["settings"], repeated)

    def test_docker_nested_and_pbs(self):
        data = report("linux", docker={"containers": [
            {"name": "b", "mounts": [{"target": "/z"}, {"target": "/a"}], "networks": [
                {"name": "z"}, {"name": "a"}]}, {"name": "a"}]},
            backup={"inventory": {"datastore_details": [{"name": "b", "groups": [{"namespace": "x", "data": [
                {"backup-type": "vm", "backup-id": "100"}, {"backup-type": "vm", "backup-id": "20"}]}]},
                {"name": "a"}]}})
        other = copy.deepcopy(data)
        other["docker"]["containers"][0]["mounts"].reverse()
        other["docker"]["containers"][0]["networks"].reverse()
        other["docker"]["containers"].reverse()
        other["backup"]["inventory"]["datastore_details"][0]["groups"][0]["data"].reverse()
        other["backup"]["inventory"]["datastore_details"].reverse()
        self.assertEqual(rendered(data), rendered(other))

    def test_text_rows_and_error_output(self):
        header = "Name Type Status Total Used Available %"
        a, b = "z dir active 10 2 8 20%", "a dir active 10 1 9 10%"
        def make(rows):
            return report("linux", platform_details={"pve_storage": {"status": "ok", "output": "\n".join([header, *rows])}},
                          hardware={"pci": {"status": "exit_1", "output": "z\na"}},
                          network={"routes": {"status": "ok", "output": "z\na"}})
        self.assertEqual(rendered(make([a, b])), rendered(make([b, a])))
        norm = n.normalize_report(make([a, b]))
        self.assertEqual(norm["hardware"]["pci"]["output"], "z\na")
        self.assertEqual(norm["network"]["routes"]["output"], "z\na")
        malformed = make(["incomplete record", b, a])
        self.assertEqual(n.normalize_report(malformed), malformed)

    def test_block_tree_not_flattened(self):
        tree = {"blockdevices": [{"name": "sdb", "children": [{"name": "sdb2"}, {"name": "sdb1"}],
                                  "mountpoints": ["/second", "/first"]}, {"name": "sda"}]}
        def make(value):
            return report("linux", storage={"block_devices_json": {"status": "ok", "output": json.dumps(value)},
                                             "block_devices": {"status": "ok", "output": "sdb\n└─sdb1\nsda"}})
        other = copy.deepcopy(tree)
        other["blockdevices"][0]["children"].reverse()
        other["blockdevices"].reverse()
        self.assertEqual(rendered(make(tree)), rendered(make(other)))
        out = n.normalize_report(make(tree))["storage"]
        self.assertEqual(out["block_devices"]["output"], "sdb\n└─sdb1\nsda")
        devices = json.loads(out["block_devices_json"]["output"])["blockdevices"]
        self.assertEqual(devices[1]["mountpoints"], ["/second", "/first"])
        self.assertEqual([x["name"] for x in devices[1]["children"]], ["sdb1", "sdb2"])

    def test_host_config_does_not_reorder_directives(self):
        data = report("host-config", files=[
            {"path": "/z", "settings": [{"rule": "deny"}, {"rule": "allow"}]},
            {"path": "/a", "packages": ["z", "a"]}],
            runtime={"kernel_arguments": ["second", "first"], "loaded_modules": ["z", "a"]})
        out = n.normalize_report(data)
        self.assertEqual(out["files"][0]["packages"], ["a", "z"])
        self.assertEqual(out["files"][1]["settings"], data["files"][0]["settings"])
        self.assertEqual(out["runtime"]["kernel_arguments"], data["runtime"]["kernel_arguments"])
        self.assertEqual(out["runtime"]["loaded_modules"], ["a", "z"])

    def test_haos_and_tailnet(self):
        data = report("haos", addons=[{"slug": "z"}, {"slug": "a"}],
                      network={"interfaces": [{"interface": "z"}, {"interface": "a"}]})
        other = copy.deepcopy(data)
        other["addons"].reverse()
        other["network"]["interfaces"].reverse()
        self.assertEqual(rendered(data), rendered(other))
        ts_data = {"format": "tailscale-observer-inventory-v2", "devices": [
            {"id": "z", "addresses": ["100.100.0.10", "100.100.0.2"], "observations": {
                "other": {"allowed_ips": ["100.100.0.10/32", "100.100.0.2/32"]}}},
            {"id": "a"}]}
        other = copy.deepcopy(ts_data)
        other["devices"][0]["addresses"].reverse()
        other["devices"][0]["observations"]["other"]["allowed_ips"].reverse()
        other["devices"].reverse()
        self.assertEqual(n.normalize_json(json.dumps(ts_data)), n.normalize_json(json.dumps(other)))
        node = {"ID": "node-a", "TailscaleIPs": ["100.100.0.10", "100.100.0.2"]}
        a = ts.normalize_node(node, "example.ts.net")
        node["TailscaleIPs"].reverse()
        self.assertEqual(a, ts.normalize_node(node, "example.ts.net"))

    def test_serialization_round_trip_and_idempotence(self):
        value = report("linux", unknown={"output": "line with padding  \n\tindented\n\n",
                                        "reserved": "on", "datetime": "2026-01-01"})
        raw = rendered(value)
        self.assertEqual(yaml.safe_load(raw), value)
        self.assertEqual(n.normalize_yaml(raw), raw)
        self.assertIn("output: |", raw)
        self.assertIn("line with padding  \n", raw)

    def test_atomic_publication_and_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "report.yaml")
            value = report("windows", storage={"volumes": [{"drive": "Z:"}, {"drive": "A:"}]})
            linux_collection.atomic_report(path, yaml.safe_dump(value))
            before = path.read_text()
            self.assertEqual(yaml.safe_load(before)["storage"]["volumes"][0]["drive"], "A:")
            with self.assertRaises(ValueError):
                linux_collection.atomic_report(path, "generator: homelab-inventory/windows\ngenerator: other\n")
            self.assertEqual(path.read_text(), before)
            with self.assertRaises(ValueError):
                n.normalize_json('{"format":"tailscale-local-inventory-v1","devices":[],"devices":[]}')
            with self.assertRaises(ValueError):
                n.normalize_yaml("generator: unknown\n")

    def test_migration_preflight_and_dry_run(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            folder = root / "servers"
            folder.mkdir()
            path = folder / "test.yaml"
            raw = yaml.safe_dump(report("linux", hardware={"pci_devices": [{"address": "b"}, {"address": "a"}]}))
            path.write_text(raw)
            self.assertEqual(n.migrate(root), 1)
            self.assertEqual(path.read_text(), raw)
            invalid = folder / "bad.yaml"
            invalid.write_text("generator: unknown")
            with self.assertRaises(ValueError):
                n.migrate(root, apply=True)
            self.assertEqual(path.read_text(), raw)
            invalid.unlink()
            self.assertEqual(n.migrate(root, apply=True), 1)
            self.assertEqual(n.migrate(root), 0)


if __name__ == "__main__":
    unittest.main()

"""Exercise the actual Bash mapping writer with mocked read-only pvesh."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


SCRIPT = Path(__file__).with_name("homelab-inventory-linux.sh")


class ProxmoxMappingTests(unittest.TestCase):
    def collect(self, pci, usb, pci_rc=0, usb_rc=0):
        source = SCRIPT.read_text(encoding="utf-8")
        # Extract the actual writer and its YAML scalar helpers, without
        # running hardware discovery on the test host.
        helpers = source[source.index("yaml_string() {"):source.index("# Write captured text")]
        writer = source[source.index("write_proxmox_resource_mappings() {"):
                        source.index("# Read-only host-level VM inventories.")]
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "PCI_JSON": pci, "USB_JSON": usb,
                   "PCI_RC": str(pci_rc), "USB_RC": str(usb_rc)}
            fake = Path(tmp) / "pvesh"
            fake.write_text("""#!/bin/bash
case "$*" in
  'get /cluster/mapping/pci --output-format json')
    printf '%s' "$PCI_JSON"; exit "$PCI_RC" ;;
  'get /cluster/mapping/usb --output-format json')
    printf '%s' "$USB_JSON"; exit "$USB_RC" ;;
  *) exit 99 ;;
esac
""")
            fake.chmod(0o700)
            env["PATH"] = tmp + os.pathsep + env["PATH"]
            process = subprocess.run(
                ["bash", "-uc", helpers + writer +
                 "\necho virtualization:\nwrite_proxmox_resource_mappings\n"],
                env=env, text=True, capture_output=True, check=True, timeout=10)
        return yaml.safe_load(process.stdout)["virtualization"]["resource_mappings"]

    def test_multiple_nodes_and_alternative_devices_preserved(self):
        maps = ["node=pve-a,path=0000:00:02.0,id=8086:1234,iommugroup=2",
                "node=pve-a,path=0000:01:00.0,id=8086:1234,iommugroup=4",
                "node=pve-b,path=0000:00:02.0,id=8086:1234,iommugroup=3"]
        data = self.collect(json.dumps([
            {"id": "GPU", "map": maps, "mdev": 1, "digest": "ignored",
             "description": "ignored", "unknown": "ignored"}]),
            json.dumps([{"id": "Dongle", "map": ["node=pve-a,id=1234:5678,path=1-2"]}]))
        self.assertEqual(data["pci"], {"status": "ok",
                                       "mappings": [{"id": "GPU", "map": maps, "mdev": 1}]})
        self.assertEqual(data["usb"]["mappings"][0]["id"], "Dongle")
        self.assertEqual(data["usb"]["status"], "ok")

    def test_empty_lists_are_valid(self):
        self.assertEqual(self.collect("[]", "[]"),
                         {kind: {"status": "ok", "mappings": []} for kind in ("pci", "usb")})

    def test_failure_is_not_empty_and_other_probe_survives(self):
        data = self.collect("", "[]", pci_rc=1)
        self.assertEqual(data["pci"], {"status": "exit_1", "mappings": None})
        self.assertEqual(data["usb"], {"status": "ok", "mappings": []})

    def test_malformed_responses_not_published_as_empty(self):
        for invalid in ("", "{}", "invalid", '[{"id":"GPU","map":"bad"}]',
                        '[{"id":"GPU","map":[]},{"id":"GPU","map":[]}]'):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.collect(invalid, "[]")["pci"],
                                 {"status": "invalid_response", "mappings": None})


if __name__ == "__main__":
    unittest.main()

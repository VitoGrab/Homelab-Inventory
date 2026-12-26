"""Tests for sanitized host configuration observations and report lifecycle."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml
import config_collection as controller
import host_config_probe as probe


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def file(self, path, value, mode=0o644):
        p = self.root / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(value)
        p.chmod(mode)
        return p

    def test_selected_configuration_and_no_secrets(self):
        self.file("/etc/default/grub", 'GRUB_CMDLINE_LINUX_DEFAULT="quiet iommu=pt i915.enable_gvt=1 acpi_enforce_resources=lax password=SECRET"\nGRUB_SERIAL_COMMAND="serial --speed=115200 --unit=4 --word=8 --parity=no --stop=1"')
        self.file("/etc/modules", "vfio\nnct6775\n")
        self.file("/etc/modprobe.d/vfio.conf", "options vfio-pci ids=8086:a352 password=SECRET\ninstall test /bin/sh -c SECRET")
        self.file("/etc/cron.d/local", "MAILTO=SECRET\n@reboot root /bin/bash /root/override.sh --token SECRET\n")
        self.file("/etc/systemd/system/local.service", "[Service]\nEnvironment=SECRET\nExecStart=/root/override.sh SECRET\n")
        self.file("/etc/keepalived/keepalived.conf", "vrrp_instance VI_1 {\npriority 99\nauth_pass SECRET\nvirtual_ipaddress {\n192.168.1.250\n}\n}")
        self.file("/etc/postfix/sasl_passwd", "SECRET")
        self.file("/root/.ssh/id_rsa", "SECRET")
        self.file("/root/secret.sh", "SECRET")
        self.file("/root/override.sh", "#!/bin/bash\nSECRET", 0o755)
        self.file("/root/scripts/hello.py", "SECRET")
        self.file("/etc/pve/scripts/test.sh", "SECRET")
        self.file("/usr/local/sbin/custom", "#!/bin/sh\nSECRET", 0o755)
        self.file("/etc/apt/sources.list.d/custom.list", "deb https://user:SECRET@repo.example.com/SECRET stable main")
        self.file("/etc/udev/rules.d/xiao.rules", 'SUBSYSTEM=="tty", ATTRS{idVendor}=="2886", ATTRS{serial}=="SECRET", MODE="0660"')
        self.file("/etc/pve/storage.cfg", "cifs: example\n\toptions noserverino,secret=SECRET\n\tpassword SECRET\n")
        files, statuses = probe.inventory_files(self.root)
        data = json.dumps(files)
        self.assertNotIn("SECRET", data)
        self.assertNotIn("/root/.ssh/id_rsa", files)
        self.assertNotIn("/root/secret.sh", files)
        self.assertNotIn("/etc/postfix/sasl_passwd", files)
        for path in ("/root/override.sh", "/root/scripts/hello.py", "/etc/pve/scripts/test.sh", "/usr/local/sbin/custom"):
            self.assertIn(path, files)
            self.assertEqual(len(files[path]["sha256"]), 64)
        self.assertIn("acpi_enforce_resources=lax", files["/etc/default/grub"]["settings"]["GRUB_CMDLINE_LINUX_DEFAULT"])
        self.assertEqual(files["/etc/cron.d/local"]["settings"][0]["script"], "/root/override.sh")
        self.assertEqual(files["/etc/apt/sources.list.d/custom.list"]["settings"], ["https://repo.example.com"])
        self.assertEqual(files["/etc/pve/storage.cfg"]["settings"][0]["options"], ["noserverino"])
        self.assertEqual(statuses["/root/scripts"], "ok")

    def test_package_classification(self):
        self.file("/etc/modules", "bare")
        self.file("/etc/modprobe.d/custom.conf", "custom")
        self.file("/usr/share/kvm/custom.rom", "rom-data")
        self.file("/usr/share/kvm/standard.bin", "packaged")
        self.file("/var/lib/dpkg/info/qemu.md5sums",
                  hashlib.md5(b"packaged").hexdigest() + "  usr/share/kvm/standard.bin\n")
        entries, sources = probe.inventory_files(self.root)
        conffiles = {"/etc/modules": ("kmod", hashlib.md5(b"bare").hexdigest()),
                     "/etc/modprobe.d/missing.conf": ("kmod", "0"*32),
                     "/etc/modprobe.d/custom.conf": ("kmod", "0"*32)}
        probe.classify(self.root, entries, sources, conffiles, {"/usr/share/kvm/standard.bin": ["qemu"]}, True)
        self.assertEqual(entries["/etc/modules"]["classification"], "PACKAGE_DEFAULT")
        self.assertEqual(entries["/etc/modprobe.d/custom.conf"]["classification"], "PACKAGE_MODIFIED")
        self.assertEqual(entries["/etc/modprobe.d/missing.conf"]["classification"], "PACKAGE_FILE_MISSING")
        self.assertEqual(entries["/usr/share/kvm/custom.rom"]["classification"], "UNOWNED")
        self.assertEqual(entries["/usr/share/kvm/standard.bin"]["classification"], "PACKAGE_DEFAULT")
        self.assertEqual(len(entries["/usr/share/kvm/custom.rom"]["sha256"]), 64)

    def test_package_command_parsing(self):
        with patch.object(probe, "run", return_value=("ok", "grub-common\tii \n /etc/default/grub " + "a"*32 + "\n held\nqemu\thi \n")):
            status, records, installed = probe.package_conffiles()
        self.assertEqual(status, "ok")
        self.assertEqual(records["/etc/default/grub"], ("grub-common", "a"*32))
        self.assertEqual(installed, {"grub-common", "qemu"})

    def test_rom_cross_reference_and_missing_candidate(self):
        self.file("/etc/pve/nodes/pve-one/qemu-server/200.conf",
                  "hostpci0: mapping=iGPU,pcie=1,romfile=custom.rom\n[snapshot]\nhostpci0: romfile=old.rom\n")
        self.file("/etc/pve/nodes/pve-two/qemu-server/201.conf", "hostpci0: mapping=iGPU,romfile=missing.rom\n")
        self.file("/etc/pve/mapping/pci.cfg", "pci: iGPU\n\tmap id=8086:abcd,node=pve-one,path=0000:00:02.0\n\tmap id=8086:abcd,node=pve-two,path=0000:00:02.0\n")
        self.file("/usr/share/kvm/custom.rom", "rom")
        entries, _ = probe.inventory_files(self.root)
        refs = probe.rom_references(self.root, "pve-one", entries)["items"]
        self.assertEqual(len(refs), 2)
        self.assertEqual(refs[0]["local_role"], "owner")
        self.assertTrue(refs[0]["local_present"])
        self.assertEqual(refs[1]["local_role"], "mapping_candidate")
        self.assertFalse(refs[1]["local_present"])

    def test_symlink_not_read(self):
        private = self.file("/elsewhere/private", "SECRET")
        link = self.root / "root/script.sh"
        link.parent.mkdir()
        link.symlink_to(private)
        files, _ = probe.inventory_files(self.root)
        self.assertEqual(files["/root/script.sh"]["type"], "symlink")
        self.assertNotIn("sha256", files["/root/script.sh"])
        self.assertIsNone(probe.read_text(link))

    def test_extra_conffile_drift_and_driverctl(self):
        self.file("/etc/other.conf", "custom")
        self.file("/etc/default/unchanged", "default")
        entries = {}
        probe.additional_conffile_drift(self.root, entries, {
            "/etc/other.conf": ("app", "0"*32),
            "/etc/default/unchanged": ("app", hashlib.md5(b"default").hexdigest()),
            "/etc/app_missing.conf": ("app", "0"*32),
            "/etc/private.key": ("app", "0"*32),
        })
        self.assertEqual(set(entries), {"/etc/other.conf", "/etc/app_missing.conf"})
        with patch.object(probe, "run", side_effect=[("ok", "0000:00:17.0 vfio-pci\n"), ("ok", "")]):
            data = probe.driver_overrides()
        self.assertEqual(data["current"]["items"][0]["pci_address"], "0000:00:17.0")
        self.assertEqual(data["persisted"]["items"], [])

    def test_postfix_only_selected_values(self):
        text = ("relayhost = [smtp.gmail.com]:587\n"
                "smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\n"
                "smtp_tls_security_level = encrypt\n"
                "alias_maps = static:SECRET\n"
                "smtp_sasl_password = SECRET\n")
        with patch.object(probe, "run", return_value=("ok", text)):
            report = probe.postfix()
        self.assertNotIn("SECRET", json.dumps(report))
        self.assertEqual(report["settings"]["smtp_tls_security_level"], "encrypt")


class ControllerTests(unittest.TestCase):
    def target(self):
        return {"name": "pve-test", "key": "target:pve-test", "platform": "proxmox",
                "credentials": "LINUX", "command_timeout": 10, "escalation": "none"}

    def report(self):
        return {"generator": controller.GENERATOR, "schema_version": "1.0", "hostname": "pve-test",
                "platform": "proxmox", "privileges": "root", "captured_at_utc": "2026-01-01",
                "sources": {"/root": "ok"}, "files": [], "package_metadata": {"conffiles_status": "ok", "ownership_status": "ok"},
                "runtime": {}, "rom_references": {"status": "ok", "items": []}}

    def test_remote_and_atomic_report(self):
        client = Mock()
        runner = Mock(side_effect=[(0, "0"), (0, "pve-test"), (0, json.dumps(self.report()))])
        report = controller.collect(self.target(), {}, "print('probe')", Mock(return_value=client), runner)
        self.assertEqual(report["target_key"], self.target()["key"])
        self.assertIn("python3 -I -c", runner.call_args.args[1])
        client.close.assert_called_once()
        with tempfile.TemporaryDirectory() as d:
            path = controller.report_path(Path(d), self.target(), report)
            controller.save_report(path, report)
            self.assertEqual(yaml.safe_load(path.read_text()), report)
            before = path.read_text()
            with self.assertRaises(ValueError):
                controller.save_report(path, {**report, "target_key": "target:other"})
            self.assertEqual(path.read_text(), before)

    def test_mismatch_and_incomplete_scan(self):
        for report in ({**self.report(), "hostname": "wrong"},
                       {**self.report(), "sources": {"/root": "limit"}}):
            with self.assertRaises(ValueError):
                controller.checked_report(json.dumps(report), self.target(), "pve-test")
        client = Mock()
        runner = Mock(side_effect=[(0, "0"), (0, "wrong")])
        with self.assertRaises(ValueError):
            controller.collect(self.target(), {}, "probe", Mock(return_value=client), runner)
        self.assertEqual(runner.call_count, 2)
        client.close.assert_called_once()

    def test_sudo_and_guest_identity_mismatch(self):
        target = {**self.target(), "key": "guest:scope:1", "escalation": "sudo",
                  "expected_macs": {"00:11:22:33:44:55"}}
        runner = Mock(side_effect=[(0, "0"), (0, "pve-test"), (0, "[]")])
        with self.assertRaises(ValueError):
            controller.collect(target, {"LINUX_PASSWORD": "fake"}, "probe", Mock(return_value=Mock()), runner)
        self.assertIn("sudo -S", runner.call_args_list[0].args[1])
        self.assertEqual(runner.call_args_list[0].args[3], "fake")
        self.assertEqual(runner.call_count, 3)

    def test_default_selectors(self):
        targets = {"pve-test": self.target(), "unraid": {**self.target(), "name": "unraid", "platform": "unraid"},
                   "nested": {**self.target(), "name": "nested", "parent_guest": "scope:1"}}
        self.assertEqual([x["name"] for x in controller.select_plans({}, targets, {}, {})], ["pve-test"])
        self.assertEqual(controller.select_plans({}, targets, {}, {}, "unraid"), [])
        self.assertEqual(controller.select_plans({}, targets, {}, {}, "nested"), [])


if __name__ == "__main__":
    unittest.main()

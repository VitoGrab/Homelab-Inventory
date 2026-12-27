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
        self.assertEqual(files["/etc/apt/sources.list.d/custom.list"]["settings"][0]["uris"], ["https://repo.example.com"])
        self.assertEqual(files["/etc/pve/storage.cfg"]["settings"][0]["options"], ["noserverino"])
        self.assertEqual(statuses["/root"], "ok")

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
        with patch.object(probe, "run", return_value=("ok", "/usr/share/kvm/standard.bin\n/usr/share/kvm/missing.bin\n")):
            roms = probe.rom_inventory(self.root, entries, {"pve-qemu-kvm"})
        self.assertEqual(roms["counts"]["package_default"], 1)
        self.assertEqual(roms["counts"]["package_missing"], 1)
        self.assertEqual(len(roms["items"][0]["sha256"]), 64)
        self.assertNotIn("/usr/share/kvm/standard.bin", entries)

    def test_package_command_parsing(self):
        with patch.object(probe, "run", return_value=("ok", "grub-common\tii \n /etc/default/grub " + "a"*32 + "\n held\nqemu\thi \n")):
            status, records, installed = probe.package_conffiles()
        self.assertEqual(status, "ok")
        self.assertEqual(records["/etc/default/grub"], ("grub-common", "a"*32))
        self.assertEqual(installed, {"grub-common", "qemu"})

    def test_recursive_scripts_and_review(self):
        source = self.file("/root/custom/nested/no-vm.sh", "#!/bin/sh\necho example\n")
        self.file("/etc/pve/scripts/inner/other.sh", "echo other")
        self.file("/root/.cache/ignored.sh", "ignore")
        self.file("/root/project/venv/ignored.sh", "ignore")
        self.file("/root/custom/secret.sh", "private")
        entries, _ = probe.inventory_files(self.root)
        self.assertIn("/root/custom/nested/no-vm.sh", entries)
        self.assertIn("/etc/pve/scripts/inner/other.sh", entries)
        self.assertNotIn("/root/.cache/ignored.sh", entries)
        self.assertNotIn("/root/project/venv/ignored.sh", entries)
        result = probe.review_scripts(self.root, entries, ["/root/custom/nested/no-vm.sh", "/root/custom/secret.sh"])
        self.assertEqual(result[0]["content"], source.read_text())
        self.assertEqual(result[1]["status"], "not_discovered")
        source.write_text("changed")
        self.assertEqual(probe.review_scripts(self.root, entries, ["/root/custom/nested/no-vm.sh"])[0]["status"], "unreadable_or_changed")

    def test_explicit_config_review(self):
        source = self.file("/root/pcie_map.conf", "[slot]\nbus=00:01.0\n")
        self.file("/root/unrelated.conf", "not requested")
        self.file("/root/private.conf", "not allowed")
        self.file("/root/.hidden/pcie_map.conf", "hidden")
        link = self.root / "root/linked.conf"
        link.symlink_to(source)
        default, _ = probe.inventory_files(self.root)
        self.assertNotIn("/root/pcie_map.conf", default)
        paths = ["/root/pcie_map.conf", "/root/private.conf",
                 "/root/.hidden/pcie_map.conf", "/root/linked.conf"]
        entries, _ = probe.inventory_files(self.root, review_paths=paths)
        self.assertIn(paths[0], entries)
        self.assertNotIn("/root/unrelated.conf", entries)
        result = probe.review_scripts(self.root, entries, paths)
        self.assertEqual(result[0]["content"], source.read_text())
        self.assertTrue(all(x["status"] == "not_discovered" for x in result[1:]))

    def test_new_configuration_fields(self):
        module = probe.settings("modprobe", "/etc/modprobe.d/zfs.conf", "options zfs zfs_arc_max=4294967296")
        self.assertEqual(module[0]["known_options"], ["zfs_arc_max=4294967296"])
        self.assertNotIn("option_names", module[0])
        self.assertNotIn("unparsed_options", module[0])
        mixed = probe.settings("modprobe", "/etc/modprobe.d/zfs.conf",
                               "options zfs zfs_arc_max=4294967296 extra=REDACT_ME")
        self.assertEqual(mixed[0]["known_options"], ["zfs_arc_max=4294967296"])
        self.assertEqual(mixed[0]["unparsed_options"], ["extra"])
        self.assertNotIn("REDACT_ME", json.dumps(mixed))
        cron = probe.cron_entries("@reboot (sleep 10; /root/sync.sh --password SECRET)", False)
        self.assertEqual(cron[0]["script_references"], ["/root/sync.sh"])
        link = probe.settings("network_link", "/etc/systemd/network/test.link", "[Match]\nPermanentMACAddress=00:11:22:33:44:55\n[Link]\nName=eno1gb")
        self.assertEqual(link["Link"]["Name"], "eno1gb")
        apt = probe.settings("apt", "/etc/apt/sources.list.d/pve-test.sources", "Types: deb\nURIs: http://download.proxmox.com/debian/pve\nSuites: trixie\nComponents: pve-test\nEnabled: no")
        self.assertEqual(apt[0]["components"], ["pve-test"])
        self.assertFalse(apt[0]["enabled"])
        service = probe.settings("systemd", "/etc/systemd/system/nic.service", "ExecStart=/sbin/ethtool -K eno1gb gro off tso off")
        self.assertEqual(service["ExecStart"]["ethtool_offload"]["features"]["gro"], "off")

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
            data = probe.driver_overrides(self.root)
        self.assertEqual(data["current"]["items"][0]["pci_address"], "0000:00:17.0")
        self.assertEqual(data["persisted"]["items"], [])

    def test_module_runtime_and_lvm_diff(self):
        self.file("/sys/module/kvm/parameters/ignore_msrs", "Y\n")
        self.file("/sys/module/zfs/parameters/zfs_arc_max", "4294967296")
        self.assertEqual(probe.module_parameters(self.root)["kvm"]["ignore_msrs"], "Y")
        with patch.object(probe, "run", return_value=("ok", "devices {\nuse_devicesfile=0\nfilter=[ \"a|/dev/sda|\" ]\n}\n")):
            diff = probe.lvm_diff()
        self.assertEqual(diff["settings"]["devices/use_devicesfile"], "0")
        self.assertIn("devices/filter", diff["changed_keys"])

    def test_driver_override_empty_sysfs(self):
        self.file("/sys/bus/pci/devices/0000:00:17.0/driver_override", "(null)\n")
        with patch.object(probe, "run", side_effect=[("exit_1", ""), ("ok", "")]):
            current = probe.driver_overrides(self.root)["current"]
        self.assertEqual(current["status"], "ok")
        self.assertEqual(current["items"], [])
        self.assertEqual(current["driverctl_status"], "exit_1")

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
        return {"generator": controller.GENERATOR, "schema_version": "1.1", "hostname": "pve-test",
                "platform": "proxmox", "privileges": "root", "captured_at_utc": "2026-01-01",
                "sources": {"/root": "ok"}, "files": [], "package_metadata": {"conffiles_status": "ok", "ownership_status": "ok"},
                "runtime": {}, "rom_inventory": {"package_list_status": "ok", "items": []}}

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

    def test_review_allowlist_and_never_report_source(self):
        config = {"host_config": {"script_roots": ["/root"], "script_content_allowlist": {"pve-test": ["/root/one.sh"]}}}
        roots, exports = controller.script_options(config, self.target(), True)
        paths = list(exports)
        self.assertEqual(roots, ["/root"])
        self.assertEqual(paths, ["/root/one.sh"])
        self.assertEqual(exports, {"/root/one.sh": None})
        self.assertEqual(controller.script_options(config, self.target(), False)[1], {})
        with self.assertRaises(ValueError):
            controller.script_options({"host_config": {"script_roots": ["/"]}}, self.target())
        content = "echo test\n"
        raw = {**self.report(), "script_sources": [{"path": paths[0], "status": "ok", "content": content,
                   "sha256": hashlib.sha256(content.encode()).hexdigest()}]}
        with self.assertRaises(ValueError):
            controller.checked_report(json.dumps(raw), self.target(), "pve-test")
        report = controller.checked_report(json.dumps(raw), self.target(), "pve-test", paths)
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with self.assertRaises(ValueError):
                controller.save_report(base / "report.yaml", report)
            items = report.pop("script_sources")
            review_dir = controller.save_script_review(base, self.target(), report, items)
            script = review_dir / "root/one.sh"
            self.assertEqual(script.read_text(), content)
            self.assertEqual(script.stat().st_mode & 0o777, 0o600)
            controller.save_report(base / "report.yaml", report)
            self.assertNotIn(content, (base / "report.yaml").read_text())

    def test_explicit_export_destinations(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            path = base / "config" / "inventory-targets.yaml"
            target_dir = base / "host-config" / "scripts"
            allowlist = [{"path": "/root/pcie_map.conf", "target_dir": "../host-config/scripts"},
                         "/root/one.sh"]
            config = {"host_config": {"script_content_allowlist": {"pve-test": allowlist}}}
            roots, exports = controller.script_options(config, self.target(), True, path)
            self.assertEqual(exports, {"/root/pcie_map.conf": target_dir, "/root/one.sh": None})
            state = base / "state"
            items = [{"path": "/root/pcie_map.conf", "status": "ok", "content": "[slot]\n"},
                     {"path": "/root/one.sh", "status": "ok", "content": "echo hi\n"}]
            save = lambda overwrite=False: controller.save_script_exports(
                state, self.target(), self.report(), items, exports, overwrite)
            result = save()
            destination = target_dir / "pcie_map.conf"
            self.assertEqual(result[0], (items[0]["path"], "exported", destination))
            self.assertEqual(destination.read_text(), "[slot]\n")
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            self.assertEqual(result[1][1], "review")
            self.assertEqual(result[1][2].read_text(), "echo hi\n")
            self.assertEqual(save()[0][1], "unchanged")
            destination.write_text("curated\n")
            destination.chmod(0o755)
            conflict = save()[0]
            self.assertEqual(conflict[1], "conflict")
            self.assertEqual(conflict[2].read_text(), "[slot]\n")
            self.assertEqual(destination.read_text(), "curated\n")
            self.assertEqual(save(True)[0][1], "exported")
            self.assertEqual(destination.read_text(), "[slot]\n")
            self.assertEqual(destination.stat().st_mode & 0o777, 0o755)
            destination.unlink()
            destination.symlink_to(result[1][2])
            with self.assertRaises(ValueError):
                save(True)
            self.assertEqual(result[1][2].read_text(), "echo hi\n")

    def test_invalid_export_destinations(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.yaml"
            for entries in (
                [{"path": "/root/a.sh", "target_dir": "scripts"},
                 {"path": "/root/sub/a.sh", "target_dir": "scripts"}],
                [{"path": "/root/a.sh", "target_dir": ""}],
                [{"path": "/etc/elsewhere/a.sh", "target_dir": "scripts"}],
                [{"path": "/root/private.conf", "target_dir": "scripts"}],
            ):
                config = {"host_config": {"script_content_allowlist": {"pve-test": entries}}}
                with self.assertRaises(ValueError):
                    controller.script_options(config, self.target(), True, path)

    def test_default_selectors(self):
        targets = {"pve-test": self.target(), "unraid": {**self.target(), "name": "unraid", "platform": "unraid"},
                   "nested": {**self.target(), "name": "nested", "parent_guest": "scope:1"}}
        self.assertEqual([x["name"] for x in controller.select_plans({}, targets, {}, {})], ["pve-test"])
        self.assertEqual(controller.select_plans({}, targets, {}, {}, "unraid"), [])
        self.assertEqual(controller.select_plans({}, targets, {}, {}, "nested"), [])


if __name__ == "__main__":
    unittest.main()

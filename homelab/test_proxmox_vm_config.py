"""Read-only configured QEMU args collection, with mocked PVE commands."""
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

import yaml

import linux_collection
import report_normalization


SCRIPT = Path(__file__).with_name("homelab-inventory-linux.sh")
RAW_ARGS = r'''-device i6300esb -set device.scsi0.vendor="Example Vendor" -set device.scsi0.product='Example: Disk' -name "test#vm\path"'''


def collect_virtualization(enabled):
    source = SCRIPT.read_text(encoding="utf-8")
    helpers = source[source.index("yaml_string() {"):source.index("# Write captured text")]
    settings = source[source.index("write_config_items() {"):source.index("# Native LXC")]
    writer = source[source.index("write_virtualization() {"):source.index("# PBS probes")]
    mock = """
platform=proxmox
write_proxmox_resource_mappings() { :; }
write_proxmox_cluster_guest_configs() { :; }
qm() {
    case "$*" in
        list) printf 'VMID NAME STATUS\\n100 vm100 running\\n101 vm101 stopped\\n102 vm102 stopped\\n103 vm103 stopped\\n';;
        'status 100') echo 'status: running';;
        'status 101'|'status 102'|'status 103') echo 'status: stopped';;
        'config 100'|'config 101') printf '%s\\n' 'name: test' "args: $RAW_ARGS" 'cipassword: omitted' 'hookscript: omitted';;
        'config 102') echo 'name: no-args';;
        'config 103') printf '%s\\n' "args: $RAW_ARGS"; return 1;;
        *) return 99;;
    esac
}
pct() {
    case "$*" in
        list) printf 'VMID STATUS\\n200 stopped\\n';;
        'status 200') echo 'status: stopped';;
        'config 200') printf '%s\\n' 'hostname: container' 'args: omitted' 'lxc.hook.start: omitted';;
        *) return 99;;
    esac
}
write_virtualization
"""
    result = subprocess.run(
        ["bash", "-uc", helpers + settings + writer + mock],
        env={**os.environ, "INCLUDE_QEMU_ARGS": "true" if enabled else "false",
             "RAW_ARGS": RAW_ARGS}, capture_output=True, text=True, check=True, timeout=10)
    return yaml.safe_load(result.stdout)


class ProxmoxVMConfigTests(unittest.TestCase):
    def test_explicit_opt_in_preserves_args_in_running_and_stopped_vms(self):
        report = collect_virtualization(True)
        data = report["virtualization"]
        self.assertEqual(data["qemu_args_collection"], "enabled")
        for vm, state in zip(data["virtual_machines"][:2], ("running", "stopped")):
            self.assertEqual(vm["state"], state)
            self.assertEqual(vm["config_status"], "ok")
            self.assertEqual(vm["settings"], [{"key": "name", "value": "test"},
                                              {"key": "args", "value": RAW_ARGS}])
        self.assertEqual(data["system_containers"][0]["settings"],
                         [{"key": "hostname", "value": "container"}])
        self.assertEqual(data["virtual_machines"][2]["settings"],
                         [{"key": "name", "value": "no-args"}])
        self.assertEqual(data["virtual_machines"][2]["config_status"], "ok")
        self.assertEqual(data["virtual_machines"][3]["config_status"], "exit_1")
        self.assertEqual(data["virtual_machines"][3]["settings"], [])
        normalized = report_normalization.normalize_yaml(yaml.safe_dump({
            "generator": "homelab-inventory/linux", **report}))
        settings = yaml.safe_load(normalized)["virtualization"]["virtual_machines"][0]["settings"]
        self.assertEqual(next(x["value"] for x in settings if x["key"] == "args"), RAW_ARGS)

    def test_default_filter_excludes_args_and_other_nonallowlisted_keys(self):
        data = collect_virtualization(False)["virtualization"]
        self.assertEqual(data["qemu_args_collection"], "disabled")
        for vm in data["virtual_machines"][:2]:
            self.assertEqual(vm["settings"], [{"key": "name", "value": "test"}])

    def test_controller_only_passes_flag_for_boolean_opt_in(self):
        base = {"key": "target:pve-test", "name": "pve-test"}
        for override in ({}, {"include_qemu_args": False}, {"include_qemu_args": True}):
            with self.subTest(override=override):
                client = Mock()
                client.open_sftp.return_value.__enter__ = Mock(return_value=Mock())
                client.open_sftp.return_value.__exit__ = Mock(return_value=False)
                run = Mock(side_effect=[(0, "0"), (0, "[]"), (0, "pve-test"),
                                        (0, "/tmp/homelab-inventory.Abcd1234"), (0, "mock"),
                                        (0, "")])
                with patch.object(linux_collection, "checked_report", return_value={"hostname": "pve-test"}):
                    linux_collection.collect({**base, **override}, {}, SCRIPT, Mock(return_value=client), run)
                command = run.call_args_list[4].args[1]
                self.assertEqual("--include-qemu-args" in command, override.get("include_qemu_args", False))
        connect = Mock()
        with self.assertRaisesRegex(ValueError, "must be boolean"):
            linux_collection.collect({**base, "include_qemu_args": "false"}, {}, SCRIPT, connect, Mock())
        connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()

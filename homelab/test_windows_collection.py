import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import yaml

import windows_collection as win

MAC = "BC:24:11:12:34:56"
CONFIG = Path("/tmp/config/inventory-targets.yaml")


def target(**kwargs):
    return win.normalized_target({
        "key": "guest:lab:200", "instance_id": "lab:200", "parent_host": "pve01",
        "name": "Win11", "address": "WIN11VM", "credentials": "WINDOWS",
        "transport": "winrm", "command_timeout": 30, "connect_timeout": 5,
        "expected_macs": {MAC}, **kwargs
    }, CONFIG)


def report(**kwargs):
    return {
        "generator": "homelab-inventory/windows", "schema_version": "1.3",
        "platform": "windows", "hostname": "WIN11VM", "privileges": "administrator",
        "captured_at_utc": "2026-01-01T00:00:00Z",
        "metadata": {"windows_name": "Windows 11", "windows_version": "10.0"},
        "hardware": {"processors": [{"cores": 4}]},
        "storage": {}, "software": {}, "services": {}, "platform_details": {}, "docker": {},
        "deployment": {"parent_host": "pve01", "instance_id": "lab:200"},
        "network": {"adapters": [{"mac_address": MAC.replace(":", "-")}]},
        **kwargs
    }


def identity(mac=MAC, administrator=True, hostname="WIN11VM"):
    return json.dumps({"hostname": hostname, "administrator": administrator, "macs": [mac]})


class WindowsTests(unittest.TestCase):
    def test_https_default_does_not_inherit_ssh_port(self):
        t = target(port=22)
        options = win.connection_options(t, {"WINDOWS_USERNAME": "WIN11VM\\user", "WINDOWS_PASSWORD": "fake"})
        self.assertEqual(t["port"], 5986)
        self.assertTrue(options["cert_validation"])
        self.assertTrue(options["ssl"])
        self.assertEqual(options["auth"], "ntlm")

    def test_microsoft_email(self):
        t = target(winrm={"account": "microsoft"})
        for username in ("user@example.com", "MicrosoftAccount\\user@example.com"):
            options = win.connection_options(t, {"WINDOWS_USERNAME": username, "WINDOWS_PASSWORD": "fake"})
            self.assertEqual(options["username"], "MicrosoftAccount\\user@example.com")
        with self.assertRaises(ValueError):
            target(winrm={"account": "microsoft", "scheme": "http"})

    def test_http_local_only(self):
        t = target(winrm={"account": "local", "scheme": "http"})
        o = win.connection_options(t, {"WINDOWS_USERNAME": "inventory", "WINDOWS_PASSWORD": "fake"})
        self.assertEqual(o["username"], "WIN11VM\\inventory")
        self.assertEqual(o["encryption"], "always")
        self.assertEqual(o["port"], 5985)
        for username in ("MicrosoftAccount\\user@example.com", "DOMAIN\\user", "user@example.com"):
            with self.assertRaises(win.WindowsError):
                win.connection_options(t, {"WINDOWS_USERNAME": username, "WINDOWS_PASSWORD": "fake"})

    def test_ca_and_missing_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ca.pem"
            path.touch()
            t = target(winrm={"ca_cert": str(path)})
            self.assertEqual(win.connection_options(t, {"WINDOWS_USERNAME": "user", "WINDOWS_PASSWORD": "fake"})["cert_validation"], str(path))
        with self.assertRaises(win.WindowsError):
            win.connection_options(t, {})

    def test_global_cert_dir_with_case_insensitive_hostname_and_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            certs = root / "certs"
            certs.mkdir()
            ca = certs / "win11vm-winrm.pem"
            ca.touch()
            base = target()
            # Supply raw target options (no persisted normalized ca_cert).
            base.pop("winrm")
            normalized = win.normalized_target(base, root / "config.yaml",
                                               global_options={"scheme": "https", "certs_dir": "certs"})
            self.assertEqual(normalized["winrm"]["ca_cert"], str(ca))
            base["winrm"] = {"ca_cert": None}
            self.assertIsNone(win.normalized_target(base, root / "config.yaml",
                global_options={"certs_dir": "certs"})["winrm"]["ca_cert"])
            base.pop("winrm")
            (certs / "WIN11VM-winrm.pem").touch()
            with self.assertRaisesRegex(ValueError, "Ambiguous"):
                win.normalized_target(base, root / "config.yaml", global_options={"certs_dir": "certs"})

    def test_explicit_qualified_account_is_passed_unchanged(self):
        for username in ("MicrosoftAccount\\example@example.test", "WIN11VM\\localuser",
                         "DOMAIN\\domainuser"):
            with self.subTest(username=username):
                secrets = {"WINDOWS_USERNAME": username, "WINDOWS_PASSWORD": "fake"}
                self.assertEqual(win.connection_options(target(), secrets)["username"], username)
        with self.assertRaisesRegex(win.WindowsError, "restricted to local accounts"):
            win.connection_options(target(winrm={"scheme": "http"}),
                                   {"WINDOWS_USERNAME": "MicrosoftAccount\\example@example.test",
                                    "WINDOWS_PASSWORD": "fake"})

    def test_identity_errors(self):
        for raw, status in ((identity(administrator=False), "PRIVILEGE_ERROR"),
                            (identity(mac="01:02:03:04:05:06"), "IDENTITY_ERROR"),
                            (identity(hostname="OTHER"), "IDENTITY_ERROR"),
                            ("invalid json", "COMMAND_ERROR")):
            with self.subTest(status=status), self.assertRaises(win.WindowsError) as err:
                win.probe(target(), {}, Mock(return_value=raw))
            self.assertEqual(err.exception.status, status)

    def test_collect_validates_before_invoking_collector(self):
        runner = Mock(return_value=identity(hostname="OTHER"))
        with self.assertRaises(win.WindowsError):
            win.collect(target(), {}, Path("homelab-inventory-windows.ps1"), runner)
        self.assertEqual(runner.call_count, 1)

    def test_collect_identity_and_deployment(self):
        runner = Mock(side_effect=[identity(), yaml.safe_dump(report())])
        t = target(parent_host_source="cached_discovery")
        raw, data, macs = win.collect(t, {}, Path(__file__).with_name("homelab-inventory-windows.ps1"), runner)
        self.assertEqual(macs, {MAC})
        self.assertEqual(yaml.safe_load(raw)["deployment"]["parent_host_source"], "cached_discovery")
        self.assertIn("-OutputToStdout", runner.call_args.args[2])
        self.assertIn("-InstanceId 'lab:200'", runner.call_args.args[2])
        self.assertEqual(runner.call_args.args[3], 180)

    def test_report_rejects_bad_data(self):
        for bad in (report(privileges="current_user"), report(hostname="OTHER"),
                    report(metadata={}), report(network={"adapters": []}),
                    report(deployment={"parent_host": "pve02", "instance_id": "lab:200"})):
            with self.subTest(bad=bad), self.assertRaises(win.WindowsError):
                win.checked_report(yaml.safe_dump(bad), target(), "WIN11VM", {MAC})

    def test_existing_paths_and_legacy_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = win.report_path(root, target(), report())
            self.assertEqual(p, root / "vms_lxcs/WIN11VM-windows.yaml")
            p.parent.mkdir()
            p.write_text(yaml.safe_dump(report(deployment={"parent_host": "", "instance_id": "200"})))
            win.verify_existing_report(p, report())
            p.write_text(yaml.safe_dump(report(deployment={"parent_host": "", "instance_id": "other:200"})))
            with self.assertRaises(ValueError):
                win.verify_existing_report(p, report())
            self.assertEqual(win.report_path(root, target(key="target:WIN11VM", role="workstation"), report()).parent, root / "workstations")

    def test_guest_selection_only_running_managed(self):
        defaults = {"credentials": "LINUX", "port": 22, "connect_timeout": 5,
                    "command_timeout": 30, "enabled": True}
        config = {"defaults": defaults, "guests": {"lab:200": {
            "policy": "managed", "transport": "winrm", "address": "WIN11VM"}}}
        guest = {"name": "Win11", "node": "pve01", "macs": [MAC], "status": "running", "last_seen": "2026-01-01"}
        hv = {"guests": {"lab:200": guest}}
        registry = {"interfaces": {}, "devices": {}}
        plans = win.select_plans(config, {}, hv, registry, CONFIG, "lab:200")
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0]["credentials"], "WINDOWS")
        self.assertEqual(plans[0]["port"], 5986)
        self.assertEqual(win.select_plans(config, {}, hv, registry, CONFIG, since="2026-01-02"), [])
        guest["status"] = "stopped"
        self.assertEqual(win.select_plans(config, {}, hv, registry, CONFIG, "lab:200"), [])
        guest["status"] = "running"
        config["guests"]["lab:200"]["policy"] = "host-only"
        self.assertEqual(win.select_plans(config, {}, hv, registry, CONFIG, "lab:200"), [])


if __name__ == "__main__":
    unittest.main()

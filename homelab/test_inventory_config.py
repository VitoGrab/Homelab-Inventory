"""Configuration lookup, shared policy and legacy compatibility."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

import yaml

import guest_power
import host_shutdown
import host_wake
import inventory_config
import windows_collection


class ConfigLocationTests(unittest.TestCase):
    def test_submodule_lookup_and_precedence_independent_of_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "tools/homelab"
            base.mkdir(parents=True)
            deployed = root / "config/homelab/inventory-targets.yaml"
            deployed.parent.mkdir(parents=True)
            deployed.touch()
            alternate = root / "alternative.yaml"
            explicit = root / "explicit.yaml"
            var = {inventory_config.CONFIG_ENV: str(alternate)}
            self.assertEqual(inventory_config.config_path(None, base, {}), deployed)
            self.assertEqual(inventory_config.config_path(None, base, var), alternate)
            self.assertEqual(inventory_config.config_path(explicit, base, var), explicit)
            deployed.unlink()
            self.assertEqual(inventory_config.config_path(None, base, {}), base / "inventory-targets.yaml")

    def test_credentials_file_relative_to_yaml_and_cli_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config.yaml"
            cfg.write_text("env_file: private/accounts.env\n")
            self.assertEqual(inventory_config.env_path(None, cfg), root / "private/accounts.env")
            self.assertEqual(inventory_config.env_path(root / "override.env", cfg), root / "override.env")
            cfg.write_text("{}\n")
            self.assertEqual(inventory_config.env_path(None, cfg), root / ".env")
            cfg.write_text("env_file: false\n")
            with self.assertRaises(ValueError):
                inventory_config.env_path(None, cfg)


class SharedPowerTests(unittest.TestCase):
    def setUp(self):
        self.target = {"enabled": True, "name": "lab-host", "transport": "ssh", "role": "server",
                       "wake": {"method": "wol", "mac": "12:34:56:78:9A:BC",
                                "broadcast": "192.0.2.255"},
                       "shutdown": {"enabled": True}}
        self.targets = {"lab-host": self.target}

    def test_shared_policy_retains_independent_gates_and_timeouts(self):
        cfg = {"power": {"guest_refresh_enabled": True, "host_wake_enabled": True,
                         "host_shutdown_enabled": True, "max_age_days": 10,
                         "guest_boot_timeout": 350, "guest_shutdown_timeout": 125,
                         "guest_collection_timeout": 400, "guest_probe_timeout": 200,
                         "host_wake_timeout": 450, "host_shutdown_timeout": 260}}
        guest, _, _, _ = guest_power.topology(cfg)
        self.assertEqual(guest, {"enabled": True, "max_age_days": 10, "boot_timeout": 350,
                                "shutdown_timeout": 125, "collection_timeout": 400, "probe_timeout": 200})
        self.assertEqual(host_wake.settings(cfg, self.targets, "lab-host")["timeout"], 450)
        self.assertEqual(host_shutdown.physical_target(
            cfg, self.targets, "lab-host", None, {}, {})["shutdown_timeout"], 260)
        self.target["wake"]["timeout"] = 123
        self.target["shutdown"]["timeout"] = 234
        self.assertEqual(host_wake.settings(cfg, self.targets, "lab-host")["timeout"], 123)
        self.assertEqual(host_shutdown.physical_target(
            cfg, self.targets, "lab-host", None, {}, {})["shutdown_timeout"], 234)
        cfg["power"]["guest_refresh_enabled"] = False
        self.assertFalse(guest_power.topology(cfg)[0]["enabled"])
        cfg["power"]["host_wake_enabled"] = False
        self.assertFalse(host_wake.settings(cfg, self.targets, "lab-host")["enabled"])
        cfg["power"]["host_shutdown_enabled"] = False
        with self.assertRaisesRegex(ValueError, "is false"):
            host_shutdown.enabled(cfg)

    def test_mixed_or_unknown_power_configuration_rejected(self):
        for config in ({"power": {}, "guest_power": {}}, {"power": {"enabled": True}},
                       {"power": []}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                inventory_config.power_section(config, "guest_power")


class DeploymentConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "config_controller", Path(__file__).with_name("collect-inventory.py"))
        cls.controller = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.controller)

    def test_dotenv_preserves_qualified_username(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            path.write_text("TEST_WINRM_USERNAME=MicrosoftAccount\\user@example.test\n")
            path.chmod(0o600)
            self.assertEqual(self.controller.read_secrets(path)["TEST_WINRM_USERNAME"],
                             "MicrosoftAccount\\user@example.test")

    def test_shared_cert_for_physical_and_guest_and_nested_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cfg = folder / "config.yaml"
            config = {"winrm": {"scheme": "https", "certs_dir": "certs"},
                      "defaults": {"credentials": "LINUX", "port": 22, "connect_timeout": 5,
                                   "command_timeout": 30, "escalation": "none"},
                      "targets": {"pc": {"transport": "winrm", "role": "workstation",
                                         "expected_hostname": "PC", "credentials": "WINDOWS"},
                                  "nested": {"role": "hypervisor", "platform": "proxmox",
                                             "parent_guest": "lab:101", "collect_children": True}},
                      "guests": {"lab:100": {"name": "vm", "expected_hostname": "VM",
                                              "policy": "managed", "transport": "winrm",
                                              "address": "192.0.2.10"}}}
            cfg.write_text(yaml.safe_dump(config))
            targets = self.controller.load_config(cfg)
            self.assertEqual(targets["pc"]["winrm"]["ca_cert"], str(folder / "certs/PC-winrm.pem"))
            self.assertTrue(targets["nested"]["collect_children"])
            hv = {"guests": {"lab:100": {"name": "vm", "node": "pve01", "status": "running",
                                        "macs": ["12:34:56:78:9A:BC"]}}}
            plans = windows_collection.select_plans(config, targets, hv, {"interfaces": {}}, cfg, "lab:100")
            self.assertEqual(plans[0]["winrm"]["ca_cert"], str(folder / "certs/VM-winrm.pem"))
            config["targets"]["nested"]["collect_children"] = "true"
            cfg.write_text(yaml.safe_dump(config))
            with self.assertRaisesRegex(ValueError, "collect_children"):
                self.controller.load_config(cfg)


if __name__ == "__main__":
    unittest.main()

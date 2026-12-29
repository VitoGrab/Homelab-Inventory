"""Portable configuration location and shared power-policy schema."""
import os
from pathlib import Path

import yaml


CONFIG_ENV = "HOMELAB_INVENTORY_CONFIG"
LEGACY_POWER = {
    "guest_power": {
        "enabled": "guest_refresh_enabled",
        "max_age_days": "max_age_days",
        "boot_timeout": "guest_boot_timeout",
        "shutdown_timeout": "guest_shutdown_timeout",
        "collection_timeout": "guest_collection_timeout",
        "probe_timeout": "guest_probe_timeout",
        "exclusive_groups": "guest_exclusive_groups",
    },
    "host_wake": {"enabled": "host_wake_enabled", "timeout": "host_wake_timeout"},
    "host_shutdown": {"enabled": "host_shutdown_enabled", "timeout": "host_shutdown_timeout"},
}
POWER_KEYS = {new for mapping in LEGACY_POWER.values() for new in mapping.values()}


def config_path(explicit, base, environ=None):
    """CLI > process environment > adjacent deployment > standalone config."""
    env = os.environ if environ is None else environ
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    selected = env.get(CONFIG_ENV)
    if selected:
        return Path(selected).expanduser().resolve()
    base = Path(base)
    # The executable knows its own checkout, regardless of cwd or reboot.
    if base.parent.name == "tools":
        deployed = base.parent.parent / "config/homelab/inventory-targets.yaml"
        if deployed.is_file():
            return deployed.resolve()
    return (base / "inventory-targets.yaml").resolve()


def env_path(explicit, config):
    """Resolve the credentials file relative to the selected YAML."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid inventory configuration")
    value = data.get("env_file", ".env")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("env_file must be a nonempty path")
    return (config.parent / Path(value).expanduser()).resolve()


def power_section(config, section):
    """Adapt unified policy to existing independent authorization gates."""
    if "power" not in config:
        return config.get(section, {})
    if any(key in config for key in LEGACY_POWER):
        raise ValueError("Use either power or legacy power sections, not both")
    policy = config["power"]
    if not isinstance(policy, dict) or set(policy) - POWER_KEYS:
        raise ValueError("Invalid power settings")
    return {old: policy[new] for old, new in LEGACY_POWER[section].items() if new in policy}

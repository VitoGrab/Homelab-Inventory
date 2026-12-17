"""Persist Tailscale observations separately from MAC-based interfaces."""
from datetime import datetime, timezone

import tailscale_collection

TERMINAL = {"retired", "merged", "replaced"}


def records(registry):
    return registry.setdefault("tailscale", {})


def update(registry, reports):
    """Retain previously observed identities, without inferring offline status."""
    nets = records(registry)
    for suffix, report in sorted(reports.items()):
        net = nets.setdefault(suffix, {"nodes": {}})
        stable = report["tailnet"].get("stable_id")
        if stable and net.get("stable_id") not in (None, stable):
            raise ValueError("Stored tailnet identity conflicts with current observation")
        if stable:
            net["stable_id"] = stable
        now = report["collected_at"]
        if now < net.get("last_collection", ""):
            raise ValueError("Older tailnet snapshot cannot replace newer observations")
        net["last_collection"] = now
        net["sources"] = report["sources"]
        observed = {device["id"] for device in report["devices"]}
        for identity, node in net["nodes"].items():
            node["visible_in_last_collection"] = identity in observed
        for device in report["devices"]:
            node = net["nodes"].setdefault(device["id"], {"first_seen": now})
            node.update(last_seen=now, visible_in_last_collection=True,
                        observation=device)


def resolve(registry, archive, node):
    """Resolve the UUID at display time; never redirect a merged/deleted link."""
    binding = node.get("binding")
    if not binding:
        return "unbound", None
    for status, doc in (("linked", registry), ("archived", archive)):
        for key, device in doc["devices"].items():
            if device["id"] == binding["device_uuid"]:
                return device.get("lifecycle") if device.get("lifecycle") in TERMINAL else status, key
    return "missing", None


def get_node(registry, suffix, identity):
    suffix = tailscale_collection.dns_suffix(suffix)
    node = registry.get("tailscale", {}).get(suffix, {}).get("nodes", {}).get(identity)
    if node is None:
        raise ValueError("Unknown Tailscale identity; collect with --registry first")
    return node


def bind(registry, archive, suffix, identity, identifier, replace=False):
    node = get_node(registry, suffix, identity)
    matches = [(key, d) for key, d in registry["devices"].items()
               if key == identifier or d["id"] == identifier]
    if len(matches) != 1:
        raise ValueError("Use an exact active logical device key or UUID")
    key, device = matches[0]
    if device.get("lifecycle") in TERMINAL:
        raise ValueError("Cannot bind to a retired, merged or replaced device")
    existing = node.get("binding")
    if existing and existing["device_uuid"] == device["id"]:
        return key
    if existing and not replace:
        raise ValueError("Identity already bound; explicit --replace required")
    node["binding"] = {"device_uuid": device["id"], "device_key_at_binding": key,
                       "method": "operator_confirmed",
                       "bound_at": datetime.now(timezone.utc).isoformat()}
    return key


def unbind(registry, suffix, identity):
    node = get_node(registry, suffix, identity)
    node.pop("binding", None)


def display(registry, archive):
    print("TAILNET / NODE ID / HOSTNAME / VISIBILITY / LINK")
    for suffix, net in sorted(registry.get("tailscale", {}).items()):
        for identity, node in sorted(net["nodes"].items()):
            observation = node["observation"]
            status, key = resolve(registry, archive, node)
            visible = "visible" if node["visible_in_last_collection"] else "not-seen"
            name = observation.get("hostname") or observation.get("dns_name") or "-"
            print(f"{suffix} / {identity} / {name} / {visible} / {status}: {key or '-'}")

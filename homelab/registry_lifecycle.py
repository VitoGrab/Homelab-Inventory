"""Registry lifecycle operations; archive first, never delete implicitly."""
from datetime import datetime
import json
from collections import defaultdict

TERMINAL = {"retired", "replaced", "merged"}


def thresholds(config):
    values = config.get("registry", {})
    days = tuple(values.get(k, d) for k, d in
                 (("inactive_days", 7), ("stale_days", 30), ("archive_days", 90)))
    if not all(type(d) is int and d > 0 for d in days) or not days[0] < days[1] < days[2]:
        raise ValueError("Invalid registry lifecycle thresholds")
    return days


def age(record, now):
    stamp = record.get("last_positive_evidence") or record.get("first_seen")
    return max(0, (datetime.fromisoformat(now) - datetime.fromisoformat(stamp)).total_seconds() / 86400) if stamp else 0


def status(record, now, days):
    if record.get("lifecycle") in TERMINAL:
        return record["lifecycle"]
    elapsed = age(record, now)
    if elapsed >= days[1]:
        return "stale"
    if elapsed >= days[0]:
        return "inactive"
    return "active" if record.get("last_positive_evidence") else "unconfirmed"


def protected(iface, devices):
    ref = iface.get("device_ref")
    device = devices.get(ref, {})
    return bool(device.get("kind") in ("guest", "target") or
                iface.get("guest_candidates") or iface.get("target_candidates") or
                iface.get("manual_device_ref") or iface.get("previous_guest_ref"))


def refresh(state, hypervisor, now, config):
    days = thresholds(config)
    events = []
    for mac, iface in state["interfaces"].items():
        old = iface.get("lifecycle")
        ref = iface.get("previous_guest_ref") or iface.get("device_ref") or ""
        if ref.startswith("guest:"):
            iface["previous_guest_ref"] = ref
            guest = hypervisor.get("guests", {}).get(ref[6:], {})
            node = hypervisor.get("nodes", {}).get(guest.get("node"), {})
            # Only a successfully observed, non-stale, nonempty config is evidence
            # of replacement. Never infer it from disappearance of a guest.
            if (old not in TERMINAL and node.get("status") == "ok" and
                    guest.get("last_seen") and node.get("last_success") and
                    guest["last_seen"] <= node["last_success"] and
                    guest.get("macs") and not guest.get("macs_stale") and
                    mac not in {m.upper() for m in guest["macs"]} and
                    guest["last_seen"] > (iface.get("guest_link_seen") or iface["first_seen"]) and
                    iface.get("last_positive_evidence", "") < guest["last_seen"]):
                iface.update(lifecycle="replaced", lifecycle_at=now,
                             lifecycle_reason="MAC removed from observed guest configuration",
                             device_ref=ref)
                events.append("REPLACED: " + mac)
        current = status(iface, now, days)
        if current != old:
            iface.update(lifecycle=current, lifecycle_at=now)
    # Orphaned temporary records are safe to archive, not delete.
    refs = {i.get("device_ref") for i in state["interfaces"].values()}
    for key, device in state["devices"].items():
        if device.get("kind") == "unclassified" and key not in refs and device.get("lifecycle") not in TERMINAL:
            device.update(lifecycle="merged", lifecycle_at=now,
                          lifecycle_reason="No remaining interface references")
    return events


def candidates(state, config, now):
    days = thresholds(config)
    result = []
    for mac, iface in state["interfaces"].items():
        lifecycle = status(iface, now, days)
        if lifecycle in TERMINAL:
            result.append(("interfaces", mac, lifecycle))
        elif lifecycle == "stale" and age(iface, now) >= days[2] and not protected(iface, state["devices"]):
            result.append(("interfaces", mac, "unmanaged stale interface"))
    removing = {key for kind, key, reason in result if kind == "interfaces"}
    refs = {i.get("device_ref") for mac, i in state["interfaces"].items() if mac not in removing}
    for key, device in state["devices"].items():
        if key in refs:
            continue
        if device.get("lifecycle") in TERMINAL:
            result.append(("devices", key, device["lifecycle"]))
        elif device.get("kind") == "unclassified" and key.startswith("interface:") and key[10:] in removing:
            result.append(("devices", key, "interface archived"))
    return result


def empty_archive():
    return {"schema_version": 1, "interfaces": {}, "devices": {}}


def archive_records(state, archive, items, now):
    for kind, key, reason in items:
        record = state[kind].pop(key)
        archive[kind][key] = {**record, "archived_at": now, "archive_reason": reason}


def restore_record(state, archive, kind, key, now, explicit=False):
    if key in state[kind]:
        return state[kind][key]
    record = archive[kind].pop(key)
    record.pop("archived_at", None)
    record.pop("archive_reason", None)
    if explicit:
        record.pop("lifecycle_reason", None)
        record["lifecycle"] = "unconfirmed"
        record["lifecycle_at"] = now
    state[kind][key] = record
    return record


def returning(state, archive, batches, now, excluded_ips=()):
    events = []
    positive = set()
    for rows in batches.values():
        for row in rows:
            if row.get("ip") in excluded_ips:
                continue
            if row.get("source") in ("active-arp", "wifi", "local-interface") or (row.get("source") == "neighbor" and row.get("neighbor_state") == "REACHABLE"):
                positive.add(str(row.get("mac", "")).upper())
    for mac in sorted(positive):
        if mac in archive["interfaces"] and mac not in state["interfaces"]:
            iface = restore_record(state, archive, "interfaces", mac, now)
            ref = iface.get("device_ref")
            if ref in archive["devices"] and ref not in state["devices"]:
                restore_record(state, archive, "devices", ref, now)
            events.append("RETURNED_INTERFACE: " + mac)
        iface = state["interfaces"].get(mac, {})
        if iface.get("lifecycle") in TERMINAL and not iface.get("return_warning"):
            iface["return_warning"] = now
            events.append("WARNING_RETIRED_INTERFACE_SEEN: " + mac)
    # Passive stale rows must not resurrect archived interfaces.
    for origin, rows in batches.items():
        batches[origin] = [row for row in rows if str(row.get("mac", "")).upper() not in archive["interfaces"] or row.get("ip") in excluded_ips]
    return events


def locate(state, identifier):
    hits = [(kind, key, record) for kind in ("interfaces", "devices")
            for key, record in state[kind].items()
            if key == identifier or key == identifier.upper() or record.get("id") == identifier]
    if len(hits) != 1:
        raise ValueError("Use an exact MAC, registry key or UUID (unique match required)")
    return hits[0]


def manual(state, archive, action, identifier, other, now, reason=None):
    if action == "registry-restore":
        try:
            kind, key, record = locate(state, identifier)
        except ValueError:
            kind, key, record = locate(archive, identifier)
            record = restore_record(state, archive, kind, key, now, explicit=True)
        record.update(lifecycle="unconfirmed", lifecycle_at=now)
        record.pop("return_warning", None)
        record.pop("lifecycle_reason", None)
        if kind == "devices":
            for mac, iface in list(archive["interfaces"].items()):
                if iface.get("device_ref") == key and iface.get("lifecycle") == "retired":
                    restore_record(state, archive, "interfaces", mac, now, explicit=True)
            for iface in state["interfaces"].values():
                if iface.get("device_ref") == key and iface.get("lifecycle") == "retired":
                    iface.update(lifecycle="unconfirmed", lifecycle_at=now)
                    iface.pop("return_warning", None)
        if kind == "interfaces":
            ref = record.get("device_ref")
            if ref in archive["devices"]:
                restore_record(state, archive, "devices", ref, now, explicit=True)
        return
    if action == "registry-delete":
        try:
            kind, key, record = locate(state, identifier)
        except ValueError:
            kind, key, record = locate(archive, identifier)
            if kind == "devices" and any(i.get("device_ref") == key for i in list(state["interfaces"].values()) + list(archive["interfaces"].values())):
                raise ValueError("Device still has interface references")
            del archive[kind][key]
            return
    kind, key, record = locate(state, identifier)
    if action == "registry-retire":
        record.update(lifecycle="retired", lifecycle_at=now, lifecycle_reason=reason or "Operator retirement")
        if kind == "devices":
            for iface in state["interfaces"].values():
                if iface.get("device_ref") == key:
                    iface.update(lifecycle="retired", lifecycle_at=now, lifecycle_reason="Parent device retired")
        return
    if action == "registry-delete":
        if kind == "devices" and any(i.get("device_ref") == key for i in list(state["interfaces"].values()) + list(archive["interfaces"].values())):
            raise ValueError("Device still has interface references")
        del state[kind][key]
        return
    other_kind, other_key, destination = locate(state, other)
    if (kind, key) == (other_kind, other_key):
        raise ValueError("Source and destination must differ")
    if action == "registry-replace-mac":
        if kind != "interfaces" or other_kind != "interfaces":
            raise ValueError("MAC replacement requires two interface records")
        ref = record.get("device_ref")
        if not ref or ref not in state["devices"]:
            raise ValueError("Old interface has no resolved device")
        existing = destination.get("device_ref")
        if existing and existing != ref and state["devices"].get(existing, {}).get("kind") != "unclassified":
            raise ValueError("New interface belongs to another known device")
        destination.update(device_ref=ref, manual_device_ref=ref)
        if existing and existing != ref and not any(i.get("device_ref") == existing for i in state["interfaces"].values()):
            state["devices"][existing].update(lifecycle="merged", lifecycle_at=now, merged_into=ref)
        record.update(lifecycle="replaced", lifecycle_at=now, replaced_by=other_key,
                      lifecycle_reason=reason or "Operator MAC replacement")
    elif action == "registry-merge":
        if kind != "devices" or other_kind != "devices" or record.get("kind") != "unclassified":
            raise ValueError("Merge source must be an unclassified logical device")
        for iface in state["interfaces"].values():
            if iface.get("device_ref") == key:
                iface.update(device_ref=other_key, manual_device_ref=other_key)
        record.update(lifecycle="merged", lifecycle_at=now, merged_into=other_key,
                      lifecycle_reason=reason or "Operator merge")


def display(state, now, config):
    days = thresholds(config)
    print("MAC / KEY                            STATUS       DEVICE / NAME")
    for mac, iface in sorted(state["interfaces"].items()):
        ref = iface.get("device_ref")
        name = state["devices"].get(ref, {}).get("name") or ""
        print(f"{mac:36} {status(iface, now, days):12} {ref or '-'} {name}")
    refs = {i.get("device_ref") for i in state["interfaces"].values()}
    for key, device in sorted(state["devices"].items()):
        if key not in refs:
            print(f"{key:36} {device.get('lifecycle', 'unconfirmed'):12} {device.get('name') or ''}")

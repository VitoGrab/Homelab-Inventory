"""Classify QEMU extra arguments without executing or exporting the raw text.

Only known non-passthrough options and precise PCI/USB references are accepted.
Unrecognized options remain reviewable; no arbitrary QEMU args are trusted.
This standard-library source is also used on the Proxmox node.
"""
import hashlib
import ipaddress
import json
import re
import shlex

# QEMU models that implement guest-side emulation rather than physical
# passthrough. Explicit host-backed properties still prevent acceptance.
VIRTUAL_DEVICES = {
    "intel-hda", "ich9-intel-hda", "hda-duplex", "hda-output", "hda-micro",
    "AC97", "ES1370", "sb16", "adlib", "gus", "cs4231a", "virtio-sound-pci", "virtio-sound-device",
    "qemu-xhci", "nec-usb-xhci", "usb-ehci", "ich9-usb-ehci1", "ich9-usb-uhci1",
    "ich9-usb-uhci2", "ich9-usb-uhci3", "piix3-usb-uhci", "piix4-usb-uhci",
    "usb-tablet", "usb-kbd", "usb-mouse", "usb-hub",
    "virtio-net-pci", "virtio-net-device", "e1000", "e1000e", "rtl8139", "ne2k_pci",
    "virtio-blk-pci", "virtio-blk-device", "virtio-scsi-pci", "virtio-scsi-device",
    "scsi-hd", "scsi-cd", "ide-hd", "ide-cd", "nvme", "nvme-ns",
    "virtio-serial", "virtio-serial-pci", "virtio-serial-device", "virtserialport",
    "virtio-rng-pci", "virtio-rng-device", "virtio-balloon-pci", "virtio-balloon-device",
    "virtio-gpu-pci", "virtio-gpu-device", "virtio-vga", "VGA", "qxl", "qxl-vga",
    "pci-bridge", "pcie-root-port", "pcie-pci-bridge", "pxb-pcie",
    "i6300esb", "pvpanic", "pvpanic-pci", "isa-debugcon", "smbios", "tpm-tis", "tpm-crb",
}
FLAG_ONLY = {"-nographic", "-nodefaults", "-no-reboot", "-no-shutdown", "-no-hpet",
             "-no-acpi", "-enable-kvm", "-no-kvm", "-S", "-no-user-config", "-no-cheri"}
VIRTUAL_OPTIONS = {"-machine", "-M", "-cpu", "-smp", "-m", "-name", "-uuid", "-smbios",
                   "-boot", "-rtc", "-global", "-display", "-vga", "-k",
                   "-kernel", "-initrd", "-append", "-bios", "-dtb",
                   "-accel", "-overcommit", "-msg", "-monitor", "-qmp", "-gdb",
                   "-numa", "-soundhw", "-netdev", "-net", "-nic", "-device"}
# Do not interpret arbitrary QEMU keyval or JSON as a shell command. These
# patterns identify direct host-backed references even under otherwise known
# option types. /dev/null, /dev/zero and /dev/urandom are nonexclusive.
HOST_REFERENCE = re.compile(
    r"(?i)(?:\bvfio(?:[-_][\w-]+)?\b|\busb-host\b|\bhost_device\b|\bsysfsdev\b|"
    r"/dev/(?!null(?:[,/\s\"']|$)|zero(?:[,/\s\"']|$)|u?random(?:[,/\s\"']|$))|/sys/bus/|"
    r"(?:^|[,\s])(?:hostbus|hostaddr|hostport|rendernode|hostfd|vhostfd|vfiofd)=)")


def keyval(value):
    """Parse common QEMU keyval syntax; reject escapes/duplicates we cannot interpret."""
    # The first item may be an unnamed model; never echo raw option values.
    if value.startswith("{"):
        result = json.loads(value)
        if not isinstance(result, dict):
            raise ValueError("Non-object QEMU JSON")
        return result
    if ",," in value:
        raise ValueError("Escaped comma requires review")
    parts = value.split(",")
    result = {}
    for i, part in enumerate(parts):
        key, sep, val = part.partition("=")
        if not sep:
            if i != 0:
                raise ValueError("Unkeyed QEMU property")
            key, val = "driver", key
        if key in result or not val:
            raise ValueError("Invalid QEMU property")
        result[key] = val
    return result


def classify_qemu_args(raw):
    """Return sanitized resource evidence and opaque raw-text digest."""
    if not isinstance(raw, str):
        return {"pci": [], "usb": [], "unknown": ["invalid"], "digest": None}
    result = {"pci": [], "usb": [], "unknown": [],
              "digest": hashlib.sha256(raw.encode()).hexdigest()}
    try:
        words = shlex.split(raw)
    except ValueError:
        result["unknown"].append("syntax")
        return result

    def unresolved(option):
        # Expose only fixed category names, never arbitrary argument text.
        category = option.lstrip("-") if option in (VIRTUAL_OPTIONS | FLAG_ONLY |
            {"-audiodev", "-audio", "-drive", "-blockdev", "-object", "-chardev", "-serial",
             "-parallel", "-readconfig", "-set", "-usbdevice", "-watchdog-action", "-vnc"}) else "unrecognized-option"
        result["unknown"].append(category)

    i = 0
    while i < len(words):
        option = words[i]
        i += 1
        if option in FLAG_ONLY:
            continue
        if not option.startswith("-") or i == len(words):
            unresolved(option)
            continue
        value = words[i]
        if value.startswith("-"):
            unresolved(option)
            continue
        i += 1
        try:
            if option == "-device":
                opts = keyval(value)
                model = opts.get("driver")
                if model == "vfio-pci":
                    host = opts.get("host")
                    if (not isinstance(host, str) or not re.fullmatch(
                            r"(?i)(?:[0-9a-f]{4}:)?[0-9a-f]{2}:[0-9a-f]{2}(?:\.[0-7])?", host)
                            or any(k in opts for k in ("sysfsdev", "fd", "iommufd", "mdev"))):
                        unresolved(option)
                    else:
                        result["pci"].append(host.lower())
                elif model == "usb-host":
                    # Port or unique vendor/product evidence can be correlated
                    # with the same live sysfs map as native PVE usbN.
                    bus, port = opts.get("hostbus"), opts.get("hostport")
                    if (str(bus).isdigit() and isinstance(port, str)
                            and re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", port)
                            and "hostaddr" not in opts):
                        result["usb"].append(f"{bus}-{port}")
                    elif "hostbus" not in opts and "hostport" not in opts and "hostaddr" not in opts:
                        vid, pid = opts.get("vendorid"), opts.get("productid")
                        if all(isinstance(v, str) and re.fullmatch(r"(?i)(?:0x)?[0-9a-f]{4}", v) for v in (vid, pid)):
                            result["usb"].append(f"{vid.lower().removeprefix('0x')}:{pid.lower().removeprefix('0x')}")
                        else:
                            unresolved(option)
                    else:
                        unresolved(option)
                elif (model not in VIRTUAL_DEVICES or HOST_REFERENCE.search(value)
                      or set(opts) & {"host", "hostbus", "hostport", "hostaddr", "sysfsdev", "fd"}):
                    unresolved(option)
            elif option in ("-audiodev", "-audio"):
                # Explicit dummy/Spice audio is virtual; exclusive host ALSA
                # or unfamiliar audio backends still require review.
                if keyval(value).get("driver") not in ("none", "spice") or HOST_REFERENCE.search(value):
                    unresolved(option)
            elif option in ("-drive", "-blockdev"):
                if HOST_REFERENCE.search(value):
                    unresolved(option)
                elif value.startswith("{"):
                    # Reject host_device or unknown nested backing rather than
                    # recursively guessing an unfamiliar JSON block graph.
                    obj = json.loads(value)
                    if obj.get("driver") not in ("file", "raw", "qcow2"):
                        unresolved(option)
            elif option in ("-serial", "-parallel"):
                if HOST_REFERENCE.search(value) or not (value in ("none", "null", "pty", "stdio", "mon:stdio")
                                                       or value.startswith(("file:", "tcp:", "unix:"))):
                    unresolved(option)
            elif option == "-chardev":
                if keyval(value).get("driver") not in ("null", "pty", "stdio", "file", "socket", "ringbuf", "vc"):
                    unresolved(option)
                elif HOST_REFERENCE.search(value):
                    unresolved(option)
            elif option == "-object":
                if (keyval(value).get("driver") not in ("rng-random", "memory-backend-ram", "memory-backend-file",
                                                       "memory-backend-memfd", "iothread")
                        or HOST_REFERENCE.search(value)):
                    unresolved(option)
            elif option == "-watchdog-action":
                # Action of an emulated watchdog, not a physical device.
                if value not in ("reset", "shutdown", "poweroff", "inject-nmi", "pause", "debug", "none"):
                    unresolved(option)
            elif option == "-set":
                # A narrowly scoped SCSI inquiry identity override. Other
                # arbitrary -set mutations may change backing/passthrough.
                match = re.fullmatch(r"device\.scsi[0-9]+\.(?:vendor|product)=([^\r\n]+)", value)
                if not match or len(match[1]) > 128 or HOST_REFERENCE.search(value):
                    unresolved(option)
            elif option == "-vnc":
                # A simple TCP display listener is not hardware passthrough.
                # Port conflicts are left to QEMU start validation; arbitrary
                # chardev/FD/Unix-socket VNC arguments remain unresolved.
                if value != "none":
                    match = re.fullmatch(r"([^:]*):([0-9]{1,5})", value)
                    if not match or int(match[2]) > 59635:
                        unresolved(option)
                    elif match[1] not in ("", "localhost"):
                        ipaddress.IPv4Address(match[1])
            elif option in VIRTUAL_OPTIONS:
                if HOST_REFERENCE.search(value):
                    unresolved(option)
            else:
                unresolved(option)
        except (ValueError, KeyError, TypeError, AttributeError):
            unresolved(option)
    for key in ("pci", "usb", "unknown"):
        result[key] = sorted(set(result[key]))
    return result

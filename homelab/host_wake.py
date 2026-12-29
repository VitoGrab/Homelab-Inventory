"""Explicit, LAN-local Wake-on-LAN pilot for configured physical hosts."""
import ipaddress
import json
import math
import re
import shlex
import socket
import time

MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
IFACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}$")


def normalize_mac(value):
    if not isinstance(value, str) or not MAC.fullmatch(value):
        raise ValueError("Wake-on-LAN requires an explicitly configured Ethernet MAC")
    raw = bytes.fromhex(value.replace(":", "").replace("-", ""))
    if raw[0] & 1 or raw == bytes(6):
        raise ValueError("Wake-on-LAN target must be an individual unicast hardware MAC")
    return ":".join(f"{n:02X}" for n in raw)


def settings(config, targets, name):
    """No implicit discovery, guessed broadcast, guest targets or default credentials."""
    if name not in targets:
        raise ValueError("Unknown physical wake target")
    target = targets[name]
    if (target.get("enabled") is not True or target.get("parent_guest")
            or target.get("transport") not in ("ssh", "winrm")):
        raise ValueError("Wake target must be an enabled direct SSH/WinRM host")
    global_settings = config.get("host_wake", {})
    if not isinstance(global_settings, dict) or set(global_settings) - {"enabled"}:
        raise ValueError("Invalid host_wake configuration")
    opt_in = global_settings.get("enabled", False)
    if type(opt_in) is not bool:
        raise ValueError("host_wake.enabled must be boolean")
    wake = target.get("wake")
    if not isinstance(wake, dict) or set(wake) - {"method", "enabled", "mac", "broadcast", "relay", "interface", "port", "timeout"}:
        raise ValueError("Missing or invalid explicit host wake policy")
    if wake.get("method") != "wol":
        raise ValueError("Only the Wake-on-LAN pilot is implemented (AMT/vPro deferred)")
    enabled = wake.get("enabled", True)
    if type(enabled) is not bool:
        raise ValueError("wake.enabled must be boolean")
    mac = normalize_mac(wake.get("mac"))
    try:
        broadcast = ipaddress.IPv4Address(wake.get("broadcast"))
    except (ValueError, TypeError):
        raise ValueError("Wake-on-LAN requires an explicit IPv4 directed broadcast") from None
    if broadcast.is_multicast or broadcast.is_unspecified or broadcast.is_loopback or int(broadcast) == 0xffffffff:
        raise ValueError("Use the directed broadcast of the verified LAN subnet")
    relay = wake.get("relay", "local")
    if relay != "local":
        if (not isinstance(relay, str) or relay not in targets or relay == name
                or targets[relay].get("transport") != "ssh" or targets[relay].get("enabled") is not True
                or targets[relay].get("parent_guest")):
            raise ValueError("Wake relay must be a different enabled direct SSH target")
    interface = wake.get("interface")
    if interface is not None and (not isinstance(interface, str) or not IFACE.fullmatch(interface)):
        raise ValueError("Invalid wake relay interface")
    port = wake.get("port", 9)
    timeout = wake.get("timeout", 180)
    if type(port) is not int or port not in (7, 9):
        raise ValueError("Wake UDP port must be 7 or 9")
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 1 <= timeout <= 600:
        raise ValueError("Wake timeout must be 1–600 seconds")
    return {"enabled": opt_in and enabled, "mac": mac, "broadcast": str(broadcast),
            "relay": relay, "interface": interface, "port": port, "timeout": timeout}


# This exact source is used locally or over the existing authenticated SSH
# transport. The relay must actually have the broadcast on a directly
# connected, up IPv4 interface. This deliberately does not route broadcast
# over the tailnet, guess bridges, or use external UDP broadcast services.
RELAY = r'''
import ipaddress, json, socket, subprocess, sys, time
args = json.loads(sys.argv[1])
broadcast = ipaddress.IPv4Address(args["broadcast"])
interfaces = json.loads(subprocess.check_output(
    ["ip", "-j", "-4", "address", "show", "up"], stderr=subprocess.DEVNULL, timeout=10))
matches = []
for interface in interfaces:
    if args["interface"] and args["interface"] != interface["ifname"]:
        continue
    for address in interface.get("addr_info", []):
        if address.get("family") != "inet" or address.get("scope") != "global":
            continue
        local = ipaddress.IPv4Interface("%s/%s" % (address["local"], address["prefixlen"]))
        if local.network.prefixlen <= 30 and local.network.broadcast_address == broadcast:
            matches.append((interface["ifname"], str(local.ip)))
if len(matches) != 1:
    raise ValueError("No unique directly connected LAN broadcast interface; set wake.interface")
interface, source = matches[0]
if args["send"]:
    raw = bytes.fromhex(args["mac"].replace(":", ""))
    packet = b"\xff" * 6 + raw * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((source, 0))
        for _ in range(3):
            sock.sendto(packet, (str(broadcast), args["port"]))
            time.sleep(0.1)
print(json.dumps({"interface": interface, "source": source, "sent": bool(args["send"])}))
'''


def relay_command(plan, targets, secrets, open_ssh, run, send=False, local_run=None):
    """Validate LAN attachment, optionally send the fixed magic packet."""
    import subprocess
    options = {k: plan[k] for k in ("mac", "broadcast", "interface", "port")}
    options["send"] = send
    argv = ["python3", "-I", "-c", RELAY, json.dumps(options)]
    if plan["relay"] == "local":
        call = local_run or subprocess.run
        result = call(argv, capture_output=True, text=True, timeout=15, check=False)
        rc, output = result.returncode, result.stdout
    else:
        relay = targets[plan["relay"]]
        expected = relay.get("expected_hostname") or relay["name"]
        client = open_ssh(relay, secrets)
        try:
            rc, name = run(client, "hostname -s", float(relay["command_timeout"]))
            if rc or name.casefold() != expected.casefold():
                raise ValueError("Wake relay hostname mismatch")
            rc, output = run(client, shlex.join(argv), 15)
        finally:
            client.close()
    if rc:
        raise ValueError("Wake relay could not verify LAN attachment or deliver the packet")
    info = json.loads(output)
    if info.get("sent") is not send or not IFACE.fullmatch(info.get("interface", "")):
        raise ValueError("Unexpected wake relay result")
    return info


def wait_ready(probe, timeout, interval=3):
    """Probe returns true only after authenticated identity; errors propagate."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if probe(max(0.1, deadline - time.monotonic())):
            return True
        time.sleep(min(interval, max(0, deadline - time.monotonic())))
    return False

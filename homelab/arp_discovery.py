"""Explicitly enabled, single-segment IPv4 ARP discovery."""
import ipaddress
import json
import os
import re
import shutil
import subprocess

from router_discovery import IFACE, MAC


def command(args, timeout=10):
    result = subprocess.run(args, capture_output=True, text=True,
                            timeout=timeout, check=False,
                            env={**os.environ, "LC_ALL": "C"})
    if result.returncode:
        raise ValueError(f"{args[0]} failed (exit {result.returncode}): "
                         + result.stderr.strip()[:400])
    return result.stdout


def validate(network, interface, run=command):
    if network.get("scan_enabled") is not True:
        raise ValueError("Active discovery disabled: network.scan_enabled must be true")
    if network.get("include_guest_networks") is not False:
        raise ValueError("Guest networks must be explicitly excluded")
    if network.get("guest_isolation_verified") is not True:
        raise ValueError("Verify LAN/guest isolation before active discovery")
    if not isinstance(interface, str) or not IFACE.fullmatch(interface) or interface.startswith("-"):
        raise ValueError("An explicit LAN interface is required")
    if interface != network.get("scan_interface"):
        raise ValueError("Interface must match network.scan_interface")
    raw = network.get("subnets")
    if not isinstance(raw, list) or len(raw) != 1:
        raise ValueError("Exactly one LAN subnet is required for active discovery")
    subnet = ipaddress.ip_network(raw[0], strict=True)
    if subnet.version != 4 or subnet.prefixlen < 24 or subnet.prefixlen > 30:
        raise ValueError("Active discovery supports one IPv4 /24 to /30")
    if not subnet.subnet_of(ipaddress.IPv4Network("192.168.0.0/16")) and not subnet.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")) and not subnet.subnet_of(ipaddress.IPv4Network("172.16.0.0/12")):
        raise ValueError("Only RFC1918 private LANs are supported")
    links = json.loads(run(["ip", "-j", "link", "show", "dev", interface]))
    if len(links) != 1 or links[0].get("link_type") != "ether" or "UP" not in links[0].get("flags", []):
        raise ValueError("Selected interface must be up and Ethernet")
    addr_rows = json.loads(run(["ip", "-j", "-4", "addr", "show", "dev", interface]))
    if len(addr_rows) != 1 or addr_rows[0].get("ifindex") != links[0].get("ifindex"):
        raise ValueError("Interface address lookup did not match selected link")
    addresses = [ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
                 for a in addr_rows[0].get("addr_info", []) if a.get("family") == "inet"]
    if not any(a.network == subnet for a in addresses):
        raise ValueError("Interface IPv4 prefix must exactly match the LAN subnet")
    routes = json.loads(run(["ip", "-j", "-4", "route", "show", "dev", interface]))
    if not any(r.get("dst") == str(subnet) and r.get("scope") == "link"
               and not r.get("gateway") for r in routes):
        raise ValueError("No matching directly connected LAN route")
    return subnet


def parse_observations(raw, subnet, interface):
    observations = []
    seen = set()
    for line in raw.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) < 2 or not MAC.fullmatch(parts[1]):
            continue
        try:
            address = ipaddress.IPv4Address(parts[0])
        except ValueError:
            continue
        mac = parts[1].upper()
        if address not in subnet or address in (subnet.network_address, subnet.broadcast_address):
            continue
        if (str(address), mac) in seen:
            continue
        seen.add((str(address), mac))
        observations.append({"source": "active-arp", "ip": str(address),
                             "mac": mac, "interface": interface})
    return observations


def discover(network, interface):
    subnet = validate(network, interface)
    if not shutil.which("arp-scan"):
        raise ValueError("arp-scan is not installed on the controller")
    # Explicit host addresses exclude network and broadcast addresses.
    # No shell, automatic interface selection, DNS targets or localnet mode.
    raw = command(["arp-scan", "--interface=" + interface, "--retry=1",
                   "--timeout=500", "--interval=20",
                   *[str(address) for address in subnet.hosts()]], timeout=30)
    return parse_observations(raw, subnet, interface)

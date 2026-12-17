"""Read-only router topology and explicitly scoped client discovery."""
import json
import re
import shlex
import ipaddress
import subprocess
from concurrent.futures import ThreadPoolExecutor

MAC = re.compile(r"(?i)^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
IFACE = re.compile(r"^[A-Za-z0-9_.-]+$")

ASUS_PROBES = {
    "firmware": "for k in productid firmver buildno extendno; do printf '%s=' \"$k\"; nvram get \"$k\"; done",
    "lan": "for k in lan_ifname lan_ifnames lan_ipaddr lan_netmask wl_ifnames; do printf '%s=' \"$k\"; nvram get \"$k\"; done",
    "wireless": "for r in 0 1; do for k in ifname ssid bss_enabled; do n=wl${r}_${k}; printf '%s=' \"$n\"; nvram get \"$n\"; done; for v in 1 2 3; do for k in ifname ssid bss_enabled lanaccess; do n=wl${r}.${v}_${k}; printf '%s=' \"$n\"; nvram get \"$n\"; done; done; done",
    "bridges": "brctl show",
}
OPENWRT_PROBES = {
    "firmware": "ubus call system board",
    "lan": "ubus call network.interface.lan status",
    "wireless": "uci show wireless | grep -E '^wireless\\.[^.]+(=wifi-iface|\\.(device|network|mode|ssid|disabled|isolate|ifname)=)'",
    "hostapd": "ubus list 'hostapd.*'",
    "bridges": "bridge link show || brctl show",
}
TOOLS = ("ip", "arp", "brctl", "bridge", "wl", "ubus", "iwinfo", "snmpd")


def platform_for(target):
    platform = target.get("platform")
    if platform in ("asuswrt", "openwrt"):
        return platform
    # Compatibility with the existing configuration, without changing it.
    return {"ASUS": "asuswrt", "OPENWRT": "openwrt"}.get(target.get("credentials"))


def topology(target, run):
    platform = platform_for(target)
    probes = ASUS_PROBES if platform == "asuswrt" else OPENWRT_PROBES
    result = {}
    for key, command in probes.items():
        rc, output = run(command)
        result[key] = {"status": "ok" if rc == 0 else "unavailable",
                       "output": output if rc == 0 else ""}
    rc, output = run("for t in " + " ".join(TOOLS) +
                     "; do command -v \"$t\" >/dev/null 2>&1 && echo \"$t\"; done; true")
    result["tools"] = {"status": "ok" if rc == 0 else "unavailable",
                       "output": output if rc == 0 else ""}
    rc, output = run("pidof snmpd")
    result["snmpd"] = {"status": "running" if rc == 0 and output else "not_detected"}
    return result


def validated_scope(target, network):
    scope = target.get("discovery")
    if not isinstance(scope, dict) or scope.get("guest_isolation_verified") is not True:
        raise ValueError("Guest isolation must be verified before client discovery")
    if network.get("include_guest_networks") is not False:
        raise ValueError("Guest networks must be explicitly excluded")
    bridge = scope.get("lan_bridge")
    interfaces = scope.get("wifi_interfaces", [])
    if not isinstance(bridge, str) or not IFACE.fullmatch(bridge):
        raise ValueError("Invalid LAN bridge")
    if not isinstance(interfaces, list) or not all(isinstance(i, str) and IFACE.fullmatch(i) for i in interfaces):
        raise ValueError("Invalid Wi-Fi allowlist")
    subnets = [ipaddress.ip_network(n, strict=True) for n in network.get("subnets", [])]
    if not subnets or any(n.version != 4 for n in subnets):
        raise ValueError("Explicit IPv4 LAN subnets required")
    return bridge, interfaces, subnets


def clients(target, network, run):
    """Collect scoped neighbors, Wi-Fi associations and matching DHCP records."""
    bridge, interfaces, subnets = validated_scope(target, network)
    observations, issues = [], []
    def add(mac, source, **fields):
        if isinstance(mac, str) and MAC.fullmatch(mac):
            observations.append({"mac": mac.upper(), "source": source, **fields})
    rc, output = run("ip -4 neigh show dev " + shlex.quote(bridge))
    if rc:
        issues.append("LAN neighbor probe unavailable")
    else:
        for line in output.splitlines():
            parts = line.split()
            if "lladdr" not in parts or not parts:
                continue
            try:
                ip = ipaddress.ip_address(parts[0])
                mac = parts[parts.index("lladdr") + 1]
            except (ValueError, IndexError):
                continue
            if any(ip in n for n in subnets) and not {"FAILED", "INCOMPLETE"}.intersection(parts):
                add(mac, "neighbor", ip=str(ip), interface=bridge, neighbor_state=parts[-1])
    for interface in interfaces:
        if platform_for(target) == "asuswrt":
            rc, output = run("wl -i " + shlex.quote(interface) + " assoclist")
            if rc:
                issues.append("Wi-Fi probe unavailable: " + interface)
                continue
            for line in output.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == "assoclist":
                    add(parts[1], "wifi", interface=interface)
        else:
            rc, output = run("ubus call " + shlex.quote("hostapd." + interface) + " get_clients")
            try:
                rows = json.loads(output)["clients"] if rc == 0 else None
                if not isinstance(rows, dict):
                    raise ValueError()
            except (ValueError, KeyError, TypeError):
                issues.append("Wi-Fi probe unavailable: " + interface)
                continue
            for mac, attributes in rows.items():
                if isinstance(attributes, dict) and attributes.get("assoc") is not False:
                    add(mac, "wifi", interface=interface)
    if platform_for(target) == "asuswrt":
        extra, problems = dhcp_observations(observations, subnets, run)
        observations.extend(extra)
        issues.extend(problems)
    return observations, issues


def safe_hostname(value):
    """Treat reported names as untrusted labels, never as commands."""
    if not isinstance(value, str):
        return None
    value = value.rstrip(".")
    if len(value) > 253 or not value or value == "*":
        return None
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", value):
        return None
    return value


def dhcp_observations(observations, subnets, run):
    """Only import DHCP rows corroborated by the allowed LAN/WLAN probes.

    A guest bridge may share the same IPv4 prefix; subnet filtering alone
    is insufficient. Filter on the router before exporting any lease rows.
    """
    pairs = set()
    wifi = set()
    for item in observations:
        if item["source"] == "neighbor" and item.get("ip"):
            pairs.add(item["mac"].upper() + "/" + item["ip"])
        elif item["source"] == "wifi":
            wifi.add(item["mac"].upper())
    if not pairs and not wifi:
        return [], []
    # Inputs originate in validated MAC/IP parsers. Still quote arguments.
    args = (" -v pairs=" + shlex.quote(",".join(sorted(pairs))) +
            " -v wifi=" + shlex.quote(",".join(sorted(wifi))))
    begin = ('BEGIN { n=split(pairs,a,","); for(i=1;i<=n;i++) p[a[i]]=1; '
             'n=split(wifi,a,","); for(i=1;i<=n;i++) w[a[i]]=1 } ')
    lease_filter = begin + (
        'NF>=4 { m=toupper($2); if ((m "/" $3) in p || m in w) print $1,m,$3,$4 }')
    static_filter = begin + (
        'NF>=2 { m=toupper($1); if ((m "/" $2) in p || m in w) print m,$2,$3 }')
    result, issues = [], []

    def eligible(mac, address):
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            return False
        return (MAC.fullmatch(mac) is not None and
                any(ip in subnet for subnet in subnets) and
                (mac + "/" + str(ip) in pairs or mac in wifi))

    rc, raw = run("test -r /var/lib/misc/dnsmasq.leases && awk" + args +
                  " " + shlex.quote(lease_filter) + " /var/lib/misc/dnsmasq.leases")
    if rc:
        issues.append("DHCP lease probe unavailable")
    else:
        for line in raw.splitlines():
            fields = line.split()
            if len(fields) != 4:
                continue
            expiry, mac, address, name = fields
            if not expiry.isdecimal() or not eligible(mac, address):
                continue
            record = {"mac": mac, "ip": address, "source": "dhcp",
                      "lease_remaining_seconds": int(expiry)}
            if safe_hostname(name):
                record["hostname"] = safe_hostname(name)
            result.append(record)
    # Older firmware commonly uses MAC>IP; newer variants may add hostname.
    rc, raw = run("value=$(nvram get dhcp_staticlist) || exit $?; "
                  "printf '%s' \"$value\" | tr '<' '\\n' | awk -F '>'" +
                  args + " " + shlex.quote(static_filter))
    if rc:
        issues.append("DHCP reservation probe unavailable")
    else:
        for line in raw.splitlines():
            fields = line.split(maxsplit=2)
            if len(fields) < 2:
                continue
            mac, address = fields[:2]
            if not eligible(mac, address):
                continue
            record = {"mac": mac, "ip": address, "source": "dhcp-reservation"}
            if len(fields) == 3 and safe_hostname(fields[2]):
                # Some firmware stores a DNS server as the third field.
                try:
                    ipaddress.ip_address(fields[2])
                except ValueError:
                    record["hostname"] = safe_hostname(fields[2])
            result.append(record)
    return result, issues


def reverse_dns_observations(observations):
    """Resolve observed LAN IPs using the controller's configured resolver.

    DNS answers are hints only. Do not query DHCP-only historical addresses.
    """
    by_ip = {}
    for item in observations:
        if item["source"] == "neighbor" and item.get("ip"):
            by_ip.setdefault(item["ip"], set()).add(item["mac"])
    def lookup(address):
        try:
            result = subprocess.run(["getent", "hosts", address],
                                    capture_output=True, text=True, timeout=2,
                                    check=False)
        except (OSError, subprocess.TimeoutExpired):
            return []
        names = set()
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == address:
                name = safe_hostname(fields[1])
                if name:
                    names.add(name)
        return [{"source": "reverse-dns", "ip": address, "mac": mac,
                 "hostname": name}
                for mac in sorted(by_ip[address]) for name in sorted(names)]
    # Bound concurrency and total requests per router.
    with ThreadPoolExecutor(max_workers=8) as pool:
        return [item for group in pool.map(lookup, sorted(by_ip)[:256])
                for item in group]

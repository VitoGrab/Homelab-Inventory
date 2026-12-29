# Explicit physical host wake pilot

The `wake-host` action is a manual Wake-on-LAN experiment, independent
of guest power management (Stage 7b). It never shuts down a physical host,
wakes a Proxmox node automatically, changes firmware configuration, or
sends an Intel AMT/vPro command.

## Configuration

Set an explicit wake policy on an existing, enabled direct physical
target. OS transport and OS credentials are not required to send WOL. The example uses fictional network parameters.

```yaml
power:
  host_wake_enabled: false
  host_wake_timeout: 300  # default post-wake readiness deadline

targets:
  desktop01:
    # Preserve the existing target's address, credentials and WinRM settings.
    wake:
      method: wol
      mac: "12:34:56:78:9A:BC"
      broadcast: 192.0.2.255
      relay: pve01
      # interface: vmbr0
      # enabled: true
      # port: 9
      # timeout: 300  # optional per-target override
```

The MAC must be the verified MAC of the physical adapter which supports
wake, not a Tailscale, virtual or randomized Wi-Fi address. Confirm it with
the operator or the actual hardware. The broadcast must be the directed
broadcast of the attached LAN IPv4 subnet. There is no network scan or
broadcast guessing. `relay` defaults to `local` (Linux controller), or
names another enabled physical SSH target with Python 3 and iproute2.
The relay is authenticated using the existing verified SSH host key and
hostname; no additional package or privilege is required. It must have an
up IPv4 interface directly attached to the broadcast subnet. Specify
`interface` if multiple attachments are present. Only UDP port 7 or 9 is
accepted. The target's own authenticated collection transport is used only when
explicitly requesting authenticated post-send readiness.

See [Intel's Wake-on-LAN overview](https://www.intel.com/content/www/us/en/support/articles/000005793/ethernet-products.html)
for hardware/firmware and power-state requirements. The UDP packet is sent
on the selected relay's LAN, not sent as a broadcast through Tailscale.
The controller can reach a LAN relay via its configured working SSH route.

## Explicit wake

After the operator opts in by setting `power.host_wake_enabled: true`, run:

```bash
../.venv/bin/python collect-inventory.py wake-host --host desktop01
```

This command **sends the packet immediately** after validating the relay's
direct LAN attachment. There is no default preview and no `--apply`
requirement. A per-target `wake.enabled: false` independently forbids
sending. The success marker MAGIC_PACKET_SENT confirms the relay sent the
three datagrams, not that the host powered on. The host can be running or
unreachable for other reasons; no prior power state is claimed. No OS
connection, OS credentials or WinRM setup is needed for WOL.

Optionally wait for the host to answer over the network **after** sending:

```bash
../.venv/bin/python collect-inventory.py wake-host --host desktop01 --wait --timeout 120
```

The wait prints progress, uses a monotonic deadline (default 300 seconds,
configured by `power.host_wake_timeout`, overridden by per-target `wake.timeout`
and finally `--timeout`; 1–600 seconds), and never
requires OS credentials by default. Choose the evidence explicitly if
needed:

- `--wait` or `--wait --wait-for network`: an ICMP reply or connection to
  the configured SSH/WinRM TCP port; result `REACHABLE`. An ICMP reply
  does not imply the OS collector can log in yet.
- `--wait --wait-for service`: the configured SSH/WinRM port is accepting
  TCP connections; result `SERVICE_READY`. Recommended before a
  separate collection command when ICMP comes up early.
- `--wait --wait-for authenticated`: perform the existing SSH/WinRM
  hostname/MAC identity probe, respecting configured per-command
  timeouts and the total remaining deadline; result `READY`.

ICMP uses the Linux controller's `ping` if available. A supported OS
TCP port provides a fallback when ICMP is filtered or unavailable.
The controller resolves only the configured target address and pins the
resolved endpoints for the wait; DNS failure is not readiness. No
network scan or automatic OS credential lookup is done by the default
network/service modes. `SENT_UNVERIFIED` means the packet was transmitted
but requested evidence was not established before the deadline or
verification failed. It returns nonzero and does not undo WOL.
Ordinary inventory collection remains separate. To explicitly shut down a
collected host, see [manual graceful shutdown](HOST_SHUTDOWN.md).

## Next steps

This pilot has no scheduler or automatic inventory integration. AMT/vPro is
a separate out-of-band adapter to design after confirming explicitly
configured management endpoints, TLS, credentials and supported power-state
operations. Do not treat a WOL-capable physical machine as necessarily
supporting AMT. Remote power-on for Proxmox nodes must also consider quorum,
storage/network availability and guest autostart.

Offline tests simulate relay validation, exact packet bytes, global
opt-in, hostname mismatch, sending without target credentials and optional readiness. Live packet delivery
and physical wake have been confirmed by the operator on a Windows
workstation and a Proxmox node. Complete wake, collection and graceful
shutdown cycles were subsequently confirmed on both. Windows WinRM can
start with an automatic delayed start; the longer default allows for that
service readiness delay.

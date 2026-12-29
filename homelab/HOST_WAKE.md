# Explicit physical host wake pilot

The `wake-host` action is a manual Wake-on-LAN experiment, independent
of guest power management (Stage 7b). It never shuts down a physical host,
wakes a Proxmox node automatically, changes firmware configuration, or
sends an Intel AMT/vPro command.

## Configuration

Set an explicit wake policy on an existing, enabled direct SSH or WinRM
target. The example uses fictional network parameters.

```yaml
host_wake:
  enabled: false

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
      # timeout: 180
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
accepted. The target's own authenticated collection transport remains
the source of readiness confirmation.

See [Intel's Wake-on-LAN overview](https://www.intel.com/content/www/us/en/support/articles/000005793/ethernet-products.html)
for hardware/firmware and power-state requirements. The UDP packet is sent
on the selected relay's LAN, not sent as a broadcast through Tailscale.
The controller can reach a LAN relay via its configured working SSH route.

## Preview and explicit wake

From the tooling checkout:

```bash
../.venv/bin/python collect-inventory.py wake-host --host desktop01
```

Preview validates the configured target and the relay's live LAN attachment;
no magic packet is transmitted. Once the operator opts in by setting
`host_wake.enabled: true`, run:

```bash
../.venv/bin/python collect-inventory.py wake-host --host desktop01 --apply
```

A per-target `wake.enabled: false` independently forbids sending. The
workflow checks whether the target is already authenticated and its hostname
and configured MAC match. If so, it reports ALREADY_READY and sends nothing.
Authentication, certificate or host-key errors and identity mismatches
abort instead of being interpreted as a powered-off target.

If the endpoint is unavailable, the relay sends three standard magic packets
to the single configured broadcast address; the controller polls the
authenticated SSH/WinRM endpoint with the bounded wake timeout. A
MAGIC_PACKET_SENT result alone is not proof of wake; READY requires verified
hostname and MAC. SENT_UNVERIFIED means packets were dispatched but the
target did not become ready in time. WOL cannot distinguish an off host from
a running host with an unreachable OS transport. No prior power state is
claimed or restored and no automated shutdown is performed. Ordinary
inventory collection can be run separately once ready.

## Next steps

This pilot has no scheduler or automatic inventory integration. AMT/vPro is
a separate out-of-band adapter to design after confirming explicitly
configured management endpoints, TLS, credentials and supported power-state
operations. Do not treat a WOL-capable physical machine as necessarily
supporting AMT. Remote power-on for Proxmox nodes must also consider quorum,
storage/network availability and guest autostart.

Offline tests simulate relay validation, exact packet bytes, preview, global
opt-in, hostname mismatch and authenticated readiness. Live packet delivery
and wake have not yet been validated.

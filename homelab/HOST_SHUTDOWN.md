# Explicit graceful host shutdown

`shutdown-host` is a manual, single-target action. It is independent of
ordinary collection, WOL, and the temporary guest-refresh workflow. It
does not automatically shut down a host after collecting a report,
restart anything, force a power-off, or fall back to another transport.

## Policy and selection

The example uses fictional devices. The global policy defaults to false;
direct physical targets must additionally opt in individually.

```yaml
host_shutdown:
  enabled: false

targets:
  desktop01:
    # Preserve the existing WinRM configuration.
    shutdown:
      enabled: true
  pve01:
    # Preserve the existing SSH configuration.
    shutdown:
      enabled: true
```

For guests, use an exact scoped Proxmox ID such as `lab-pve:102`, not a
display name or unscoped VMID. The existing managed/interrupt policy
applies: disabled, retired, protected or archived guests are not
eligible, and `power.allow_interrupt: false` forbids manual shutdown as
well. A host-only guest needs explicit `power.allow_interrupt: true` for
a hypervisor shutdown. Existing declared dependencies are checked;
running or unobserved dependents prevent shutdown. No dependent is
automatically stopped. The separate `guest_power.enabled` flag controls
temporary guest refresh, not this explicit independent command.

The command takes the same local collection lock as guest refresh and
refuses to proceed while a guest-power recovery journal is unfinished.
A shutdown of the inventory controller itself is refused.

## Manual commands

After enabling the policy, these commands **request real shutdown**;
there is no simulation or additional `--apply` switch.

```bash
# Physical Windows host (configured WinRM).
../.venv/bin/python collect-inventory.py shutdown-host --host desktop01

# Physical Linux host (configured SSH, root or configured sudo).
../.venv/bin/python collect-inventory.py shutdown-host --host linux01

# Guest through its configured OS transport.
../.venv/bin/python collect-inventory.py shutdown-host --host lab-pve:102

# Guest through its owning Proxmox node, independently of OS credentials.
../.venv/bin/python collect-inventory.py shutdown-host --host lab-pve:102 --via hypervisor
```

`--via ssh` and `--via winrm` are optional explicit selectors and must
match the configured transport. The host must authenticate successfully.
WinRM checks the elevated token, hostname and expected MAC where
available, then repeats the checks in the shutdown script before calling
`Stop-Computer` without `-Force`. SSH uses a verified host key, hostname,
root privilege (or configured sudo), and the expected MAC where
available, then runs `shutdown -h now`. Physical WOL targets reuse the
explicitly configured wired MAC. No new credentials are stored.

For a Proxmox guest, live quorum, owning node, VM/CT identity, locks,
HA state and declared dependents are checked. The hypervisor alternative
uses the existing guarded `qm shutdown` or `pct shutdown` with
`--forceStop 0`, not `stop`. No guest OS account is necessary in this
mode. Unknown passthrough allocation alone does not prevent a graceful
shutdown. Guest shutdown is verified against the live hypervisor state.

## Physical Proxmox node safety

Before shutting down a PVE node over SSH, the privileged remote guard
requires all its local VMs and LXCs to be confirmed stopped and unlocked;
local HA-owned guests require operator review. On a clustered node it
also requires current quorum and enough remaining votes after subtracting
the node's actual local vote weight. Unrecognized quorum output and
qdevice configurations are blocked rather than guessed. The guard does
not change expected votes, force quorum, relocate or stop guests.
Conflicting operator/UI actions cannot be locked distributedly; issue the
command during a maintenance window, and ensure the controller is on a
different host. No automatic shutdown of other physical hosts is performed.
Dependencies outside the known VM and cluster configuration still require
operator review (storage, network, other clients, and shared services).

## Outcomes

- `SHUTDOWN_REQUESTED`: an authenticated OS command acknowledged the request.
  This does not prove a physical host has powered off, and an application
  may still prevent a graceful shutdown.
- `SHUTDOWN_CONFIRMED`: live Proxmox status confirms the selected guest is stopped.
- `ALREADY_STOPPED`: Proxmox confirms an already stopped guest; no mutation.
- `SHUTDOWN_UNVERIFIED`: a response was lost or stopped state could not be
  confirmed. Inspect the machine/hypervisor before issuing another command;
  never automatically repeat or escalate the request.

A WOL-supported physical host can be manually woken, collected and
shut down using three explicit commands:

```bash
../.venv/bin/python collect-inventory.py wake-host --host desktop01 --wait &&
../.venv/bin/python collect-inventory.py collect-windows --host desktop01 &&
../.venv/bin/python collect-inventory.py shutdown-host --host desktop01
```

This example deliberately avoids shutdown if the readiness or collection
command fails. An already-running host is not distinguished by WOL:
only run the last command if you intend to power the machine off.
There is no physical power-state verification without a separate
out-of-band management mechanism.

References: [Microsoft Stop-Computer](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/stop-computer),
[systemd shutdown](https://www.freedesktop.org/software/systemd/man/latest/shutdown.html),
[Proxmox VE administration guide](https://pve.proxmox.com/pve-docs/pve-admin-guide.html),
[qm](https://pve.proxmox.com/pve-docs/qm.1.html) and
[pct](https://pve.proxmox.com/pve-docs/pct.1.html).

Offline tests mock power commands, verify identity/policy rejection, weighted
quorum, running guests/dependency protection and handling of interrupted
connections. Live shutdown acceptance is pending.

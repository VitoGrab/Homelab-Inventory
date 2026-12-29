# Controlled refresh of stopped Proxmox guests (Stage 7b)

This is the separate, opt-in power-management workflow. Ordinary
`collect-linux`, `collect-windows`, `collect-config` and discovery remain
power-read-only even when the new policy is enabled. No scheduler is installed.

## Configure and preview

In the **private deployment** inventory-targets.yaml, add the following
top-level mapping. The values shown are the defaults. The three
authorization gates remain independent; `max_age_days` is the shared
freshness threshold for future orchestration of powered-off devices.
Currently only automatic guest refresh uses that threshold; manual
physical wake/shutdown never acquire automatic scheduling behavior.
Legacy `guest_power`, `host_wake` and `host_shutdown` sections are still
accepted, but must not be mixed with the new top-level `power` mapping.

```yaml
power:
  guest_refresh_enabled: false
  host_wake_enabled: false
  host_shutdown_enabled: false
  max_age_days: 30
  guest_boot_timeout: 300
  guest_shutdown_timeout: 120
  guest_collection_timeout: 300
  guest_probe_timeout: 300
  host_wake_timeout: 300
  host_shutdown_timeout: 180
  guest_exclusive_groups: {}
```

From the tooling checkout's `homelab/` directory, using the existing
`--config` and `--env` options where needed:

```bash
../.venv/bin/python collect-inventory.py refresh-guests
../.venv/bin/python collect-inventory.py refresh-guests --scope lab-pve
../.venv/bin/python collect-inventory.py refresh-guests --node pve01
../.venv/bin/python collect-inventory.py refresh-guests --host lab-pve:101 --no-interruptions
```

Preview is read-only with respect to guests (even with guest_refresh_enabled: false), and
shows scoped identities, owning nodes, resource evidence, dependencies,
ordered starts, interruptions, collection, and restorations. Blocked guests
are reported separately; a nonzero exit indicates at least one blocked or
failed operation. The default preview inspects every configured enabled PVE
scope; `--scope` limits candidates to one cluster or standalone node, and
`--host` requires an exact scoped ID, not a VM name. Related scopes are
included when required by resource or dependency declarations. In full-scope mode every cluster member must be configured, but offline or
disabled nodes do not abort the independent online work. The controller
selects a reachable node with affirmative quorum, reads current cluster
membership/placement and probes other enabled, online SSH targets. Offline
and SSH-unavailable nodes stay unobserved, and their guests are skipped by
scope runs (an explicitly selected unavailable guest is blocked). A
declared cross-node resource group or dependency involving an unobserved
guest still blocks the affected plan. Inconsistent membership, placement,
HA or mapping evidence and authentication or host-key errors fail closed.
No reachable quorate seed means no power actions for the scope.

Use `--node pve01` for the conservative **node-local** workflow when another
cluster member is offline. The selected node must be online and report
cluster quorum and consistent cluster membership/placement. All other
guests remain unobserved (unknown power state), even on online peers.
Only the selected node is contacted, only its confirmed guest placements
are eligible, and interruptions of originally running guests are always
forbidden. A declared resource/dependency involving an unobserved remote
guest blocks the affected plan; cross-scope declarations require full-scope
mode. No remote/offline guest is assumed stopped or woken. The journal
retains the node limit for recovery. This is not a quorum override.

After reviewing the plan and testing the deployment, set `power.guest_refresh_enabled: true`
and explicitly request execution. For a test of a guest with a still-fresh
report, add `--include-fresh` together with one exact `--host`. This overrides
only freshness, not authorization, node or resource constraints.


```bash
../.venv/bin/python collect-inventory.py refresh-guests --host lab-pve:101 --no-interruptions --apply
../.venv/bin/python collect-inventory.py refresh-guests --scope lab-pve --apply
```

`--no-power-management` skips the workflow entirely; `--no-interruptions`
allows temporary starts and their cleanup but forbids interruption of
originally running guests. `--no-tailscale` retains the ordinary Linux
collector's opt-out. The normal fresh/running collection remains a separate
command.

## Guest policy and resources

Example (merge into existing guest entries, do not replace the real config):

```yaml
guests:
  lab-pve:100:
    policy: managed
    power:
      allow_start: false
      allow_interrupt: false

  lab-pve:101:
    policy: managed
    power:
      max_age_days: 14
      depends_on: [lab-pve:103]
      requires_running: [lab-pve:100]

  lab-pve:102:
    policy: managed
    transport: winrm
    power:
      allow_interrupt: true

  lab-pve:200:
    policy: host-only
    power:
      allow_interrupt: false

power:
  guest_refresh_enabled: false
  guest_exclusive_groups:
    shared_gpu: [lab-pve:101, lab-pve:102, lab-pve:200]
```

- Only explicitly managed, enabled, collection-eligible, non-terminal
  guests may be started. The independent flags `allow_start` and
  `allow_interrupt` default to true for eligible managed guests.
  A non-managed owner may be interrupted only with explicit
  `allow_interrupt: true` on its guest entry. Disabled, retired, replaced,
  merged and archived devices remain protected. Host-only/pending entries
  are never started for internal collection.
- `max_age_days` measures elapsed time from the last successful internal
  report, not discovery or filesystem mtime. The controller's successful
  timestamp is preferred when the scoped report still exists; recognizable
  scoped collector reports can fall back to their capture timestamp.
  Missing reports are eligible. A report at the threshold is stale; future
  timestamps are treated as fresh (clock uncertainty).
- `depends_on` lists explicitly declared required dependencies that may
  temporarily boot when necessary, under the same guest-start authorization.
  Their own successful-report age does not override the dependency need.
  `requires_running` instead requires an already running dependency.
  Neither entry authorizes an undeclared guest start. A dependency cycle,
  missing declared owner or incompatible live state blocks the workflow.
  Running dependents are stopped before an interrupted dependency, with
  restoration in reverse order. Temporary dependencies must pass readiness;
  power restoration is not a guarantee of application readiness.
- Every member of a manual exclusive group is mutually exclusive with
  every other member, even if not selected for internal collection.
  Explicitly list **all** relevant owners, including unselected guests.
  Distinct groups can overlap. Known direct PCI references (slot and live
  IOMMU group) and USB ports (including unique vendor/product resolution)
  are correlated with live cluster PCI/USB mapping entries on the correct
  node/scope. Known alternative mapping resources are conservatively
  unioned; an ambiguous allocation is not silently selected.
- Extra QEMU `args:` are classified on the node rather than treated as
  automatically physical hardware. Known virtual devices (including dummy
  audio, emulated HDA, i6300esb watchdog, standard machine/CPU/firmware
  options, restricted SCSI vendor/product identity overrides and simple VNC
  display addresses) do not create a physical exclusive resource. VNC TCP
  port conflicts are still subject to the actual QEMU start validation. Explicit `vfio-pci,host=...` and unambiguous
  `usb-host` references are resolved through the same live PCI/IOMMU/USB
  evidence as native PVE fields. Direct raw host-device paths, unknown
  device models/options, mediated GPU and unresolved USB selectors are
  flagged by fixed categories. The live power probe does not export raw
  arguments; an opaque digest detects changes. The classifier is deliberately
  allowlisted, not a general QEMU emulator. For separate, read-only host
  inventory reports, operators may explicitly enable `include_qemu_args: true`
  on Proxmox targets to inspect the configured argument string. Those private
  reports are diagnostic evidence only and are not used to authorize power actions.
- Mediated or alternative mappings, shared GPU nodes, SR-IOV allocation,
  raw/custom LXC device configuration and unresolved QEMU or USB allocation
  need operator review. Only after resolving an ambiguous guest's hardware
  behavior can you set `power.reviewed_resources: true` on that guest.
  This acknowledges the unresolved resource slots and retains any known
  automatic conflict evidence. Supplement it with complete manual
  exclusive groups where applicable; an acknowledged guest with no group
  asserts no additional exclusive conflicts. Do not blanket-enable it.
  Raw LXC device access is not automatically resolved to a physical device.
- The planner batches eligible stale guests sharing an interruption and
  restores originally running blockers after the planned sequence. A blocked
  candidate does not authorize an interruption. If a previously interrupted
  dependency would be required by a later candidate, the conservative plan
  may defer that candidate until another run.

## Evidence and safeguards

The controller verifies known SSH host keys, root privileges and the actual
Proxmox hostname. It refreshes cluster membership, quorum, placements, HA ownership,
status/current, QMP/LXC running state, current and pending configuration,
PCI/USB maps and live hardware references on each observed online PVE node
in full-scope mode (selected node only in node-local mode).
Unknown, frozen, paused, suspended, migrating, locked, pending-config and
HA-managed guests are not eligible for power transitions. Running process
identity uses the host boot ID, PID and process start time. Physical devices
are not detached and guest settings are not edited. A candidate's current
MAC configuration is required before the verified SSH/WinRM/HAOS collector
runs. Guest power and identity are checked again before publication. Progress
logs distinguish readiness waiting/confirmation, collection start/completion
and collection or readiness errors. Existing report basenames are reused
case-insensitively; multiple case variants require explicit reconciliation,
not automatic overwrite or deletion.
Legacy reports with a numeric VMID can be replaced by a scoped report only
when the recorded parent node, numeric VMID, hostname/platform and collector
match the verified current target, and authenticated guest MACs intersect the
live guest configuration. A scoped ID from another scope, missing identity,
or ambiguous legacy placement still blocks replacement. Existing registry
and archive report-path ownership checks remain in force. Already scoped
reports retain their identity across guest migration. The old report stays
untouched until the normal verified atomic publication succeeds.

A durable mode-0600 JSON write-ahead journal is stored in the gitignored
`homelab/state/guest-power-journal.json`, with completed prior runs under
`state/guest-power-history/`. The existing controller collection lock
serializes workflow and standard collection invocations in this checkout.
Original states and each action intent are persisted before dispatch; only
a successful command plus confirmed live state establishes ownership of a
power change. Report outcomes and power outcomes are independent. Collector
failure keeps the last successful report and triggers cleanup of confirmed
changes. A failed or timed-out command may still complete remotely, so
dispatch without confirmation is treated as ambiguous, never replayed.

For shutdown, the guarded action calls the native QEMU/LXC shutdown command
with an explicit timeout and `--forceStop 0`. It never uses hard stop, kill,
force, unlock, migration or HA state changes. See the [Proxmox VE
administration guide](https://pve.proxmox.com/pve-docs/pve-admin-guide.html),
[qm](https://pve.proxmox.com/pve-docs/qm.1.html) and
[pct](https://pve.proxmox.com/pve-docs/pct.1.html).
Power/SSH/status probes have bounded command deadlines, and in-guest
readiness and collection have controller-wide deadlines (Linux controller).
Cluster scans and verification have their own bounded per-node probe
deadlines; total run duration also depends on the number of nodes/guests.
The operating scope is live Proxmox guests; external host processes using
a device and application-level dependencies cannot be inferred. No
distributed lock spans the PVE web UI, HA or a second external controller.
Operator actions that leave an identical observable state between snapshots
cannot be detected; coordinate changes during a power run. A failed
verification or drift is not reason to force cleanup.

## Interrupted runs and manual recovery

An unfinished journal blocks new power runs. Inspect the journal privately,
then preview recovery:

```bash
../.venv/bin/python collect-inventory.py refresh-guests --recover
../.venv/bin/python collect-inventory.py refresh-guests --recover --apply
```

Only confirmed outstanding changes can be automatically restored. Ownership,
configuration, power/process identity, dependencies, exclusivity and
current registry lifecycle are checked again. If a command outcome was
ambiguous, a guest was changed by an operator, a node disappeared, or the
policy/configuration changed, review the actual state and PVE task logs.
Do not start a resource owner until its conflicts are safely stopped.
After manually restoring **all** original guest power states and verifying
their original identities, acknowledge the journal:

```bash
../.venv/bin/python collect-inventory.py refresh-guests --acknowledge --apply
```

The recovery preview prints the journal's original, last confirmed, and live
power states and whether the original identity is still verified. If the
deployment configuration changed (for example changing a guest from managed
to host-only), automatic recovery remains blocked; preview and explicit
acknowledgement are still available. Acknowledgement is a read-only live
power check plus a local journal update; it does not issue power commands.
Every original guest must have a matching live identity and original power
state. If identity or topology changed, restore the original configuration
for verification or manually archive the journal only after documenting
and resolving the difference. Never delete an active journal merely to
bypass the guard.

## Validation and release gate

Run from the tooling repository:

```bash
.venv/bin/python -m unittest discover -s homelab -v
```

The offline tests cover freshness, opt-outs, direct PCI and USB mappings,
scopes, alternative mappings, affected dependents, batch interruption,
journal permissions, failure, manual changes, interrupted runs, and
preview/apply against a mocked adapter. They do **not** operate a real VM.

Required operator acceptance before enabling scheduled use:

1. Verify both full-scope and node-limited preview with a peer offline and a reachable quorate node; compare the online and unobserved guest placements against the PVE UI, including an
   untouched running guest, stopped Linux LXC, stopped Windows VM, fresh
   report, protected running guest and an excluded guest. Check current
   versus pending config, PVE version and the node's native status/power
   commands.
2. On a disposable stopped guest with no exclusive hardware, run
   `--host <scope>:<VMID> --no-interruptions --apply`, verify the report
   identity/age, and verify it is stopped afterwards. Test both QEMU and LXC
   plus WinRM if used.
3. With explicit operator permission, preview and test two disposable
   guests sharing a resource; confirm that a protected owner blocks the
   plan, then allow an eligible owner to be gracefully interrupted, and
   verify that all power states are restored. Include every dependent.
4. Simulate an unavailable guest collector on a disposable workload and
   confirm the previous report is unchanged and the temporary guest stops.
   Test graceful shutdown failure without hard stop.
5. Interrupt a disposable run after a confirmed transition and verify the
   recovery preview and restoration; separately verify ambiguous outcomes,
   a changed process token, migration or manual power change require
   intervention rather than blind replay.
6. Review journal and report diffs; only after live success consider Stage
   8/9. No notification or automatic scheduling is installed. Physical host power-on is separately documented in [HOST_WAKE.md](HOST_WAKE.md).

Status: implementation and 199 simulated/regression tests complete. The
operator accepted manual physical-host and guest lifecycle operation on the
initial two test nodes. Scheduled use remains gated by the applicable live
checklist, including complex resource/dependency interruption and further
provider/placement validation. Nested orchestration is planned for Stage 9.

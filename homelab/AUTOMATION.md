# Inventory automation — Stages 1–7b

The controller checks connectivity, authentication and privileges, discovers
Proxmox, Unraid and TrueNAS guests, and updates verified inventory reports.
Windows remote collection over WinRM is complete (Stage 7; live LAN and Tailnet collection validated).
Ordinary collection and discovery do not start guests; Stage 7b adds a separate,
opt-in Proxmox power workflow (accepted for manual use on tested nodes). Active scanning stays opt-in.

## Setup on inventory controller

From the repository root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cd homelab
# Only create the credentials file if it does not exist.
test -e .env || install -m 600 .env.example .env
```

The environment is shared with the Kept collector. See `../README.md` for VS Code
interpreter selection and migration from the old per-tool environments. Edit .env locally.
Use LINUX_USERNAME and LINUX_PASSWORD for the shared Linux login.
For exceptions, choose another credentials prefix in inventory-targets.yaml
and define its USERNAME and PASSWORD variables in .env. A sudo password can
optionally be supplied as PREFIX_SUDO_PASSWORD. Environment variables override
the local file. Do not commit credentials; backups also contain these secrets.

## Example configuration

For a new deployment, use
[`inventory-targets.example.yaml`](inventory-targets.example.yaml) and
[`.env.example`](.env.example). The example uses documentation-only IP
addresses, disabled targets and disabled active discovery. Replace the sample
settings and explicitly enable verified targets before collecting. Do not
overwrite an existing private configuration. To inspect the example without
connecting to hosts, run from this directory:

```bash
../.venv/bin/python collect-inventory.py --config inventory-targets.example.yaml list
```

Configuration automatically resolves from the installed `tools/` submodule
to the parent deployment's `config/homelab/inventory-targets.yaml` when
present, otherwise to `homelab/inventory-targets.yaml` in the standalone
checkout. Override with `HOMELAB_INVENTORY_CONFIG` in the process environment
or `--config` on the CLI. This default does not depend on the terminal's
working directory or shell startup. An absolute environment override may be
placed in the operator's shell startup configuration for other layouts.
Set `env_file: .env` (or another relative/absolute path) in the chosen YAML;
without it, `.env` beside that YAML is used. `--env` overrides that path, and
process environment values still override the credential file. The
`--config` and `--env` options precede the subcommand.

## SSH host verification

No SSH user key is required. Password authentication must be enabled on each
target. Before checking a new target, connect once using the same address,
port and username and verify the host fingerprint independently before
accepting it. For example:

```bash
ssh root@192.0.2.10
ssh -p 1022 admin@192.0.2.1
ssh root@192.0.2.30
```

The Python client uses the current user's SSH known_hosts and rejects unknown
or changed keys. Run it as the same local user. Router usernames are defaults
to verify, not confirmed account settings.

## Commands

```bash
../.venv/bin/python collect-inventory.py list
../.venv/bin/python collect-inventory.py check --host pve01
../.venv/bin/python collect-inventory.py check
```

Offline or timed-out targets are reported and skipped. Authentication,
configuration, privilege and SSH verification errors are reported separately
and cause a nonzero exit status. Checks run sequentially.

## Adding targets

Example only (replace the address with a verified reachable hostname):

```yaml
  truenas-example:
    address: REPLACE_WITH_HOSTNAME
    credentials: TRUENAS
    escalation: sudo
    role: hypervisor
```

Add entries under targets in inventory-targets.yaml. The initial configuration
contains documented hosts and guest policies. Windows targets use the WinRM adapter (LAN and Tailnet validated); see
[WINDOWS.md](WINDOWS.md). External TrueNAS is disabled by default. Guest WLAN discovery is prohibited; network
scanning remains disabled pending verified segment/interface allowlists.

## Proxmox discovery

```bash
../.venv/bin/python collect-inventory.py discover --host pve01
../.venv/bin/python collect-inventory.py discover
```

Discovery reads the local QEMU and LXC lists using `pvesh get` with JSON output,
then reads only network configuration lines using `qm config` / `pct config`.
The node name must match the configured target. Guests are never started.

The internal Linux inventory of each Proxmox host additionally collects
cluster-wide PCI and USB resource mappings through read-only
`pvesh get /cluster/mapping/pci --output-format json` and the corresponding
USB endpoint. Results are stored under `virtualization.resource_mappings`,
with independent status and structured mapping lists. The mapping ID and
original ordered per-node property strings are retained, including multiple
candidate devices on a node. Selected PCI sharing capability flags are
retained when supplied. Free-text descriptions, digests and unrelated API
fields are omitted. An empty successful list differs from unavailable,
failed or invalid responses (null mappings). No hardware validation,
passthrough changes or live allocation inference is performed. Cluster
mappings may be duplicated across node reports; do not merge independent
clusters solely by mapping ID.
For a clustered deployment, nodes can share the `lab-pve` scope; nested `nested-pve` uses a
separate scope. Guest identities are scope plus VMID. Policy is defined in
`guests`; undocumented identities default to `pending`.

The first successful observation of an undocumented identity prints `NEW`.
Subsequent observations do not repeat it. `MOVED` and `RENAMED` report changes
relative to the last observed record. Offline nodes and missing observations
never delete records. Guest status and MACs represent last observations, not
necessarily live state. Conflicting simultaneous observations are not applied.
State is saved transactionally to gitignored `state/inventory.sqlite3` under a
local process lock. Notifications are currently stdout only.

## Unraid and TrueNAS discovery

```bash
../.venv/bin/python collect-inventory.py discover --host nas02
../.venv/bin/python collect-inventory.py discover --host nas01
```

Unraid uses read-only virsh list/domname/domstate/domiflist and
lxc-ls/lxc-info with the configured lxc_path. Libvirt identities are
host + UUID; LXC identities are host + container name. Only MAC-related
lines are read from LXC configs. Renaming a native LXC can create a new identity.

TrueNAS uses vm.query and virt.instance.query independently via midclt,
with sudo when configured. Only identity, status, type and available MAC
fields are exported by a remote Python filter. Older/newer middleware
may expose only one endpoint; PARTIAL means some probes did not succeed.
No successful endpoint is an error, not an empty inventory. MACs may be
unavailable. External targets remains disabled unless explicitly enabled.

All adapters share the SQLite state store. Existing discovery JSON is imported
on initial database creation.
Missing observations never delete prior records. LAN scanning is disabled.
No schedules or automatic collection have been installed.

## Planned stages

LAN/router discovery, persistent device correlation, and Linux/LXC collection
are covered by the existing stages. The remaining planned work is ordered as
follows:

1. Tailscale inventory integration (Stage 6, completed).
2. Remote Windows collection exclusively through WinRM (Stage 7, completed; LAN and Tailnet validated).
3. Deterministic inventory report normalization (completed follow-up to Stage 7).
   See [report normalization](#report-normalization).
4. Controlled refresh of stopped VMs and LXCs (Stage 7b, accepted for manual use on the tested nodes).
5. Notifications (Stage 8).
6. Scheduled collection and systemd timers (Stage 9), including dependency-aware nested virtualization traversal.

Stage 5d (generic Kept collector) is implemented. Stage 5c established a separate tooling repository with generic examples and
no private deployment history. Operators can use external configuration files;
full runtime-state path decoupling remains a future improvement.

Full collection is planned monthly; no automatic git push.

### Public DNS inventory (deSEC; future idea, 2026-12-31)

Evaluate an optional read-only DNS provider collector, initially for deSEC.
Use a dedicated API token with record writes, domain creation/deletion and
token management disabled; verify effective permissions and current API
documentation before implementation. Resolve credentials through the existing
configured environment file (e.g. `DESEC_API_TOKEN`), never through Git.

Collect configured domains, RRsets (names, types, TTLs and values), delegation
and available public DNSSEC metadata. Evaluate optional zone-file export.
Keep provider configuration and generated snapshots in the private deployment;
exclude credentials and sensitive metadata. Use a provider-neutral schema
where practical, deterministic normalization, pagination and bounded retries.
Preserve the previous valid snapshot on failure and report additions, changes
and removals only after a successful complete collection.

Consider a separate `collect-dns` command and later correlation with local
DNS, Tailscale and reverse-proxy routes. Exact schema, command and scheduling
remain open. No implementation or live API access has been performed.

## Report normalization

All controller-published Windows, Linux (including PVE, PBS, Unraid and
TrueNAS), HAOS, host-configuration YAML reports and Tailscale JSON snapshots
are normalized automatically just before atomic publication. There is no
new target configuration or extra command-line flag. The report schema,
filenames, timestamps, identity checks and all measured values are retained.

The normalizer uses explicit schema paths and stable identity fields, rather
than sorting every array. Examples include PnP/PCI/USB devices, disks,
volumes, adapters, installed programs, services, Docker containers and
their mounts/networks/ports, virtual guests, storage mappings, PBS stores
and jobs, HAOS interfaces/add-ons, discovered configuration files, ROMs,
and Tailscale device observations. Mapping keys and serialization are
deterministic; ties use full record contents without removing duplicates.

Some Linux probes contain plain command output rather than structured YAML.
Only recognized flat tables/rows (PCI, USB, interface summaries, package
and service lists, filesystem usage, ZFS lists, PVE storage and replication
jobs, and listening sockets) are reordered, with their headings and values
preserved. The embedded lsblk JSON device tree is sorted among siblings;
the lsblk text probe requests name-sorted tree output at collection time.
Other text is preserved verbatim (including errors). In particular,
arbitrary unknown lists, boot order, DNS server order, route order, ZFS and
mount trees, kernel arguments, repeated guest settings, mapping alternatives,
and host configuration directives are not reordered. Changes to timestamps,
usage, PIDs, or other real observations still appear in Git.

For previously saved reports, run a separate offline normalization pass
from the deployment root. The default operation is a dry-run; use
`--apply` to rewrite only recognized reports in the configured output root:

```bash
tools/.venv/bin/python tools/homelab/report_normalization.py --root homelab/inventory
tools/.venv/bin/python tools/homelab/report_normalization.py --root homelab/inventory --apply
```

This does not connect to any target, update discovery state, change host
configuration, or touch exported scripts. Stop active collectors while
performing a migration. Every report is preflighted before writes, and
each replacement is atomic. An unknown format or duplicate YAML/JSON
mapping key is rejected rather than silently dropping data. Review and
commit the one-time ordering/formatting changes separately. Subsequent
normalization is idempotent. Standalone collection output can be migrated
using the same offline command after placing it in the inventory tree.

### Generic configurable Kept collector (Stage 5d, implemented)

The generic read-only collector is in `kept/` and shares `.venv` with
infrastructure collection. Both local and remote collection use the shared environment. See `../kept/README.md` for usage.

Scope and design requirements:

- Generalize the photography exporter into a read-only Kept collector
  for physical assets, spare computer components, photography equipment,
  and other tagged items.
- Configure database connection settings and a list of export targets,
  each mapping a Kept tag to an independent output path and optional field
  profile. Support multiple tags in a single collection run.
- Allow configurable custom-field allowlists per profile; preserve conservative
  privacy exclusions and avoid exporting credentials or sensitive fields by
  default. Keep real configuration private and provide synthetic examples.
- Preserve stable Kept item identifiers across exports, including items
  carrying multiple configured tags. By default, export relations only when
  both items belong to the same export.
- Maintain compatibility with the current photography export and validate
  output schemas, independent destinations, empty results, and failed exports.
  Do not overwrite a valid report on collection failure.
- Keep Kept as the source for physical assets, distinct from the infrastructure
  Device Registry; allow explicit cross-references in private documentation.

### Tailscale inventory integration (Stage 6, completed)

- Stage 6a: local, SSH and optional Docker observers; deduplication by
  namespace and stable node ID.
- Stage 6b: optional persistent observations and operator-confirmed UUID
  bindings; default authenticated Linux correlation with native Self.ID,
  independent numbered/custom tunnel address matches and explicit Docker
  fallback. `--no-tailscale` disables the host-side probe and binding.
- Stage 6c: multi-observer workflow and Linux collection integration validated.
  On 2026-12-17, the operator reported 62/62 infrastructure unit tests passing
  on the tested feature revision, successful local/SSH observer collection,
  SQLite persistence, manual and native SSH binding, successful collection
  of all 16 selected Linux targets, and retention of existing bindings
  including both containerized NAS deployments.
  Docker execution and multiple independent tunnels have mock/unit coverage;
  real multi-tunnel and Docker transport integration tests remain optional
  follow-up validation. The final NAS output confirms retained bindings,
  not which initial correlation method established them. Unbound identities
  are valid and do not prevent stage closure.
- Administrative API support remains deferred unless a concrete coverage
  gap requires it. See [TAILSCALE.md](TAILSCALE.md).

Design requirements:

- Devices must be visible to at least one configured authorized observer.
  Observers may be reached over an explicitly configured SSH connection;
  Docker execution is optional on local or remote hosts.
- Keep observations separate where status or routes depend on the observer.
  Do not assume complete administrative coverage, ownership or SSH reachability.
- Keep different tailnets separate, and never merge solely by hostname or IP.
- Preserve existing reports when an enabled observer fails. Do not modify
  Tailscale profiles, policies, devices or credentials.
- Correlate with the Device Registry only using stable IDs and verified host
  associations. Keep externally administered NAS hosts eligible for SSH
  collection when reachable and explicitly configured.
- Keep private network metadata, credentials and raw responses out of the
  public repository. No administrative API or OAuth credentials are required.

An independent [manual physical wake](HOST_WAKE.md) and [graceful shutdown](HOST_SHUTDOWN.md)
workflow supports explicit wake, collection and shutdown testing without
automatically changing the power state of ordinary collection targets.

### Controlled refresh of stopped VMs and LXCs (Stage 7b, accepted for manual use)

The separate `refresh-guests` action previews a live, scoped Proxmox power plan
for missing or stale managed guest inventory. The global opt-in defaults off;
even when enabled, `--apply` is required. Existing Linux, Windows, HAOS,
discovery and host-configuration commands remain read-only with respect to
guest power. The workflow reuses the authenticated internal collectors,
handles exclusive PCI/USB resources and declared dependencies, journals
changes before dispatch, and restores original power states when safe.

See [controlled guest refresh](GUEST_POWER.md) for policy, recovery commands,
limitations and the required live deployment acceptance checklist. No
scheduling, notification, hard power-off or guest configuration changes are
implemented in this stage. Unraid and TrueNAS power management is unsupported.

Operator acceptance: the manual physical wake/collection/graceful shutdown
cycle and read-only and applied guest refresh were confirmed in the pilot
deployment. Complex resource/dependency interruption on an additional offline
node and the new replicated cluster configuration view are not separately
live-validated. Keep scheduled power management disabled until the relevant
release-gate cases are verified.

### Dependency-aware automated collection (Stage 9, planned)

Inventory orchestration must account for nested hypervisors and storage
hosts capable of hosting child VMs/LXCs (and other supported workloads).
A parent may itself be a guest on another hypervisor, or may reside at a
deeper nesting level. Do not assume that a single discovery pass over
physical hosts captures the entire deployment.

An explicit boolean `collect_children: true` on a target (or its managed
guest entry) opts that machine into future hierarchical traversal. Absence or
`false` means do not descend automatically. Existing read-only discovery
commands retain their behavior; the flag does not enable a start, shutdown or
recursive operation in Stage 7b. Each child still requires its own policy and
verified identity.

- Use explicit `parent_guest` relationships and scoped stable identities;
  validate the containment graph, reject cycles and ambiguous ownership,
  and deduplicate devices exposed both as a target and a guest.
- At each level, only discover/collect a nested host after its parent is
  reachable and authenticated. If a parent is off, use an explicitly
  authorized power path, check readiness, and repeat discovery while the
  parent is online. Discover newly reachable child scopes without assuming
  that an absent child is stopped or that it exists at all.
- Run eligible child collection while the parent remains available. Process
  descendants before restoring a temporarily started parent. Never shut
  down a parent with running protected/unobserved children, unresolved
  dependencies or an incomplete child recovery journal. Preserve original
  states at every level, including parents that were already running.
- Keep separate scope/resource/quorum checks per hypervisor; propagate
  dependency, timeout and failure information through the containment graph.
  Journal and safely restore confirmed changes in reverse dependency order.
- Use only explicitly supported provider operations. Nested Proxmox can use
  the Proxmox adapter when its prerequisites are met; TrueNAS/Unraid child
  discovery and read-only collection do not imply support for child power
  control. Unsupported or unauthorized children must be reported, not forced.
- Stage 8 notifications and Stage 9 run summaries must distinguish skipped,
  blocked, failed, unobserved, collected, restored and manual-recovery cases
  at every level. Establish bounded traversal and per-run locks, timeouts,
  protected workload policies and tests for partial failures before enabling
  unattended scheduling.

This is a future orchestration requirement, not a feature implemented by
Stage 7b. No scheduler, automatic push, or cross-provider power control is
enabled by documenting it.

## Router topology and guarded discovery (Stage 3a)

```bash
../.venv/bin/python collect-inventory.py router-check --host router01
../.venv/bin/python collect-inventory.py router-check --host ap01
```

These commands read firmware, LAN/bridge and wireless interface metadata,
available tools and snmpd process presence. They do not read station lists,
DHCP leases, or scan networks. No full NVRAM or wireless configuration is
exported. SSID names are included to identify guest networks.

Router platform is selected by platform (asuswrt/openwrt) or the existing
ASUS/OPENWRT credential prefix. No configuration change is required for
router-check. After verifying guest isolation, add a discovery mapping to
each applicable router target locally, specifying guest_isolation_verified:
true, lan_bridge and wifi_interfaces (an explicit list of main-LAN AP
interfaces). Do not enable this if guests share the selected LAN bridge or
can appear in its neighbor table. Review the allowlist after network changes.

```bash
../.venv/bin/python collect-inventory.py router-discover --host router01
```

The guarded command reads only the selected bridge's IPv4 neighbor table,
restricted to configured LAN subnets, and explicit Wi-Fi association lists.
It prints observations; SNMP polling is not implemented yet. Persistent correlation is available via registry-update. Active ARP is available as a separate opt-in command. SNMP process detection does not
prove remote SNMP availability. No router settings are changed.

## DHCP and hostname enrichment (Stage 3c)

The existing router-discover command now reads matching ASUS dnsmasq leases
and DHCP reservations. The remote awk filter exports only rows corroborated
by an allowlisted WLAN association or a scoped LAN MAC/IP neighbor pair.
The controller additionally validates IPv4 subnet membership. Client IDs
are not exported. A lease is not proof of current online presence, and
lease_remaining_seconds contains the remaining lease duration on the tested ASUS firmware. Reservations are
not proof of presence either. Firmware-specific reservation names may be
absent; DHCP-only devices without scoped evidence are intentionally omitted
because guest DHCP may share the same prefix. OpenWrt is not currently queried for DHCP leases. Reverse DNS uses getent on the controller for
observed neighbor IPs, with bounded concurrency and timeouts. Names are
hints, not device identities. No active scan is performed by router-discover, and no router settings are changed.

## Active ARP discovery (Stage 3d)

Install arp-scan on the inventory controller if needed (Debian: apt install
arp-scan). Inspect the controller interface and its connected route with
ip -br -4 addr and ip -4 route show. Verify physical LAN/VLAN isolation before
locally enabling the following network settings in inventory-targets.yaml:

```yaml
network:
  subnets: [192.168.50.0/24]
  include_guest_networks: false
  scan_enabled: true
  guest_isolation_verified: true
  scan_interface: REPLACE_WITH_VERIFIED_LAN_INTERFACE
````

```bash
../.venv/bin/python collect-inventory.py arp-discover --interface REPLACE_WITH_VERIFIED_LAN_INTERFACE
```

The command refuses to scan unless all gates pass, the interface is up and
Ethernet, and its IPv4 prefix and directly connected route match the single
configured private /24 to /30 subnet exactly. It sends one ARP request per
usable host address at a minimum 20 ms interval. It does not use ICMP, TCP,
UDP, automatic interface selection, or router credentials. Raw socket access
(CAP_NET_RAW) is required; do not broaden container privileges automatically.
An ARP response indicates an observed mapping, not a verified device identity.
The command returns JSON observations without persistence. It is not scheduled
or included in router-discover. Network settings are maintained by the operator.

## Persistent device registry (Stage 4)

```bash
../.venv/bin/python collect-inventory.py discover
../.venv/bin/python collect-inventory.py registry-update --active
```

Without --active, registry-update collects passive router observations only
(and the configured controller interface). With --active it also runs the
existing gated ARP discovery. Hypervisor correlation uses the last saved
hypervisor state, not a new hypervisor scan. State is written transactionally
to gitignored state/inventory.sqlite3 under a separate process lock.
The first run reports every newly recorded interface as NEW_INTERFACE;
subsequent runs preserve UUIDs and history and report only new MACs.
A MAC identifies an interface, not necessarily a physical device. A unique
hypervisor MAC match links it to a stable scoped guest record. Multiple matches
remain unresolved. Configured target IP matches are hints, not identity proof;
hostnames never trigger automatic merges. A nested target with parent_guest
shares its guest record. Missing observations do not imply offline status.
Last positive evidence is distinct from last observation. Old source evidence
is retained with timestamps; no automatic deletion or notifications yet.

Declare floating addresses locally under network (example):

```yaml
  virtual_ips:
    proxmox-cluster:
      address: 192.0.2.250
      members: [pve01, pve02, pve03]
```

VIP observations are recorded separately by responding MAC and time, never
used as physical interface IPs. Positive ARP evidence is separately recorded;
owner history does not prove which node is currently master. No Keepalived
configuration or authentication material is collected. Configuration is
maintained by the operator. A changed MAC is not automatically merged with an
existing device, even if a hostname is identical. No new dependencies.

## Registry lifecycle management (Stage 4b)

All commands use the same registry lock. Use exact MAC addresses, logical
registry keys or UUIDs, rather than ambiguous hostnames.

```bash
../.venv/bin/python collect-inventory.py registry-list
../.venv/bin/python collect-inventory.py registry-list --archive
../.venv/bin/python collect-inventory.py registry-show IDENTIFIER
../.venv/bin/python collect-inventory.py registry-retire IDENTIFIER --reason "Decommissioned"
../.venv/bin/python collect-inventory.py registry-replace-mac OLD_MAC NEW_MAC
../.venv/bin/python collect-inventory.py registry-merge SOURCE_DEVICE DESTINATION_DEVICE
../.venv/bin/python collect-inventory.py registry-restore IDENTIFIER
../.venv/bin/python collect-inventory.py registry-prune
../.venv/bin/python collect-inventory.py registry-prune --apply
../.venv/bin/python collect-inventory.py registry-delete IDENTIFIER --apply
```

Optional local configuration (top-level mapping; defaults shown):

```yaml
registry:
  inactive_days: 7
  stale_days: 30
  archive_days: 90
```

Age is measured from positive evidence, or first observation when no positive
evidence exists. Managed/guest interfaces and configured target candidates are
protected from age-based archival. Stopped or missing guests are not retired
automatically. Retirement is an explicit operator action. MAC replacement
requires an existing old/new interface and preserves the logical device link.
Automatic replacement is conservative and requires a newer successful guest
configuration observation plus absence of newer positive evidence for the old MAC.
If the old relationship was never recorded, use manual replacement instead.
Merge only accepts an unclassified logical source device. Manual links survive
subsequent correlation. Orphan temporary records become archival candidates.

Prune defaults to preview and never modifies state without --apply. Archive
records retain their UUIDs and history in the same SQLite database.
Positive observations restore archived interfaces; terminal statuses are retained
and a warning is emitted. Passive cache records do not restore them. Explicit
restore clears terminal status. Permanent deletion requires --apply; an existing
configured or observed identity may be rediscovered after deletion. Registry and archive updates now share a single SQLite transaction. Back up state
before testing destructive commands. No automatic prune or deletion is scheduled.
Future inventory reports for retired devices will be archived in
the configured output directory under archive/{servers,vms_lxcs}/, not in the gitignored registry.

## SQLite state migration (Stage 4c)

Stop any old-version collectors before updating. Keep an offline copy of state
outside the repository (including legacy JSON files). Run:

```bash
../.venv/bin/python -m unittest -v test_state_store
../.venv/bin/python collect-inventory.py state-migrate
../.venv/bin/python collect-inventory.py state-check
../.venv/bin/python collect-inventory.py registry-list
../.venv/bin/python collect-inventory.py registry-list --archive
````

The first stateful command creates state/inventory.sqlite3, imports all three
legacy JSON documents in one transaction, verifies a lossless round trip and
sets PRAGMA user_version=1. Source files are never modified. Migration refuses
ambiguous active/archive overlap, duplicate UUIDs or dangling device references.
Subsequent commands use SQLite only; do not treat the legacy JSON as current.
State-check reports counts and runs integrity_check and foreign_key_check.
Registry-export emits the three current documents as a single JSON object.

Devices and interfaces are keyed tables with UUID uniqueness and a foreign key
for the resolved device. IP addresses, names and observations have separate
child tables. Adapter-specific metadata remains JSON payloads; guests, nodes,
VIPs and sources are separately keyed. Existing correlation and lifecycle
rules use the reconstructed in-memory model. Archived rows share the same tables
with an archive flag. No additional Python dependency is needed. Stop writers
before copying the SQLite file, or use the SQLite online backup API.

For an external SSH target, optionally add external: true to its local target
mapping. Unless overridden on that target, the connection and command timeouts
are raised to at least 20 and 90 seconds respectively. Explicit overrides win.
The flag does not expand the LAN scan scope. TrueNAS diagnostics distinguish
sudo privilege failures, middleware exit codes, invalid responses and timeouts;
raw remote output and passwords are not logged.

## Linux collection (Stage 5)

```bash
../.venv/bin/python collect-inventory.py collect-linux --host pve01
../.venv/bin/python collect-inventory.py collect-linux --host lab-pve:106
../.venv/bin/python collect-inventory.py collect-linux
```

By default collection uses cached SQLite discovery without querying hypervisors.
Global collection selects guests last observed running. An explicitly selected
managed guest may be contacted even if last observed stopped; it is never started.
Use --refresh to refresh all hypervisors for global collection or the last known
owner for a selected guest. If a guest migrated, run discover first. Host-only,
pending, disabled, retired, archived and WinRM targets are excluded. Router and AP reports are not collected with the Linux
script. Nested targets are collected once as guests. Guest addresses come from
explicit address, configured name, discovered name, or unambiguous registry IP
history (in that order); guest MACs are
verified over SSH before running the script. Existing SSH host keys must be
verified. Root or configured sudo is required. The collector runs in a private
remote temporary directory and cleanup is attempted afterwards. No guests are
started and no packages are installed. Failed reports are not published.

Top-level out_dir is relative to the config file (absolute paths also work).
Set an explicit output directory; the historical fallback is ../../homelab/inventory. Stable report names use the remote
hostname and platform; report_file optionally overrides the basename. A target
can set expected_hostname, collection_timeout (default at least 180 seconds),
full_packages, no_docker or collect: false. Guest settings may override defaults.
Physical hosts are linked to already observed interfaces using MAC evidence
from the authenticated SSH session. Report paths and last successful collection
are stored in the registry. Existing reports with unusual names may need an
explicit report_file override; no old files are automatically removed.

```bash
../.venv/bin/python collect-inventory.py report-archive
../.venv/bin/python collect-inventory.py report-archive --apply
```

Only reports previously associated with explicitly retired logical devices
are eligible. Preview is the default. Archive preserves the relative path
under archive/ and refuses to overwrite an existing destination. The report
move and SQLite metadata update are not one atomic filesystem transaction.
No automatic commit, push or report archive is performed by collection.

### Home Assistant OS

Configure the managed HAOS guest locally (replace any legacy report_file override):

```yaml
  lab-pve:100:
    name: haos
    policy: managed
    address: homeassistant
    collector: haos
    report_file: homeassistant-haos.yaml
````

The HAOS collector uses authenticated SSH and read-only native ha CLI JSON
responses for OS, Core, Supervisor, host, network, hardware and installed apps.
Only allowlisted fields are persisted; it does not collect app configuration,
secrets, tokens, logs or raw hardware properties. Hardware is summarized by
subsystem. Host network MAC evidence is checked against the cached guest config.
No SFTP upload, host debug SSH or additional privileges are required. The old
SSH app report is retained until manually removed or moved by the operator.

```bash
../.venv/bin/python collect-inventory.py collect-linux --host lab-pve:100
../.venv/bin/python collect-inventory.py collect-linux --refresh
````

Cached deployment locations are marked parent_host_source: cached_discovery;
use --refresh when current placement is required. The monthly collection
should use --refresh; scheduling is implemented separately.

## Proxmox Backup Server (Stage 5b)

The Linux collector detects PBS using proxmox-backup-manager and emits platform
pbs with a backup section. Read-only management CLI queries collect package
versions, datastore configuration, retention and maintenance jobs, and remote
names/hosts. Local proxmox-backup-debug API GET queries collect usage, namespaces
and backup groups without another credential or remote API connection. Each
probe records its status; a failed datastore list prevents publication. Other
unsupported or failed probes are marked explicitly. No backup contents, raw
configuration files, credentials, or tokens are exported. No maintenance jobs
are started and no datastores are mounted by the collector.

Example guest configuration (verify DNS and the SSH host key first):

```yaml
  nas02:lxc:pbs01:
    name: proxmox-backup-server
    policy: managed
    platform: pbs
    role: backup
    collection_timeout: 300
````

```bash
../.venv/bin/python collect-inventory.py collect-linux --host nas02:lxc:pbs01
```

Host-only and pending guests remain in hypervisor reports and SQLite discovery;
no standalone guest report is generated for either policy.


## Host configuration collection

This independent, opt-in action collects rebuild evidence from remote Debian,
Proxmox VE and Proxmox Backup Server targets. It uses the same validated SSH
host keys, credentials, privilege escalation and cached guest MAC identity
checks as infrastructure collection. The remote probe is Python standard
library only; no additional host package is required, and no files, packages,
services, timers, driver binding, watchdogs or other host settings are changed.

```bash
../.venv/bin/python collect-inventory.py collect-config --host pve01
../.venv/bin/python collect-inventory.py collect-config
../.venv/bin/python collect-inventory.py collect-config --include-guests
../.venv/bin/python collect-inventory.py collect-config --host lab-pve:100
```

Use the automatically resolved deployment config and its `env_file`; explicit `--config` and `--env` overrides precede the subcommand.
By default only eligible configured physical targets are contacted. A managed
guest must already have a cached running observation and verified MAC
configuration; no discovery, start, refresh or migration is initiated. Direct
target names must match the host name (or use `expected_hostname`).
`collect_config: false` on a target/guest opts it out. Use
`config_collection_timeout` in seconds if the default (at least 240 seconds)
is too short. Unsupported platforms and disabled/retired/archived targets are
skipped. A failed/incomplete scan retains its last report. This action neither
changes registry entries nor commits or pushes reports.

Reports are stored separately under the configured `out_dir`:

- `host-config/<hostname>-<platform>.yaml` for direct targets;
- `host-config/vms_lxcs/<hostname>-<platform>.yaml` for managed guests;
- external targets use an additional `external/` directory.
The existing optional `report_file` basename is honored within these separate
directories. Each file has an explicit target identity and is atomically
replaced only after successful validation. Review reports before committing.

### Collected configuration

The report includes file paths, type, mode and size for selected configuration
directories, plus categorized, allowlisted values when safe:

- GRUB and kernel arguments, persistent modules and modprobe rules; active
  allowlisted kernel arguments and loaded modules.
- driverctl current and persisted PCI overrides, watchdog identity and module
  selection, selected effective non-default Postfix parameters, selected
  Keepalived VRRP settings (no authentication secret), numeric sysctl values.
- Systemd local units/drop-ins and timer states; selected timer and executable
  identities, udev hardware/vendor/mode fields, cron schedules, owner and
  executable/script identities, excluding command arguments and environment
  assignments.
- Modprobe options with captured values are emitted only in `known_options`;
  `unparsed_options` lists only names whose values were not parsed, and is omitted
  if empty. There is no duplicate option-name list.
- Selected .link interface match/naming fields (including the hardware addresses
  used as local match selectors), ethtool offload flags for explicit -K commands,
  cron literal script references even inside wrappers, module tuning values and
  selected effective sysfs module parameters. LVM configuration diff keys and
  safe values, selected TLP and vzdump settings, and APT suite/component/enabled
  status (only public distro repository URLs retain paths; private origins only).
- Script metadata and SHA-256 for recursively discovered scripts/executables
  in configured roots, plus fixed periodic cron directories. Default roots:
  /root, /etc/pve/scripts, /usr/local/bin, /usr/local/sbin. Include nonhidden
  regular supporting files in the cluster script tree as well. Symlinked
  directories, hidden or secret-like paths, nested mounts, generated
  node_modules, venv, __pycache__, site-packages, dist and build directories
  are excluded from script recursion. The directory scan is bounded.
- QEMU firmware under /usr/share/kvm: compare to the installed package list
  (dpkg-query -L pve-qemu-kvm), ownership and available package checksums.
  The `rom_inventory` section contains summary counts and only deviations:
  additional/unowned, modified, unknown or missing package files. Unmodified
  package files are not individually exported or hashed with SHA-256. A custom
  ROM can be detected even when no VM references it. No VM references are
  needed for discovery and no firmware data is copied. Symlink contents are
  not hashed.

### Script scan roots and optional source review

Configure this in the existing inventory-targets.yaml (outside the tooling
submodule for a private deployment):

```yaml
host_config:
  script_roots:
    - /root
    - /etc/pve/scripts
    - /usr/local/bin
    - /usr/local/sbin
  script_content_allowlist:
    pve01:
      - /etc/pve/scripts/example.sh
      - path: /etc/pve/scripts/host_backup.sh
        target_dir: ../../homelab/host-config/scripts/shared
      - path: /root/pcie_map.conf
        target_dir: ../../homelab/host-config/scripts/pve01
```

A target may override `script_roots` with its own explicit path list. Paths
must be exact absolute paths (no globs/traversal); a source allowlist entry
must be within the selected roots and independently discovered as a regular
file. Non-executable .conf supporting files outside the shared script tree
are included only when explicitly requested in this allowlist; the ordinary
recursive scan does not collect every .conf in /root. Ordinary collection
returns metadata only. For a manually selected
host, explicitly opt in to retrieving the exact allowlisted source:

```bash
../.venv/bin/python collect-inventory.py collect-config --host pve01 --include-script-content
```

Plain string entries are written as private non-executable files under
`homelab/state/host-config-script-review/<hostname>-<platform>/` inside the
tooling checkout. This directory is gitignored. The original source path is
preserved beneath the review folder. A mapping with `path` and `target_dir`
instead exports the source basename directly into the specified local directory,
resolved relative to the inventory YAML (absolute local paths also work).
Different hosts can therefore export the same filename into different
directories. New files are private and non-executable; identical existing
files are left unchanged. If a target differs, the existing file is preserved
and the incoming copy is written into the review state with a conflict message.
After reviewing the conflict, explicitly request replacement with:

```bash
../.venv/bin/python collect-inventory.py collect-config --host pve01 --include-script-content --overwrite-script-content
```

This overwrites differing destinations for that host only and preserves an
existing file's permission bits. Same-name collisions within one host's
destinations and symlink destinations are rejected. The collector does not
commit, deploy, execute or delete source files.

Contents are accepted only when the
observed SHA-256 matches and the source is bounded UTF-8 text. Failed,
absent or out-of-scope paths are reported, not substituted. Raw source never
enters the inventory YAML. Source export may contain secrets from user scripts:
use explicit destinations only for sources approved for storage in the
documentation repository, and review the Git diff before committing.
Do not copy the whole review directory into Git.

### Package drift

The probe queries installed package conffile checksums and file ownership with
dpkg-query, compares hashes locally, and checks package md5sums for known
files in selected scopes. Additional modified/missing package conffiles under
`/etc` are identified by path and owning package only. The limited
`dpkg --verify` check of installed pve-manager and proxmox-widget-toolkit
packages can expose local GUI modifications outside /etc.

Classification: `PACKAGE_DEFAULT` (matching recorded package checksum),
`PACKAGE_MODIFIED`, `PACKAGE_FILE_MISSING`, `PACKAGE_OWNED` (owner known,
content not verified), `UNOWNED` (no recorded package owner), `UNKNOWN`.
Unowned files can be generated by package scripts or applications; this is
**not** proof of manual customization. The baseline is the local dpkg metadata,
not a pristine OS installation. Changes between successful collections are
tracked by reviewing the generated report diff in Git. For script and ROM
artifacts, SHA-256 is available for comparing content without committing it.

### Data minimization and next steps

The collector is deliberately not a full backup or config-management tool.
It never copies /etc recursively, credentials, raw Postfix configuration,
arbitrary systemd/cron command lines, environment settings, private keys or
actual ROM contents. Script contents are excluded from all inventory reports;
only the explicit source-review/export action described above may retrieve
allowlisted source. Some unknown settings are represented by file
metadata or omitted; in particular a modification of a redacted command
argument at the same file size may not change the report. Source availability
is explicit; optional commands such as driverctl or postconf may be absent.
Script hashes are for comparison only. Review any script before manually
promoting its sanitized source into a host-config scripts directory in the
documentation repository. Authorize and store required secrets and firmware
separately. Do not treat package drift results as a security integrity audit.

Limitations: explicit paths and bounded file/directory sizes, no general
reconstruction of arbitrary generated configuration/defaults, no live
migration readiness guarantee, and no Unraid or TrueNAS adapter in this
initial version.

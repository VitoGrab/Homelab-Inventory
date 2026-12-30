# Homelab Inventory

Inventory collection and explicitly opted-in power management for **Unraid**, **TrueNAS SCALE**, **Proxmox VE**, **Debian**, and **Windows 10/11/Server**. Reports use YAML and are intended as inputs to a stable, human-maintained architecture knowledge base.

## Shared Python environment

The infrastructure, Kept and optional wishlist collectors use one virtual environment at
`.venv`. From the repository root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
source .venv/bin/activate
```

The dependency list in `requirements.txt` is canonical. Per-collector
requirements files forward to it for compatibility. Keep credentials and state
in their existing locations. Virtual environments are local and gitignored;
do not copy or move an existing venv. After verifying the new interpreter and
both collectors, the old per-tool venv directories can be removed manually.

Without activation, call the shared interpreter explicitly:

```bash
.venv/bin/python homelab/collect-inventory.py list
.venv/bin/python kept/kept-export.py --help
.venv/bin/python -m unittest discover -s homelab -p 'test_*.py'
.venv/bin/python -m unittest discover -s kept -p 'test_*.py'
```

### VS Code

Open the repository root as the workspace (on the remote host when using
Remote SSH or VS Code Server). Install the Python extension in that environment.
The tracked `.vscode/settings.json` declares the shared interpreter as the
workspace default and restricts Python environment discovery to the shared venv.

If the workspace previously selected another interpreter, run
**Python: Select Interpreter** and explicitly select
`.venv/bin/python`. A changed default does not replace a previously
saved selection. In user/remote settings, ensure Python Environments:
Terminal Auto Activation Type is `command` (or `shellStartup` if preferred).
Close old integrated terminals and open a new one; existing terminal sessions
do not automatically switch environment when changing projects.

Confirm with `python -c "import sys; print(sys.executable)"` and
`echo "$VIRTUAL_ENV"`. Other projects retain their own interpreter settings.

## Example configurations

- [Infrastructure targets](homelab/inventory-targets.example.yaml):
  a small Proxmox-based lab, NAS, Linux server, router and Windows
  collection. All example targets and active network scans are disabled.
- [SSH and WinRM credentials](homelab/.env.example): shared template with empty passwords.
- [Kept targets](kept/kept-targets.example.yaml): local or remote database
  collection, with separate reports for drives, RAM, spare components,
  networking equipment, and cables/adapters; optional Things To Get Me
  wishlist category exports are configured in the same file.

These are synthetic starting points, not a deployment configuration. Copy
them only when creating a new private configuration; never replace an existing
working configuration without reviewing the differences. Example reports are
written to the gitignored `reports/` directory.

## Using this repository as a Git submodule

You can keep your private inventory in a separate repository and add this
project as its `tools/` dependency:

```bash
git submodule add https://github.com/VitoGrab/Homelab-Inventory.git tools
git submodule update --init --recursive
python3 -m venv tools/.venv
tools/.venv/bin/python -m pip install -r tools/requirements.txt
```

Keep real configurations outside the submodule in `config/homelab/` and
`config/kept/`. The infrastructure CLI automatically finds
`config/homelab/inventory-targets.yaml` relative to the installed `tools/`
submodule (not the process working directory). It uses `env_file: .env`
in that YAML to locate credentials relative to the config. No shell
variable, activation hook or per-command path is required for this layout.

```bash
tools/.venv/bin/python tools/homelab/collect-inventory.py list
tools/.venv/bin/python tools/homelab/collect-inventory.py collect-linux --host pve01
tools/.venv/bin/python tools/homelab/collect-inventory.py refresh-guests --node pve01
tools/.venv/bin/python tools/kept/kept-export.py --config config/kept/kept-targets.yaml
```

For another layout, set `HOMELAB_INVENTORY_CONFIG` to an absolute path
(e.g. in your shell startup file), or pass an explicit `--config`. Config
selection is CLI > environment > conventional parent deployment > standalone
`homelab/inventory-targets.yaml`. Credentials selection is `--env` >
`env_file` > `.env` next to the selected YAML; environment variables still
override the contents of the credentials file. Explicit CLI options precede
the subcommand. Credential files must be mode 0600 or stricter.

Shared configuration example:

```yaml
env_file: .env
winrm:
  scheme: https
  certs_dir: certs
power:
  guest_refresh_enabled: false
  host_wake_enabled: false
  host_shutdown_enabled: false
  max_age_days: 30
```

WinRM uses the verified hostname's `<hostname>-winrm.pem` from the directory
(relative to the config), with TLS validation intact. Store the exact qualified Windows login in
`.env` (e.g. `HOST\inventory` or `MicrosoftAccount\user@example.test`);
no account type setting is necessary.
See [Windows setup](homelab/WINDOWS.md), [power policy](homelab/GUEST_POWER.md)
and [complete automation configuration](homelab/AUTOMATION.md).

The controller stores SQLite state and recovery journals in
`homelab/state/` inside the tooling checkout; preserve that gitignored
directory when migrating an installation. Never commit credentials or runtime
state. The deployment's sync workflow can advance the submodule gitlink after
upstream `main` changes; update an already synchronized deployment with:

```bash
git pull --ff-only
git submodule update --init
```

Do not routinely check out feature branches or manually rewrite the pin.
For deployments without a sync workflow, deliberately review and commit
the updated gitlink.

## Files

- [`kept/`](kept/README.md): configurable read-only Kept inventory collector for local or remote PostgreSQL exports, with optional Things To Get Me wishlist snapshots in the same run.

- `homelab/homelab-inventory-linux.sh`: Bash collector for Unraid, TrueNAS SCALE, Proxmox VE, and Debian, including guest systems.
- `homelab/homelab-inventory-windows.ps1`: PowerShell collector for Windows desktops, servers, and Hyper-V hosts/guests.
- [Remote Windows collection](homelab/WINDOWS.md) over WinRM (Stage 7 completed; LAN and Tailnet validated).
- [Physical host wake pilot](homelab/HOST_WAKE.md) — explicit LAN-local Wake-on-LAN through a local or verified SSH relay, with optional bounded network/service readiness.
- [Manual graceful shutdown](homelab/HOST_SHUTDOWN.md) — opt-in SSH/WinRM and Proxmox guest shutdown; bounded physical network verification and explicit Windows-only force option.
- [Controlled guest refresh](homelab/GUEST_POWER.md) (Stage 7b; opt-in Proxmox QEMU/LXC power workflow, accepted for manual use on tested nodes).
- [Deterministic report normalization](homelab/AUTOMATION.md#report-normalization) for controller-published YAML and Tailscale JSON reports.
- `homelab/HOST_NOTES_TEMPLATE.md`: Manual context for each host: ownership, role, dependencies, backups, limitations, and decisions.

Ordinary collectors install no additional packages, restart no services and change no infrastructure settings. The separately opted-in guest refresh and physical wake/shutdown commands have explicit power-management behavior.

## Where to run the collectors

**Run the collector on every hypervisor/storage host AND inside every VM and native LXC system container you want documented.**

- **On a hypervisor:** discovers allocated CPU/RAM, virtual disks, bridges, mount points, autostart, and passthrough where the platform exposes them.
- **Inside a guest:** discovers its services, network configuration, mount points, and any Docker engine running there.
- **On a Docker host:** discovers all containers, including stopped ones, through the host Docker engine. Do not run the collector inside every individual Docker container.

For an accurate topology, supply the parent host and machine ID when scanning each guest. The guest's `deployment.parent_host` and `deployment.instance_id` match its host-level entry.

Example:

```bash
# Proxmox host
sudo bash ./homelab-inventory-linux.sh --out-dir ./reports

# Debian VM 102 hosted on pve01
sudo bash ./homelab-inventory-linux.sh --out-dir ./reports --parent-host pve01 --instance-id 102

# LXC 201 hosted on pve01
sudo bash ./homelab-inventory-linux.sh --out-dir ./reports --parent-host pve01 --instance-id 201

# Unraid root shell
bash ./homelab-inventory-linux.sh --out-dir /mnt/user/backup

# Unraid LXC plugin with an explicit custom container directory (if needed)
bash ./homelab-inventory-linux.sh --out-dir /mnt/user/backup --lxc-path /mnt/cache/lxc
```

Windows (PowerShell as administrator):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\homelab-inventory-windows.ps1 -OutputDirectory "$env:USERPROFILE\Desktop"

# Example Windows VM hosted on pve01
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\homelab-inventory-windows.ps1 -OutputDirectory "$env:USERPROFILE\Desktop" -ParentHost pve01 -InstanceId 105
```

The execution-policy argument affects this process only; organizational policies may still prevent execution.

## Priority: architecture over package versions

The default report emphasizes:

1. Hardware, filesystems, ZFS pools/datasets, interfaces, network routes, and listening ports.
2. Guest configurations and allocated resources (host-side).
3. Running services and Docker containers (guest-side or host-side).
4. Selected tool versions only.

**Complete package lists are disabled by default.** Opt in only for debugging or audit purposes:

```bash
sudo bash ./homelab-inventory-linux.sh --out-dir . --full-packages
```

On Windows:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\homelab-inventory-windows.ps1 -IncludePrograms
```

Additional options: `--no-docker` on Linux; `-NoDocker` on Windows.

## Host configuration inventory

The separate read-only configuration collector reuses the infrastructure target
configuration and verified SSH credentials. It does not replace the ordinary
hardware/service/guest inventory or change the device registry.

```bash
tools/.venv/bin/python tools/homelab/collect-inventory.py collect-config --host pve01
```

Without a host selector, it collects eligible configured Debian, Proxmox VE and
PBS physical targets; use `--include-guests` to include previously discovered
managed running Linux guests, or select a specific guest by its scoped ID.
Unraid, TrueNAS, Windows and HAOS are not supported by this configuration probe.
See [configuration collection](homelab/AUTOMATION.md#host-configuration-collection)
for scope, data minimization, recursive script roots and optional exact source allowlists. QEMU ROM inventory reports package deviations rather than every package-provided file.

## Virtualization support

| Platform | Host-side discovery |
|---|---|
| Proxmox VE | `qm list`, `qm status`, **allowlisted** fields from `qm config`; `pct list`, `pct status`, **allowlisted** fields from `pct config`; cluster PCI/USB resource mappings and replicated guest configurations |
| Unraid | Libvirt VM resources from `virsh dominfo`, disks from `domblklist`, networks from `domiflist`; native LXC status + **allowlisted** entries in each LXC `config` file (including ich777's plugin, provided the container path is discoverable) |
| TrueNAS SCALE | Read-only filtered `midclt` queries: `vm.query` and, where supported, `virt.instance.query`; both adapt to API availability. Native LXC status/config where LXC CLI is available |
| Debian | Libvirt VM details where `virsh` is installed and accessible; otherwise treated as a host or guest OS |
| Windows | Hyper-V VM CPU, dynamic memory parameters, autostart, virtual hard disk paths, and attached virtual switches |

Proxmox extra QEMU arguments (`args:`) can include custom emulated devices,
CPU overrides, firmware and physical passthrough. To retain the configured text
in private host reports, set `include_qemu_args: true` on each Proxmox target
(or pass `--include-qemu-args` to the standalone Linux collector). This is
disabled by default because arbitrary QEMU arguments may embed secrets. The
collector reads `qm config` for both running and stopped VMs; it does not
execute or tokenize these arguments. The VM's `settings` list contains an
`args` entry when configured and opted in. The virtualization section records
`qemu_args_collection` as enabled or disabled, and each QEMU VM records
`config_status`; a failed read is not evidence that no extra arguments exist.
The same opt-in applies to replicated configurations.

Each Proxmox report also includes `virtualization.cluster_guest_configs`:
a read-only view of the allowlisted top-level settings stored in
`/etc/pve/nodes/<node>/qemu-server/*.conf` and `/etc/pve/nodes/<node>/lxc/*.conf`
on the reporting node. Proxmox pmxcfs replicates these files, so they can be
available even for a powered-off node. Pending changes and snapshot sections
are excluded; raw configuration files and non-allowlisted fields are not
exported. Node directories are observed configuration owners, not proof of
current cluster membership or online state. Duplicate VMIDs or incomplete
reads are explicitly marked; unavailable lists are not reported as empty.
The stored view may be stale, particularly without quorum. Existing local
VM/LXC runtime observations remain separate. The cluster view never authorizes
power actions or replaces live placement, resource and quorum checks.

TrueNAS virtualization internals and APIs have changed between releases; queries may be unavailable or return empty lists. Virtualization discovery is best-effort. The Unraid LXC plugin can use a custom image directory. If its containers are missing, rerun with `--lxc-path /mnt/cache/lxc` (substitute the actual directory configured in the plugin).

## PCI and USB device discovery (version 1.3)

These inventories are intended to identify TV tuner cards (DVB-T/T2/S/S2), capture
adapters, HBA/SATA controllers, USB receivers and other connected hardware.

- **Windows:** `hardware.pnp_devices` contains all currently present Plug and Play
  devices with names, bus (`PCI`, `USB`, `HID`, `ACPI`, etc.), PnP class, status,
  instance ID, parsed vendor/device IDs, and driver metadata when available.
  `hardware.pnp_devices_status` reports the enumeration status. The primary
  interface is `Get-PnpDevice -PresentOnly` with a CIM fallback. No driver
  installation or probing is performed. PCI devices include subsystem IDs.
- **Linux:** `hardware.pci` and `hardware.usb` retain the human-readable
  outputs of `lspci -Dnn` and `lsusb`, if installed. The new structured
  `hardware.pci_devices` and `hardware.usb_devices` are sourced directly from
  `/sys/bus/pci/devices` and `/sys/bus/usb/devices`, respectively, and work
  without installing `pciutils` or `usbutils`. PCI entries include the bound
  kernel driver when available. USB serial numbers are **not** read.

A hypervisor inventory lists hardware visible to the host. A VM/LXC report
shows only devices exposed to that guest (e.g., PCI/USB passthrough).
Windows PnP instance IDs **can contain serial-like unique IDs**: review before
publishing or committing reports. All devices are reported to avoid missing
unusual tuner classes; Windows reports can therefore be larger than before.

## Docker inventory

The collector reads running and stopped containers, including image, state, health, restart policy, Compose project/service, published ports, networks, bind mounts/volumes, memory/CPU limits, privilege flag, and network mode.

It **does not** include Docker environment variables, all labels, entire `docker inspect` outputs, Compose source files, container command strings, secrets, or authentication settings.

Note: If Docker CLI points to a remote context, it may inventory a remote engine. Review the `docker.context` field before correlating containers with a host.

## Data model

Illustrative top-level keys:

```yaml
schema_version: "1.3"
platform: "proxmox"
hostname: "pve01"
deployment:
  parent_host: ""
  instance_id: ""
  detected_virtualization: ""
metadata: {}
hardware: {}
storage: {}
network: {}
software: {}
services: {}
platform_details: {}
virtualization:
  provider: "proxmox"
  virtual_machines: []
  system_containers: []
lxc:
  status: "unavailable"
  containers: []
docker:
  status: "unavailable"
  containers: []
```

Some Linux command output is embedded as YAML literal blocks for compatibility with standard utilities already installed on the host. Structured guest and Docker configuration is represented as YAML lists/maps. Windows emits structured YAML.

## Privacy and reliability

- Output files may expose private IP addresses, hostnames, mount paths, virtual disk paths, hardware inventory, and internal services. **Review reports before committing even to a private repository.**
- Cloud-init passwords and full VM XML are not exported. Config collection uses explicit allowlists; they are conservative but not a formal secret-scanning guarantee. Opted-in raw QEMU arguments are not redacted: review them for credentials and other sensitive values before committing private reports.
- Linux reports are written with mode `0600`; Windows inherits destination directory ACLs.
- The script needs enough permissions to query the hypervisor and Docker engine. Limited privileges produce partial results.
- Run after major topology changes rather than on every package update. Store stable architectural decisions in Markdown and use YAML reports as evidence/snapshots.
- Keep one current inventory per host/guest in your private knowledge base. Preserve dated snapshots in a private repository or local archive.

## Verification

Bash syntax and sample YAML parsing were validated locally with simulated Proxmox and TrueNAS command responses, including checks that excluded configuration keys did not enter the YAML. PowerShell and platform-specific integration paths require testing on their actual systems.

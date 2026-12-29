#!/usr/bin/env bash
# Homelab Inventory 1.4 | Unraid, TrueNAS SCALE, Proxmox VE, PBS, Debian
# READ ONLY: stores command output in YAML. No package installation.
set -u
umask 077
# Include standard administrative binary directories in non-login SSH shells.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

OUT_DIR="."
FULL_PACKAGES=false
SKIP_DOCKER=false
INCLUDE_QEMU_ARGS=false
PARENT_HOST=""
INSTANCE_ID=""
LXC_PATH_OVERRIDE=""
while (($#)); do
    case "$1" in
        --out-dir) [[ $# -ge 2 ]] || { echo 'Missing --out-dir value' >&2; exit 2; }; OUT_DIR=$2; shift 2 ;;
        --full-packages) FULL_PACKAGES=true; shift ;;
        --no-docker) SKIP_DOCKER=true; shift ;;
        --include-qemu-args) INCLUDE_QEMU_ARGS=true; shift ;;
        --parent-host) [[ $# -ge 2 ]] || { echo "Missing --parent-host value" >&2; exit 2; }; PARENT_HOST=$2; shift 2 ;;
        --instance-id) [[ $# -ge 2 ]] || { echo "Missing --instance-id value" >&2; exit 2; }; INSTANCE_ID=$2; shift 2 ;;
        --lxc-path) [[ $# -ge 2 ]] || { echo "Missing --lxc-path value" >&2; exit 2; }; LXC_PATH_OVERRIDE=$2; shift 2 ;;
        -h|--help)
            echo 'Usage: bash inventory-linux.sh [--out-dir PATH] [--parent-host NAME] [--instance-id ID] [--lxc-path PATH] [--full-packages] [--no-docker] [--include-qemu-args]'
            exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done
mkdir -p -- "$OUT_DIR" || exit 1

platform=debian
if [[ -e /etc/unraid-version ]] || [[ -e /usr/local/sbin/emhttp ]]; then
    platform=unraid
elif command -v proxmox-backup-manager >/dev/null 2>&1 && [[ ! -e /etc/pve/.version ]]; then
    platform=pbs
elif [[ -e /etc/pve/.version ]] || command -v pveversion >/dev/null 2>&1; then
    platform=proxmox
elif [[ -e /etc/truenas-release ]] || command -v midclt >/dev/null 2>&1; then
    platform=truenas_scale
fi
host=$(hostname -s 2>/dev/null || hostname)
safe_host=${host//[^[:alnum:]_.-]/_}
now=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
file="$OUT_DIR/${safe_host}-${platform}.yaml"
tmp_file=$(mktemp "$OUT_DIR/.inventory.XXXXXXXX") || exit 1
trap 'rm -f -- "$tmp_file"' EXIT

# Double quoted YAML 1.2 scalar: escape characters that change YAML syntax.
yaml_string() {
    local s=${1-}
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    printf '"%s"' "$s"
}
kv() {
    local n=$1 key=$2 value=${3-}
    printf '%*s%s: ' "$n" '' "$key"
    yaml_string "$value"
    printf '\n'
}
# Write captured text as a YAML block, with all lines indented.
block() {
    local n=$1 key=$2 value=${3-} line
    if [[ -z "$value" ]]; then
        printf '%*s%s: null\n' "$n" '' "$key"
        return
    fi
    printf '%*s%s: |2-\n' "$n" '' "$key"
    while IFS= read -r line || [[ -n "$line" ]]; do
        printf '%*s%s\n' "$((n+2))" '' "$line"
    done <<< "$value"
}
# Each probe has an explicit status; unavailable commands are not silently omitted.
probe() {
    local key=$1; shift
    local data rc
    printf '  %s:\n' "$key"
    if ! command -v "$1" >/dev/null 2>&1; then
        kv 4 status unavailable
        kv 4 command "$1"
        return
    fi
    data=$("$@" 2>&1)
    rc=$?
    if ((rc == 0)); then kv 4 status ok; else kv 4 status "exit_$rc"; fi
    block 4 output "$data"
}
probe_file() {
    local key=$1 path=$2
    printf '  %s:\n' "$key"
    if [[ -r "$path" && -f "$path" ]]; then
        kv 4 status ok
        block 4 output "$(cat -- "$path" 2>&1)"
    else
        kv 4 status unavailable
    fi
}
probe_dir_names() {
    local key=$1 path=$2 glob=$3
    printf '  %s:\n' "$key"
    if [[ -d "$path" ]]; then
        kv 4 status ok
        local data
        data=$(find "$path" -maxdepth 1 -mindepth 1 \( -type f -o -type l \) -name "$glob" -printf '%f\n' 2>&1 | sort)
        block 4 output "$data"
    else
        kv 4 status unavailable
    fi
}
# Command wrappers avoid passing shell code or reading arbitrary config files.
manual_packages() { apt-mark showmanual; }
unraid_packages() { find /var/log/packages -mindepth 1 -maxdepth 1 -type f -printf '%f\n' | sort; }
all_dpkg_packages() { dpkg-query -W -f='${binary:Package}\t${Version}\n'; }
unraid_shares() { find /mnt/user -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort; }
truenas_version() { midclt call system.version; }

# Structured hardware inventory through sysfs. No additional utilities required.
# Never export serial numbers (including USB iSerial), MAC addresses, or firmware blobs.
sysfs_value() {
    local file=$1 value
    [[ -r "$file" && -f "$file" ]] || return 0
    IFS= read -r value < "$file" 2>/dev/null || true
    printf '%s' "$value"
}
sysfs_driver() {
    local path=$1 target
    if [[ -L "$path/driver" ]]; then
        target=$(readlink "$path/driver" 2>/dev/null || true)
        printf '%s' "${target##*/}"
    fi
}
write_pci_devices() {
    local path addr vendor dev subv subd class drv count=0
    if [[ ! -d /sys/bus/pci/devices ]]; then
        kv 2 pci_devices_status unavailable
        echo '  pci_devices: []'
        return
    fi
    kv 2 pci_devices_status ok
    for path in /sys/bus/pci/devices/*; do
        [[ -e "$path" ]] || continue
        if ((count == 0)); then echo '  pci_devices:'; fi
        addr=${path##*/}
        vendor=$(sysfs_value "$path/vendor"); dev=$(sysfs_value "$path/device")
        subv=$(sysfs_value "$path/subsystem_vendor"); subd=$(sysfs_value "$path/subsystem_device")
        class=$(sysfs_value "$path/class"); drv=$(sysfs_driver "$path")
        printf '    - address: '; yaml_string "$addr"; printf '\n'
        kv 6 vendor_id "${vendor#0x}"
        kv 6 device_id "${dev#0x}"
        kv 6 subsystem_vendor_id "${subv#0x}"
        kv 6 subsystem_device_id "${subd#0x}"
        kv 6 class_id "${class#0x}"
        kv 6 driver "$drv"
        ((count+=1))
    done
    if ((count == 0)); then echo '  pci_devices: []'; fi
}
write_usb_devices() {
    local path name vendor product manufacturer model class speed count=0
    if [[ ! -d /sys/bus/usb/devices ]]; then
        kv 2 usb_devices_status unavailable
        echo '  usb_devices: []'
        return
    fi
    kv 2 usb_devices_status ok
    for path in /sys/bus/usb/devices/*; do
        [[ -e "$path/idVendor" && -e "$path/idProduct" ]] || continue
        if ((count == 0)); then echo '  usb_devices:'; fi
        name=${path##*/}
        vendor=$(sysfs_value "$path/idVendor"); product=$(sysfs_value "$path/idProduct")
        manufacturer=$(sysfs_value "$path/manufacturer"); model=$(sysfs_value "$path/product")
        class=$(sysfs_value "$path/bDeviceClass"); speed=$(sysfs_value "$path/speed")
        printf '    - location: '; yaml_string "$name"; printf '\n'
        kv 6 vendor_id "$vendor"
        kv 6 product_id "$product"
        kv 6 manufacturer "$manufacturer"
        kv 6 product "$model"
        kv 6 device_class "$class"
        kv 6 speed_mbps "$speed"
        ((count+=1))
    done
    if ((count == 0)); then echo '  usb_devices: []'; fi
}

# Docker CLI output is strictly whitelisted. Never export docker inspect JSON,
# environment variables, labels (except the Compose names), or config files.
docker_field() {
    local id=$1 template=$2
    docker inspect --format "$template" "$id" 2>/dev/null || true
}
clean_label() {
    local value=${1-}
    if [[ "$value" == '<no value>' || "$value" == '<nil>' ]]; then printf ''; else printf '%s' "$value"; fi
}
write_docker() {
    echo 'docker:'
    if [[ "$SKIP_DOCKER" == true ]]; then
        kv 2 status skipped
        return
    fi
    if ! command -v docker >/dev/null 2>&1; then
        kv 2 status unavailable
        return
    fi
    local ver ids rc id name image state restart compose_project compose_service health
    ver=$(docker version --format '{{.Server.Version}}' 2>&1)
    rc=$?
    if ((rc != 0)); then
        kv 2 status daemon_unavailable_or_access_denied
        block 2 error "$ver"
        return
    fi
    kv 2 status ok
    kv 2 engine_version "$ver"
    kv 2 context "$(docker context show 2>/dev/null || true)"
    local compose_ver
    compose_ver=$(docker compose version --short 2>/dev/null || true)
    kv 2 compose_version "$compose_ver"
    ids=$(docker ps -aq --no-trunc 2>/dev/null)
    if [[ -z "$ids" ]]; then
        echo '  containers: []'
        return
    fi
    echo '  containers:'
    while IFS= read -r id; do
        [[ -n "$id" ]] || continue
        name=$(docker_field "$id" '{{.Name}}')
        name=${name#/}
        image=$(docker_field "$id" '{{.Config.Image}}')
        state=$(docker_field "$id" '{{.State.Status}}')
        health=$(docker_field "$id" '{{if .State.Health}}{{.State.Health.Status}}{{end}}')
        restart=$(docker_field "$id" '{{.HostConfig.RestartPolicy.Name}}')
        compose_project=$(clean_label "$(docker_field "$id" '{{index .Config.Labels "com.docker.compose.project"}}')")
        compose_service=$(clean_label "$(docker_field "$id" '{{index .Config.Labels "com.docker.compose.service"}}')")
        printf '    - id: '; yaml_string "${id:0:12}"; printf '\n'
        kv 6 name "$name"
        kv 6 image "$image"
        kv 6 state "$state"
        kv 6 health "$health"
        kv 6 restart_policy "$restart"
        kv 6 memory_limit_bytes "$(docker_field "$id" '{{.HostConfig.Memory}}')"
        kv 6 nano_cpus "$(docker_field "$id" '{{.HostConfig.NanoCpus}}')"
        kv 6 cpu_shares "$(docker_field "$id" '{{.HostConfig.CpuShares}}')"
        kv 6 cpuset_cpus "$(docker_field "$id" '{{.HostConfig.CpusetCpus}}')"
        kv 6 privileged "$(docker_field "$id" '{{.HostConfig.Privileged}}')"
        kv 6 network_mode "$(docker_field "$id" '{{.HostConfig.NetworkMode}}')"
        kv 6 compose_project "$compose_project"
        kv 6 compose_service "$compose_service"
        local mounts nets ports line a b c
        mounts=$(docker_field "$id" '{{range .Mounts}}{{printf "%s|%s|%s\n" .Type .Source .Destination}}{{end}}')
        if [[ -z "$mounts" ]]; then
            echo '      mounts: []'
        else
            echo '      mounts:'
            while IFS='|' read -r a b c; do
                [[ -n "$a" ]] || continue
                printf '        - type: '; yaml_string "$a"; printf '\n'
                kv 10 source "$b"
                kv 10 target "$c"
            done <<< "$mounts"
        fi
        nets=$(docker_field "$id" '{{range $name,$cfg := .NetworkSettings.Networks}}{{printf "%s|%s\n" $name $cfg.IPAddress}}{{end}}')
        if [[ -z "$nets" ]]; then
            echo '      networks: []'
        else
            echo '      networks:'
            while IFS='|' read -r a b; do
                [[ -n "$a" ]] || continue
                printf '        - name: '; yaml_string "$a"; printf '\n'
                kv 10 ip "$b"
            done <<< "$nets"
        fi
        ports=$(docker_field "$id" '{{range $port,$bindings := .NetworkSettings.Ports}}{{range $bindings}}{{printf "%s|%s|%s\n" $port .HostIp .HostPort}}{{end}}{{end}}')
        if [[ -z "$ports" ]]; then
            echo '      published_ports: []'
        else
            echo '      published_ports:'
            while IFS='|' read -r a b c; do
                [[ -n "$a" ]] || continue
                printf '        - container_port: '; yaml_string "$a"; printf '\n'
                kv 10 host_ip "$b"
                kv 10 host_port "$c"
            done <<< "$ports"
        fi
    done <<< "$ids"
}


# Collect configuration safely: only explicit allowlisted keys, never raw guest
# configs, cloud-init payloads, or shell startup commands. Raw extra QEMU
# arguments are a separate explicit opt-in because they may contain secrets.
write_config_items() {
    local content=${1-} kind=$2 indent=$3 top_level_only=${4:-false} line key value count=0
    local -a pairs=()
    while IFS= read -r line; do
        # The replicated PVE file stores [PENDING] and snapshots after
        # the active top-level configuration. Never merge those sections.
        if [[ "$top_level_only" == true && "$line" =~ ^[[:space:]]*\[ ]]; then break; fi
        [[ "$line" == *:* ]] || continue
        key=${line%%:*}
        value=${line#*:}
        key=$(printf '%s' "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        value=${value#"${value%%[![:space:]]*}"}
        if [[ "$kind" == qm ]]; then
            if [[ "$key" == args ]]; then
                [[ "$INCLUDE_QEMU_ARGS" == true ]] || continue
            else
                [[ "$key" =~ ^(name|cores|sockets|cpu|memory|balloon|numa|onboot|ostype|arch|kvm|bios|machine|agent|boot|bootdisk|scsihw|vga|audio[0-9]+|watchdog|net[0-9]+|scsi[0-9]+|virtio[0-9]+|sata[0-9]+|ide[0-9]+|efidisk[0-9]+|tpmstate[0-9]+|hostpci[0-9]+|usb[0-9]+|startup|hotplug|tags|protection)$ ]] || continue
            fi
        elif [[ "$kind" == pct ]]; then
            [[ "$key" =~ ^(arch|cores|cpulimit|cpuunits|features|hostname|memory|net[0-9]+|onboot|ostype|rootfs|mp[0-9]+|swap|unprivileged|startup|tags|protection|nameserver|searchdomain)$ ]] || continue
        else
            continue
        fi
        pairs+=("$key" "$value")
    done <<< "$content"
    if ((${#pairs[@]} == 0)); then
        printf '%*ssettings: []\n' "$indent" ''
        return
    fi
    printf '%*ssettings:\n' "$indent" ''
    local i
    for ((i=0; i<${#pairs[@]}; i+=2)); do
        printf '%*s- key: ' "$((indent+2))" ''; yaml_string "${pairs[i]}"; printf '\n'
        kv "$((indent+4))" value "${pairs[i+1]}"
    done
}

# Native LXC (including the ich777 plugin on Unraid). Configuration is read
# through a whitelist. Docker inside an LXC requires a separate guest scan.
write_lxc() {
    echo 'lxc:'
    if [[ "$platform" == proxmox ]]; then
        # pct list/config is authoritative; lxc-ls can include replication or
        # migration remnants from other cluster nodes.
        kv 2 status skipped_proxmox_use_virtualization_system_containers
        echo '  containers: []'
        return
    fi
    if ! command -v lxc-ls >/dev/null 2>&1; then
        kv 2 status unavailable
        echo '  containers: []'
        return
    fi
    local names rc name state pid ips ip container_path config line key value
    local -a lxc_args=()
    if [[ -n "$LXC_PATH_OVERRIDE" ]]; then lxc_args=(-P "$LXC_PATH_OVERRIDE"); fi
    names=$(lxc-ls -1 "${lxc_args[@]}" 2>&1)
    rc=$?
    if ((rc != 0)); then
        kv 2 status "exit_$rc"
        block 2 error "$names"
        echo '  containers: []'
        return
    fi
    kv 2 status ok
    container_path=$LXC_PATH_OVERRIDE
    if [[ -z "$container_path" ]]; then container_path=$(lxc-config lxc.lxcpath 2>/dev/null || true); fi
    [[ -n "$container_path" ]] || container_path=/var/lib/lxc
    kv 2 container_path "$container_path"
    if [[ -z "$names" ]]; then
        echo '  containers: []'
        return
    fi
    echo '  containers:'
    while IFS= read -r name; do
        [[ "$name" =~ ^[a-zA-Z0-9_.-]+$ ]] || continue
        printf '    - name: '; yaml_string "$name"; printf '\n'
        if command -v lxc-info >/dev/null 2>&1; then
            state=$(lxc-info -n "$name" "${lxc_args[@]}" -s 2>/dev/null | sed -n 's/^State:[[:space:]]*//p' | head -n 1)
            pid=$(lxc-info -n "$name" "${lxc_args[@]}" -p 2>/dev/null | sed -n 's/^PID:[[:space:]]*//p; s/^Pid:[[:space:]]*//p' | head -n 1)
            ips=$(lxc-info -n "$name" "${lxc_args[@]}" -i 2>/dev/null | sed -n 's/^IP:[[:space:]]*//p')
            kv 6 state "$state"
            kv 6 pid "$pid"
            if [[ -z "$ips" ]]; then
                echo '      ips: []'
            else
                echo '      ips:'
                while IFS= read -r ip; do
                    [[ -n "$ip" ]] || continue
                    printf '        - '; yaml_string "$ip"; printf '\n'
                done <<< "$ips"
            fi
        else
            kv 6 state unknown
            echo '      ips: []'
        fi
        config="$container_path/$name/config"
        if [[ -r "$config" && -f "$config" ]]; then
            kv 6 config_source "$config"
            echo '      settings:'
            while IFS= read -r line; do
                [[ "$line" == *'='* ]] || continue
                key=${line%%=*}; value=${line#*=}
                key=$(printf '%s' "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
                value=$(printf '%s' "$value" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
                [[ "$key" =~ ^(lxc\.rootfs\.path|lxc\.mount\.entry|lxc\.net\.[0-9]+\.(type|link|flags|name|ipv4\.address|ipv4\.gateway|ipv6\.address|ipv6\.gateway|hwaddr)|lxc\.cgroup2?\.(memory\.(max|limit_in_bytes)|cpu\.(max|shares|cfs_quota_us|cfs_period_us)|cpuset\.cpus)|lxc\.start\.auto|lxc\.uts\.name|lxc\.idmap|lxc\.apparmor\.profile)$ ]] || continue
                printf '        - key: '; yaml_string "$key"; printf '\n'
                kv 10 value "$value"
            done < "$config"
        else
            kv 6 config_source unavailable
            echo '      settings: []'
        fi
    done <<< "$names"
}

# Unraid array assignments and live state from emhttp. Do not export the raw INI:
# it may contain drive serials / persistent identifiers. These keys are allowlisted.
write_unraid_array_disk() {
    local slot=$1 role status=$2 device=$3 reported_size=$4 fs_type=$5
    local fs_size=$6 fs_free=$7 fs_used=$8 fs_status=$9 errors=${10}
    case "$slot" in
        parity|parity2) role=parity ;;
        disk[0-9]*) role=data ;;
        *) return ;;
    esac
    printf '      - slot: '; yaml_string "$slot"; printf '\n'
    kv 8 role "$role"
    kv 8 status "$status"
    kv 8 device "$device"
    # Unraid uses KiB for the relevant reported disk and filesystem sizes.
    kv 8 size_kib "$reported_size"
    kv 8 filesystem "$fs_type"
    kv 8 filesystem_size_kib "$fs_size"
    kv 8 filesystem_free_kib "$fs_free"
    kv 8 filesystem_used_kib "$fs_used"
    kv 8 filesystem_status "$fs_status"
    kv 8 error_count "$errors"
}
write_unraid_array() {
    local disks_file=/var/local/emhttp/disks.ini
    local var_file=/var/local/emhttp/var.ini
    local line key value slot='' selected=false count=0
    local status='' device='' size='' fs_type='' fs_size='' fs_free='' fs_used='' fs_status='' errors=''
    local fs_state='' md_state=''
    echo '  unraid_array:'
    kv 4 source "$disks_file"
    if [[ ! -r "$disks_file" ]]; then
        kv 4 status unavailable
        echo '    disks: []'
        return
    fi
    kv 4 status ok
    # The system state is in a different emhttp INI file; read only two keys.
    if [[ -r "$var_file" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            line=${line%$'\r'}
            [[ "$line" == *=* ]] || continue
            key=${line%%=*}; value=${line#*=}
            value=${value#\"}; value=${value%\"}
            case "$key" in
                fsState) fs_state=$value ;;
                mdState) md_state=$value ;;
            esac
        done < "$var_file"
    fi
    kv 4 filesystem_state "$fs_state"
    kv 4 md_state "$md_state"

    # The sections parity/parity2 and diskN are the Unraid array slots.
    # Cache and other pools remain covered by the existing ZFS / block probes.
    while IFS= read -r line || [[ -n "$line" ]]; do
        line=${line%$'\r'}
        if [[ "$line" =~ ^\[([^]]+)\]$ ]]; then
            if [[ "$selected" == true ]]; then
                if ((count == 0)); then echo '    disks:'; fi
                write_unraid_array_disk "$slot" "$status" "$device" "$size" "$fs_type" "$fs_size" "$fs_free" "$fs_used" "$fs_status" "$errors"
                ((count+=1))
            fi
            slot=${BASH_REMATCH[1]}
            slot=${slot#\"}; slot=${slot%\"}
            selected=false
            [[ "$slot" =~ ^(parity2?|disk[0-9]+)$ ]] && selected=true
            status=''; device=''; size=''; fs_type=''; fs_size=''; fs_free=''; fs_used=''; fs_status=''; errors=''
            continue
        fi
        [[ "$selected" == true && "$line" == *=* ]] || continue
        key=${line%%=*}; value=${line#*=}
        # INI values are commonly quoted. Strip outer quotes, not internal text.
        if [[ "$value" == \"*\" && ${#value} -ge 2 ]]; then
            value=${value:1:${#value}-2}
        fi
        case "$key" in
            status) status=$value ;;
            device) device=$value ;;
            size) size=$value ;;
            fsType) fs_type=$value ;;
            fsSize) fs_size=$value ;;
            fsFree) fs_free=$value ;;
            fsUsed) fs_used=$value ;;
            fsStatus) fs_status=$value ;;
            numErrors) errors=$value ;;
        esac
    done < "$disks_file"
    if [[ "$selected" == true ]]; then
        if ((count == 0)); then echo '    disks:'; fi
        write_unraid_array_disk "$slot" "$status" "$device" "$size" "$fs_type" "$fs_size" "$fs_free" "$fs_used" "$fs_status" "$errors"
        ((count+=1))
    fi
    if ((count == 0)); then echo '    disks: []'; fi
}

# Resource mappings are cluster-scoped; keep every node entry, including
# alternative devices on the same node. Do not query or change device state.
write_proxmox_resource_mappings() {
    local kind raw selected rc
    echo '  resource_mappings:'
    for kind in pci usb; do
        printf '    %s:\n' "$kind"
        if ! command -v pvesh >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
            kv 6 status unavailable
            echo '      mappings: null'
            continue
        fi
        raw=$(pvesh get "/cluster/mapping/$kind" --output-format json 2>/dev/null)
        rc=$?
        if ((rc != 0)); then
            kv 6 status "exit_$rc"
            echo '      mappings: null'
            continue
        fi
        selected=$(printf '%s' "$raw" | python3 -c '
import json, sys

items = json.load(sys.stdin)
if not isinstance(items, list):
    raise ValueError("Expected mapping list")
result = []
seen = set()
for item in items:
    if not isinstance(item, dict):
        raise ValueError("Invalid mapping")
    identity = item.get("id")
    entries = item.get("map")
    if (not isinstance(identity, str) or not identity or identity in seen
            or not isinstance(entries, list)
            or not all(isinstance(entry, str) and entry for entry in entries)):
        raise ValueError("Invalid mapping identity or entries")
    seen.add(identity)
    record = {"id": identity, "map": entries}
    for key in ("mdev", "live-migration-capable"):
        if type(item.get(key)) in (bool, int):
            record[key] = item[key]
    result.append(record)
# JSON is valid YAML flow syntax. Preserve order within each map array.
print(json.dumps(sorted(result, key=lambda x: x["id"]), ensure_ascii=True,
                 separators=(",", ":"), allow_nan=False))
' 2>/dev/null)
        rc=$?
        if ((rc != 0)) || [[ -z "$selected" ]]; then
            kv 6 status invalid_response
            echo '      mappings: null'
            continue
        fi
        kv 6 status ok
        printf '      mappings: %s\n' "$selected"
    done
}


# pmxcfs replicates guest config independently of runtime. Read all node
# directories on this node only; never SSH to inactive peers or claim state.
# The same allowlist (and args opt-in) applies as for local qm/pct config.
write_proxmox_cluster_guest_configs() {
    local root=${1:-/etc/pve/nodes} nodepath node kind subdir listkey base file id config
    local bad=0 count=0 rc
    local -a nodepaths=()
    local -A seen=() duplicates=()
    echo '  cluster_guest_configs:'
    kv 4 source pmxcfs
    kv 4 config_layer current_top_level
    kv 4 runtime_state not_collected
    if [[ ! -d "$root" || ! -r "$root" || ! -x "$root" || -L "$root" ]]; then
        kv 4 status unavailable
        echo '    nodes: null'
        return
    fi
    for nodepath in "$root"/*; do
        [[ -e "$nodepath" || -L "$nodepath" ]] || continue
        node=${nodepath##*/}
        if [[ ! -d "$nodepath" || -L "$nodepath" || ! "$node" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
            bad=1
            continue
        fi
        nodepaths+=("$nodepath")
    done
    if ((${#nodepaths[@]} == 0)); then
        kv 4 status unavailable
        echo '    nodes: null'
        return
    fi
    echo '    nodes:'
    for nodepath in "${nodepaths[@]}"; do
        node=${nodepath##*/}
        printf '      - node: '; yaml_string "$node"; printf '\n'
        for kind in qm pct; do
            if [[ "$kind" == qm ]]; then
                subdir=qemu-server; listkey=virtual_machines
            else
                subdir=lxc; listkey=system_containers
            fi
            base="$nodepath/$subdir"
            if [[ ! -d "$base" || ! -r "$base" || ! -x "$base" || -L "$base" ]]; then
                kv 8 "${listkey}_status" unavailable
                printf '        %s: null\n' "$listkey"
                bad=1
                continue
            fi
            count=0
            rc=0
            for file in "$base"/*.conf; do
                [[ -e "$file" || -L "$file" ]] || continue
                id=${file##*/}; id=${id%.conf}
                if [[ ! "$id" =~ ^[1-9][0-9]*$ || ! -f "$file" || -L "$file" ]]; then
                    rc=1
                    continue
                fi
                if ((count == 0)); then printf '        %s:\n' "$listkey"; fi
                printf '          - id: '; yaml_string "$id"; printf '\n'
                if [[ -n "${seen[$id]+x}" ]]; then
                    duplicates[$id]=1
                    bad=1
                fi
                seen[$id]=1
                if config=$(cat -- "$file" 2>/dev/null) && [[ -n "$config" ]]; then
                    kv 12 config_status ok
                else
                    kv 12 config_status unreadable_or_empty
                    config=""
                    rc=1
                fi
                write_config_items "$config" "$kind" 12 true
                ((count+=1))
            done
            if ((count == 0)); then printf '        %s: []\n' "$listkey"; fi
            if ((rc == 0)); then
                kv 8 "${listkey}_status" ok
            else
                kv 8 "${listkey}_status" partial
                bad=1
            fi
        done
    done
    if ((${#duplicates[@]})); then
        echo '    duplicate_vmids:'
        for id in "${!duplicates[@]}"; do
            printf '      - '; yaml_string "$id"; printf '\n'
        done
    else
        echo '    duplicate_vmids: []'
    fi
    if ((bad)); then kv 4 status partial; else kv 4 status ok; fi
}

# Read-only host-level VM inventories. A guest scan is still required for
# services and nested Docker workloads.
write_virtualization() {
    echo 'virtualization:'
    if [[ "$platform" == proxmox ]]; then
        kv 2 provider proxmox
        if [[ "$INCLUDE_QEMU_ARGS" == true ]]; then
            kv 2 qemu_args_collection enabled
        else
            kv 2 qemu_args_collection disabled
        fi
        write_proxmox_resource_mappings
        write_proxmox_cluster_guest_configs
        local id config state rc
        local vmids ctids
        vmids=$(qm list 2>/dev/null | awk 'NR>1 && $1 ~ /^[0-9]+$/ {print $1}' || true)
        if [[ -z "$vmids" ]]; then
            echo '  virtual_machines: []'
        else
            echo '  virtual_machines:'
            while IFS= read -r id; do
                [[ "$id" =~ ^[0-9]+$ ]] || continue
                printf '    - id: '; yaml_string "$id"; printf '\n'
                state=$(qm status "$id" 2>/dev/null || true)
                kv 6 state "${state#status: }"
                config=$(qm config "$id" 2>/dev/null)
                rc=$?
                if ((rc == 0)); then
                    kv 6 config_status ok
                else
                    kv 6 config_status "exit_$rc"
                    config=""
                fi
                write_config_items "$config" qm 6
            done <<< "$vmids"
        fi
        ctids=$(pct list 2>/dev/null | awk 'NR>1 && $1 ~ /^[0-9]+$/ {print $1}' || true)
        if [[ -z "$ctids" ]]; then
            echo '  system_containers: []'
        else
            echo '  system_containers:'
            while IFS= read -r id; do
                [[ "$id" =~ ^[0-9]+$ ]] || continue
                printf '    - id: '; yaml_string "$id"; printf '\n'
                state=$(pct status "$id" 2>/dev/null || true)
                kv 6 state "${state#status: }"
                config=$(pct config "$id" 2>/dev/null || true)
                write_config_items "$config" pct 6
            done <<< "$ctids"
        fi
    elif [[ "$platform" == truenas_scale ]] && command -v midclt >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
        kv 2 provider truenas_middleware
        local vm_json inst_json vm_selected inst_selected
        vm_json=$(midclt call vm.query 2>/dev/null || true)
        if [[ -n "$vm_json" ]]; then
            vm_selected=$(printf '%s' "$vm_json" | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin)
    if not isinstance(items, list): raise ValueError()
    result = []
    for obj in items:
        if not isinstance(obj, dict): continue
        record = {k: obj[k] for k in ("id", "name", "vcpus", "cores", "threads", "memory", "autostart", "cpu_mode", "machine_type") if k in obj}
        status = obj.get("status")
        if isinstance(status, dict): record["state"] = status.get("state")
        devices = []
        for d in obj.get("devices", []) or []:
            a = d.get("attributes", {})
            if not isinstance(a, dict): continue
            devices.append({k: a[k] for k in ("dtype", "path", "zvol", "type", "mac", "nic_attach", "size") if k in a})
        record["devices"] = devices
        result.append(record)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
except Exception:
    print("[]")
' 2>/dev/null)
            printf '  virtual_machines: %s\n' "${vm_selected:-[]}" 
        else
            echo '  virtual_machines: []'
        fi
        inst_json=$(midclt call virt.instance.query 2>/dev/null || true)
        if [[ -n "$inst_json" ]]; then
            inst_selected=$(printf '%s' "$inst_json" | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin)
    if not isinstance(items, list): raise ValueError()
    result = []
    for item in items:
        if not isinstance(item, dict): continue
        out = {k: item[k] for k in ("id", "name", "type", "cpu", "memory", "autostart") if k in item}
        status = item.get("status")
        out["state"] = status.get("status") if isinstance(status, dict) else status
        result.append(out)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
except Exception:
    print("[]")
' 2>/dev/null)
            printf '  system_containers: %s\n' "${inst_selected:-[]}"
        else
            echo '  system_containers: []'
        fi
    elif command -v virsh >/dev/null 2>&1 && virsh list --all --name >/dev/null 2>&1; then
        kv 2 provider libvirt
        local names name info disks nets
        names=$(virsh list --all --name 2>/dev/null || true)
        if [[ -z "$names" ]]; then
            echo '  virtual_machines: []'
        else
            echo '  virtual_machines:'
            while IFS= read -r name; do
                [[ -n "$name" ]] || continue
                printf '    - name: '; yaml_string "$name"; printf '\n'
                info=$(virsh dominfo "$name" 2>/dev/null || true)
                disks=$(virsh domblklist "$name" --details 2>/dev/null || true)
                nets=$(virsh domiflist "$name" 2>/dev/null || true)
                block 6 resource_and_state "$info"
                block 6 disk_mapping "$disks"
                block 6 network_mapping "$nets"
            done <<< "$names"
        fi
        echo '  system_containers: []'
    else
        kv 2 provider none_or_unavailable
        echo '  virtual_machines: []'
        echo '  system_containers: []'
    fi
}

# PBS probes filter JSON on the server before publishing any output.
# Never read remote.cfg, token files, or backup contents.
write_pbs() {
    echo 'backup:'
    if ! command -v python3 >/dev/null 2>&1; then
        kv 2 status python_unavailable
        return 1
    fi
    local data
    data=$(python3 - <<'PY'
import json
import re
import subprocess

BASE = ["proxmox-backup-manager"]
DEBUG = ["proxmox-backup-debug", "api", "get"]
RETENTION = "keep-last keep-hourly keep-daily keep-weekly keep-monthly keep-yearly"
JOBS = "id store ns schedule disable disabled max-depth next-run last-run-endtime last-run-state"
SCALAR = (str, int, float, bool, type(None))


def select(row, fields):
    return {k: row[k] for k in fields.split() if k in row and type(row[k]) in SCALAR}


def read(command, fields, shape=list, nested=None):
    try:
        proc = subprocess.run(command + ["--output-format", "json"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=15, check=False)
        if proc.returncode:
            return {"status": "exit_" + str(proc.returncode)}
        if len(proc.stdout) > 8 * 1024 * 1024:
            return {"status": "output_limit"}
        value = json.loads(proc.stdout)
        if not isinstance(value, shape):
            return {"status": "invalid_shape"}
        def filtered(row):
            if not isinstance(row, dict):
                raise ValueError()
            result = select(row, fields)
            for key, allowed in (nested or {}).items():
                if isinstance(row.get(key), dict):
                    result[key] = select(row[key], allowed)
            return result
        return {"status": "ok", "data": [filtered(row) for row in value] if shape is list else filtered(value)}
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except (OSError, ValueError, TypeError):
        return {"status": "unavailable_or_invalid"}


result = {
    "versions": read(BASE + ["versions"], "Package Version CurrentState package version current-state"),
    "datastores": read(BASE + ["datastore", "list"], "name path gc-schedule prune-schedule verify-new maintenance-mode " + RETENTION),
    "prune_jobs": read(BASE + ["prune-job", "list"], JOBS + " " + RETENTION),
    "garbage_collection": read(BASE + ["garbage-collection", "list"], JOBS + " disk-bytes disk-chunks removed-bytes removed-chunks pending-bytes pending-chunks",
                               nested={"last-run": "disk-bytes disk-chunks removed-bytes removed-chunks pending-bytes pending-chunks"}),
    "verification_jobs": read(BASE + ["verify-job", "list"], JOBS + " ignore-verified outdated-after"),
    "sync_jobs": read(BASE + ["sync-job", "list"], JOBS + " remote remote-store remote-ns sync-direction remove-vanished verified-only encrypted-only transfer-last"),
    "remotes": read(BASE + ["remote", "list"], "name host port"),
}
if result["datastores"]["status"] != "ok":
    raise SystemExit(1)
result["datastore_details"] = []
for store in result["datastores"]["data"]:
    name = store.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
        raise SystemExit(1)
    path = "/admin/datastore/" + name
    detail = {"name": name,
              "usage": read(DEBUG + [path + "/status"], "total used avail gc-status", dict,
                            nested={"gc-status": "disk-bytes disk-chunks removed-bytes removed-chunks pending-bytes pending-chunks"}),
              "namespaces": read(DEBUG + [path + "/namespace", "--max-depth", "7"], "ns")}
    namespaces = [""]
    if detail["namespaces"]["status"] == "ok":
        namespaces.extend(row["ns"] for row in detail["namespaces"]["data"]
                          if isinstance(row.get("ns"), str) and row["ns"])
    detail["groups"] = []
    for ns in sorted(set(namespaces)):
        args = DEBUG + [path + "/groups"]
        if ns:
            args += ["--ns", ns]
        detail["groups"].append({"namespace": ns, **read(args, "backup-type backup-id backup-count last-backup")})
    result["datastore_details"].append(detail)
print(json.dumps(result, ensure_ascii=True, separators=(",", ":"), allow_nan=False))
PY
    ) || { kv 2 status datastore_probe_failed; return 1; }
    kv 2 status ok
    printf '  inventory:\n'
    # JSON scalars are valid YAML scalars; render containers in block style.
    printf '%s' "$data" | python3 -c '
import json
import sys

def scalar(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False)

def emit(value, indent):
    pad = " " * indent
    if isinstance(value, dict) and value:
        for key, child in value.items():
            label = key if key.replace("-", "").replace("_", "").isalnum() and key[0].isalpha() else scalar(key)
            if isinstance(child, (dict, list)) and child:
                print(pad + label + ":")
                emit(child, indent + 2)
            else:
                print(pad + label + ": " + scalar(child))
    elif isinstance(value, list) and value:
        for child in value:
            if isinstance(child, dict) and child:
                first, *rest = child.items()
                key, item = first
                if isinstance(item, (dict, list)) and item:
                    print(pad + "- " + key + ":")
                    emit(item, indent + 4)
                else:
                    print(pad + "- " + key + ": " + scalar(item))
                if rest:
                    emit(dict(rest), indent + 2)
            elif isinstance(child, list) and child:
                print(pad + "-")
                emit(child, indent + 2)
            else:
                print(pad + "- " + scalar(child))
    else:
        print(pad + scalar(value))

emit(json.load(sys.stdin), 4)
'
}

{
    echo 'schema_version: "1.4"'
    kv 0 generator 'homelab-inventory/linux'
    kv 0 captured_at_utc "$now"
    kv 0 platform "$platform"
    kv 0 hostname "$host"
    kv 0 privileges "$([[ $EUID -eq 0 ]] && echo root || echo unprivileged)"
    echo 'deployment:'
    kv 2 parent_host "$PARENT_HOST"
    kv 2 instance_id "$INSTANCE_ID"
    kv 2 detected_virtualization "$(if command -v systemd-detect-virt >/dev/null 2>&1; then systemd-detect-virt 2>/dev/null || true; fi)"
    echo 'metadata:'
    kv 2 kernel "$(uname -srmo 2>/dev/null)"
    probe_file os_release /etc/os-release
    if [[ "$platform" == unraid ]]; then probe_file unraid_version /etc/unraid-version; fi
    if [[ "$platform" == truenas_scale ]]; then probe truenas_version truenas_version; fi
    if [[ "$platform" == pbs ]]; then probe pbs_version proxmox-backup-manager version; fi
    echo 'hardware:'
    cpu_model=$(awk -F: '/^model name[[:space:]]*:/ { sub(/^[[:space:]]+/, "", $2); print $2; exit }' /proc/cpuinfo 2>/dev/null || true)
    kv 2 cpu_model "$cpu_model"
    kv 2 logical_cpus "$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
    memory_kib=$(awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo 2>/dev/null || true)
    if [[ $memory_kib =~ ^[0-9]+$ ]]; then printf '  memory_total_bytes: %s\n' "$((memory_kib*1024))"; fi
    probe_file system_vendor /sys/class/dmi/id/sys_vendor
    probe_file system_model /sys/class/dmi/id/product_name
    probe_file motherboard_model /sys/class/dmi/id/board_name
    probe_file bios_version /sys/class/dmi/id/bios_version
    probe cpu lscpu
    probe memory free -h
    probe pci lspci -Dnn
    probe usb lsusb
    write_pci_devices
    write_usb_devices
    if command -v nvidia-smi >/dev/null 2>&1; then
        probe nvidia_gpu nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader
    fi
    echo 'storage:'
    probe block_devices lsblk --sort NAME --tree -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,MODEL,TRAN
    probe block_devices_json lsblk --json --bytes --sort NAME --tree -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,MODEL,TRAN
    probe filesystem_usage df -hT
    probe mounts findmnt -r -o TARGET,SOURCE,FSTYPE
    probe zfs_pools zpool list -o name,size,alloc,free,health
    probe zfs_status zpool status
    probe zfs_datasets zfs list -o name,used,avail,refer,mountpoint,compression
    probe md_raid mdadm --detail --scan
    echo 'network:'
    probe interfaces ip -br addr
    probe routes ip route show
    probe listening_tcp ss -lntp
    probe listening_udp ss -lnup
    echo 'software:'
    if [[ "$FULL_PACKAGES" == true ]]; then
        if command -v apt-mark >/dev/null 2>&1; then probe system_packages_manual manual_packages; fi
        if command -v dpkg-query >/dev/null 2>&1; then probe all_debian_packages all_dpkg_packages; fi
        if [[ -d /var/log/packages ]]; then probe all_unraid_packages unraid_packages; fi
    fi
    probe bash_version bash --version
    probe python_version python3 --version
    probe git_version git --version
    probe node_version node --version
    echo 'services:'
    probe systemd_running systemctl list-units --type=service --state=running --no-pager --no-legend --plain
    probe systemd_enabled systemctl list-unit-files --type=service --state=enabled --no-pager --no-legend --plain
    probe libvirt_vms virsh list --all
    echo 'platform_details:'
    if [[ "$platform" == unraid ]]; then
        probe_dir_names installed_plugins /var/log/plugins '*.plg'
        probe unraid_shares unraid_shares
        write_unraid_array
    elif [[ "$platform" == proxmox ]]; then
        probe pve_version pveversion
        probe pve_storage pvesm status
        probe cluster_status pvecm status
        probe replication_jobs pvesr status
    elif [[ "$platform" == truenas_scale ]]; then
        # TrueNAS 24.04 uses Kubernetes; newer SCALE versions use Docker Apps.
        if command -v k3s >/dev/null 2>&1; then
            probe legacy_k3s_pods k3s kubectl get pods -A -o wide
        fi
    fi
    if [[ "$platform" == pbs ]]; then write_pbs || exit 1; fi
    write_virtualization
    write_docker
    write_lxc
} > "$tmp_file" || exit 1
chmod 600 "$tmp_file" || exit 1
mv -f -- "$tmp_file" "$file" || exit 1
printf 'Saved: %s\n' "$file"

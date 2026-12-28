# Homelab Inventory 1.3 | Windows 10/11/Server | PowerShell 5.1+
# READ ONLY. No modules, packages or settings are modified.
param(
    [string]$OutputDirectory = (Get-Location).Path,
    [switch]$NoDocker,
    [switch]$OutputToStdout,
    [switch]$IncludePrograms,
    [string]$ParentHost = "",
    [Alias('InstanceId')][string]$VmInstanceId = ""
)
$ErrorActionPreference = 'Stop'

function Safe-Get {
    param([scriptblock]$Action)
    try { & $Action } catch { $null }
}
function Get-Scalar {
    param($Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' }; return 'false' }
    if ($Value -is [byte] -or $Value -is [int] -or $Value -is [long] -or
        $Value -is [uint32] -or $Value -is [uint64] -or $Value -is [double] -or
        $Value -is [decimal]) {
        return [System.Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture)
    }
    # JSON double-quoted strings are also valid YAML 1.2 scalar strings.
    return (ConvertTo-Json -InputObject ([string]$Value) -Compress -Depth 4)
}
function Is-List {
    param($Value)
    return (($null -ne $Value) -and ($Value -is [System.Collections.IEnumerable]) -and
        (-not ($Value -is [string])) -and (-not ($Value -is [System.Collections.IDictionary])))
}
$script:YamlLines = New-Object 'System.Collections.Generic.List[string]'
function Write-Yaml {
    param($Value, [int]$Indent = 0)
    $prefix = ' ' * $Indent
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) {
            $child = $Value[$key]
            if ($child -is [System.Collections.IDictionary] -or (Is-List $child)) {
                if ($child.Count -eq 0) {
                    if ($child -is [System.Collections.IDictionary]) {
                        $script:YamlLines.Add("$prefix${key}: {}")
                    } else {
                        $script:YamlLines.Add("$prefix${key}: []")
                    }
                } else {
                    $script:YamlLines.Add("$prefix${key}:")
                    Write-Yaml $child ($Indent + 2)
                }
            } else {
                $scalar = Get-Scalar $child
                $script:YamlLines.Add("$prefix${key}: $scalar")
            }
        }
    } elseif (Is-List $Value) {
        foreach ($item in $Value) {
            if ($item -is [System.Collections.IDictionary] -or (Is-List $item)) {
                $script:YamlLines.Add("${prefix}-")
                Write-Yaml $item ($Indent + 2)
            } else {
                $scalar = Get-Scalar $item
                $script:YamlLines.Add("${prefix}- $scalar")
            }
        }
    } else {
        $script:YamlLines.Add("$prefix$(Get-Scalar $Value)")
    }
}
function Get-DockerField {
    param([string]$Id, [string]$Template)
    try {
        $result = @(& docker inspect --format $Template $Id 2>$null)
        if ($LASTEXITCODE -ne 0) { return @() }
        return $result
    } catch { return @() }
}
function Clean-DockerLabel {
    param($Value)
    if ($Value -eq '<no value>' -or $Value -eq '<nil>') { return '' }
    return [string]$Value
}

$system = Safe-Get { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop }
$os = Safe-Get { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop }
$bios = Safe-Get { Get-CimInstance Win32_BIOS -ErrorAction Stop }
$board = Safe-Get { Get-CimInstance Win32_BaseBoard -ErrorAction Stop }
$processors = @(Safe-Get { Get-CimInstance Win32_Processor -ErrorAction Stop }) | Where-Object { $null -ne $_ }
$memory = @(Safe-Get { Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop }) | Where-Object { $null -ne $_ }
$gpu = @(Safe-Get { Get-CimInstance Win32_VideoController -ErrorAction Stop }) | Where-Object { $null -ne $_ }

$physicalDisks = @(Safe-Get { Get-CimInstance Win32_DiskDrive -ErrorAction Stop }) |
    Where-Object { $null -ne $_ } | ForEach-Object {
        [ordered]@{
            model = $_.Model
            interface = $_.InterfaceType
            size_bytes = if ($_.Size) { [long]$_.Size } else { $null }
        }
    }
$volumes = @(Safe-Get { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop }) |
    Where-Object { $null -ne $_ } | ForEach-Object {
        [ordered]@{
            drive = $_.DeviceID
            filesystem = $_.FileSystem
            label = $_.VolumeName
            size_bytes = if ($_.Size) { [long]$_.Size } else { $null }
            free_bytes = if ($null -ne $_.FreeSpace) { [long]$_.FreeSpace } else { $null }
        }
    }

$adapters = @(Safe-Get { Get-NetAdapter -ErrorAction Stop }) |
    Where-Object { $null -ne $_ } | ForEach-Object {
        [ordered]@{ name = $_.Name; description = $_.InterfaceDescription; status = [string]$_.Status; speed = [string]$_.LinkSpeed; mac_address = [string]$_.MacAddress }
    }
$addresses = @(Safe-Get { Get-NetIPAddress -ErrorAction Stop }) |
    Where-Object { $null -ne $_ -and $_.AddressState -eq 'Preferred' } | ForEach-Object {
        [ordered]@{ interface = $_.InterfaceAlias; address = $_.IPAddress; prefix_length = $_.PrefixLength }
    }
$gateways = @(Safe-Get { Get-NetRoute -ErrorAction Stop }) |
    Where-Object { $null -ne $_ -and ($_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '::/0') } |
    ForEach-Object { [ordered]@{ interface = $_.InterfaceAlias; gateway = $_.NextHop; metric = $_.RouteMetric } }
$dns = @(Safe-Get { Get-DnsClientServerAddress -ErrorAction Stop }) |
    Where-Object { $null -ne $_ -and @($_.ServerAddresses).Count -gt 0 } | ForEach-Object {
        [ordered]@{ interface = $_.InterfaceAlias; servers = @($_.ServerAddresses) }
    }

$services = @(Safe-Get { Get-CimInstance Win32_Service -Filter "State='Running'" -ErrorAction Stop }) |
    Where-Object { $null -ne $_ } | Sort-Object Name | ForEach-Object {
        [ordered]@{ name = $_.Name; display_name = $_.DisplayName; start_mode = $_.StartMode; state = $_.State }
    }
$listening = @(Safe-Get { Get-NetTCPConnection -State Listen -ErrorAction Stop }) |
    Where-Object { $null -ne $_ } | Sort-Object LocalPort, LocalAddress -Unique | ForEach-Object {
        [ordered]@{ ip = $_.LocalAddress; port = $_.LocalPort; pid = $_.OwningProcess }
    }

# Collect all currently present PnP devices, not just adapters/GPUs.
# Driver data is joined by InstanceId / DeviceID from Win32_PnPSignedDriver.
# PnP instance IDs may contain hardware-specific identifiers (notably USB).
$pnpStatus = 'unavailable'
$pnpDevices = @()
$driverMap = @{}
try {
    $signedDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop)
    foreach ($driver in $signedDrivers) {
        if (-not [string]::IsNullOrWhiteSpace($driver.DeviceID)) {
            $driverMap[[string]$driver.DeviceID] = $driver
        }
    }
} catch { # PnP devices can still be reported without driver details.
}

$rawPnp = @()
try {
    if (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) {
        $rawPnp = @(Get-PnpDevice -PresentOnly -ErrorAction Stop)
        $pnpStatus = 'ok'
    } else {
        # Fallback for hosts without the PnpDevice module.
        $rawPnp = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop |
            Where-Object { $_.Present -eq $true })
        $pnpStatus = 'cim_fallback'
    }
} catch {
    $pnpStatus = 'query_failed'
}

$pnpDevices = @(
    foreach ($device in $rawPnp) {
        $instanceId = if ($null -ne $device.InstanceId) {
            [string]$device.InstanceId
        } else {
            [string]$device.PNPDeviceID
        }
        if ([string]::IsNullOrWhiteSpace($instanceId)) { continue }

        $bus = if ($instanceId -match '^([^\\]+)\\') { $Matches[1].ToUpperInvariant() } else { 'UNKNOWN' }
        $vendorId = $null; $deviceId = $null; $subsystemId = $null
        if ($bus -eq 'PCI') {
            if ($instanceId -match 'VEN_([0-9A-Fa-f]{4})') { $vendorId = $Matches[1].ToLowerInvariant() }
            if ($instanceId -match 'DEV_([0-9A-Fa-f]{4})') { $deviceId = $Matches[1].ToLowerInvariant() }
            if ($instanceId -match 'SUBSYS_([0-9A-Fa-f]{8})') { $subsystemId = $Matches[1].ToLowerInvariant() }
        } elseif ($bus -in @('USB', 'USBSTOR', 'HID')) {
            if ($instanceId -match 'VID_([0-9A-Fa-f]{4})') { $vendorId = $Matches[1].ToLowerInvariant() }
            if ($instanceId -match 'PID_([0-9A-Fa-f]{4})') { $deviceId = $Matches[1].ToLowerInvariant() }
        }
        $signedDriver = $null
        if ($driverMap.ContainsKey($instanceId)) { $signedDriver = $driverMap[$instanceId] }

        [ordered]@{
            instance_id = $instanceId
            bus = $bus
            pnp_class = if ($null -ne $device.Class) { [string]$device.Class } else { [string]$device.PNPClass }
            name = if ($null -ne $device.FriendlyName) { [string]$device.FriendlyName } else { [string]$device.Name }
            status = [string]$device.Status
            manufacturer = if ($null -ne $signedDriver) { [string]$signedDriver.Manufacturer } else { [string]$device.Manufacturer }
            vendor_id = $vendorId
            device_id = $deviceId
            pci_subsystem_id = $subsystemId
            driver_version = if ($null -ne $signedDriver) { [string]$signedDriver.DriverVersion } else { $null }
            driver_inf = if ($null -ne $signedDriver) { [string]$signedDriver.InfName } else { $null }
            driver_signed = if ($null -ne $signedDriver) { [bool]$signedDriver.IsSigned } else { $null }
        }
    }
)
$pnpDevices = @($pnpDevices | Sort-Object bus, pnp_class, name, instance_id)

# Applications change frequently; collect them only when explicitly requested.
$programs = @()
if ($IncludePrograms) {
    $uninstallKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $rawPrograms = foreach ($key in $uninstallKeys) {
        Get-ItemProperty -Path $key -ErrorAction SilentlyContinue |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_.DisplayName) } |
            ForEach-Object { [pscustomobject]@{ name = $_.DisplayName; version = $_.DisplayVersion; publisher = $_.Publisher } }
    }
    $programs = @($rawPrograms | Sort-Object name, version -Unique | ForEach-Object {
        [ordered]@{ name = $_.name; version = $_.version; publisher = $_.publisher }
    })
}

# Host-level Hyper-V configuration: VM's guest OS must be inventoried separately.
$hyperV = @()
if (Get-Command Get-VM -Module Hyper-V -ErrorAction SilentlyContinue) {
    $hyperV = @(Safe-Get { Get-VM -ErrorAction Stop }) |
        Where-Object { $null -ne $_ } | ForEach-Object {
            $vm = $_
            $disks = @(Safe-Get { Get-VMHardDiskDrive -VMName $vm.Name -ErrorAction Stop }) |
                Where-Object { $null -ne $_ } | ForEach-Object {
                    [ordered]@{ path = $_.Path; controller_type = [string]$_.ControllerType; controller_number = $_.ControllerNumber; controller_location = $_.ControllerLocation }
                }
            $networks = @(Safe-Get { Get-VMNetworkAdapter -VMName $vm.Name -ErrorAction Stop }) |
                Where-Object { $null -ne $_ } | ForEach-Object {
                    [ordered]@{ name = $_.Name; switch = $_.SwitchName; mac_address = $_.MacAddress; vlan = $null }
                }
            [ordered]@{
                name = $vm.Name
                id = [string]$vm.Id
                state = [string]$vm.State
                generation = $vm.Generation
                cpu_count = $vm.ProcessorCount
                dynamic_memory = [bool]$vm.DynamicMemoryEnabled
                memory_startup_bytes = [long]$vm.MemoryStartup
                memory_minimum_bytes = [long]$vm.MemoryMinimum
                memory_maximum_bytes = [long]$vm.MemoryMaximum
                memory_assigned_bytes = [long]$vm.MemoryAssigned
                automatic_start_action = [string]$vm.AutomaticStartAction
                automatic_stop_action = [string]$vm.AutomaticStopAction
                hard_disks = $disks
                network_adapters = $networks
            }
        }
}

$docker = [ordered]@{ status = 'unavailable'; containers = @() }
if ($NoDocker) {
    $docker['status'] = 'skipped'
} elseif (Get-Command docker -ErrorAction SilentlyContinue) {
    try {
        $dv = @(& docker version --format '{{.Server.Version}}' 2>$null)
        if ($LASTEXITCODE -ne 0) { throw 'Docker engine inaccessible' }
        $docker['status'] = 'ok'
        try { $docker['context'] = [string]((& docker context show 2>$null | Select-Object -First 1)) } catch { }
        $docker['engine_version'] = [string]($dv | Select-Object -First 1)
        try {
            $composeVersion = @(& docker compose version --short 2>$null)
            if ($LASTEXITCODE -eq 0) { $docker['compose_version'] = [string]($composeVersion | Select-Object -First 1) }
        } catch { # Compose CLI plugin is optional.
        }
        $ids = @(& docker ps -aq --no-trunc 2>$null)
        if ($LASTEXITCODE -ne 0) { throw 'Unable to list Docker containers' }
        $containers = @(
            foreach ($id in $ids) {
                if ([string]::IsNullOrWhiteSpace($id)) { continue }
                $name = [string](Get-DockerField $id '{{.Name}}' | Select-Object -First 1)
                $mounts = @(
                    Get-DockerField $id '{{range .Mounts}}{{printf "%s|%s|%s\n" .Type .Source .Destination}}{{end}}' |
                        Where-Object { $_ -match '\|' } | ForEach-Object {
                            $f = $_ -split '\|', 3
                            [ordered]@{ type = $f[0]; source = $f[1]; target = $f[2] }
                        }
                )
                $networks = @(
                    Get-DockerField $id '{{range $n,$cfg := .NetworkSettings.Networks}}{{printf "%s|%s\n" $n $cfg.IPAddress}}{{end}}' |
                        Where-Object { $_ -match '\|' } | ForEach-Object {
                            $f = $_ -split '\|', 2
                            [ordered]@{ name = $f[0]; ip = $f[1] }
                        }
                )
                $ports = @(
                    Get-DockerField $id '{{range $p,$bindings := .NetworkSettings.Ports}}{{range $bindings}}{{printf "%s|%s|%s\n" $p .HostIp .HostPort}}{{end}}{{end}}' |
                        Where-Object { $_ -match '\|' } | ForEach-Object {
                            $f = $_ -split '\|', 3
                            [ordered]@{ container_port = $f[0]; host_ip = $f[1]; host_port = $f[2] }
                        }
                )
                [ordered]@{
                    id = $id.Substring(0, [Math]::Min(12, $id.Length))
                    name = $name.TrimStart('/')
                    image = [string](Get-DockerField $id '{{.Config.Image}}' | Select-Object -First 1)
                    state = [string](Get-DockerField $id '{{.State.Status}}' | Select-Object -First 1)
                    health = [string](Get-DockerField $id '{{if .State.Health}}{{.State.Health.Status}}{{end}}' | Select-Object -First 1)
                    restart_policy = [string](Get-DockerField $id '{{.HostConfig.RestartPolicy.Name}}' | Select-Object -First 1)
                    memory_limit_bytes = [string](Get-DockerField $id '{{.HostConfig.Memory}}' | Select-Object -First 1)
                    nano_cpus = [string](Get-DockerField $id '{{.HostConfig.NanoCpus}}' | Select-Object -First 1)
                    cpu_shares = [string](Get-DockerField $id '{{.HostConfig.CpuShares}}' | Select-Object -First 1)
                    cpuset_cpus = [string](Get-DockerField $id '{{.HostConfig.CpusetCpus}}' | Select-Object -First 1)
                    privileged = [string](Get-DockerField $id '{{.HostConfig.Privileged}}' | Select-Object -First 1)
                    network_mode = [string](Get-DockerField $id '{{.HostConfig.NetworkMode}}' | Select-Object -First 1)
                    compose_project = Clean-DockerLabel (Get-DockerField $id '{{index .Config.Labels "com.docker.compose.project"}}' | Select-Object -First 1)
                    compose_service = Clean-DockerLabel (Get-DockerField $id '{{index .Config.Labels "com.docker.compose.service"}}' | Select-Object -First 1)
                    mounts = $mounts
                    networks = $networks
                    published_ports = $ports
                }
            }
        )
        $docker['containers'] = $containers
    } catch {
        $docker['status'] = 'daemon_unavailable_or_access_denied'
        $docker['containers'] = @()
    }
}

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$inventory = [ordered]@{
    schema_version = '1.3'
    generator = 'homelab-inventory/windows'
    captured_at_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    platform = 'windows'
    hostname = $env:COMPUTERNAME
    privileges = if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'administrator' } else { 'current_user' }
    deployment = [ordered]@{ parent_host = $ParentHost; instance_id = $VmInstanceId }
    metadata = [ordered]@{
        windows_name = if ($os) { $os.Caption } else { $null }
        windows_version = if ($os) { $os.Version } else { $null }
        build = if ($os) { $os.BuildNumber } else { $null }
        architecture = if ($os) { $os.OSArchitecture } else { $null }
    }
    hardware = [ordered]@{
        vendor = if ($system) { $system.Manufacturer } else { $null }
        model = if ($system) { $system.Model } else { $null }
        motherboard = if ($board) { "$($board.Manufacturer) $($board.Product)" } else { $null }
        bios_version = if ($bios) { $bios.SMBIOSBIOSVersion } else { $null }
        memory_total_bytes = if ($system) { [long]$system.TotalPhysicalMemory } else { $null }
        processors = @($processors | ForEach-Object {
            [ordered]@{ model = $_.Name; cores = $_.NumberOfCores; logical_processors = $_.NumberOfLogicalProcessors }
        })
        memory_modules = @($memory | ForEach-Object {
            [ordered]@{ capacity_bytes = [long]$_.Capacity; speed_mhz = $_.Speed; manufacturer = $_.Manufacturer }
        })
        graphics = @($gpu | ForEach-Object { [ordered]@{ name = $_.Name; driver_version = $_.DriverVersion } })
        pnp_devices_status = $pnpStatus
        pnp_device_count = $pnpDevices.Count
        pnp_devices = $pnpDevices
    }
    storage = [ordered]@{ physical_disks = $physicalDisks; volumes = $volumes }
    network = [ordered]@{ adapters = @($adapters | Where-Object { $null -ne $_ }); addresses = $addresses; default_routes = $gateways; dns = $dns }
    software = [ordered]@{ installed_programs_status = $(if ($IncludePrograms) { 'collected' } else { 'not_collected' }); installed_programs = $programs }
    services = [ordered]@{ running = $services; listening_tcp = $listening }
    platform_details = [ordered]@{ hyper_v_vms = $hyperV }
    docker = $docker
}

Write-Yaml $inventory
if ($OutputToStdout) {
    Write-Output ($script:YamlLines -join "`n")
    return
}

if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$safeHost = $env:COMPUTERNAME -replace '[^a-zA-Z0-9_.-]', '_'
$file = Join-Path $OutputDirectory "$safeHost-windows-$stamp.yaml"
[System.IO.File]::WriteAllLines($file, $script:YamlLines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Saved: $file"

#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Prepare Windows PowerShell remoting for the Homelab Inventory WinRM collector.
.DESCRIPTION
Run locally as Administrator on a trusted Private or Domain network.
Enables Windows PowerShell remoting, reuses or creates a server certificate,
configures HTTPS on port 5986, scopes the standard local WinRM HTTP firewall
rules and the inventory HTTPS rule to explicitly allowed controller addresses,
and exports the public certificate as PEM. Does not change accounts or
authentication policy.
.PARAMETER ControllerAddress
Comma-separated IPv4 or IPv6 source addresses of the inventory controller(s) as
seen by Windows. If omitted, the script prompts for the complete allowlist.
On reruns, supply all addresses to retain; the owned rules are replaced.
.PARAMETER TailscaleInterfaceAlias
Optional exact alias of a Tailscale Tunnel adapter. Allows HTTPS on that
adapter even if its category is Public, restricted to explicitly listed
Tailscale source addresses. Never enables HTTP on Public profiles.
.PARAMETER DnsName
DNS name used by the controller to connect; defaults to the computer name.
.PARAMETER OutputDirectory
Directory for the public PEM file; defaults to the script directory.
.PARAMETER DisableHttp
Disable the built-in local WinRM HTTP allow rules instead of restricting
them to the controller. Custom and Group Policy rules are not modified.
.EXAMPLE
.\setup-winrm.ps1 -ControllerAddress 192.0.2.10
.EXAMPLE
.\setup-winrm.ps1 -ControllerAddress "192.0.2.10,100.100.100.20" -TailscaleInterfaceAlias Tailscale
#>
[CmdletBinding()]
param(
    [string]$ControllerAddress,
    [string]$DnsName = $env:COMPUTERNAME,
    [string]$OutputDirectory,
    [switch]$DisableHttp,
    [string]$TailscaleInterfaceAlias
)

$ErrorActionPreference = 'Stop'
$script:Stage = 'initialization'
trap {
    Write-Host "FAILED at stage: $script:Stage" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host $_.InvocationInfo.PositionMessage
    Write-Host $_.ScriptStackTrace
    break
}
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run this script in Windows PowerShell 5.1 (powershell.exe), not pwsh.'
}

function ConvertTo-ControllerAddresses {
    param([string]$AddressList)
    $addresses = @()
    foreach ($entry in ($AddressList -split ',')) {
        $address = $entry.Trim()
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($address, [ref]$ip) -or
            [System.Net.IPAddress]::IsLoopback($ip) -or
            $ip.Equals([System.Net.IPAddress]::Any) -or
            $ip.Equals([System.Net.IPAddress]::IPv6Any) -or
            $ip.Equals([System.Net.IPAddress]::Broadcast) -or
            $ip.IsIPv6Multicast -or $ip.IsIPv4MappedToIPv6 -or
            ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and
                $ip.ScopeId -ne 0) -or
            ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
                ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
                 $ip.ToString() -ne $address -or
                 $ip.GetAddressBytes()[0] -eq 0 -or
                 $ip.GetAddressBytes()[0] -ge 224))) {
            throw "Invalid controller address: '$address'. Specify individual unicast IP addresses, not subnets, hostnames or wildcards."
        }
        $canonical = $ip.ToString()
        if ($addresses -notcontains $canonical) { $addresses += $canonical }
    }
    return $addresses
}

function Test-TailscaleAddress {
    param([string]$Address)
    $ip = [System.Net.IPAddress]::Parse($Address)
    $bytes = $ip.GetAddressBytes()
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        # Tailscale IPv4: 100.64.0.0/10.
        return ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127)
    }
    # Tailscale IPv6: fd7a:115c:a1e0::/48.
    return ($bytes[0] -eq 0xfd -and $bytes[1] -eq 0x7a -and
            $bytes[2] -eq 0x11 -and $bytes[3] -eq 0x5c -and
            $bytes[4] -eq 0xa1 -and $bytes[5] -eq 0xe0)
}

if ([string]::IsNullOrWhiteSpace($ControllerAddress)) {
    $ControllerAddress = Read-Host 'Inventory controller IP addresses (comma-separated)'
}
$controllerAddresses = @(ConvertTo-ControllerAddresses $ControllerAddress)
$controllerList = $controllerAddresses -join ', '
if ([System.Uri]::CheckHostName($DnsName) -ne [System.UriHostNameType]::Dns) {
    throw 'DnsName must be the DNS hostname used by the controller, not an IP address.'
}

# Resolve the output directory inside the script body, rather than evaluating
# PSScriptRoot as a parameter default. Use the current filesystem directory
# if the script path is unavailable. Fail before making WinRM changes.
$script:Stage = 'resolve public certificate output path'
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $OutputDirectory = $PSScriptRoot
    } elseif (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
        $OutputDirectory = [System.IO.Path]::GetDirectoryName($PSCommandPath)
    } else {
        $OutputDirectory = (Get-Location -PSProvider FileSystem).ProviderPath
    }
}
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    throw 'Unable to resolve the output directory; specify -OutputDirectory explicitly.'
}
$resolvedDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if ([string]::IsNullOrWhiteSpace($resolvedDirectory)) {
    throw 'Unable to resolve the output directory; specify -OutputDirectory explicitly.'
}
$directory = [System.IO.Directory]::CreateDirectory($resolvedDirectory)
$pemPath = Join-Path -Path $directory.FullName -ChildPath "$env:COMPUTERNAME-winrm.pem"
Write-Host 'Homelab WinRM setup (revision 3)'
Write-Host "Public certificate output: $pemPath"

$script:Stage = 'validate network and firewall'
# Fail before modifying remoting if no trusted network or the active trusted
# firewall profile is disabled. Never silently change network categories.
$profiles = @(Get-NetConnectionProfile | Where-Object {
    $_.NetworkCategory -in @('Private', 'DomainAuthenticated')
})
if ($profiles.Count -eq 0) {
    throw 'No Private or Domain network profile is active. Review the network profile locally.'
}
$trustedProfiles = @($profiles | ForEach-Object {
    if ($_.NetworkCategory -eq 'DomainAuthenticated') { 'Domain' } else { 'Private' }
} | Select-Object -Unique)
$disabledFirewall = @(Get-NetFirewallProfile -PolicyStore ActiveStore -Name $trustedProfiles |
    Where-Object { $_.Enabled -ne 'True' })
if ($disabledFirewall.Count) {
    throw 'An active trusted Windows Firewall profile is disabled. Review it before enabling WinRM.'
}

# Public-profile access is opt-in and limited to an exact Tailscale Tunnel
# adapter and individually allowed tailnet IPs. Validate before mutating WinRM.
$tailnetAddresses = @()
if (-not [string]::IsNullOrWhiteSpace($TailscaleInterfaceAlias)) {
    if ($TailscaleInterfaceAlias -match '[*?\[\]]') {
        throw 'TailscaleInterfaceAlias must be an exact adapter alias, not a wildcard.'
    }
    $adapters = @(Get-NetAdapter | Where-Object {
        $_.Name -eq $TailscaleInterfaceAlias -and $_.InterfaceDescription -eq 'Tailscale Tunnel'
    })
    if ($adapters.Count -ne 1) {
        throw 'The specified alias must identify exactly one Tailscale Tunnel adapter.'
    }
    $tailnetAddresses = @($controllerAddresses | Where-Object { Test-TailscaleAddress $_ })
    if ($tailnetAddresses.Count -eq 0) {
        throw 'Specify at least one individual Tailscale controller IP address.'
    }
    if ((Get-NetFirewallProfile -PolicyStore ActiveStore -Name Public).Enabled -ne 'True') {
        throw 'The Public Windows Firewall profile must be enabled for Tailscale access.'
    }
}

function Protect-DefaultHttpRules {
    # Enable-PSRemoting can (re)enable broad built-in firewall rules. Restrict
    # only local built-in inbound allow rules; leave policy/custom rules alone.
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name 'WINRM-HTTP*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' })
    foreach ($rule in $rules) {
        if ($DisableHttp) {
            Set-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -Enabled False
        } else {
            Set-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -RemoteAddress $controllerAddresses -Profile Domain,Private
        }
    }
    if ($DisableHttp) {
        Write-Host "Built-in local WinRM HTTP allow rules disabled ($($rules.Count) rules)."
    } else {
        Write-Host "Built-in local WinRM HTTP allow rules restricted to $controllerList ($($rules.Count) rules)."
    }
}

function Test-ServerCertificate {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    if (-not $Certificate -or -not $Certificate.HasPrivateKey -or
        $Certificate.NotBefore -gt (Get-Date) -or $Certificate.NotAfter -le (Get-Date).AddDays(1)) {
        return $false
    }
    $names = @($Certificate.DnsNameList | ForEach-Object { $_.Unicode })
    if ($names -notcontains $DnsName) {
        return $false
    }
    foreach ($ext in $Certificate.Extensions) {
        if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
            if (@($ext.EnhancedKeyUsages | Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.1' }).Count) {
                return $true
            }
        }
    }
    return $false
}

function Get-HttpsListeners {
    @(Get-ChildItem -Path WSMan:\localhost\Listener |
        Where-Object { $_.Keys -contains 'Transport=HTTPS' })
}

function Get-ListenerSettings {
    param($Listener)
    $settings = @{}
    Get-ChildItem -Path "WSMan:\localhost\Listener\$($Listener.Name)" | ForEach-Object {
        $settings[$_.Name] = $_.Value
    }
    return $settings
}

Write-Host "Preparing WinRM for $DnsName, controllers $controllerList..."
# Required even when the WinRM service is stopped or endpoints are absent.
# Scope any standard HTTP rules even if remoting setup fails partway through.
$script:Stage = 'enable remoting and restrict HTTP firewall rules'
try {
    Enable-PSRemoting -Force
} finally {
    Protect-DefaultHttpRules
}
if ((Get-Service -Name WinRM).Status -ne 'Running') {
    throw 'WinRM service is not running after Enable-PSRemoting.'
}

$script:Stage = 'inspect existing HTTPS listeners and select certificate'
$listeners = @(Get-HttpsListeners)
if ($listeners.Count -gt 1) {
    throw 'Multiple HTTPS listeners exist. Review them manually; no listener was replaced.'
}
if ($listeners.Count -eq 1) {
    $settings = Get-ListenerSettings $listeners[0]
    if ($settings.Port -ne '5986' -or $settings.Enabled -ne 'true' -or
        $settings.CertificateThumbprint -notmatch '^[0-9A-Fa-f]{40}$') {
        throw 'Existing HTTPS listener is not an enabled 5986 listener with a certificate. No listener was replaced.'
    }
    $cert = Get-Item -Path "Cert:\LocalMachine\My\$($settings.CertificateThumbprint)"
    if (-not (Test-ServerCertificate $cert)) {
        throw 'Existing HTTPS listener certificate is not valid for this DNS name. No listener was replaced.'
    }
    Write-Host "Reusing existing HTTPS listener and certificate $($cert.Thumbprint)."
} else {
    # Prefer the certificate generated by a prior run. A compatible self-signed
    # certificate from the previous manual procedure can also be reused.
    $friendlyName = "Homelab Inventory WinRM HTTPS ($DnsName)"
    $candidates = @(Get-ChildItem -Path Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq $_.Issuer -and (Test-ServerCertificate $_) } |
        Sort-Object -Property @{Expression = { $_.FriendlyName -eq $friendlyName }; Descending = $true},
                              @{Expression = { $_.NotAfter }; Descending = $true},
                              @{Expression = { $_.Thumbprint }; Descending = $false})
    if ($candidates.Count) {
        $cert = $candidates[0]
        Write-Host "Reusing server certificate $($cert.Thumbprint)."
    } else {
        $cert = New-SelfSignedCertificate -DnsName $DnsName -Type SSLServerAuthentication `
            -CertStoreLocation Cert:\LocalMachine\My -FriendlyName $friendlyName `
            -KeyExportPolicy NonExportable -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(2)
        Write-Host "Created server certificate $($cert.Thumbprint)."
    }
    if (-not (Test-ServerCertificate $cert)) {
        throw 'The selected certificate failed validation; refusing to create the listener.'
    }
    # Use the WSMan provider instead of New-WSManInstance, which can fail
    # with a NullReferenceException on some Windows installations.
    $script:Stage = 'create HTTPS listener'
    Write-Host 'Creating HTTPS listener...'
    $listenerParams = @{
        Path                  = 'WSMan:\localhost\Listener'
        Address               = '*'
        Transport             = 'HTTPS'
        Port                  = 5986
        Enabled               = $true
        CertificateThumbprint = $cert.Thumbprint
        Force                 = $true
    }
    # No existing HTTPS listener was found; do not prompt for creation.
    New-Item @listenerParams | Out-Null
    Write-Host 'HTTPS listener created.'
}

# Upsert only rules owned by this script. The main rule remains restricted
# to explicit controller addresses on trusted profiles.
$script:Stage = 'configure HTTPS firewall rule'
Write-Host 'Configuring HTTPS firewall rule...'
$ruleName = 'HomelabInventory-WinRM-HTTPS'
$ruleParams = @{
    PolicyStore   = 'PersistentStore'
    Name          = $ruleName
    Direction     = 'Inbound'
    Action        = 'Allow'
    Enabled       = 'True'
    Profile       = @('Domain', 'Private')
    Protocol      = 'TCP'
    LocalPort     = 5986
    RemoteAddress = $controllerAddresses
}
if (Get-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -ErrorAction SilentlyContinue) {
    Set-NetFirewallRule @ruleParams
} else {
    New-NetFirewallRule @ruleParams -DisplayName 'Homelab Inventory WinRM HTTPS' | Out-Null
}

# Tailscale can be classified as Public. Enable a separate HTTPS rule only
# on that interface, never a general Public-profile exception.
$tailnetRuleName = 'HomelabInventory-WinRM-HTTPS-Tailscale'
$existingTailnetRule = Get-NetFirewallRule -PolicyStore PersistentStore -Name $tailnetRuleName -ErrorAction SilentlyContinue
if ($tailnetAddresses.Count -gt 0) {
    $tailnetRuleParams = $ruleParams.Clone()
    $tailnetRuleParams.Name = $tailnetRuleName
    $tailnetRuleParams.Profile = 'Public'
    $tailnetRuleParams.RemoteAddress = $tailnetAddresses
    $tailnetRuleParams.InterfaceAlias = $TailscaleInterfaceAlias
    if ($existingTailnetRule) {
        Set-NetFirewallRule @tailnetRuleParams
    } else {
        New-NetFirewallRule @tailnetRuleParams -DisplayName 'Homelab Inventory WinRM HTTPS (Tailscale)' | Out-Null
    }
    Write-Host "Public-profile HTTPS restricted to Tailscale adapter '$TailscaleInterfaceAlias' and $($tailnetAddresses -join ', ')."
} elseif ($existingTailnetRule) {
    Set-NetFirewallRule -PolicyStore PersistentStore -Name $tailnetRuleName -Enabled False
}

# Verify the listener binding and that a local TCP socket is listening; remote
# TLS authentication and firewall reachability must still be tested externally.
$script:Stage = 'verify HTTPS listener and local TCP socket'
Write-Host 'Verifying HTTPS listener and TCP port 5986...'
$listeners = @(Get-HttpsListeners)
if ($listeners.Count -ne 1) { throw 'Expected exactly one HTTPS listener.' }
$settings = Get-ListenerSettings $listeners[0]
if ($settings.Port -ne '5986' -or $settings.Enabled -ne 'true' -or
    $settings.CertificateThumbprint -ne $cert.Thumbprint) {
    throw 'HTTPS listener does not match the selected certificate or port.'
}
$socket = $null
for ($attempt = 0; $attempt -lt 10 -and -not $socket; $attempt++) {
    $socket = Get-NetTCPConnection -LocalPort 5986 -State Listen -ErrorAction SilentlyContinue
    if (-not $socket) { Start-Sleep -Seconds 1 }
}
if (-not $socket) {
    throw 'No local TCP listener on 5986. Check WinRM and HTTP.sys configuration.'
}

# Export the public certificate only, as PEM ready to use on the Linux controller.
$script:Stage = 'export public certificate'
Write-Host 'Exporting public certificate...'
$base64 = [Convert]::ToBase64String($cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
$pem = "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n"
[System.IO.File]::WriteAllText($pemPath, $pem, [System.Text.Encoding]::ASCII)
$hash = (Get-FileHash -LiteralPath $pemPath -Algorithm SHA256).Hash

# Report other explicit active allow rules for these ports; a narrower rule does
# not override a broader existing rule. This is not a full firewall audit.
try {
    $otherRules = @(Get-NetFirewallPortFilter -PolicyStore ActiveStore |
        Where-Object { $_.LocalPort -contains '5985' -or $_.LocalPort -contains '5986' } |
        Get-NetFirewallRule |
        Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and
                      $_.Enabled -eq 'True' -and $_.Name -ne $ruleName -and
                      $_.Name -ne $tailnetRuleName -and
                      $_.Name -notlike 'WINRM-HTTP*' })
    foreach ($rule in $otherRules) {
        Write-Warning "Review existing WinRM allow rule: $($rule.DisplayName) [$($rule.Name)]."
    }
} catch {
    Write-Warning 'Could not enumerate other active allow rules. Review firewall policy manually.'
}

Write-Host ''
Write-Host 'WinRM HTTPS local setup completed.'
Write-Host "DNS_NAME: $DnsName"
Write-Host 'PORT: 5986'
Write-Host "CONTROLLER: $controllerList"
if ($tailnetAddresses.Count -gt 0) {
    Write-Host "TAILSCALE_INTERFACE: $TailscaleInterfaceAlias"
    Write-Host "TAILSCALE_CONTROLLERS: $($tailnetAddresses -join ', ')"
}
Write-Host "CERTIFICATE_THUMBPRINT: $($cert.Thumbprint)"
Write-Host "PUBLIC_PEM: $pemPath"
Write-Host "PEM_SHA256: $hash"
if ($cert.Subject -ne $cert.Issuer) {
    Write-Host 'CA-issued certificate: configure the issuing CA trust on the controller, not just this leaf.'
} else {
    Write-Host 'Copy this public PEM to the controller using a trusted channel and verify its SHA-256.'
}
Write-Host 'Next: configure ca_cert on the controller and run winrm-check.'

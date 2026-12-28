#Requires -Version 5.1
# Read and test the pure address helpers without executing setup or modifying
# firewall/remoting state. Run with Windows PowerShell or PowerShell 7.
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$scriptPath = Join-Path $PSScriptRoot 'setup-winrm.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ($parseErrors | Out-String) }

foreach ($name in @('ConvertTo-ControllerAddresses', 'Test-TailscaleAddress')) {
    $functionAst = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $name
    }, $true)
    if (-not $functionAst) { throw "Missing helper: $name" }
    . ([scriptblock]::Create($functionAst.Extent.Text))
}

$single = @(ConvertTo-ControllerAddresses '192.0.2.10')
if ($single.Count -ne 1 -or $single[0] -ne '192.0.2.10') {
    throw 'Single-address compatibility failed.'
}
$multiple = @(ConvertTo-ControllerAddresses '192.0.2.10, 100.100.100.20, fd7a:115c:a1e0:0:0:0:0:20, 192.0.2.10')
if (($multiple -join ',') -ne '192.0.2.10,100.100.100.20,fd7a:115c:a1e0::20') {
    throw 'Multiple-address normalization failed.'
}
foreach ($invalid in @('', 'Any', '*', 'LocalSubnet', 'host.example', '0.0.0.0', '::', '127.0.0.1',
    '::1', '224.0.0.1', 'ff02::1', '255.255.255.255', '100.64.0.0/10',
    '100.100.100.20-100.100.100.21', '192.0.2.10,', '192.0.2.10,,100.100.100.20',
    '::ffff:127.0.0.1', 'fe80::1%12', '192.0.2.010', '192.0.2.10,Any')) {
    $rejected = $false
    try { ConvertTo-ControllerAddresses $invalid | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw "Invalid address accepted: $invalid" }
}
foreach ($allowed in @('100.64.0.1', '100.127.255.254', 'fd7a:115c:a1e0::20')) {
    if (-not (Test-TailscaleAddress $allowed)) { throw "Tailnet IP rejected: $allowed" }
}
foreach ($other in @('192.0.2.10', '100.63.255.255', '100.128.0.1', 'fd7a:115c:a1e1::20', '2001:db8::1')) {
    if (Test-TailscaleAddress $other) { throw "Non-tailnet IP accepted: $other" }
}
Write-Host 'WinRM controller address tests passed.'

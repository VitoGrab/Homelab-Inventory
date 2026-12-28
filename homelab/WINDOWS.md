# Remote Windows inventory (Stage 7)

Status: implemented for pilot validation. A real Windows WinRM session and
Microsoft account authentication must still be verified on the deployment.
No Windows settings are changed by the collector.

## Design

The controller uses PSRP over WinRM (pypsrp). The same Windows PowerShell
5.1 collector used for standalone reports runs in memory and returns YAML.
There is no remote script installation, temporary report, SSH fallback or
VM power operation. An authenticated identity probe checks the computer
name, elevated administrator token and, for guests, at least one configured
hypervisor MAC address. The report is verified again before atomic
replacement; failed targets keep their last successful report. Existing
standalone Windows reports retain their schema and filenames; a legacy
numeric instance ID can be upgraded to a scoped guest ID.

HTTPS on port 5986 with server certificate validation is the default.
NTLM is used for workgroup and explicitly qualified accounts. A verified
server certificate is mandatory for Microsoft accounts. HTTP on port 5985
is an explicit local-account-only option using NTLM message encryption;
it does not authenticate the server and is not recommended outside a
trusted, isolated management network. The collector does not use Basic,
CredSSP, certificate-validation bypass or credential fallback.

## Prepare a pilot Windows machine

From an elevated **Windows PowerShell 5.1** session, first inspect the
network profile and existing configuration:

```powershell
Get-NetConnectionProfile
Get-Service WinRM
winrm enumerate winrm/config/listener
Get-PSSessionConfiguration
```

If remoting is not configured, on a trusted Private or Domain network run:

```powershell
Enable-PSRemoting -Force
```

This enables remoting endpoints, starts the service and can enable HTTP
firewall rules. Review the existing inbound WinRM rules and restrict them
to the inventory controller's actual management IP and appropriate network
profile. Do not expose WinRM to the internet, guest networks or public
Wi-Fi; do not use SkipNetworkProfileCheck to bypass this review.

For HTTPS, preferably install a trusted CA-issued Server Authentication
certificate in LocalMachine/My matching the configured DNS name, then
run `winrm quickconfig -transport:https`. Verify the HTTPS listener and
its thumbprint. Trust the CA on the controller, or use the per-target
`ca_cert` PEM path. IP targets require an appropriate IP SAN.

For an isolated pilot without a private CA, an explicitly trusted
self-signed certificate can be tried instead. Only use this procedure if
there is no existing HTTPS listener. The hostname below must match the
controller's actual DNS target, and the controller IP placeholder must be
replaced before running the firewall command.

```powershell
$dns = $env:COMPUTERNAME
$cert = New-SelfSignedCertificate -DnsName $dns -Type SSLServerAuthentication -CertStoreLocation Cert:\LocalMachine\My
New-WSManInstance winrm/config/Listener -SelectorSet @{Transport='HTTPS';Address='*'} -ValueSet @{Hostname=$dns;CertificateThumbprint=$cert.Thumbprint}
New-NetFirewallRule -DisplayName 'Homelab WinRM HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5986 -RemoteAddress 'CONTROLLER_IP' -Profile Private
Export-Certificate -Cert $cert -FilePath "$env:TEMP\winrm-public.cer"
Get-FileHash "$env:TEMP\winrm-public.cer" -Algorithm SHA256
winrm enumerate winrm/config/listener
```

Copy **only the public certificate** to the controller using a trusted
channel, compare its SHA-256 with the value shown on the Windows console,
and convert it to PEM:

```bash
sha256sum winrm-public.cer
openssl x509 -inform DER -in winrm-public.cer -out winrm-host.pem
```

Configure `ca_cert` to point to this PEM. The path is relative to the
inventory YAML, or absolute. This is explicit trust of a verified
certificate, not disabled verification. If the TLS implementation rejects
the self-signed certificate, use a CA-issued certificate rather than
disabling validation. The self-signed approach still requires pilot testing.
Review and restrict any broader pre-existing WinRM firewall rules;
a new narrow rule does not override an existing broader allow rule.

## Configure accounts

Keep secrets in the existing gitignored `homelab/.env` (mode 0600) on
the controller, or its environment. Do not commit credentials.
Use separate prefixes for accounts and hosts when appropriate.

Local account (the collector expands the short username to HOST\\user):

```yaml
credentials: WINDOWS
winrm:
  scheme: https
  account: local
  ca_cert: winrm-host.pem
```

```dotenv
WINDOWS_USERNAME=inventory
WINDOWS_PASSWORD=
```

For an explicitly qualified local or AD account, use `account: explicit`
(the default), with the exact username in the credentials file, e.g.
`HOST\inventory` or `DOMAIN\user`. NTLM must be permitted by the
host/domain policy. Kerberos-only environments are not implemented yet.

Personal Microsoft account (experimental):

```yaml
credentials: WINDOWS_MSA
winrm:
  scheme: https
  account: microsoft
  ca_cert: winrm-host.pem
```

```dotenv
WINDOWS_MSA_USERNAME=user@example.com
WINDOWS_MSA_PASSWORD=
```

The client tries `MicrosoftAccount\user@example.com` using NTLM and the
actual account password, not a device PIN, Windows Hello biometric or
Microsoft OAuth access token. This is an authentication candidate, not
a guarantee that modern personal/passwordless accounts support remote
network logon. No alternative username or credentials are tried
automatically. If authentication fails, preserve Hello and MFA settings;
prefer a dedicated, unique local inventory account for unattended use.
An Entra ID account is not a personal Microsoft account.

For local-account transport testing only, the explicit configuration
`winrm: {scheme: http, account: local}` selects 5985 and mandatory NTLM
message encryption. Do not use shared cloud-account passwords for that test.

If access is denied after authentication, inspect the endpoint's session
permissions and elevated token. A member of Administrators may still have
a filtered network-logon token (remote UAC). Do not automatically set
LocalAccountTokenFilterPolicy, change UAC, enable Basic, enable
AllowUnencrypted or set TrustedHosts to '*'. Any exception to the
existing security policy warrants a separate administrator decision.
The current full collector requires an elevated token; a restricted JEA
endpoint would require separate least-privilege collector design.

## Run on the controller

From the tooling checkout root (adjust paths for your private deployment):

```bash
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python homelab/collect-inventory.py --config /path/to/inventory-targets.yaml winrm-check --host desktop01
.venv/bin/python homelab/collect-inventory.py --config /path/to/inventory-targets.yaml collect-windows --host desktop01
```

The same commands accept scoped guest identifiers (e.g. `lab-pve:102`).
Run `discover` first or pass `--refresh` to refresh hypervisor observations.
Only explicitly managed, enabled, cached running guests with verified
MACs are eligible. Without `--host`, all eligible Windows targets are
selected sequentially. Physical targets use `targets`; guest options use
`guests`. Set `expected_hostname` for an IP or DNS alias not matching the
Windows computer name. A guest without a known hostname can still be
verified by MAC if accessed by IP. Set `report_file` to retain a specific
existing report basename. Default paths are servers, workstations and
vms_lxcs beneath the configured output root.

Options include `collection_timeout` (seconds, default at least 180),
`no_docker: true`, `include_programs: true` (opt-in), and
`winrm.port` (overrides the scheme default).
The collector distinguishes missing credentials, TLS, authentication,
unreachable endpoint, timeout, privilege, identity and report errors.
The remote error payload is not logged because it can contain sensitive
information. Remote sessions are normally closed by the client; a hard
controller deadline can leave a read-only remote invocation running
until the server closes it. Per-user applications, mapped drives and
Docker Desktop may not be visible in the remoting session.

## Pilot acceptance

1. Check one running, explicitly selected target with verified TLS.
2. Confirm hostname, MAC for a VM, and administrator token.
3. Collect and compare the report with the standalone report.
4. Test Microsoft account authentication separately; record success or
   the actual failure status (no passwords).
5. Confirm failed authentication does not replace a report.
6. Only then consider Stage 7b (start/collect/restore initial power state).

References:
- [WinRM HTTPS setup](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/configure-winrm-for-https)
- [Creating an HTTPS listener](https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/new-wsmaninstance?view=powershell-5.1)
- [PowerShell remoting and WinRM security](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security)
- [Remote troubleshooting and UAC](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_troubleshooting?view=powershell-5.1)
- [Windows Hello PIN](https://support.microsoft.com/en-us/windows/security/change-or-reset-your-pin-in-windows)
- [pypsrp](https://github.com/jborean93/pypsrp)

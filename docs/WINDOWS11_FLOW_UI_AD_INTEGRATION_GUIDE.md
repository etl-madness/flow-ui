# Running `Flow-UI` on a Windows 11 Development Host with `Flow-API` & Active Directory Integration

This guide explains how to run **`Flow-UI` (Flow Builder Studio)** natively on a **Windows 11 development workstation** alongside `Flow-API` and (optionally) Flow Insights. It is the Windows 11 counterpart of [`FREEBSD_FLOW_UI_AD_INTEGRATION_GUIDE.md`](./FREEBSD_FLOW_UI_AD_INTEGRATION_GUIDE.md) and covers how to create every certificate and key needed on the desktop itself.

> **Development use only.** The certificates, keys and passwords created here are for a single dev machine. Do not copy them to shared or production hosts.

**Note:** Replace the placeholders below with your environment values:
- `EXAMPLE` / `EXAMPLE.COM` — your Active Directory NetBIOS domain / Kerberos realm.
- `DC1.EXAMPLE.com` — your Domain Controller.
- `C:\flow-dev` — the working folder used throughout this guide (any path works).

---

## 0. What changes compared with FreeBSD

| Topic | FreeBSD guide | Windows 11 dev host |
|---|---|---|
| Runtime | `pkg install dotnet krb5` | .NET 10 **SDK** via `winget` (you build and run from source) |
| Process manager | `rc.d` service `flow_ui` | `dotnet run` / published `flow-ui.exe`; optional Windows Service (Section 8) |
| Environment file | `/usr/local/etc/flow-ui/flow-ui.env` | `C:\flow-dev\flow-ui.env` loaded with `--env-file` |
| Kerberos config | `/etc/krb5.conf`, HTTP keytab (`ktpass`), `KRB5_KTNAME` | **Not needed.** Windows uses SSPI for HTTP Negotiate natively; no keytab, no `krb5.conf` |
| Browser Windows SSO | Needs SPN + keytab | Works with `http(s)://localhost` out of the box (NTLM via Negotiate). Kerberos by FQDN is optional and needs an SPN (Section 6) |
| Certificates | Supplied by admin | Generated locally with the PowerShell script in Section 3 |
| File permissions | `chown`/`chmod 0640` | `icacls` |
| AD LDAP / group resolution | Done by `Flow-API` | Done by `Flow-API` (unchanged) |

Flow-UI never validates AD passwords itself. Whatever the UI mode, `Flow-API` performs the authoritative AD checks and nested AD group resolution.

---

## 1. Prerequisites on Windows 11

1. **A Windows machine that can reach Active Directory.** For `WindowsCredentials` and browser SSO, join the PC to the domain, or be on VPN with DNS pointing at the domain. A workgroup PC cannot produce `EXAMPLE\user` identities for SSO.
2. **`Flow-API` running and healthy** (default port `:5180` as in the FreeBSD guide). Configure its AD integration per the Flow-API setup guide for your platform, then verify:
   ```powershell
   curl.exe -s http://localhost:5180/api/v1/health
   ```
3. **Install tooling** (PowerShell 7 is recommended; Windows PowerShell 5.1 also works for the certificate script):
   ```powershell
   winget install --id Microsoft.DotNet.SDK.10 -e
   winget install --id Git.Git -e
   winget install --id Microsoft.PowerShell -e   # optional
   dotnet --list-sdks
   ```
4. **Verify domain connectivity** (replace names):
   ```powershell
   nltest /dsgetdc:EXAMPLE.COM
   Test-NetConnection dc1.EXAMPLE.com -Port 389     # or 636 for LDAPS
   whoami /upn
   ```
5. **Create the working folder:**
   ```powershell
   New-Item -ItemType Directory -Force C:\flow-dev | Out-Null
   ```

---

## 2. Choose a run mode

| Mode | Use when | TLS needed? |
|---|---|---|
| **A. Plain HTTP on localhost** | Fastest start; ApiBasic / WindowsCredentials / browser SSO via `localhost` | No |
| **B. HTTPS + mTLS** | Flow-API and/or Flow Insights require TLS and client certificates (the production-like setup) | Yes (Section 3) |

You can begin with Mode A and add Mode B later. Section 3 is only required for Mode B and for the SSO assertion keys in Section 6.

---

## 3. Create certificates and keys on the Windows host

Flow-UI uses three independent sets of TLS material. They are deliberately separate:

| Purpose | Flow-UI setting(s) | Created by |
|---|---|---|
| Flow-UI → **Flow-API** TLS trust + mTLS client cert | `FLOW_API_CA_CERT_PATH`, `FLOW_API_CLIENT_CERT_PATH` (+ `_KEY_PATH`, `_PASSWORD`) | `api\` output of the script |
| Flow-UI → **Flow Insights** TLS trust + mTLS client cert | `FLOW_INSIGHTS_CA_CERT_PATH`, `FLOW_INSIGHTS_CLIENT_CERT_PATH` (+ `_KEY_PATH`, `_PASSWORD`) | `insights\` output of the script |
| Browser → **Flow-UI** HTTPS listener | `FLOW_UI_CERT_PATH`, `FLOW_UI_CERT_PASSWORD` | `ui\` output of the script |
| Flow-UI → Flow-API **SSO assertion signing** (ES256) | `FLOW_UI_SSO_PRIVATE_KEY_FILE`, `FLOW_UI_SSO_KEY_ID` | `Flow-API.exe -gen-sso-keys` (Section 6) |

The Insights settings never fall back to the `FLOW_API_*` certificates: if they are unset, Flow-UI uses the Windows trust store and presents no client certificate to Insights.

### 3.1 Run the certificate script

The script below uses only the built-in Windows PKI cmdlets (`New-SelfSignedCertificate`, `Export-PfxCertificate`). No OpenSSL is required. It is also available as a standalone file, `New-FlowDevCerts.ps1`.

```powershell
# Allow the script for this session only
Set-ExecutionPolicy -Scope Process Bypass
.\New-FlowDevCerts.ps1 -OutDir C:\flow-dev\certs
```

<details>
<summary>New-FlowDevCerts.ps1</summary>

```powershell
<#
.SYNOPSIS
    Creates DEV-ONLY private CAs and TLS / mTLS certificates for Flow-UI, Flow-API and Flow Insights
    on a Windows 11 development host. Uses only built-in Windows PowerShell (PKI module); no OpenSSL needed.

.DESCRIPTION
    For each target (api, insights, ui) a separate private CA is created, so the Insights certificates are
    never issued by (or trusted through) the FlowAPI CA.

      api / insights : ca.pem, ca.pfx, server.pfx, client.pfx
      ui             : ca.pem, ca.pfx, server.pfx           (browser -> Flow-UI HTTPS)

    ca.pem      Public CA certificate (PEM). Used for FLOW_API_CA_CERT_PATH / FLOW_INSIGHTS_CA_CERT_PATH.
    ca.pfx      CA certificate + PRIVATE KEY. Needed only to issue more certificates later. Keep private.
    server.pfx  Server certificate + key for the API / Insights / UI listener.
    client.pfx  mTLS client certificate + key presented by Flow-UI to the API / Insights.

    Certificates are removed from the Windows certificate store after export, so the files are the only copies.

.EXAMPLE
    .\New-FlowDevCerts.ps1
    .\New-FlowDevCerts.ps1 -OutDir C:\flow-dev\certs -Targets api,insights -Years 1
#>
[CmdletBinding()]
param(
    [string]$OutDir = 'C:\flow-dev\certs',
    [ValidateSet('api', 'insights', 'ui')]
    [string[]]$Targets = @('api', 'insights', 'ui'),
    [ValidateRange(1, 5)]
    [int]$Years = 2,
    [securestring]$PfxPassword
)

$ErrorActionPreference = 'Stop'

if (-not $PfxPassword) {
    $PfxPassword = Read-Host 'Password to protect the exported .pfx files' -AsSecureString
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# Restrict the output folder to the current user (private keys live here).
icacls $OutDir /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F" | Out-Null

$hostName = $env:COMPUTERNAME.ToLowerInvariant()
$fqdn = if ($env:USERDNSDOMAIN) { "$hostName.$($env:USERDNSDOMAIN)".ToLowerInvariant() } else { $hostName }
$names = @('localhost', $hostName, $fqdn) | Select-Object -Unique
$sanExt = '2.5.29.17={text}' + (($names | ForEach-Object { "DNS=$_" }) -join '&') + '&IPAddress=127.0.0.1'

function New-DevCa([string]$Name) {
    New-SelfSignedCertificate -Type Custom -Subject "CN=$Name" `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy Exportable `
        -KeyUsage CertSign, CRLSign, DigitalSignature `
        -TextExtension @('2.5.29.19={critical}{text}CA=true&pathlength=0') `
        -NotAfter (Get-Date).AddYears(5) -CertStoreLocation Cert:\CurrentUser\My
}

function New-DevLeaf($Ca, [string]$Subject, [ValidateSet('server', 'client')][string]$Kind) {
    $ext = @()
    if ($Kind -eq 'server') {
        $ext += '2.5.29.37={text}1.3.6.1.5.5.7.3.1'   # serverAuth
        $ext += $sanExt
    }
    else {
        $ext += '2.5.29.37={text}1.3.6.1.5.5.7.3.2'   # clientAuth
    }
    New-SelfSignedCertificate -Type Custom -Subject $Subject -Signer $Ca `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy Exportable `
        -KeyUsage DigitalSignature, KeyEncipherment -TextExtension $ext `
        -NotAfter (Get-Date).AddYears($Years) -CertStoreLocation Cert:\CurrentUser\My
}

function Export-CertPem($Cert, [string]$Path) {
    $b64 = [Convert]::ToBase64String($Cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
    "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n" | Set-Content -Path $Path -Encoding ascii -NoNewline
}

foreach ($t in $Targets) {
    $dir = Join-Path $OutDir $t
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $created = @()
    $ca = New-DevCa "Flow $t DEV CA"
    $created += $ca
    Export-CertPem $ca (Join-Path $dir 'ca.pem')
    Export-PfxCertificate -Cert $ca -FilePath (Join-Path $dir 'ca.pfx') -Password $PfxPassword | Out-Null

    $server = New-DevLeaf $ca "CN=flow-$t-server" 'server'
    $created += $server
    Export-PfxCertificate -Cert $server -FilePath (Join-Path $dir 'server.pfx') -Password $PfxPassword | Out-Null

    if ($t -ne 'ui') {
        $client = New-DevLeaf $ca "CN=flow-ui-to-$t-client" 'client'
        $created += $client
        Export-PfxCertificate -Cert $client -FilePath (Join-Path $dir 'client.pfx') -Password $PfxPassword | Out-Null
    }

    # Remove from the Windows store; the exported files are now the only copies.
    foreach ($c in $created) { Remove-Item -Path "Cert:\CurrentUser\My\$($c.Thumbprint)" -Force }

    Write-Host "[$t] wrote:" -ForegroundColor Green
    Get-ChildItem $dir | ForEach-Object { Write-Host "    $($_.FullName)" }
}

Write-Host ''
Write-Host 'Server certificate names (SAN): ' ($names -join ', '), '127.0.0.1'
Write-Host 'Dev only: do not reuse these certificates outside this machine.' -ForegroundColor Yellow
```

</details>

Output layout:

```text
C:\flow-dev\certs\
  api\       ca.pem  ca.pfx  server.pfx  client.pfx
  insights\  ca.pem  ca.pfx  server.pfx  client.pfx
  ui\        ca.pem  ca.pfx  server.pfx
```

| File | Contents | Used by |
|---|---|---|
| `ca.pem` | Public CA certificate, **PEM** (Flow-UI requires PEM for CA bundles) | `FLOW_*_CA_CERT_PATH` on Flow-UI; also give it to the API/Insights as the **client-CA** they trust for mTLS |
| `server.pfx` | Server certificate + private key | The listener of Flow-API / Flow Insights / Flow-UI |
| `client.pfx` | Client certificate + private key (EKU `clientAuth`) | `FLOW_API_CLIENT_CERT_PATH` / `FLOW_INSIGHTS_CLIENT_CERT_PATH` (+ `*_PASSWORD`) |
| `ca.pfx` | CA certificate **with private key** | Only to issue additional certificates later; keep it private |

Server certificates carry the names `localhost`, the short computer name, the machine FQDN (if domain-joined) and `127.0.0.1` in their Subject Alternative Names, so `https://localhost:...` validates.

### 3.2 Trust the Flow-UI browser certificate (Mode B only)

So the browser accepts the UI's HTTPS certificate, trust the UI dev CA for your user (Windows shows a confirmation prompt):

```powershell
Import-Certificate -FilePath C:\flow-dev\certs\ui\ca.pem -CertStoreLocation Cert:\CurrentUser\Root
```

Flow-UI's connections to the API and Insights do **not** need the Windows trust store: they validate server certificates against `FLOW_API_CA_CERT_PATH` / `FLOW_INSIGHTS_CA_CERT_PATH`.

> **Alternative for the UI listener only:** `dotnet dev-certs https --trust` installs and trusts the ASP.NET Core development certificate. Kestrel uses it automatically when `FLOW_UI_CERT_PATH` is not set. If you use mTLS, set `FLOW_UI_CERT_PATH` anyway (see the warning in Section 5).

### 3.3 Configure the API and Insights servers for the certificates

The server side is configured in Flow-API and Flow Insights, not Flow-UI:

- Install `api\server.pfx` / `insights\server.pfx` as the TLS server certificate for each service (use that service's own TLS settings; consult its documentation for exact variable names).
- For mTLS, configure each service to **require client certificates** and trust the matching `ca.pem` (`api\ca.pem` for Flow-API, `insights\ca.pem` for Insights) as its client-certificate CA.

### 3.4 Inspect and verify

```powershell
# Show the certificates inside a PFX
Get-PfxData -FilePath C:\flow-dev\certs\api\client.pfx -Password (Read-Host -AsSecureString) |
    Select-Object -ExpandProperty EndEntityCertificates |
    Format-List Subject, Issuer, NotAfter, EnhancedKeyUsageList, DnsNameList

# Test mTLS to the API with curl (curl.exe ships with Windows 11; PFX via schannel)
curl.exe --cacert C:\flow-dev\certs\api\ca.pem --cert C:\flow-dev\certs\api\client.pfx:YOUR_PFX_PASSWORD https://localhost:5180/api/v1/health
```

If `curl.exe --cert file.pfx` is unsupported by your curl build, test through Flow-UI itself (Section 5) and check the Flow-API log for the client certificate subject.

### 3.5 Renewing

The script issues leaf certificates valid for `-Years` (default 2) and CAs for 5 years. To rotate, delete the target folder and re-run the script for that target, then restart Flow-UI and the corresponding service.

---

## 4. Configure `Flow-API` for Windows / AD Authentication

Same as the FreeBSD guide: when a user signs in with Active Directory credentials (`WindowsCredentials`) or browser SSO (`Windows`), Flow-UI forwards the login or a signed SSO assertion to `Flow-API`, which does the AD password and group checks.

No shared proxy secret is required. For `FLOW_UI_AUTH_MODE=Windows`, Flow-API must also hold the **SSO public key** (Section 6). Restart Flow-API after any change.

> For normal `WindowsCredentials` login, Flow-UI needs no `AD_USER`, `AD_PASSWORD`, `KRB5CCNAME` or `KRB5_KTNAME`. Those Kerberos items are not used at all on Windows.

---

## 5. Build and run Flow-UI

### 5.1 Create the environment file

Create `C:\flow-dev\flow-ui.env` (`KEY=VALUE` lines). Use **forward slashes** in paths to avoid any backslash-escaping ambiguity.

**Mode A: plain HTTP on localhost**

```dotenv
ASPNETCORE_ENVIRONMENT="Development"

# Listen address (HTTP, localhost only)
FLOW_UI_SCHEME="http"
FLOW_UI_HOST="localhost"
FLOW_UI_PORT="5185"

# Companion Flow-API on this PC
FLOW_API_URL="http://localhost:5180"

# Optional Flow Insights (default http://localhost:8081)
# FLOW_INSIGHTS_API_URL="http://localhost:8081"

# ApiBasic            — API users (dbo.flow_api_users)
# WindowsCredentials  — AD username + password (validated by Flow-API)
# Windows             — Browser Windows SSO (Section 6)
FLOW_UI_AUTH_MODE="WindowsCredentials"

# Used to turn Kerberos UPNs (user@EXAMPLE.COM) into EXAMPLE\user
AD_DOMAIN="EXAMPLE"
AD_REALM="EXAMPLE.COM"
```

**Mode B: HTTPS with mTLS to Flow-API and Flow Insights**

```dotenv
ASPNETCORE_ENVIRONMENT="Development"

# Flow-UI HTTPS listener (browser -> UI)
FLOW_UI_SCHEME="https"
FLOW_UI_HOST="localhost"
FLOW_UI_PORT="5185"
FLOW_UI_CERT_PATH="C:/flow-dev/certs/ui/server.pfx"
FLOW_UI_CERT_PASSWORD="YOUR_PFX_PASSWORD"

# Flow-UI -> Flow-API (TLS + mTLS)
FLOW_API_URL="https://localhost:5180"
FLOW_API_CA_CERT_PATH="C:/flow-dev/certs/api/ca.pem"
FLOW_API_CLIENT_CERT_PATH="C:/flow-dev/certs/api/client.pfx"
FLOW_API_CLIENT_CERT_PASSWORD="YOUR_PFX_PASSWORD"

# Flow-UI -> Flow Insights (its OWN CA and client cert; never the FLOW_API_* ones)
FLOW_INSIGHTS_API_URL="https://localhost:8081"
FLOW_INSIGHTS_CA_CERT_PATH="C:/flow-dev/certs/insights/ca.pem"
FLOW_INSIGHTS_CLIENT_CERT_PATH="C:/flow-dev/certs/insights/client.pfx"
FLOW_INSIGHTS_CLIENT_CERT_PASSWORD="YOUR_PFX_PASSWORD"

FLOW_UI_AUTH_MODE="WindowsCredentials"
AD_DOMAIN="EXAMPLE"
AD_REALM="EXAMPLE.COM"
```

> **Always set `FLOW_UI_CERT_PATH` when using mTLS.** If it is unset, Flow-UI falls back to `FLOW_API_CLIENT_CERT_PATH` as the HTTPS *server* certificate for Kestrel. That certificate has the `clientAuth` usage only, so browsers will reject it.

For `.pem` certificates instead of `.pfx`, also set the matching `*_CLIENT_KEY_PATH` (and the password if the key is encrypted). The script produces `.pfx` files, which need no key path.

Restrict the file to your user (it contains passwords):

```powershell
icacls C:\flow-dev\flow-ui.env /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(R,W)"
```

### 5.2 Run from source

From the Flow-UI repository root (the folder containing `FlowUI.csproj`):

```powershell
dotnet run -- --env-file C:\flow-dev\flow-ui.env
```

Or set the file once for the shell session:

```powershell
$env:FLOW_UI_ENV_FILE = 'C:\flow-dev\flow-ui.env'
dotnet run
```

To run with hot reload while editing Razor pages:

```powershell
dotnet watch run -- --env-file C:\flow-dev\flow-ui.env
```

To run a published build instead:

```powershell
dotnet publish -c Release -o C:\flow-dev\flow-ui-bin
C:\flow-dev\flow-ui-bin\FlowUI.exe --env-file C:\flow-dev\flow-ui.env
```

Open `http://localhost:5185` (Mode A) or `https://localhost:5185` (Mode B) and sign in with either:

- **API Basic (`ApiBasic`)**: any user in `dbo.flow_api_users`, or
- **Windows / AD Credentials (`WindowsCredentials`)**: `EXAMPLE\username` or `username@EXAMPLE.COM` + AD password, for an account whose user or AD group is registered in `dbo.flow_api_users` / `dbo.flow_pipeline_acl`.

### 5.3 Verify

```powershell
curl.exe -I http://localhost:5185           # Mode A
curl.exe --cacert C:\flow-dev\certs\ui\ca.pem -I https://localhost:5185   # Mode B
curl.exe -s http://localhost:5180/api/v1/health
```

Flow-UI prints one of these lines at startup:
`FlowUI HTTPS: using server certificate '...'` (your `FLOW_UI_CERT_PATH` was loaded), or a message that none is configured (Kestrel then needs the ASP.NET Core dev certificate for any `https` URL).

---

## 6. Optional: Passwordless Browser Windows SSO (`FLOW_UI_NEGOTIATE_SSO=true`)

On Windows, Flow-UI's HTTP Negotiate (SPNEGO) works through the operating system's SSPI. **There is no keytab, no `ktpass`, no `krb5.conf` and no `KRB5_KTNAME`.** What you do need is the ES256 keypair that Flow-UI uses to sign the short-lived assertion it sends to Flow-API (`/api/v1/auth/sso-exchange`).

### 6.1 Generate the SSO assertion keypair

Run Flow-API's own generator (this produces the key format Flow-API expects):

```powershell
cd C:\flow-dev
.\Flow-API.exe -gen-sso-keys
```

Move the generated private key to Flow-UI and the public key to Flow-API, then lock the private key down:

```powershell
New-Item -ItemType Directory -Force C:\flow-dev\sso | Out-Null
Move-Item .\sso-private.pem C:\flow-dev\sso\sso-private.pem
icacls C:\flow-dev\sso\sso-private.pem /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(R)"
# Copy sso-public.pem to the location Flow-API reads FLOW_UI_SSO_PUBLIC_KEY_FILE from
```

Flow-UI side (`C:\flow-dev\flow-ui.env`):

```dotenv
FLOW_UI_AUTH_MODE="Windows"
FLOW_UI_NEGOTIATE_SSO="true"
FLOW_UI_SSO_KEY_ID="ui1-2026"
FLOW_UI_SSO_PRIVATE_KEY_FILE="C:/flow-dev/sso/sso-private.pem"
```

Flow-API side (its own environment file):

```dotenv
FLOW_UI_SSO_PUBLIC_KEY_FILE="C:/flow-dev/sso/sso-public.pem"
# If you set FLOW_UI_SSO_KEY_ID, use the matching key ring on the API instead:
# FLOW_UI_SSO_PUBLIC_KEYS_FILE="..."
```

Restart both services after changing keys.

> *Fallback without Flow-API's generator:* any P-256 EC key in PEM works for signing on the UI side, for example `openssl ecparam -name prime256v1 -genkey -noout -out sso-private.pem` and `openssl ec -in sso-private.pem -pubout -out sso-public.pem` (`winget install ShiningLight.OpenSSL.Light`). Confirm Flow-API accepts that public-key format before relying on it.

### 6.2 Use it

1. Browse to **`http://localhost:5185`** (or `https://localhost:5185`). `localhost` is in the Windows *Local Intranet* zone by default, so Edge and Chrome send your Windows identity automatically.
2. Click **🪟 Browser Windows SSO** on the login screen. Flow-UI challenges at `/auth/negotiate`, converts `user@EXAMPLE.COM` to `EXAMPLE\user` using `AD_DOMAIN`/`AD_REALM`, and signs the assertion with your key.

With `localhost`, Windows negotiates **NTLM**, which is fine for development.

### 6.3 Optional: Kerberos via an FQDN

If you must test real Kerberos (for example `http://myPC.EXAMPLE.com:5185`):

- Kestrel runs **as your user account**, but Kerberos tickets for `HTTP/myPC.EXAMPLE.com` are encrypted for whichever account holds that SPN (normally the computer account via `HOST/`). A process running as your user cannot decrypt them, so the browser loops on `401`.
- To make it work, register the SPN on the account that runs Flow-UI (needs rights to modify that AD object):
  ```powershell
  setspn -S HTTP/myPC.EXAMPLE.com EXAMPLE\yourusername
  setspn -L EXAMPLE\yourusername
  ```
- Add `http://myPC.EXAMPLE.com:5185` to the browser's Local Intranet zone, then sign out and in again (or run `klist purge`) to get a fresh ticket.
- Simplest alternative: keep using `localhost` (NTLM) for day-to-day development, and test Kerberos on a shared host running Flow-UI under a service account with an HTTP SPN.

---

## 7. Flow Insights and reporting roles

When Flow Insights is enabled (`FLOW_INSIGHTS_API_URL`), every login provider forwards the FlowAPI session Bearer token to Insights, and logout clears it.

Reporting roles are mapped from the authenticated FlowAPI permission:

| FlowAPI permission | Flow Insights role | What the UI shows |
|---|---|---|
| `all` (admin) | `insights_admin` | Dashboards + create controls |
| any other active user | `insights_viewer` | Dashboards, read-only |

The Insights API must itself enforce `insights_admin` on writes and must accept the FlowAPI session JWT. Hiding controls in the UI is not an access control.

---

## 8. Optional: Run Flow-UI as a Windows Service

Normally unnecessary on a development workstation. Flow-UI includes Windows Service hosting (`--service-name`, default `FlowUI`).

From an **elevated** PowerShell, after `dotnet publish -c Release -o C:\flow-dev\flow-ui-bin`:

```powershell
New-Service -Name FlowUI -DisplayName 'Flow-UI (dev)' `
  -BinaryPathName '"C:\flow-dev\flow-ui-bin\FlowUI.exe" --service-name FlowUI --env-file C:\flow-dev\flow-ui.env' `
  -StartupType Manual
Start-Service FlowUI
Get-Service FlowUI
```

Notes:
- A service runs as `LocalSystem` by default, which has no interactive user identity and can't read your per-user `Cert:\CurrentUser` store or your files. Set `-Credential` to your account (or a dedicated service account) and ensure it can read `C:\flow-dev`.
- Browser Negotiate SSO under a service account on an FQDN needs an `HTTP/` SPN on that account (Section 6.3).
- Remove with `Stop-Service FlowUI; sc.exe delete FlowUI`.

---

## 9. Troubleshooting Common Windows Issues

1. **`The listen URL isn't what I configured` / the site isn't reachable:**
   - Flow-UI only applies `FLOW_UI_SCHEME`/`HOST`/`PORT` when `FLOW_UI_PORT` is set and `ASPNETCORE_URLS` is **not** set. Remove a stale `ASPNETCORE_URLS` (`Remove-Item Env:ASPNETCORE_URLS`) or set it explicitly.
   - Check the port: `netstat -ano | findstr :5185`.

2. **The env file seems ignored:**
   - Pass it explicitly: `dotnet run -- --env-file C:\flow-dev\flow-ui.env` (note the `--` before the app arguments).
   - If a setting doesn't take effect, check for a conflicting value already set in your shell (`Get-ChildItem Env:FLOW_*`) and clear it with `Remove-Item Env:NAME`.

3. **Browser shows `NET::ERR_CERT_AUTHORITY_INVALID` for the UI:**
   - Import `certs\ui\ca.pem` into `Cert:\CurrentUser\Root` (Section 3.2), or use `dotnet dev-certs https --trust`, and restart the browser.
   - Use a name that is in the certificate: `localhost`, the computer name, or its FQDN, not an arbitrary alias.

4. **`The remote certificate is invalid` / `PartialChain` when Flow-UI calls the API or Insights:**
   - `FLOW_API_CA_CERT_PATH` / `FLOW_INSIGHTS_CA_CERT_PATH` must point to the CA **that issued that server's certificate**, in **PEM** format. Do not point Insights at the API CA or vice versa.
   - The URL host must match a certificate SAN (`localhost` and your computer name are included by the script).
   - Name mismatches are never accepted by Flow-UI's custom CA validation, only chain errors against your CA.

5. **mTLS: the connection is rejected, or the server logs no client certificate:**
   - Use the `.pfx` produced by the script (`FLOW_*_CLIENT_CERT_PATH` + `FLOW_*_CLIENT_CERT_PASSWORD`). A wrong PFX password fails at startup.
   - Confirm the server is configured to trust the matching CA for client certificates (Section 3.3) and that the cert's usage is `clientAuth` (`client.pfx`, not `server.pfx`).
   - Check Flow-UI is not using the API client cert for Insights: Insights must have its own `FLOW_INSIGHTS_CLIENT_CERT_PATH`.

6. **Browser rejects the UI certificate with `ERR_SSL_VERSION_OR_CIPHER_MISMATCH` or shows the client cert as the server cert:**
   - `FLOW_UI_CERT_PATH` is not set, so Kestrel is using `FLOW_API_CLIENT_CERT_PATH`. Set `FLOW_UI_CERT_PATH` to `ui\server.pfx`.

7. **`401 Unauthorized` or `Could not authenticate Windows identity with Flow-API`:**
   - Verify the AD user (e.g. `EXAMPLE\FUSER1`) or one of their AD groups is registered and active (`is_active = 1`) in `dbo.flow_api_users`, or has rules in `dbo.flow_pipeline_acl`.
   - Confirm `FLOW_API_URL` is correct and Flow-API is reachable from this PC.

8. **`A Windows password is required to sign in as a different account`:**
   - Expected security check when browser SSO is active and a different username is typed without a password. Enter that account's password, or switch the provider to `WindowsCredentials`.

9. **Browser SSO never signs in (login page returns, or a credentials prompt appears):**
   - Check you used `localhost` or a name in the Local Intranet zone (`inetcpl.cpl` → Security → Local intranet → Sites).
   - `whoami` must show a domain account (`EXAMPLE\you`). A local account (`PCNAME\you`) is not an AD identity.
   - `FLOW_UI_NEGOTIATE_SSO` must not be `false`/`0`/`no`/`off` (it defaults to enabled).

10. **`Browser Windows SSO session is not active` or the SSO exchange fails after Negotiate succeeds:**
    - Confirm `FLOW_UI_SSO_PRIVATE_KEY_FILE` (or `FLOW_UI_SSO_PRIVATE_KEY`) is set and readable by the account running Flow-UI.
    - Confirm the matching public key is configured on Flow-API (`FLOW_UI_SSO_PUBLIC_KEY[_FILE]`), and if you use `FLOW_UI_SSO_KEY_ID`, that the API holds the key ring entry for that ID.
    - Make sure the PC clock is in sync with the domain (`w32tm /query /status`); assertions live only 30 seconds.
    - Restart both services after changing SSO keys.

11. **Kerberos by FQDN loops on `401`:** the SPN is not on the account running Flow-UI. See Section 6.3, or use `localhost`.

12. **Useful diagnostics:**
    ```powershell
    klist                          # your Kerberos tickets
    klist purge                    # force new tickets
    nltest /dsgetdc:EXAMPLE.COM    # reachable domain controller
    whoami /upn ; whoami /groups   # your identity and groups
    dotnet dev-certs https --check --trust
    Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like '*Flow*'
    ```

---

## 10. Security notes for the dev setup

- `*.pfx` files and `flow-ui.env` hold private keys and passwords. Keep them under `C:\flow-dev` with user-only permissions and never commit them to Git (add `C:\flow-dev` outside the repository, or the patterns `*.pfx`, `*.pem`, `*.env` to `.gitignore`).
- The dev CAs sign only for this machine; never import them into other machines' trust stores.
- Use a different PFX password from your real credentials.
- Prefer `WindowsCredentials` or `ApiBasic` on shared dev servers so every user enters their own credentials; reserve browser SSO for your own workstation.
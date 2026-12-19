# Running `FlowUI` on FreeBSD with `FlowAPI` & Active Directory Integration

This guide explains how to run **`FlowUI` (Flow Builder Studio)** natively on FreeBSD alongside **`FlowAPI`** configured per [`FlowAPI/docs/FREEBSD_API_AD_INTEGRATION_GUIDE.md`](../FlowAPI/docs/FREEBSD_API_AD_INTEGRATION_GUIDE.md), both interactively in a shell and as the FreeBSD `rc.d` background service (`flow_ui`).

Testing was performed on FreeBSD 15.x (`amd64`).

**Note:** Replace the placeholders below with your actual environment values (matching your `FlowAPI` setup):
- Replace `EXAMPLE` and `EXAMPLE.COM` with your Active Directory NetBIOS domain and Kerberos realm.
- Replace `DC1.EXAMPLE.com` with your Active Directory Domain Controller hostname.
- Replace `SVC_FLOW_API` with your AD service account (if used).

---

## 1. Prerequisites on FreeBSD

1. **`FlowAPI` running on FreeBSD** (default port `:5180` in `FREEBSD_API_AD_INTEGRATION_GUIDE.md`) and healthy:
   ```sh
   curl -s http://localhost:5180/api/v1/health
   ```
2. **Install the `.NET 10` runtime** via `pkg`:
   - On FreeBSD, the `flow-ui` package publishes as a framework-dependent `.NET 10` application and requires the FreeBSD `dotnet` package.
   - `FlowUI` uses a 100% pure-C# LDAPv3 client (`Novell.Directory.Ldap.NETStandard`), so no native `libldap` or `openldap26-client` package is required for `FlowUI` itself.
   ```sh
   sudo pkg install dotnet krb5
   ```
3. **Verify `/etc/krb5.conf` and DNS/network reachability** to `DC1.EXAMPLE.com` (TCP `389` for LDAP, or `636` for LDAPS) as configured in Section 2 of `FREEBSD_API_AD_INTEGRATION_GUIDE.md`.

---

## 2. Configure `FlowAPI` for Windows / AD Authentication

When users sign in to `FlowUI` with Active Directory credentials (`WindowsCredentials` or `Windows`), `FlowUI` sends the login or SSO assertion to `FlowAPI`. `FlowAPI` performs the authoritative AD password and account checks and nested AD group resolution.

No shared proxy secret is required. Optionally, configure `FLOW_AUTO_HOST_ALLOWED_HOSTS` if remote Docker hosts or Kubernetes clusters with rotating IPs call `FlowAPI` using `__AUTO_HOST__`:
```dotenv
# Optional: allow __AUTO_HOST__ from remote Docker/Kubernetes hosts (IPs, CIDRs, FQDNs re-resolved every 60s, *.domain.com PTR, or "*")
# FLOW_AUTO_HOST_ALLOWED_HOSTS="172.16.0.0/12,flowui.k8s.EXAMPLE.com,*.k8s.EXAMPLE.com"
```

Then restart `flow_api`:
```sh
sudo service flow_api restart
```

> **Note:** For normal `WindowsCredentials` login, `FlowUI` does **not** need `AD_USER`, `AD_PASSWORD`, `KRB5CCNAME`, or `KRB5_KTNAME`. Kerberos SQL Server authentication and GSSAPI LDAP service tickets are handled exclusively by `FlowAPI`. `KRB5_KTNAME` is required only when Browser Negotiate SSO is enabled, and it points to the UI's separate `HTTP/flowui...` keytab. See [`ENVIRONMENT_VARIABLES.md`](../ENVIRONMENT_VARIABLES.md) for the full variable breakdown.

---

## 3. Build or Install the FreeBSD `flow-ui` Package

Build the `.pkg` directly on FreeBSD from the `flowUI` repository root:
```sh
FREEBSD_MAJOR=15 sh ./packaging/scripts/build-freebsd-pkg.sh amd64
```

Install the generated package (creates the unprivileged `flowui` user/group, `/opt/flow-ui`, `/usr/local/etc/rc.d/flow_ui`, `/var/db/flow-ui`, `/var/log/flow-ui`, and seeds `/usr/local/etc/flow-ui/flow-ui.env`):
```sh
sudo pkg add ./packaging/dist/flow-ui-*-freebsd-amd64.pkg
```

---

## 4. Option A: Interactive Execution in a FreeBSD Shell

Useful for initial testing before enabling the `rc.d` service:

```sh
export ASPNETCORE_ENVIRONMENT="Production"
export ASPNETCORE_URLS="http://0.0.0.0:5185"
export FLOW_API_URL="http://localhost:5180"

# Default login provider: ApiBasic (API users) or WindowsCredentials (AD username + password via LDAP)
export FLOW_UI_AUTH_MODE="WindowsCredentials"

# Active Directory LDAP settings for validating AD passwords & resolving AD groups on FreeBSD
export AD_DC_HOST="dc1.EXAMPLE.com"
export AD_DOMAIN="EXAMPLE"
export AD_REALM="EXAMPLE.COM"
export AD_LDAP_BASE_DN="DC=EXAMPLE,DC=com"

/opt/flow-ui/bin/flow-ui
```

Open `http://<freebsd-host>:5185` in your browser and sign in with either:
- **API Basic (`ApiBasic`)**: any user in `dbo.flow_api_users`, or
- **Windows / AD Credentials (`WindowsCredentials`)**: any Active Directory account (`EXAMPLE\username` or `username@EXAMPLE.com` + AD password) whose user or AD group is registered in `dbo.flow_api_users` / `dbo.flow_pipeline_acl`.

---

## 5. Option B: FreeBSD `rc.d` Background Service (`flow_ui`)

### Step 1: Configure `/usr/local/etc/flow-ui/flow-ui.env`

Edit `/usr/local/etc/flow-ui/flow-ui.env`:

```dotenv
# ==============================================================================
# ETL Madness FlowUI — FreeBSD Service Environment Configuration
# ==============================================================================
ASPNETCORE_ENVIRONMENT="Production"

# Bind address (use http://127.0.0.1:5185 if terminating TLS in nginx/Caddy/HAProxy)
ASPNETCORE_URLS="http://0.0.0.0:5185"

# Companion FlowAPI running on the same FreeBSD host (port 5180)
FLOW_API_URL="http://localhost:5180"

# Default UI authentication mode:
#   ApiBasic           — Interactive API BasicAuth login (users can still switch to AD at login)
#   WindowsCredentials — Interactive Active Directory username + password (recommended for AD)
FLOW_UI_AUTH_MODE="WindowsCredentials"

# Active Directory LDAP settings for validating AD passwords & group lookups on FreeBSD
AD_DC_HOST="dc1.EXAMPLE.com"
AD_DOMAIN="EXAMPLE"
AD_REALM="EXAMPLE.COM"
AD_LDAP_BASE_DN="DC=EXAMPLE,DC=com"
# AD_LDAP_PORT="389"   # Set to 636 for LDAPS

# Required only for Browser Negotiate SSO (FLOW_UI_AUTH_MODE=Windows):
# FLOW_UI_SSO_KEY_ID="ui1-2026"
# FLOW_UI_SSO_PRIVATE_KEY_FILE="/usr/local/etc/flow-ui/sso-private.pem"

```

> **Security Note (`Windows` vs `WindowsCredentials` on Multi-User FreeBSD Servers):**
> - Use **`WindowsCredentials`** (or `ApiBasic`) for shared FreeBSD hosts so every browser user must enter their own AD username and password.
> - To offer **both** Multi-user login (`ApiBasic` / `WindowsCredentials`) **and** passwordless `Windows Integrated Identity` SSO for a dedicated service account (e.g., `EXAMPLE\SVC_FLOW_UI`), set `FLOW_WINDOWS_USER="EXAMPLE\SVC_FLOW_UI"` in `/usr/local/etc/flow-ui/flow-ui.env` and register `EXAMPLE\SVC_FLOW_UI` in `dbo.flow_api_users`.

Lock down permissions on the environment file:
```sh
sudo chown root:flowui /usr/local/etc/flow-ui/flow-ui.env
sudo chmod 0640 /usr/local/etc/flow-ui/flow-ui.env
```

### Step 2: Enable and Start `flow_ui`

Ensure `/usr/local/bin` is on `PATH` for the `flow_ui` service so `/opt/flow-ui/bin/flow-ui` can locate `/usr/local/bin/dotnet`:

```sh
sudo sysrc flow_ui_enable="YES"
sudo sysrc flow_ui_env="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Optional rc.conf overrides (defaults shown):
# sudo sysrc flow_ui_user="flowui"
# sudo sysrc flow_ui_group="flowui"
# sudo sysrc flow_ui_env_file="/usr/local/etc/flow-ui/flow-ui.env"
# sudo sysrc flow_ui_chdir="/var/db/flow-ui"
# sudo sysrc flow_ui_logfile="/var/log/flow-ui/flow-ui.log"

sudo service flow_ui start
sudo service flow_ui status
```

### Step 3: Verify FlowUI & API Connectivity

```sh
# Check HTTP response from FlowUI
curl -I http://localhost:5185

# Check FlowUI service logs
tail -f /var/log/flow-ui/flow-ui.log

# Confirm FlowAPI is also running and healthy
sudo service flow_api status
curl -s http://localhost:5180/api/v1/health
```

---

## 6. Optional: Passwordless Browser Windows SSO (`FLOW_UI_NEGOTIATE_SSO=true`)

To let domain-joined Windows browsers sign in passwordlessly as **each user's own AD account** (e.g. `EXAMPLE\USER1`, `EXAMPLE\USER2`) via HTTP Negotiate (Kerberos/SPNEGO) — instead of typing passwords or using a static `FLOW_WINDOWS_USER`:

1. **Register an HTTP Service Principal Name (SPN) in Active Directory** on your `SVC_FLOW_UI` service account and export its keytab:

   Create the keytab on a Windows AD administration workstation with `ktpass`. An HTTP SPN must be mapped to the service account explicitly; MIT `ktutil addent -password -p HTTP/... -f` is not a supported substitute for `ktpass` in this scenario and may return `Client not found in Kerberos database`.

   First register the SPN:

   ```powershell
   setspn -S HTTP/flowui.EXAMPLE.com EXAMPLE\SVC_FLOW_UI
   ```

   Then export the keytab:

   ```powershell
   ktpass /out flow-ui.keytab /princ HTTP/flowui.EXAMPLE.com@EXAMPLE.COM /mapuser EXAMPLE\SVC_FLOW_UI /pass "YourServicePassword" /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL
   ```

   Or, if you prefer to generate the keytab interactively with `ktutil` on FreeBSD.
   
     ```text
     addent -password -p HTTP/flowui.example.com@EXAMPLE.COM -k 1 -f
     (enter password for SVC_FLOW_UI@EXAMPLE.COM)
     addent -password -p HTTP/flowui.example.com@EXAMPLE.COM -k 1 -e rc4-hmac
     (enter password for SVC_FLOW_UI@EXAMPLE.COM)
     wkt ./flow-ui.keytab
     quit
     ```

   If `ktpass` is not recognized on a Windows client, do not rely on the RSAT client package to provide it: client installations may include `setspn` but omit `ktpass`. Run `ktpass` from a domain-joined Windows Server host with Active Directory Domain Services tools installed, or ask a Windows AD administrator to generate `flow-ui.keytab` and transfer it securely to the FreeBSD host.

   Verify that the SPN is registered on the expected account:

   ```powershell
   setspn -L EXAMPLE\SVC_FLOW_UI
   ```

   The output should contain `HTTP/flowui.EXAMPLE.com`.
2. **Install the keytab** (`0640`, readable by `flowui`) and enable `FLOW_UI_NEGOTIATE_SSO="true"` in `/usr/local/etc/flow-ui/flow-ui.env`:

   ```sh
   sudo install -o root -g flowui -m 0640 ./flow-ui.keytab /usr/local/etc/flow-ui/flow-ui.keytab
   ```

   Add to `/usr/local/etc/flow-ui/flow-ui.env`:

   ```dotenv
   FLOW_UI_NEGOTIATE_SSO="true"
   KRB5_CONFIG="/etc/krb5.conf"
   KRB5_KTNAME="/usr/local/etc/flow-ui/flow-ui.keytab"
   ```

3. **Generate and install the UI-to-API SSO assertion keypair.** Run `FlowAPI -gen-sso-keys` on a trusted host:

   ```sh
   /opt/flow-api/bin/FlowAPI -gen-sso-keys
   ```

   Store the generated private key on `flowui` and the generated public key on `flowapi`. Use files rather than inline secret values for the service environment:

   ```sh
   sudo install -o root -g flowui -m 0640 ./sso-private.pem /usr/local/etc/flow-ui/sso-private.pem
   rm -f ./sso-private.pem

   sudo install -d -o root -g flowapi -m 0750 /usr/local/etc/flow-api/tls
   sudo install -o root -g flowapi -m 0640 ./sso-public.pem /usr/local/etc/flow-api/tls/sso-public.pem
   rm -f ./sso-public.pem
   ```

   ```dotenv
   # /usr/local/etc/flow-ui/flow-ui.env
   FLOW_UI_SSO_KEY_ID="ui1-2026"
   FLOW_UI_SSO_PRIVATE_KEY_FILE="/usr/local/etc/flow-ui/sso-private.pem"
   ```

   ```dotenv
   # /usr/local/etc/flow-api/flow-api.env
   FLOW_UI_SSO_PUBLIC_KEY_FILE="/usr/local/etc/flow-api/tls/sso-public.pem"
   ```

   Restart both services after configuring the keypair.

   The keypair is separate from the HTTP keytab. The HTTP keytab allows FlowUI to accept the browser's Kerberos/SPNEGO ticket; the ECDSA keypair signs the short-lived assertion sent from FlowUI to `/api/v1/auth/sso-exchange`.

   > **Keytab and ticket renewal:** FlowUI's HTTP keytab does not require `KRB5CCNAME` or a cron job to renew a ticket cache. Recreate and reinstall the keytab only when the AD service-account password or Kerberos encryption configuration changes. `FlowAPI` may require its own keytab or `KRB5CCNAME` cron for SQL Server integrated authentication and GSSAPI LDAP operations; that is independent of Browser SSO to FlowUI.

4. **Access FlowUI via its FQDN** (`http://flowui.EXAMPLE.com:5185` or `https://flowui.EXAMPLE.com`, added to Windows *Local Intranet* sites in Edge/Chrome) and click **🪟 Browser Windows SSO** on the Login screen. FlowUI challenges the browser at `/auth/negotiate`, normalizes `user@EXAMPLE.COM` → `EXAMPLE\user`, and signs the user in with their own AD identity.

---

## 7. Troubleshooting Common FreeBSD Issues

1. **`dotnet: not found` in `/var/log/flow-ui/flow-ui.log` when starting `service flow_ui start`:**
   - FreeBSD `rc.d` runs with a minimal `PATH` that may exclude `/usr/local/bin`. Run:
     ```sh
     sudo sysrc flow_ui_env="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
     sudo service flow_ui restart
     ```

2. **`401 Unauthorized` or `Could not authenticate Windows identity with FlowAPI`:**
   - Verify the AD user (e.g. `EXAMPLE\FUSER1`) or one of their AD security groups is registered and active (`is_active = 1`) in `dbo.flow_api_users` (or has rules in `dbo.flow_pipeline_acl`).
   - Confirm the FlowUI and FlowAPI hosts can reach each other on the configured API URL and that `FLOW_API_URL` is correct.

3. **`Active Directory LDAP connection error` when signing in with `WindowsCredentials`:**
   - Ensure `openldap26-client` and `cyrus-sasl-gssapi` are installed (`sudo pkg install openldap26-client cyrus-sasl-gssapi`).
   - Verify TCP connectivity to your Domain Controller:
     ```sh
     nc -zv dc1.EXAMPLE.com 389
     ```
   - Confirm `AD_DC_HOST`, `AD_DOMAIN`, `AD_REALM`, and `AD_LDAP_BASE_DN` are set in `/usr/local/etc/flow-ui/flow-ui.env`.

4. **`A Windows password is required to sign in as a different account`:**
   - Expected security check when `Windows Integrated Identity` is selected and a different username is entered without a password. Enter the password for that account or switch the login provider to `WindowsCredentials`.

5. **Antiforgery / Data Protection Key warnings on restart:**
   - `/usr/local/etc/rc.d/flow_ui` sets `HOME=/var/db/flow-ui` so ASP.NET Core persists Data Protection keys under `/var/db/flow-ui/.aspnet/DataProtection-Keys`. Ensure `/var/db/flow-ui` is owned by `flowui:flowui` (`0750`).

6. **Browser Negotiate succeeds but the SSO exchange fails:**
   - Confirm `FLOW_UI_SSO_PRIVATE_KEY` or `FLOW_UI_SSO_PRIVATE_KEY_FILE` is configured on FlowUI and readable by `flowui`.
   - Confirm the matching public key is configured on FlowAPI as `FLOW_UI_SSO_PUBLIC_KEY` or `FLOW_UI_SSO_PUBLIC_KEY_FILE`.
   - If using `FLOW_UI_SSO_KEY_ID`, configure the matching public key ring (`FLOW_UI_SSO_PUBLIC_KEYS` or `FLOW_UI_SSO_PUBLIC_KEYS_FILE`) on FlowAPI.
   - Restart both services after changing SSO keys or key files.

7. **Browser Negotiate is not challenged or returns 401:**
   - Verify the UI keytab exists at `KRB5_KTNAME`, is readable by `flowui` (`0640`, `root:flowui`), and contains the `HTTP/flowui.EXAMPLE.com@EXAMPLE.COM` principal.
   - Verify the browser uses the FQDN, not `localhost` or an IP address, and that the FQDN is included in its Windows Local Intranet authentication zone.
   - Do not copy the API service account keytab or ticket cache to FlowUI. The UI and API should use separate service identities and HTTP SPNs.

8. **`ktpass` is not recognized or does not exist:**
   - Installing `Rsat.ActiveDirectory.DS-LDS.Tools` on a Windows client may provide `setspn` but not `ktpass`.
   - Use a domain-joined Windows Server host with Active Directory Domain Services tools, or ask a Windows AD administrator to generate `flow-ui.keytab` with `ktpass /mapuser`.
   - Do not use `ktutil addent -password -p HTTP/... -f` as a substitute on FreeBSD.

9. **`ktutil: addent: Client not found in Kerberos database` when creating an HTTP keytab:**
   - Do not create the HTTP keytab with `ktutil addent -password -p HTTP/... -f` on FreeBSD. Active Directory does not treat every HTTP SPN as a separately recognizable Kerberos client principal.
   - Register the SPN with `setspn -S HTTP/flowui.EXAMPLE.com EXAMPLE\SVC_FLOW_UI`, then create and export the keytab with `ktpass /princ HTTP/flowui.EXAMPLE.com@EXAMPLE.COM /mapuser EXAMPLE\SVC_FLOW_UI ...` on Windows.
   - Verify the mapping with `setspn -L EXAMPLE\SVC_FLOW_UI` and verify the principal in the copied keytab with `/usr/local/bin/klist -kte /usr/local/etc/flow-ui/flow-ui.keytab`.

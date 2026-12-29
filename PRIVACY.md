# Privacy Policy — Windows Suspicious Logs Detector (WSLD)

**Product:** Windows Suspicious Logs Detector (WSLD / MiniSOC) — Version `2026.10.31.0`  
**Publisher:** Hammad (`Hammad.WSLD`)  
**Last updated:** 29 December 2026 (updating the 27 October 2026 policy text included by the `2026.10.31.0` installer recipe)  
**Listed publisher contact (from 27 October 2026 policy; current monitoring status unconfirmed):** `hammadtariqofficial.me@gmail.com`  
**Public issues (do not post private logs or secrets):** <https://github.com/hammadtariqofficial/wsld-releases/issues>

---

## 1. Scope and Responsibility

This privacy policy applies to **Windows Suspicious Logs Detector (WSLD) version `2026.10.31.0`**, including:

- The **Monitoring** desktop application (`WindowsSuspiciousLogsDetector.exe`) and its local backend
- The **Admin Control** desktop application (`WindowsSuspiciousLogsDetector-Admin-Control.exe`)
- The standalone **Update Helper** (`WSLDUpdate.exe`)
- The offline installer (`WSLD-Setup-2026.10.31.0-x64.exe`, distributed via WinGet and GitHub Releases)
- The optional web bootstrapper (`WSLD-WebSetup-2026.10.31.0-x64.exe`, published alongside the offline installer on GitHub Releases)

The `2026.10.31.0` offline installer recipe also packages an earlier copy of this policy (`PRIVACY_POLICY.txt`, dated 27 October 2026). This public policy clarifies and updates those disclosures for `2026.10.31.0` without modifying the installer binary.

**Scope of verification:** This policy is based on read-only review of the `2026.10.31.0` release source, packaging configuration, installer recipe, corroborating October 31 release records, published release checksums (`SHA256SUMS.txt`), and non-destructive public HTTP/TLS checks. The original local build directory recorded in those documents is not currently mounted, and the release executables are unsigned. **Neither published executable (`WSLD-Setup-2026.10.31.0-x64.exe` nor `WSLD-WebSetup-2026.10.31.0-x64.exe`) was downloaded, unpacked, executed, reverse-engineered, or dynamically traced during this review.** Source-to-binary identity (that no additional external code or SDKs exist in the compiled executables) is corroborated only by dated release records and matching `SHA256SUMS.txt`, and remains independently unconfirmed.

WSLD processes security and account data locally on the Windows computer where it runs. The individual or organization operating an installation controls monitoring configuration, user accounts, Windows permissions, optional email delivery, retention, backups, and exports. Contact your installation's administrator about data stored on that device; for questions about WSLD itself or information you deliberately send to the publisher, use the listed publisher contact (`hammadtariqofficial.me@gmail.com`) or the public GitHub Issues tracker above (for non-sensitive issues only).

---

## 2. Information Processed

### 2.1 Windows Event Logs and System Telemetry
Depending on available Windows channels, permissions, and configuration, the Monitoring collector reads records from:

- **Security** (Event IDs `4624`, `4625`, `4634`, `4648`, `4672`, `4688`, `4697`, `4720`, `4726`, `4728`, `4732`, `4740`, `1102`, `7045`)
- **System** (Event ID `7045`)
- **Application** (all events)
- **Microsoft-Windows-PowerShell/Operational** (Event IDs `4103`, `4104`)
- **Microsoft-Windows-Sysmon/Operational** (Event IDs `1`, `3`, `11`, `13`, only if Sysmon is separately installed and enabled)
- **Microsoft-Windows-Windows Defender/Operational** (all events)

Collected records may contain timestamps, ingest timestamps, Event IDs, record IDs, channel and provider names, computer/host name, account/user names (`user`, `target_username`, `subject_username`), workstation names, source and destination IP addresses and ports, process IDs, process and parent-process paths, command lines, service names, logon types, status/sub-status codes, registry/target object paths, and raw event XML and parsed event evidence. **Command-line arguments, PowerShell script blocks, and other event content may contain sensitive personal data or credentials entered on a command line.**

### 2.2 Security Analysis, Incidents, and Audit Records
WSLD generates and stores:

- Detections, severity, risk scores, confidence values, rule versions, MITRE ATT&CK metadata, explanations, and recommended responses
- Alerts and correlated authentication incidents (incident ID, title, severity, status, affected user, source IP, workstation, correlation key, assigned user, resolution reason, and linked event references)
- Investigation notes submitted on incidents (up to 2,000 characters each, stored as `INCIDENT_NOTE` entries in `audit_log`)
- 14-day hourly event-count anomaly baselines
- Administrator and system action logs (`actions`, `audit_log`, `detection_audit`)
- Collector resumption bookmarks (computer name, channel, record ID, bookmark XML)

### 2.3 Local Accounts, Sessions, and Email Workflows
Account features process and store:

- Usernames, salted password hashes, roles (`ADMIN`, `ANALYST`, `VIEWER`), account status, `soc_admin` flag, creation time, and last login time
- Active sessions (session token, CSRF token, expiry time; Admin Control also keeps in-memory 8-hour bearer session tokens)
- Optional email account workflows: verified recovery email addresses, pending Viewer registration requests (state, timestamps, reviewing admin), verification challenge records (recipient email, username, purpose, expiry, attempt/delivery flags, credential stamp, and an HMAC-SHA256 digest of the one-time code rather than the plaintext code), and rate-limit records scoped by email address, client IP, and global totals
- Temporary in-memory login and password-reauthentication failure counters (keyed by client IP / username or user ID, capped at 4,096 entries)

### 2.4 Health, Preferences, and Diagnostic Logs
WSLD also stores:

- System health snapshots (OS/platform string, hostname, CPU, RAM, and disk utilization percentages, collector/channel status, Windows audit-policy state, email delivery/test status)
- Per-user display preferences and up to 10 named saved searches
- Application diagnostic logs (`minisoc.log`, `collector.log`, `security.log`, `audit.log`) and Windows HTTP request log lines written by the local server

### 2.5 Elevated Launch and Windows Auditing Changes
The offline installer itself **does not** install Sysmon, configure Windows auditing, or modify Windows security policy.

However, **when the Monitoring desktop application is launched with Administrator (elevated) privileges**, it automatically attempts to:

1. Back up the current Windows Process Creation audit policy and enable **Windows Process Creation (Event ID 4688) success auditing**.
2. Back up the prior registry value and enable **Windows command-line process auditing** (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1`).

Command-line auditing records arguments passed to new processes, which can include sensitive data or credentials. These Windows settings **remain active after closing or uninstalling WSLD** until an administrator reverts them using Windows tools or the saved backups. Normal (non-elevated) launches leave Windows auditing settings unchanged.

---

## 3. Purposes of Processing

WSLD processes this information to:

- Collect, normalize, search, and investigate local Windows security events
- Apply deterministic detection rules and correlate authentication incidents
- Authenticate local users, enforce role-based access, and protect state-changing requests (CSRF)
- Deliver optional one-time verification codes (recovery-email linking, password reset, Viewer registration request) and manual sender-delivery tests
- Maintain integrity hash-chain verification, local backups, and troubleshooting diagnostics
- Check for, download, and verify signed application updates **only when explicitly initiated by an authenticated Administrator**

Detection severities and risk scores are investigative indicators only, not proof that a person, account, or process is malicious.

---

## 4. Local Storage, Access Controls, and Encryption

Packaged Windows builds store runtime data under `%LOCALAPPDATA%\WindowsSuspiciousLogsDetector`, including:

- `data\minisoc.db` (SQLite database in WAL mode)
- `data\.dpapi_wrapped_key` (random 256-bit AES key wrapped with Windows DPAPI for the current Windows user)
- `data\private\` (integrity checkpoint, backup settings/state/restore tickets, encrypted email credentials, and DPAPI-protected Admin Control / optional release-service files)
- `data\backups\` (scheduled/manual SQLite snapshots, manifests, and copies of `.dpapi_wrapped_key`) and `data\backups\authorized_deletions\` (pre-deletion SQLite snapshots)
- `data\audit-policy-backups\` (backups created before elevated audit-policy changes)
- `data\eventlog_exports\` (EVTX exports and clear archives created during authorized Windows log clearing)
- `updates\` (downloaded update metadata, package, and staged updater helper)
- `logs\` (rotating diagnostic logs: up to 5 MB × 5 backups per log file)

Application binaries are installed under `%LOCALAPPDATA%\Programs\WSLD`. If the in-app updater is used, it creates `.wsld-update-<id>` transaction folders there containing previous code bundles and a `pre-update.db` SQLite snapshot. Source-mode runs normally store runtime data in the project directory.

### 4.1 What Is Protected by Encryption or Hashing
- **Password hashes:** `2026.10.31.0` uses salted **PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte random salt)** in the packaged build (the source code also supports Argon2id if optional `argon2-cffi` is installed in a source environment).
- **AES-256-GCM field/file encryption (key wrapped with current-user Windows DPAPI in `data\.dpapi_wrapped_key`):**
  - `events.raw_evidence` and `detections.evidence`
  - Integrity checkpoints (`*-integrity.enc`, including archived `.retained-*` and `.pre-restore-*` copies) and backup config/state/manifest/restore tickets (`*-backup-*.enc`, `*-restore.enc`)
  - User display preferences and saved searches (`health` preference records)
  - Saved direct Gmail SMTP credentials (`data\private\gmail-smtp.enc`)
  - Saved optional central email service configuration and device token (`data\private\central-email.enc`)
- **Verification codes:** stored only as keyed HMAC-SHA256 digests (`email_challenges.code_mac`), not plaintext codes.
- **DPAPI files with explicit owner-only NTFS ACLs:** `data\private\admin-control-login.dpapi` and optional `data\private\release-service.dpapi` are encrypted with current-user Windows DPAPI and explicitly assigned a protected owner-only NTFS DACL.

### 4.2 What Is NOT Encrypted by WSLD and Security Limits
- **The SQLite database as a whole is NOT encrypted by WSLD.** Data stored **without** WSLD encryption includes normalized `events` columns (such as `user`, `target_username`, `subject_username`, `source_ip`, `destination_ip`, `computer`, `process`, `command_line`), `raw_xml`, `incidents` (including usernames, IPs, and resolution reasons), `alerts`, `actions`, `audit_log` (including `INCIDENT_NOTE` investigation notes), `detection_audit`, `bookmarks`, `users` (other than hashed passwords), `sessions`, `account_emails`, `email_challenges` metadata (email addresses, usernames, timestamps), `email_request_limits`, `account_registrations`, non-preference `health` entries, diagnostic logs, audit-policy backups, exported CSV/HTML/EVTX files, and SQLite backup snapshots (`database.sqlite`, `pre-update.db`, `pre-deletion-*.db`, although `raw_evidence` inside those SQLite files remains field-encrypted).
- **File permissions (ACLs):** Except for the `.dpapi` files noted above, WSLD relies on standard Windows user-profile NTFS permissions under `%LOCALAPPDATA%\WindowsSuspiciousLogsDetector` (or the project directory in source mode). It does not set custom restrictive ACLs on the database, logs, backups, exports, or `.dpapi_wrapped_key`.
- **Threat-model limits:** DPAPI, AES-256-GCM, and SHA-256 hash-chain checks do **not** protect against a compromised same-user Windows account, local administrator, malware running as that user, or disk theft if Windows full-disk encryption (such as BitLocker) is not enabled. Protect your Windows account, device, backups, and exported files.

---

## 5. Local Dashboard, SSE Streaming, and Network Exposure

- **Default loopback-only binding:** Monitoring defaults to `http://127.0.0.1:5000` and Admin Control defaults to `http://127.0.0.1:5001`. In `2026.10.31.0`, `shared/config.py` restricts both `host` and `admin_host` to IPv4 loopback (`127.0.0.1` or `localhost`) and rejects other values at startup. Both servers validate the HTTP `Host` header against loopback addresses and set `Content-Security-Policy` headers including `connect-src 'self'`.
- **SSE streaming (`/api/stream`):** The Monitoring dashboard uses Server-Sent Events (SSE) over the local loopback HTTP connection to stream live event notifications (`event: ready`, JSON event payloads, and `: heartbeat`) to authenticated sessions only (`ADMIN`, `ANALYST`, `VIEWER`). **SSE does not send events outside the local device by default.**
- **Local sessions/cookies:** Monitoring uses an 8-hour `HttpOnly; SameSite=Strict` session cookie (`secure=False` because communication is local HTTP loopback). Admin Control uses an 8-hour in-memory bearer session token (`X-MiniSOC-Admin-Token`, passed to the local UI via URL fragment `/#admin_token=...`).
- **Non-default exposure:** Placing a reverse proxy, tunnel, or port-forwarding rule in front of port `5000`/`5001`, modifying the application code to bind externally, or launching with `--dev` (which enables `QTWEBENGINE_REMOTE_DEBUGGING=9222`) exposes unencrypted HTTP traffic, dashboard data, and/or the SSE stream beyond the local loopback interface. Any non-default network exposure is not supported out of the box and requires separate TLS, authentication, access controls, and network hardening.

---

## 6. Installers, Update Checks, and External Network Destinations

### 6.1 Offline Installer and Optional WebSetup
- **Offline installer (`WSLD-Setup-2026.10.31.0-x64.exe`):** This is the installer referenced by WinGet. It **does not** connect to the internet or download additional files during installation. When you install via WinGet or download it manually, **WinGet/your browser** downloads it from GitHub (`github.com/hammadtariqofficial/wsld-releases` and GitHub's release-asset hosts).
- **Optional WebSetup (`WSLD-WebSetup-2026.10.31.0-x64.exe`):** If you choose to run the separate web bootstrapper published on GitHub Releases and click **Download**, it connects over HTTPS (TLS 1.2) with `User-Agent: WSLD-WebSetup/1` to `github.com` (and allows redirects only to `release-assets.githubusercontent.com` or `objects.githubusercontent.com`), downloads the pinned `WSLD-Setup-2026.10.31.0-x64.exe` into `%TEMP%\WSLD-WebSetup-<id>\`, and verifies its exact byte size and SHA-256 hash before launching it. On download failure or cancellation, WebSetup removes its temporary folder; after a successful installation, the downloaded file remains in that temporary folder until removed by the user or Windows cleanup.
- **GitHub connection metadata:** Downloading from GitHub exposes standard HTTPS connection metadata (IP address, request timestamp, requested file, user agent, TLS metadata) to GitHub under GitHub's privacy statement: <https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement>.

### 6.2 Optional In-App Update Checks (Manual Only)
WSLD `2026.10.31.0` **does not** automatically check for or download updates in the background. Update checks and downloads run **only** when an authenticated `ADMIN` explicitly triggers them in the **Release & Updates** panel.

- **Configured endpoint:** `config/releases.json` in the `2026.10.31.0` source and packaging file list points to `https://wsld-release-hammad.neateel4.chatgpt.site/stable.json`. Downloaded update packages must be served over HTTPS from the same configured host, with redirects disabled and certificate verification enabled. The current legal owner/operator, server-side retention schedule, and applicable provider privacy policy URL for this endpoint were not confirmed as part of this publication.
- **Data sent:** Standard HTTPS request/connection metadata (client IP address, timestamp, TLS info), the header `User-Agent: WSLD-Update/1`, and—only if an optional local `data\private\release-service.dpapi` credential file is separately provisioned for that exact origin (it is not bundled by the installer build script)—an `OAI-Sites-Authorization: Bearer <token>` header. No Windows event logs, database contents, usernames, or email addresses are sent during update checks or downloads.
- **Verification & current feed status:** Updates are verified locally using an embedded Ed25519 public key, expiration check, byte size, and SHA-256 hash before staging. Expired metadata is rejected locally; as of a read-only check on 29 December 2026, the configured endpoint served metadata for version `2026.10.29.2` that had expired on 28 November 2026. The hosting and CDN/network provider(s) serving that update feed (`Server: cloudflare` and a TLS certificate issued by Google Trust Services were observed on 29 December 2026) may process standard connection logs and metadata under their own privacy and operational terms; those providers' specific retention policies were not verified here. *(If you install or update via WinGet instead of the in-app updater, Windows Package Manager contacts its configured source repositories and GitHub.)*

---

## 7. Email Services, Data Recipients, and Analytics

Email delivery is **disabled by default** and performs no network activity unless an `ADMIN` explicitly configures it in Account settings and a user/admin triggers a verification email or delivery test.

### 7.1 Direct Gmail SMTP (Optional)
- **Destination:** `smtp.gmail.com:465` over certificate-verified TLS (`SMTP_SSL`).
- **Authentication:** The sender Gmail address and 16-character Gmail App Password entered by the `ADMIN` (stored AES-256-GCM encrypted in `data\private\gmail-smtp.enc`).
- **Data sent:** For verification requests (recovery-email linking, password reset, Viewer registration request): sender address, recipient email address, subject, 8-digit one-time verification code, and purpose text. For the manual **Gmail delivery test** button: a test message sent to the configured sender address with no verification code. **WSLD account passwords and Windows event logs are never included in these emails.**
- **Recipient & terms:** Google LLC processes messages and SMTP/TLS connection metadata under the Google Privacy Policy: <https://policies.google.com/privacy>.

### 7.2 Optional Central Email Service (Self-Hosted Gateway)
- **Not enabled or bundled for automatic use:** No central email gateway URL is configured in the reviewed `2026.10.31.0` source, and October 2026 setup/progress records document that central hosting/domain was not configured at that time. Whether any publisher-operated hosted central email gateway exists for `2026.10.31.0` users after 31 October 2026 is unconfirmed as of this publication. WSLD only connects to a central email gateway if an `ADMIN` manually enters an HTTPS origin and a single-use one-time activation code (`invite`).
- **Destinations & data sent:** Certificate-verified HTTPS `POST` requests (redirects disabled) to:
  - `/v1/enroll`: sends the activation code; receives a random `device_id` and 256-bit bearer token (saved encrypted locally in `data\private\central-email.enc`).
  - `/v1/send`: sends the bearer token (`Authorization: Bearer ...`), recipient email address, 8-digit verification code, and purpose (`reset`, `register`, or `link`).
- **Gateway storage & retention (supplied `central_service` implementation):** Stores `invites` (SHA-256 hash, expiry, used flag; pruned after 24 hours past expiry on subsequent invite creation), `devices` (`id`, SHA-256 hash of device token, revoked flag, creation timestamp; retained until revoked/removed by the operator), and `limits` (rate-limit keys including `enrollment-ip:<client IP>`, `email:<recipient>`, `device:<id>`, and `global`, pruned after 24 hours on later write requests), then forwards messages over SMTP (the supplied gateway uses `smtp.gmail.com:465`). Hosting and email providers may process connection metadata/logs outside your country under the operator's terms. Contact the operator of any central service you connect to for its specific hosting location, privacy policy, and deletion procedures.

### 7.3 No Advertising or Telemetry; User-Initiated Sharing
- Based on review of the `2026.10.31.0` source commit and packaging configuration (the compiled EXE binaries were not reverse-engineered or dynamically traced in this review), WSLD contains **no advertising SDKs, third-party analytics, crash-reporting services, or background telemetry uploads** of collected Windows events to the publisher.
- Event data, reports, or diagnostics leave the device only if you or your administrator explicitly export, synchronize (for example, via OneDrive or a cloud backup folder), upload, or email them.
- If you voluntarily send an inquiry or diagnostic info to the listed publisher contact or GitHub Issues, that information is used solely to respond and investigate. **Do not send passwords, verification codes, Gmail App Passwords, DPAPI/encryption keys, private tokens, or unnecessary event data.**

---

## 8. Retention, Deletion, Backups, Exports, and Uninstall

### 8.1 Automatic Database Retention (Defaults)
Configured in `config\settings.json` (and editable by an administrator in configuration):

- **Events:** `30` days — **events linked to active incidents** (any status other than `RESOLVED`, `CLOSED`, or `FALSE_POSITIVE`) are **protected and retained longer** until those incidents are closed/resolved/marked false-positive.
- **Detections, detection audit, and alerts:** `30` days.
- **Incidents:** `90` days, **only** for status `RESOLVED`, `CLOSED`, or `FALSE_POSITIVE` (measured by `last_seen`). Active incidents are retained indefinitely until transitioned.
- **Actions and general audit logs (`actions`, `audit_log` — including `INCIDENT_NOTE` entries):** `365` days.
- **Evidence table rows (`evidence`, if populated):** `365` days during automatic cleanup (skipping rows linked to active incidents). Manual retention requests can also purge eligible `evidence` rows for the requested age threshold.
- **Anomaly baselines:** `14` days (pruned during subsequent baseline updates).
- **Sessions:** `8`-hour expiry; expired sessions are purged on the hourly maintenance loop.
- **Email verification challenges & rate limits:** Verification codes expire after **10 minutes**. Expired `email_challenges` (more than 24 hours past expiry) and `email_request_limits` (older than 24 hours) are deleted opportunistically during subsequent code-request operations—not necessarily at the moment of expiration.
- **In-memory login/re-auth counters:** expire after `300` seconds (`60`-second lockout window) and clear when the app exits.

Automatic database cleanup runs **hourly** (`event_retention_cleanup_interval_seconds: 3600`, minimum 60 s) **only while the Monitoring backend is running**. Event purging fails closed if event integrity hash-chain verification fails. Configured periods are **not** guaranteed wall-clock deletion deadlines.

Accounts, linked recovery email addresses, collector bookmarks, user preferences, and configuration remain until changed or removed by an administrator (WSLD does not provide a self-service account-erasure button).

### 8.2 Backups, Exports, and Logs Have Independent Lifetimes
- **Automatic SQLite backups:** Enabled by default **every 24 hours** under `data\backups\backup-*` (each contains a consistent SQLite snapshot, encrypted manifest, and a copy of `.dpapi_wrapped_key`). **Automatic backups are NOT automatically pruned or deleted.** Archived encrypted integrity checkpoints (`*.retained-*`, `*.pre-restore-*`) under `data\private\` are also kept without automatic pruning.
- **Pre-deletion backups:** Authorized event deletions create verified snapshots under `data\backups\authorized_deletions\pre-deletion-*.db` before deleting eligible rows (never auto-pruned).
- **Pre-update backups & previous app bundles:** Running the in-app updater saves `pre-update.db` and prior app versions in `%LOCALAPPDATA%\Programs\WSLD\.wsld-update-<id>\` (never auto-pruned).
- **Audit-policy backups:** Elevated launches save policy backups under `data\audit-policy-backups\`.
- **Windows Event Log clear archives:** Authorized channel-clear operations create **two** EVTX files under `data\eventlog_exports\` (`*-export.evtx` and `*-clear-archive.evtx`), never auto-pruned.
- **Diagnostic logs:** Rotating logs in `logs\` retain up to 5 MB plus 5 rotated files per log file (`minisoc.log`, `collector.log`, `security.log`, `audit.log`).
- **User exports:** Readable CSV and HTML reports omit raw XML/JSON and are saved where you choose. **Technical evidence CSV exports include decrypted `raw_evidence` and `raw_xml`**, so protect exported files carefully.
- Deleting live database events or resetting an account **does not** erase existing backups, snapshots, exported CSV/HTML/EVTX files, or original Windows Event Logs.

### 8.3 Data Retention After Uninstall
Uninstalling WSLD via Windows Apps or `Uninstall.exe` removes the installed application files, Start Menu/Desktop shortcuts, and the `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\WSLD-Offline` registry entry. **Uninstall explicitly preserves:**

- All runtime data under `%LOCALAPPDATA%\WindowsSuspiciousLogsDetector` (database, DPAPI key, saved credentials, backups, authorized-deletion snapshots, integrity checkpoints, logs, audit-policy backups, EVTX archives, and staged update files)
- Any `.wsld-update-<id>` folders remaining in `%LOCALAPPDATA%\Programs\WSLD` if the in-app updater was used
- Original Windows Event Logs, Sysmon (if installed separately), and Windows auditing settings (including 4688/command-line auditing if enabled by an elevated launch)

To completely delete local WSLD data after uninstalling, manually remove `%LOCALAPPDATA%\WindowsSuspiciousLogsDetector` (and any remaining `.wsld-update-<id>` folder under `%LOCALAPPDATA%\Programs\WSLD`) and separately review/revert Windows auditing policies and any exported files you saved elsewhere.

---

## 9. Notice, Consent, and User Controls

- **Authorization & notice:** Use WSLD only on Windows systems you own or are authorized to monitor. Organizations deploying WSLD should notify affected users and obtain required permissions before enabling monitoring or command-line auditing.
- **Consent for optional external services:** Direct Gmail SMTP, optional central email service enrollment, and manual update checks/downloads do **not** run without explicit Administrator configuration and/or action inside the application. Individual users only trigger outbound email verification messages by explicitly submitting a recovery-email link, password-reset, or Viewer-registration request. You may decline these optional features and use WSLD locally without sending email or checking for updates.
- **Stopping collection:** Close WSLD Monitoring to stop its collection and maintenance workers. Closing WSLD does **not** stop Windows or Sysmon from generating logs, nor does it revert previously enabled Windows auditing settings.
- **Access, correction, export, and deletion:** Local Administrators can manage accounts, inspect/export events, preview and run retention or authorized event deletion (for events not linked to active incidents), revoke/remove optional email configurations (e.g., removing `data\private\gmail-smtp.enc` or `central-email.enc` when WSLD is closed and revoking devices on a central gateway), and delete backups/runtime folders locally. Because WSLD stores data on the user's device, **the publisher cannot remotely inspect, modify, or erase data held solely in a local installation.** Requests regarding an optional central email service must be directed to that service's operator.

---

## 10. Policy Updates and Contact

This policy may be updated if WSLD's data handling changes or to clarify disclosures; the revision date at the top identifies the current version.

- **Listed privacy contact (from 27 October 2026 policy; current monitoring status unconfirmed):** `hammadtariqofficial.me@gmail.com`
- **Public issue tracker (non-sensitive issues only):** <https://github.com/hammadtariqofficial/wsld-releases/issues>

Never send passwords, verification codes, Gmail App Passwords, DPAPI/encryption keys, private tokens, or sensitive Windows event logs in emails or public GitHub issues.

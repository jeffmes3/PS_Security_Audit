# PS Security Assessment Console v4.1

A simplified, open-source, read-only PowerShell security assessment console for authorized Windows, Active Directory defense, Azure posture, Windows event log review, light network discovery, and reporting.

## Quick Start

Requires PowerShell 7+.

```powershell
pwsh -ExecutionPolicy Bypass -File .\Start.ps1
```

When prompted, type:

```text
I AM AUTHORIZED
```

Reports are written by default to:

```text
C:\SecurityAuditReports
```

Use a custom output folder:

```powershell
pwsh -ExecutionPolicy Bypass -File .\Start.ps1 -OutputBaseDir "D:\SecurityReports"
```

## Why v4.1 is simpler

This release returns to a simple setup:

- one launcher: `Start.ps1`
- one console script: `src\PSAuditConsole.ps1`
- one portable script: `PSAuditConsole-Portable-v4.1.ps1`
- no project module loader
- no `.txt` conversion for the normal ZIP
- fewer menu options grouped into clear workflows

## Menu

```text
1. Start / Configure Engagement
2. Windows Security Review
3. Network Discovery
4. Active Directory Defense Review
5. Azure Security Review
6. Findings & Reports
7. Health Check
8. Add Operator Note
9. Open Output Folder
0. Exit
```

## Active Directory Defense Review

The AD Defense Review turns common AD attack/defense themes into read-only posture checks:

- Domain password and lockout policy
- KRBTGT password age
- Privileged group membership
- Admin account delegation protection
- Service account / SPN exposure
- Kerberos pre-authentication disabled accounts
- Delegation configuration
- DCSync / replication rights
- Domain trusts
- LAPS coverage attributes
- Audit and PowerShell logging readiness
- Basic AD CS discovery

This project does **not** perform Kerberoasting, DCSync, credential dumping, password spraying, NTLM relay, payload generation, persistence, evasion, or lateral movement.

## Optional Requirements

For AD checks:

```powershell
Install-WindowsFeature RSAT-AD-PowerShell
```

For Azure checks:

```powershell
Install-Module Az -Scope CurrentUser
```

## If the ZIP is blocked

Use the source-text fallback ZIP. It stores `.ps1` as `.ps1.txt` so security teams can review it before renaming.

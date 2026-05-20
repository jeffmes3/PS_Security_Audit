# Contributing

Thanks for helping improve PS Security Assessment Console.

## Rules

- Keep checks read-only by default.
- Do not add exploit execution, brute forcing, credential dumping, persistence, stealth/evasion, or destructive behavior.
- Add findings through the central `AddFinding` function.
- Include remediation guidance for every finding.
- Prefer defensive posture checks and detection-readiness checks.

## Run

```powershell
pwsh -ExecutionPolicy Bypass -File .\Start.ps1
```

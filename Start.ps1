# PS Security Assessment Console - Start.ps1
[CmdletBinding()]
param(
    [string]$OutputBaseDir = "C:\SecurityAuditReports",
    [switch]$SkipAuthorizationPrompt
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Main = Join-Path $Root "src\PSAuditConsole.ps1"

function Say($m,$c="Cyan"){ Write-Host $m -ForegroundColor $c }

Say "[*] Starting PS Security Assessment Console" Cyan

if (-not (Test-Path $Main)) {
    Say "[-] Main script missing: $Main" Red
    Say "Expected: Start.ps1 and src\PSAuditConsole.ps1" Yellow
    exit 1
}

if ($PSVersionTable.PSVersion.Major -lt 7) {
    Say "[!] PowerShell 7+ is required. Current version: $($PSVersionTable.PSVersion)" Yellow
    $pwsh = Get-Command pwsh -ErrorAction SilentlyContinue
    if (-not $pwsh) {
        Say "[-] pwsh.exe not found. Install PowerShell 7 and retry." Red
        exit 1
    }
    $args = @("-NoProfile","-ExecutionPolicy","Bypass","-File",$Main,"-OutputBaseDir",$OutputBaseDir)
    if ($SkipAuthorizationPrompt) { $args += "-SkipAuthorizationPrompt" }
    & $pwsh.Source @args
    exit $LASTEXITCODE
}

if ($ExecutionContext.SessionState.LanguageMode -ne "FullLanguage") {
    Say "[-] PowerShell is running in $($ExecutionContext.SessionState.LanguageMode) mode." Red
    Say "Use an approved security workstation or lab VM with FullLanguage mode." Yellow
    exit 1
}

& pwsh -NoProfile -ExecutionPolicy Bypass -File $Main -OutputBaseDir $OutputBaseDir -SkipAuthorizationPrompt:$SkipAuthorizationPrompt

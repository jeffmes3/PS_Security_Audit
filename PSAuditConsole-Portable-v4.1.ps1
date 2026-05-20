#requires -Version 7.0
<#
.SYNOPSIS
  PS Security Assessment Console v4.1
.DESCRIPTION
  Simplified read-only console for authorized Windows, Active Directory defense, Azure posture,
  event log review, light network discovery, and reporting.
#>
[CmdletBinding()]
param(
    [string]$OutputBaseDir = "C:\SecurityAuditReports",
    [int]$EventDays = 7,
    [switch]$SkipAuthorizationPrompt
)

$script:Version = "4.1.0"
$script:T = [ordered]@{
  Engagement = "Security Assessment"
  Operator   = $env:USERNAME
  Started    = Get-Date
  OutputDir  = $null
  LogPath    = $null
  Findings   = New-Object System.Collections.ArrayList
  Notes      = New-Object System.Collections.ArrayList
  Assets     = New-Object System.Collections.ArrayList
  Scope      = New-Object System.Collections.ArrayList
}

function C($Text,$Color="White"){ Write-Host $Text -ForegroundColor $Color }
function Log($Msg,$Level="INFO"){ try{ if($script:T.LogPath){ Add-Content $script:T.LogPath ("{0} [{1}] {2}" -f (Get-Date -Format o),$Level,$Msg) -Encoding UTF8 }}catch{} }

function Banner {
  Clear-Host
  $l="="*86
  C $l DarkCyan
  C "   ____  _____   _____                      _ __           ___             __" Cyan
  C "  / __ \/ ___/  / ___/___  _______  _______(_) /___  __   /   |  __  ______/ /_ " Green
  C " / /_/ /\__ \   \__ \/ _ \/ ___/ / / / ___/ / __/ / / /  / /| | / / / / __  / / " Yellow
  C "/ ____/___/ /  ___/ /  __/ /__/ /_/ / /  / / /_/ /_/ /  / ___ |/ /_/ / /_/ / /  " Magenta
  C "/_/    /____/  /____/\___/\___/\__,_/_/  /_/\__/\__, /  /_/  |_|\__,_/\__,_/_/   " Cyan
  C "                                                /____/                            " DarkGray
  C ""
  C "              Security Assessment Console v$script:Version" White
  C "        Authorized Defensive Review | Windows | AD | Azure" Red
  C $l DarkCyan
}
function Status {
  C (" Engagement: {0} | Operator: {1} | Findings: {2} | Assets: {3}" -f $script:T.Engagement,$script:T.Operator,$script:T.Findings.Count,$script:T.Assets.Count) Gray
  C (" Output: {0}" -f $script:T.OutputDir) DarkGray
  C ("-"*86) DarkGray
}

function InitOutput($Base){
  $stamp=Get-Date -Format "yyyyMMdd-HHmmss"
  $c=@($Base,(Join-Path $env:USERPROFILE "SecurityAuditReports"),(Join-Path $env:TEMP "SecurityAuditReports")) | Where-Object {$_}
  foreach($b in $c){
    try{
      New-Item -ItemType Directory -Force -Path $b -ErrorAction Stop | Out-Null
      $o=Join-Path $b "SecurityAssessment-$stamp"
      New-Item -ItemType Directory -Force -Path $o -ErrorAction Stop | Out-Null
      "ok"|Out-File (Join-Path $o ".write-test") -ErrorAction Stop
      Remove-Item (Join-Path $o ".write-test") -Force -ErrorAction SilentlyContinue
      $script:T.OutputDir=$o
      $script:T.LogPath=Join-Path $o "console-session.log"
      "PS Security Assessment Console v$script:Version" | Out-File $script:T.LogPath -Encoding UTF8
      Log "Output initialized $o"
      return
    }catch{ Write-Warning "Could not use output base $b : $($_.Exception.Message)" }
  }
  Write-Warning "No writable output folder found; running in memory only."
}
function Auth {
  if($SkipAuthorizationPrompt){return}
  C ""; C "AUTHORIZED USE ONLY" Red
  C "Run only against systems, domains, subscriptions, and files you are explicitly authorized to assess." Yellow
  C "Type exactly: I AM AUTHORIZED" Cyan
  $a=(Read-Host "Authorization confirmation") -replace "[\u200B-\u200D\uFEFF]",""
  if($a.Trim() -ne "I AM AUTHORIZED"){ C "Authorization not confirmed. Exiting." Red; exit 1 }
}
function AddFinding {
  param(
    [string]$Category,[ValidateSet("Informational","Low","Medium","High","Critical")][string]$Severity="Informational",
    [string]$Title,[string]$Asset="",[string]$Evidence="",[string]$Impact="",[string]$Recommendation="",[string]$Reference=""
  )
  $f=[pscustomobject]@{ID=("F-{0:D4}" -f ($script:T.Findings.Count+1));Timestamp=(Get-Date -Format o);Category=$Category;Severity=$Severity;Title=$Title;Asset=$Asset;Evidence=$Evidence;Impact=$Impact;Recommendation=$Recommendation;Reference=$Reference}
  [void]$script:T.Findings.Add($f); Log "Finding [$Severity] $Title"
}
function SaveObj($Data,$Name){
  if(-not $script:T.OutputDir){return}
  try{
    $safe=$Name -replace '[^\w\.-]','_'
    @($Data)|Export-Csv (Join-Path $script:T.OutputDir "$safe.csv") -NoTypeInformation -Encoding UTF8
    @($Data)|ConvertTo-Json -Depth 8|Out-File (Join-Path $script:T.OutputDir "$safe.json") -Encoding UTF8
  }catch{ Write-Warning "Could not save $Name : $($_.Exception.Message)"}
}
function IsAdmin {
  try{ ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }catch{ $false }
}

function Health {
  Banner; Status
  $checks=@()
  $checks += [pscustomobject]@{Check="PowerShell";Value=$PSVersionTable.PSVersion.ToString();Status=if($PSVersionTable.PSVersion.Major -ge 7){"OK"}else{"WARN"}}
  $checks += [pscustomobject]@{Check="LanguageMode";Value=$ExecutionContext.SessionState.LanguageMode;Status=if($ExecutionContext.SessionState.LanguageMode -eq "FullLanguage"){"OK"}else{"WARN"}}
  $checks += [pscustomobject]@{Check="Administrator";Value=(IsAdmin);Status=if(IsAdmin){"OK"}else{"WARN"}}
  $checks += [pscustomobject]@{Check="OutputDir";Value=$script:T.OutputDir;Status=if($script:T.OutputDir){"OK"}else{"WARN"}}
  $checks += [pscustomobject]@{Check="ActiveDirectory module";Value=[bool](Get-Module -ListAvailable ActiveDirectory);Status=if(Get-Module -ListAvailable ActiveDirectory){"OK"}else{"OPTIONAL"}}
  $checks += [pscustomobject]@{Check="Az module";Value=[bool](Get-Module -ListAvailable Az.Accounts);Status=if(Get-Module -ListAvailable Az.Accounts){"OK"}else{"OPTIONAL"}}
  try{ Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop|Out-Null; $sec="OK" }catch{ $sec="WARN" }
  $checks += [pscustomobject]@{Check="Security log access";Value=$sec;Status=$sec}
  $checks|Format-Table -AutoSize
  SaveObj $checks "health-check"
  Read-Host "Press Enter"
}

function Setup {
  Banner; Status
  $n=Read-Host "Engagement name [$($script:T.Engagement)]"; if($n){$script:T.Engagement=$n.Trim()}
  $o=Read-Host "Operator [$($script:T.Operator)]"; if($o){$script:T.Operator=$o.Trim()}
  $s=Read-Host "Scope entries separated by commas"
  if($s){$script:T.Scope.Clear(); $s -split "," |%{ if($_.Trim()){[void]$script:T.Scope.Add($_.Trim())}}}
  [void]$script:T.Notes.Add([pscustomobject]@{Timestamp=(Get-Date -Format o);Note="Engagement configured";Operator=$script:T.Operator})
}

function NetworkDiscovery {
  Banner; Status
  C "Light network discovery: TCP reachability only." Yellow
  $targets=Read-Host "Hosts/IPs separated by commas"
  if(!$targets){return}
  $pin=Read-Host "Ports [80,443,445,3389,5985,5986]"
  $ports=if($pin){$pin -split ","|%{[int]$_.Trim()}}else{@(80,443,445,3389,5985,5986)}
  $rows=@()
  foreach($t in ($targets -split ","|%{$_.Trim()}|?{$_})){
    foreach($p in $ports){
      C "[*] $t`:$p" Cyan
      $open=$false; try{$open=[bool](Test-NetConnection -ComputerName $t -Port $p -InformationLevel Quiet -WarningAction SilentlyContinue)}catch{}
      $r=[pscustomobject]@{Target=$t;Port=$p;Open=$open;Time=(Get-Date -Format o)}
      $rows+=$r; if($open){[void]$script:T.Assets.Add($r)}
    }
  }
  SaveObj $rows "network-discovery"
  C "Done. Rows: $($rows.Count)" Green
  Read-Host "Press Enter"
}

function WindowsEvents {
  Banner; Status
  $d=Read-Host "Days to review [$EventDays]"; if($d -match '^\d+$'){$EventDays=[int]$d}
  $catalog=@(
    [pscustomobject]@{Id=4624;Meaning="Successful logon";UseCase="Lateral movement, unusual login source, remote logon tracking"},
    [pscustomobject]@{Id=4625;Meaning="Failed logon";UseCase="Password spraying, brute force, account enumeration"},
    [pscustomobject]@{Id=4648;Meaning="Explicit credentials used";UseCase="RunAs, lateral movement, credential misuse"},
    [pscustomobject]@{Id=4672;Meaning="Special privileges assigned";UseCase="Admin activity and privilege abuse"},
    [pscustomobject]@{Id=4688;Meaning="Process creation";UseCase="Execution hunting and command-line visibility"},
    [pscustomobject]@{Id=4697;Meaning="Service installed";UseCase="Persistence and lateral movement"},
    [pscustomobject]@{Id=4698;Meaning="Scheduled task created";UseCase="Persistence and execution"},
    [pscustomobject]@{Id=4702;Meaning="Scheduled task updated";UseCase="Persistence modification"},
    [pscustomobject]@{Id=4720;Meaning="User account created";UseCase="Persistence through account creation"},
    [pscustomobject]@{Id=4728;Meaning="User added to privileged global group";UseCase="Privilege escalation"},
    [pscustomobject]@{Id=4732;Meaning="User added to local group";UseCase="Local privilege escalation"},
    [pscustomobject]@{Id=4768;Meaning="Kerberos TGT requested";UseCase="Kerberos authentication baselining"},
    [pscustomobject]@{Id=4769;Meaning="Kerberos service ticket requested";UseCase="Kerberoasting/service access review"},
    [pscustomobject]@{Id=4771;Meaning="Kerberos pre-auth failed";UseCase="Password attack/account guessing"},
    [pscustomobject]@{Id=7045;Meaning="Service created";UseCase="Persistence and remote service execution"},
    [pscustomobject]@{Id=1102;Meaning="Audit log cleared";UseCase="Log tampering"},
    [pscustomobject]@{Id=4719;Meaning="System audit policy changed";UseCase="Audit policy drift"},
    [pscustomobject]@{Id=4740;Meaning="Account locked out";UseCase="Password attack indicator"},
    [pscustomobject]@{Id=4776;Meaning="NTLM authentication";UseCase="NTLM monitoring"},
    [pscustomobject]@{Id=5136;Meaning="Directory object modified";UseCase="AD change monitoring"},
    [pscustomobject]@{Id=4662;Meaning="AD object operation";UseCase="DCSync/AD object access monitoring"},
    [pscustomobject]@{Id=4103;Meaning="PowerShell module logging";UseCase="PowerShell visibility"},
    [pscustomobject]@{Id=4104;Meaning="PowerShell script block logging";UseCase="PowerShell visibility"}
  )
  $start=(Get-Date).AddDays(-$EventDays)
  $events=@()
  foreach($spec in @(@{Log="Security";Ids=$catalog.Id|?{$_ -lt 5000 -and $_ -ne 7045}},@{Log="System";Ids=@(7045)},@{Log="Microsoft-Windows-PowerShell/Operational";Ids=@(4103,4104)})){
    try{
      C "[*] Querying $($spec.Log)" Cyan
      $raw=Get-WinEvent -FilterHashtable @{LogName=$spec.Log; Id=$spec.Ids; StartTime=$start} -ErrorAction SilentlyContinue
      foreach($e in @($raw)){
        $msg=($e.Message -replace "`r|`n"," ") -replace "\s+"," "
        $events += [pscustomobject]@{TimeCreated=$e.TimeCreated;Log=$spec.Log;Id=$e.Id;Provider=$e.ProviderName;Machine=$e.MachineName;Message=$msg.Substring(0,[Math]::Min(500,$msg.Length))}
      }
    }catch{ AddFinding "Windows Events" Low "Could not query event log $($spec.Log)" $env:COMPUTERNAME $_.Exception.Message "" "Run as Administrator or Event Log Reader." }
  }
  $summary=$events|Group-Object Id|%{ $cat=$catalog|? Id -eq [int]$_.Name|Select -First 1; [pscustomobject]@{EventId=[int]$_.Name;Count=$_.Count;Meaning=$cat.Meaning;UseCase=$cat.UseCase}}|Sort EventId
  SaveObj $catalog "windows-event-id-catalog"; SaveObj $events "windows-event-review-events"; SaveObj $summary "windows-event-review-summary"
  foreach($id in 4697,4698,4702,4720,4728,4732,7045,1102,4719){
    $c=($summary|? EventId -eq $id).Count
    $sev = if(@(1102,4728,4732,7045) -contains $id){"High"}else{"Medium"}
    if($c -gt 0){ AddFinding "Windows Events" $sev "Review-worthy event activity: $id" $env:COMPUTERNAME "Count=$c in last $EventDays days" "May indicate persistence, privilege change, or audit modification." "Review exported event data and correlate with approved changes." }
  }
  $fail=($summary|? EventId -eq 4625).Count
  if($fail -gt 100){ AddFinding "Windows Events" Medium "High failed logon volume" $env:COMPUTERNAME "4625 count=$fail" "May indicate password attacks or account enumeration." "Review sources/accounts and tune alerting." }
  C "Events collected: $($events.Count)" Green
  Read-Host "Press Enter"
}

function WindowsBaseline {
  Banner; Status
  $rows=@()
  try{ Get-NetFirewallProfile|%{ $rows += [pscustomobject]@{Category="Firewall";Name=$_.Name;Setting="Enabled";Value=$_.Enabled}; if(!$_.Enabled){AddFinding "Windows Baseline" Medium "Firewall profile disabled" $env:COMPUTERNAME "$($_.Name)=Disabled" "" "Enable firewall or document controls."}}}catch{}
  try{ $d=Get-MpComputerStatus -ErrorAction Stop; "AMServiceEnabled","AntivirusEnabled","RealTimeProtectionEnabled","BehaviorMonitorEnabled"|%{ $rows += [pscustomobject]@{Category="Defender";Name=$_;Setting=$_;Value=$d.$_} }; if(!$d.RealTimeProtectionEnabled){AddFinding "Windows Baseline" High "Defender real-time protection disabled" $env:COMPUTERNAME "RealTimeProtectionEnabled=False" "" "Enable Defender or validate EDR replacement."}}catch{}
  try{ $a=Get-LocalGroupMember Administrators -ErrorAction Stop; $a|%{$rows += [pscustomobject]@{Category="Local Administrators";Name=$_.Name;Setting=$_.ObjectClass;Value=$_.PrincipalSource}}; if($a.Count -gt 5){AddFinding "Windows Baseline" Medium "Large local Administrators group" $env:COMPUTERNAME "Count=$($a.Count)" "" "Reduce local admin membership."}}catch{}
  try{ $l=Get-NetTCPConnection -State Listen|Select LocalAddress,LocalPort,OwningProcess -Unique; $l|%{$rows += [pscustomobject]@{Category="Listening Port";Name="$($_.LocalAddress):$($_.LocalPort)";Setting="PID";Value=$_.OwningProcess}} }catch{}
  try{ $s=Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue; if($s){$rows += [pscustomobject]@{Category="SMB";Name="SMB1Protocol";Setting="State";Value=$s.State}; if($s.State -eq "Enabled"){AddFinding "Windows Baseline" High "SMBv1 is enabled" $env:COMPUTERNAME "SMB1Protocol=Enabled" "" "Disable SMBv1; use SMBv2/v3."}}}catch{}
  SaveObj $rows "windows-local-baseline"
  C "Baseline complete." Green
  Read-Host "Press Enter"
}

function NeedAD { try{Import-Module ActiveDirectory -ErrorAction Stop; return $true}catch{AddFinding "Active Directory" Medium "ActiveDirectory module unavailable" $env:COMPUTERNAME $_.Exception.Message "" "Install RSAT Active Directory PowerShell tools."; return $false} }

function ADDefense {
  Banner; Status
  C "Active Directory Defense Review (read-only)" Cyan
  if(-not (NeedAD)){ C "ActiveDirectory module unavailable." Red; Read-Host "Press Enter"; return }
  try{
    $dom=Get-ADDomain; $for=Get-ADForest; $pol=Get-ADDefaultDomainPasswordPolicy
    $base=[pscustomobject]@{Domain=$dom.DNSRoot;DomainMode=$dom.DomainMode;Forest=$for.Name;ForestMode=$for.ForestMode;MinPasswordLength=$pol.MinPasswordLength;LockoutThreshold=$pol.LockoutThreshold;MaxPasswordAgeDays=[math]::Round($pol.MaxPasswordAge.TotalDays,1);ReversibleEncryption=$pol.ReversibleEncryptionEnabled}
    SaveObj $base "ad-domain-baseline"
    if($pol.MinPasswordLength -lt 14){AddFinding "AD Defense" Medium "Domain password minimum length below modern baseline" $dom.DNSRoot "MinPasswordLength=$($pol.MinPasswordLength)" "Weak passwords increase credential compromise risk." "Use stronger password policy/password screening and MFA for privileged access."}
    if($pol.LockoutThreshold -eq 0){AddFinding "AD Defense" High "No domain account lockout threshold configured" $dom.DNSRoot "LockoutThreshold=0" "Password attacks may continue without lockout signal." "Configure a risk-appropriate lockout policy and monitoring."}
  }catch{AddFinding "AD Defense" Medium "Could not collect AD domain baseline" "" $_.Exception.Message "" "Run from a domain-joined system with read permissions."}
  try{ $k=Get-ADUser krbtgt -Properties PasswordLastSet; $age=(New-TimeSpan $k.PasswordLastSet (Get-Date)).Days; SaveObj ([pscustomobject]@{Account="krbtgt";PasswordLastSet=$k.PasswordLastSet;AgeDays=$age}) "ad-krbtgt-review"; if($age -gt 365){AddFinding "AD Defense" High "KRBTGT password is older than one year" "krbtgt" "AgeDays=$age" "Long-lived KRBTGT keys increase risk after compromise." "Plan controlled two-step KRBTGT rotation."}}catch{}
  ADGroups; ADServiceAccounts; ADDelegation; ADDCSync; ADTrusts; ADLaps; ADAuditReadiness; ADCS
  C "AD Defense Review complete." Green; Read-Host "Press Enter"
}
function ADGroups {
  $groups="Domain Admins","Enterprise Admins","Schema Admins","Administrators","Account Operators","Backup Operators","Server Operators","Print Operators","Group Policy Creator Owners","DnsAdmins"
  $rows=@()
  foreach($g in $groups){
    try{
      $grp=Get-ADGroup $g; $mem=@(Get-ADGroupMember $grp -Recursive -ErrorAction SilentlyContinue)
      $rows += [pscustomobject]@{Group=$g;MemberCount=$mem.Count;DN=$grp.DistinguishedName}
      if(@("Domain Admins","Enterprise Admins","Schema Admins") -contains $g -and $mem.Count -gt 5){AddFinding "AD Privileged Groups" Medium "Large membership in highly privileged group" $g "MemberCount=$($mem.Count)" "Broad privilege increases credential exposure." "Reduce membership and use just-in-time access where possible."}
      foreach($m in $mem|? objectClass -eq "user"){
        try{
          $u=Get-ADUser $m -Properties Enabled,PasswordNeverExpires,AccountNotDelegated,ServicePrincipalName
          $rows += [pscustomobject]@{Group=$g;Member=$u.SamAccountName;Enabled=$u.Enabled;PasswordNeverExpires=$u.PasswordNeverExpires;AccountNotDelegated=$u.AccountNotDelegated;HasSPN=[bool]$u.ServicePrincipalName}
          if(!$u.Enabled){AddFinding "AD Privileged Groups" High "Disabled user remains in privileged group" $u.SamAccountName "Group=$g" "" "Remove disabled accounts from privileged groups."}
          if($u.PasswordNeverExpires){AddFinding "AD Privileged Groups" Medium "Privileged user has password never expires" $u.SamAccountName "Group=$g" "" "Remove password-never-expires from privileged users."}
          if(!$u.AccountNotDelegated){AddFinding "AD Privileged Groups" Medium "Privileged user not marked sensitive/cannot be delegated" $u.SamAccountName "Group=$g" "" "Set Account is sensitive and cannot be delegated where compatible."}
          if($u.ServicePrincipalName){AddFinding "AD Privileged Groups" High "Privileged user account has SPN" $u.SamAccountName "SPNs=$($u.ServicePrincipalName -join ';')" "Privileged SPN accounts increase service ticket exposure." "Move services to gMSA/dedicated least-privileged accounts."}
        }catch{}
      }
    }catch{$rows += [pscustomobject]@{Group=$g;Error=$_.Exception.Message}}
  }
  SaveObj $rows "ad-privileged-group-review"
}
function ADServiceAccounts {
  try{
    $svc=@(Get-ADUser -LDAPFilter "(servicePrincipalName=*)" -Properties ServicePrincipalName,PasswordLastSet,PasswordNeverExpires,Enabled,AdminCount,LastLogonDate,"msDS-SupportedEncryptionTypes")
    $rows=$svc|%{ $age=if($_.PasswordLastSet){(New-TimeSpan $_.PasswordLastSet (Get-Date)).Days}else{$null}; [pscustomobject]@{SamAccountName=$_.SamAccountName;Enabled=$_.Enabled;AdminCount=$_.AdminCount;PasswordNeverExpires=$_.PasswordNeverExpires;PasswordAgeDays=$age;LastLogonDate=$_.LastLogonDate;SPNs=($_.ServicePrincipalName -join ";");EncryptionTypes=$_."msDS-SupportedEncryptionTypes"}}
    SaveObj $rows "ad-service-account-spn-review"
    foreach($r in $rows){ if($r.AdminCount -eq 1){AddFinding "AD Service Accounts" High "SPN-bearing account has privileged AdminCount" $r.SamAccountName "AdminCount=1" "" "Remove privilege or migrate to gMSA."}; if($r.PasswordNeverExpires){AddFinding "AD Service Accounts" Medium "Service account password never expires" $r.SamAccountName "PasswordNeverExpires=True" "" "Use gMSA or rotate strong service account passwords."}; if($r.PasswordAgeDays -gt 365){AddFinding "AD Service Accounts" Medium "Service account password is old" $r.SamAccountName "AgeDays=$($r.PasswordAgeDays)" "" "Rotate or migrate to gMSA."} }
  }catch{AddFinding "AD Service Accounts" Medium "Could not enumerate SPN accounts" "" $_.Exception.Message "" "Confirm AD read permissions."}
}
function ADDelegation {
  try{
    $pre=@(Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth,Enabled)
    SaveObj $pre "ad-kerberos-preauth-disabled"
    $pre|%{AddFinding "AD Kerberos" High "Kerberos pre-authentication disabled" $_.SamAccountName "Enabled=$($_.Enabled)" "Exposes accounts to offline password attack workflows." "Enable Kerberos pre-authentication unless documented exception exists."}
  }catch{}
  try{
    $d=@(Get-ADObject -LDAPFilter "(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))" -Properties userAccountControl,msDS-AllowedToDelegateTo,msDS-AllowedToActOnBehalfOfOtherIdentity)
    $rows=$d|%{ $u=[int]$_.userAccountControl; [pscustomobject]@{Name=$_.Name;Class=$_.ObjectClass;DN=$_.DistinguishedName;Unconstrained=[bool]($u -band 524288);Constrained=[bool]$_."msDS-AllowedToDelegateTo";RBCD=[bool]$_."msDS-AllowedToActOnBehalfOfOtherIdentity";AllowedToDelegateTo=($_."msDS-AllowedToDelegateTo" -join ";")}}
    SaveObj $rows "ad-delegation-review"
    $rows|%{ if($_.Unconstrained){AddFinding "AD Delegation" High "Object configured for unconstrained delegation" $_.Name $_.DN "Can expose delegated credentials if host is compromised." "Remove unconstrained delegation and use constrained delegation only where required."}; if($_.RBCD){AddFinding "AD Delegation" Medium "Resource-based constrained delegation configured" $_.Name $_.DN "" "Validate RBCD config and ACLs."} }
  }catch{}
}
function ADDCSync {
  try{
    $dn=(Get-ADDomain).DistinguishedName
    $acl=Get-Acl "AD:\$dn"
    $guids=@{"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"="DS-Replication-Get-Changes";"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"="DS-Replication-Get-Changes-All";"89e95b76-444d-4c62-991a-0facbeda640c"="DS-Replication-Get-Changes-In-Filtered-Set"}
    $rows=@()
    foreach($a in $acl.Access){$g=$a.ObjectType.Guid.ToString(); if($guids.ContainsKey($g)){ $rows += [pscustomobject]@{Identity=$a.IdentityReference.Value;Right=$guids[$g];Type=$a.AccessControlType;Inherited=$a.IsInherited}}}
    SaveObj $rows "ad-dcsync-replication-rights"
    foreach($r in $rows){ if($r.Type -eq "Allow" -and $r.Identity -notmatch "Domain Admins|Enterprise Admins|Administrators|SYSTEM|ENTERPRISE DOMAIN CONTROLLERS"){AddFinding "AD Replication Rights" Critical "Non-standard principal has AD replication rights" $r.Identity "$($r.Right); Inherited=$($r.Inherited)" "Replication rights can expose sensitive directory credential material if abused." "Validate and remove unless explicitly required."}}
  }catch{AddFinding "AD Replication Rights" Low "Could not inspect replication rights" "" $_.Exception.Message "" "Review manually with AD tools."}
}
function ADTrusts { try{$t=@(Get-ADTrust -Filter * -Properties *); SaveObj $t "ad-trust-review"; $t|%{AddFinding "AD Trusts" Informational "Domain trust present" $_.Name "Direction=$($_.Direction); TrustType=$($_.TrustType)" "" "Confirm trust is required, documented, monitored, and SID filtering/selective auth are appropriate."}}catch{} }
function ADLaps { try{$c=@(Get-ADComputer -Filter * -Properties "ms-Mcs-AdmPwdExpirationTime","msLAPS-PasswordExpirationTime" -ResultSetSize 5000); $rows=$c|%{[pscustomobject]@{Name=$_.Name;LegacyLaps=$_."ms-Mcs-AdmPwdExpirationTime";WindowsLaps=$_."msLAPS-PasswordExpirationTime";HasAnyLaps=[bool]($_."ms-Mcs-AdmPwdExpirationTime" -or $_."msLAPS-PasswordExpirationTime")}}; SaveObj $rows "ad-laps-coverage-review"; $missing=@($rows|Where-Object { -not $_.HasAnyLaps }).Count; if($rows.Count -gt 0 -and ($missing/$rows.Count) -gt .25){AddFinding "AD LAPS" Medium "Many computers lack visible LAPS attributes" "Active Directory" "Missing=$missing Total=$($rows.Count)" "Local admin password reuse can enable lateral movement." "Deploy Windows LAPS or approved local admin password management."}}catch{} }
function ADAuditReadiness {
  $rows=@()
  try{ $audit=& auditpol /get /category:* 2>$null; $audit|%{$rows += [pscustomobject]@{Source="auditpol";Value=$_}} }catch{}
  try{ $sec=Get-WinEvent -ListLog Security -ErrorAction Stop; $rows += [pscustomobject]@{Source="SecurityLog";Value="MaxBytes=$($sec.MaximumSizeInBytes); Records=$($sec.RecordCount)"}; if($sec.MaximumSizeInBytes -lt 104857600){AddFinding "AD Detection Readiness" Medium "Security log size may be too small" $env:COMPUTERNAME "MaxBytes=$($sec.MaximumSizeInBytes)" "" "Increase Security log size and forward logs to SIEM/WEF."}}catch{}
  foreach($k in "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging","HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"){ if(!(Test-Path $k)){AddFinding "AD Detection Readiness" Low "PowerShell logging policy not found" $env:COMPUTERNAME $k "" "Enable PowerShell script block and module logging."} }
  SaveObj $rows "ad-event-detection-readiness"
}
function ADCS { try{$r=Get-ADRootDSE; $b="CN=Enrollment Services,CN=Public Key Services,CN=Services,$($r.configurationNamingContext)"; $cas=@(Get-ADObject -SearchBase $b -LDAPFilter "(objectClass=pKIEnrollmentService)" -Properties dNSHostName,certificateTemplates -ErrorAction SilentlyContinue); SaveObj $cas "adcs-enterprise-ca-review"; $cas|%{AddFinding "AD CS" Informational "Enterprise CA present" $_.Name "Host=$($_.dNSHostName)" "" "Run dedicated AD CS template/CA permissions review."}}catch{} }

function AzureReview {
  Banner; Status
  if(-not (Get-Module -ListAvailable Az.Accounts)){ AddFinding "Azure" Medium "Az module not installed" $env:COMPUTERNAME "Az.Accounts not found" "" "Install-Module Az -Scope CurrentUser"; C "Az module not installed." Yellow; Read-Host "Press Enter"; return}
  try{
    Import-Module Az.Accounts -ErrorAction Stop; Import-Module Az.Resources -ErrorAction SilentlyContinue; Import-Module Az.Network -ErrorAction SilentlyContinue; Import-Module Az.Storage -ErrorAction SilentlyContinue; Import-Module Az.KeyVault -ErrorAction SilentlyContinue
    if(-not (Get-AzContext -ErrorAction SilentlyContinue)){ Connect-AzAccount|Out-Null}
    foreach($sub in @(Get-AzSubscription)){ Set-AzContext -SubscriptionId $sub.Id|Out-Null; C "[*] $($sub.Name)" Cyan
      try{Get-AzRoleAssignment|?{$_.RoleDefinitionName -in "Owner","Contributor","User Access Administrator","Role Based Access Control Administrator" -and $_.Scope -eq "/subscriptions/$($sub.Id)"}|%{AddFinding "Azure RBAC" High "High-privilege role at subscription scope" $sub.Name "Principal=$($_.DisplayName); Role=$($_.RoleDefinitionName)" "" "Reduce subscription-scope high privilege."}}catch{}
      try{Get-AzStorageAccount|%{if($_.EnableHttpsTrafficOnly -eq $false){AddFinding "Azure Storage" High "Storage account does not require HTTPS" $_.StorageAccountName "EnableHttpsTrafficOnly=False" "" "Require secure transfer."}; if($_.AllowBlobPublicAccess -eq $true){AddFinding "Azure Storage" High "Blob public access allowed" $_.StorageAccountName "AllowBlobPublicAccess=True" "" "Disable public blob access unless required."}}}catch{}
      try{Get-AzKeyVault|%{if($_.PublicNetworkAccess -eq "Enabled"){AddFinding "Azure Key Vault" Medium "Key Vault public network access enabled" $_.VaultName "PublicNetworkAccess=Enabled" "" "Use private endpoints/firewall rules."}; if($_.EnablePurgeProtection -eq $false){AddFinding "Azure Key Vault" Medium "Key Vault purge protection disabled" $_.VaultName "EnablePurgeProtection=False" "" "Enable purge protection for production vaults."}}}catch{}
    }
  }catch{AddFinding "Azure" Medium "Azure review failed" "" $_.Exception.Message "" "Confirm Az modules and permissions."}
  C "Azure review complete." Green; Read-Host "Press Enter"
}

function Report {
  Banner; Status
  if(-not $script:T.OutputDir){C "No output directory." Red; Read-Host "Press Enter"; return}
  $f=@($script:T.Findings); $n=@($script:T.Notes)
  $f|Export-Csv (Join-Path $script:T.OutputDir "findings-register.csv") -NoTypeInformation -Encoding UTF8
  $f|ConvertTo-Json -Depth 8|Out-File (Join-Path $script:T.OutputDir "findings-register.json") -Encoding UTF8
  $n|Export-Csv (Join-Path $script:T.OutputDir "operator-notes.csv") -NoTypeInformation -Encoding UTF8
  $md=Join-Path $script:T.OutputDir "security-assessment-report.md"
  $lines=@("# Security Assessment Report","","Generated: $(Get-Date -Format o)","","Engagement: $($script:T.Engagement)","Operator: $($script:T.Operator)","","## Finding Counts","")
  $f|Group Severity|Sort Name|%{$lines+="- $($_.Name): $($_.Count)"}
  $lines += "","## Findings",""
  foreach($x in $f|Sort Severity,Category,Title){$lines += "### $($x.ID) [$($x.Severity)] $($x.Title)","","- Category: $($x.Category)","- Asset: $($x.Asset)","- Evidence: $($x.Evidence)","- Impact: $($x.Impact)","- Recommendation: $($x.Recommendation)",""}
  $lines|Out-File $md -Encoding UTF8
  $html=Join-Path $script:T.OutputDir "security-assessment-report.html"
  $encoded=[System.Net.WebUtility]::HtmlEncode(($lines -join "`n"))
  "<html><body><h1>Security Assessment Report</h1><pre>$encoded</pre></body></html>"|Out-File $html -Encoding UTF8
  C "Reports written to $($script:T.OutputDir)" Green
  Read-Host "Press Enter"
}
function OpenOut { if($script:T.OutputDir -and (Test-Path $script:T.OutputDir)){Start-Process explorer.exe $script:T.OutputDir} }
function WindowsMenu { while($true){ Banner; Status; C "Windows Security Review" Cyan; C "1. Windows Event Log Review"; C "2. Local Security Baseline"; C "0. Back" DarkGray; switch(Read-Host "Select"){ "1"{WindowsEvents}; "2"{WindowsBaseline}; "0"{return}; default{Start-Sleep 1}} } }
function FindMenu { while($true){ Banner; Status; C "Findings & Reports" Cyan; C "1. Finding summary"; C "2. Export reports"; C "3. Open output folder"; C "0. Back" DarkGray; switch(Read-Host "Select"){ "1"{@($script:T.Findings)|Group Severity|Format-Table -AutoSize; Read-Host "Press Enter"}; "2"{Report}; "3"{OpenOut}; "0"{return}; default{Start-Sleep 1}} } }
function Main {
  while($true){
    Banner; Status
    C "Main Dashboard" Cyan
    C "  1. Start / Configure Engagement"
    C "  2. Windows Security Review"
    C "  3. Network Discovery"
    C "  4. Active Directory Defense Review"
    C "  5. Azure Security Review"
    C "  6. Findings & Reports"
    C "  7. Health Check"
    C "  8. Add Operator Note"
    C "  9. Open Output Folder"
    C "  0. Exit" Red
    switch(Read-Host "Select"){
      "1"{Setup}
      "2"{WindowsMenu}
      "3"{NetworkDiscovery}
      "4"{ADDefense}
      "5"{AzureReview}
      "6"{FindMenu}
      "7"{Health}
      "8"{$note=Read-Host "Note"; if($note){[void]$script:T.Notes.Add([pscustomobject]@{Timestamp=(Get-Date -Format o);Operator=$script:T.Operator;Note=$note})}}
      "9"{OpenOut}
      "0"{$x=Read-Host "Generate final report before exit? [Y/n]"; if($x -notmatch "^[Nn]"){Report}; return}
      default{C "Invalid selection" Yellow; Start-Sleep 1}
    }
  }
}

InitOutput $OutputBaseDir
Auth
[void]$script:T.Notes.Add([pscustomobject]@{Timestamp=(Get-Date -Format o);Operator=$script:T.Operator;Note="Console started"})
Main

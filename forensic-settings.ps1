# Turns three useful Windows logs on or off: started programs, scheduled tasks and website names.
# Needs administrator rights. forensic-report.bat shows what they recorded.
param([Parameter(Mandatory)][ValidateSet('On', 'Off')][string]$Set)
$on = $Set -eq 'On'
$audit = if ($on) { 'enable' } else { 'disable' }
$failed = 0
function Show-Result($Name) {
    if ($LASTEXITCODE) { $script:failed++; Write-Host "NOT CHANGED: $Name" } else { Write-Host "$($Set.ToUpper()): $Name" }
}
& auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' "/success:$audit" "/failure:$audit" | Out-Null
Show-Result 'Started programs'
foreach ($log in @('Scheduled tasks', 'Microsoft-Windows-TaskScheduler/Operational'), @('Website names (DNS log)', 'Microsoft-Windows-DNS-Client/Operational')) {
    if ($on) { & wevtutil.exe sl $log[1] /e:true /ms:67108864 } else { & wevtutil.exe sl $log[1] /e:false }
    Show-Result $log[0]
}
if ($failed) { Write-Host 'Run this as administrator.'; exit 1 }
if ($on) { Write-Host 'Windows records these from now on. forensic-settings-off.bat turns them off.' }

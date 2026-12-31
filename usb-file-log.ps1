# Turns the Windows log of files on USB drives on or off (the audit setting "Removable Storage").
# On: Windows writes an event for each file read, written or deleted on a USB drive. Needs administrator rights.
param([Parameter(Mandatory)][ValidateSet('On', 'Off')][string]$Set)
$ErrorActionPreference = 'Stop'
$setting = '{0CCE9245-69AE-11D9-BED3-505054503030}'
$value = if ($Set -eq 'On') { 'enable' } else { 'disable' }
& auditpol.exe /set "/subcategory:$setting" "/success:$value" "/failure:$value"
if ($LASTEXITCODE) { throw 'Windows did not accept the change. Run this as administrator.' }
if ($Set -eq 'On') {
    # These events fill the log quickly, so it gets more room (256 MB). It is never made smaller.
    $log = Get-WinEvent -ListLog Security
    if ($log.MaximumSizeInBytes -lt 256MB) { & wevtutil.exe sl Security "/ms:$(256MB)" }
    Write-Host 'The USB file log is ON. Remove and connect your USB drive again, then use it as normal.'
    Write-Host 'forensic-report.bat shows the files. usb-file-log-off.bat turns this off.'
} else { Write-Host 'The USB file log is OFF. Events that were already recorded stay in the log.' }

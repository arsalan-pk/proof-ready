# Starts a HARMLESS program that the report shows as WARNING, to practise stopping and deleting one.
# It only sleeps, and closes by itself after 15 minutes. It gets a WARNING because it uses the name of a
# Windows program (svchost) but runs from another folder.
$ErrorActionPreference = 'Stop'
$folder = Join-Path $PSScriptRoot 'test-program'
$file = Join-Path $folder 'svchost.exe'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
if (-not (Test-Path -LiteralPath $file)) {
    Add-Type -OutputAssembly $file -OutputType WindowsApplication -TypeDefinition @'
public class HarmlessTest { public static void Main() { System.Threading.Thread.Sleep(15 * 60 * 1000); } }
'@
}
$process = Start-Process -FilePath $file -PassThru
Write-Host "The harmless test program is running (process $($process.Id)): $file"
Write-Host 'Now run pc-report.bat and open the WARNING tab.'

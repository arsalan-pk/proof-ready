# Downloads the public HaGeZi threat lists (malware, phishing and scam sites) from GitHub into bad-sites.txt.
# https://github.com/hagezi/dns-blocklists - it only downloads: nothing about this computer is sent.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes downloads very slow
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$file = Join-Path $PSScriptRoot 'bad-sites.txt'
$source = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main'

function Get-List($Path, $Pattern) {
    $text = (Invoke-WebRequest -Uri "$source/$Path" -UseBasicParsing -TimeoutSec 60).Content
    foreach ($line in $text -split "`r?`n") { if ($line -match $Pattern) { $line } }
}
Write-Host 'Downloading the lists...'
$names = @(Get-List 'wildcard/tif.mini-onlydomains.txt' '^(?=.*[a-z])[\w-]+(\.[\w-]+)+$')
$addresses = @(Get-List 'ips/tif.txt' '^\d{1,3}(\.\d{1,3}){3}$')

# Never use a list that is broken or would call normal sites harmful.
$normal = 'google.com', 'gstatic.com', 'youtube.com', 'microsoft.com', 'windows.com', 'live.com', 'github.com', 'facebook.com',
    'whatsapp.com', 'whatsapp.net', 'cloudflare.com', 'amazonaws.com', 'claude.ai', 'anthropic.com', '1.1.1.1', '8.8.8.8', '8.8.4.4'
$all = New-Object 'Collections.Generic.HashSet[string]' ([string[]]($names + $addresses)), ([StringComparer]::OrdinalIgnoreCase)
$wrong = @($normal | Where-Object { $all.Contains($_) })
if ($names.Count -lt 1000 -or $addresses.Count -lt 1000) { throw 'The download does not look like the threat lists. Your old list was kept.' }
if ($wrong) { throw "The list contains normal sites ($($wrong -join ', ')). Your old list was kept." }

[IO.File]::WriteAllLines($file, [string[]](@('# HaGeZi threat lists, https://github.com/hagezi/dns-blocklists') + @($all)))
Write-Host "Saved $($names.Count) site names and $($addresses.Count) addresses in $file"

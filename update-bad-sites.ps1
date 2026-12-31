# Downloads the public HaGeZi threat lists (malware, phishing and scam sites) into bad-sites.txt.
# It only downloads: nothing about this computer is sent.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes downloads very slow
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$file = Join-Path $PSScriptRoot 'bad-sites.txt'
# The same lists in three places. The next one is used when the one before it is offline.
$sources = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main', 'https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists',
    'https://hagezi-mirror.dnsbunker.org'

function Get-List($Source, $Path, $Pattern) {
    $text = (Invoke-WebRequest -Uri "$Source/$Path" -UseBasicParsing -TimeoutSec 60).Content
    foreach ($line in $text -split "`r?`n") { if ($line -match $Pattern) { $line } }
}
Write-Host 'Downloading the lists...'
$names = @(); $addresses = @()
foreach ($source in $sources) {
    try {
        $names = @(Get-List $source 'wildcard/tif.mini-onlydomains.txt' '^(?=.*[a-z])[\w-]+(\.[\w-]+)+$')
        $addresses = @(Get-List $source 'ips/tif.txt' '^\d{1,3}(\.\d{1,3}){3}$')
        if ($names.Count -ge 1000 -and $addresses.Count -ge 1000) { break }
    } catch { Write-Host "$(([uri]$source).Host) did not work: $($_.Exception.Message)" }
}

# Never use a list that is broken or would call normal sites harmful.
$normal = 'google.com', 'gstatic.com', 'youtube.com', 'microsoft.com', 'windows.com', 'live.com', 'github.com', 'facebook.com',
    'whatsapp.com', 'whatsapp.net', 'cloudflare.com', 'amazonaws.com', 'claude.ai', 'anthropic.com', '1.1.1.1', '8.8.8.8', '8.8.4.4'
$all = New-Object 'Collections.Generic.HashSet[string]' ([string[]]($names + $addresses)), ([StringComparer]::OrdinalIgnoreCase)
$wrong = @($normal | Where-Object { $all.Contains($_) })
if ($names.Count -lt 1000 -or $addresses.Count -lt 1000) { throw 'The lists could not be downloaded. If you have an old list, it was kept.' }
if ($wrong) { throw "The list contains normal sites ($($wrong -join ', ')). Your old list was kept." }

[IO.File]::WriteAllLines($file, [string[]](@("# HaGeZi threat lists, $source") + @($all)))
Write-Host "Saved $($names.Count) site names and $($addresses.Count) addresses in $file"

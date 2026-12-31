# PC report: running apps with a safety check, memory, CPU, disks and antivirus status in one HTML page.
# It only looks: it never stops, deletes or changes a program, and it does not upload the report.
# Double-click pc-report.bat to run it.
param(
    [int[]]$OnlyProcessId,   # check only these process ids (used for testing)
    [switch]$NoOpen,         # do not open the report in the browser
    [string]$SiteList = (Join-Path $PSScriptRoot 'bad-sites.txt')   # known dangerous sites, made by update-bad-sites.bat
)

$ErrorActionPreference = 'Stop'
$SampleSeconds = 2

function ConvertTo-SafeHtml($Value) { [System.Net.WebUtility]::HtmlEncode([string]$Value) }
function Format-Size($Bytes) {
    if ($Bytes -ge 1GB) { '{0:N1} GB' -f ($Bytes / 1GB) } else { '{0:N0} MB' -f ($Bytes / 1MB) }
}

# ---- safety check of one program file ----
# Windows programs that malware likes to copy the name of, and the folders the real ones live in.
$windir = $env:windir
$system = @("$windir\System32", "$windir\SysWOW64")
$realFolders = @{
    svchost = $system; lsass = $system; csrss = $system; winlogon = $system; services = $system; smss = $system
    wininit = $system; dllhost = $system; rundll32 = $system; conhost = $system; taskhostw = $system; spoolsv = $system
    explorer = @($windir, "$windir\SysWOW64")
}
$oddFolders = @($env:TEMP, "$windir\Temp", "$env:USERPROFILE\Downloads", $env:PUBLIC) | Where-Object { $_ } |
    ForEach-Object { try { (Get-Item -LiteralPath $_ -ErrorAction Stop).FullName } catch { $_ } }

# Parts of Windows itself that have no ordinary program file.
$noFile = @('System', 'Registry', 'Memory Compression', 'Secure System', 'Idle', 'vmmem', 'vmmemWSL')
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Microsoft Store apps are signed as a whole package, so the package is checked instead of the single file.
$storeRoot = (Join-Path $env:ProgramFiles 'WindowsApps') + '\'
$storePackages = $null
function Get-StorePackage($Path) {
    if (-not $Path.StartsWith($storeRoot, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    if ($null -eq $script:storePackages) {
        $script:storePackages = @{}
        try {
            $found = if ($isAdmin) { Get-AppxPackage -AllUsers -ErrorAction Stop } else { Get-AppxPackage -ErrorAction Stop }
            foreach ($package in $found) { $script:storePackages[$package.PackageFullName] = $package }
        } catch { }
    }
    return $script:storePackages[$Path.Substring($storeRoot.Length).Split('\')[0]]
}

function Get-SafetyResult($Name, $Path) {
    if (-not $Path) {
        $why = if ($noFile -contains $Name) { 'Its name belongs to a part of Windows. This part does not have a program file, so the report cannot check it.' }
            elseif ($isAdmin) { 'The report could not check this program. Windows hides its file, even from an administrator.' }
            else { 'The report could not check this program yet. Windows hides its file from normal users. Run the report as administrator to check it.' }
        return @{ Status = 'UNKNOWN'; Publisher = ''; Why = $why }
    }
    $folder = Split-Path -Parent $Path
    $signature = $null
    try { $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop } catch { }
    $publisher = ''
    if ($signature -and $signature.SignerCertificate) {
        $publisher = $signature.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    }
    $signed = $signature -and $signature.Status -eq 'Valid'
    $fine = 'It has a valid signature and runs from a normal folder.'
    if (-not $signed) {
        $package = Get-StorePackage $Path
        if ($package -and "$($package.SignatureKind)" -in 'Store', 'System' -and "$($package.Status)" -eq 'Ok') {
            $signed = $true
            $publisher = if ("$($package.SignatureKind)" -eq 'Store') { 'Microsoft Store app' } else { 'Windows app' }
            $fine = "It belongs to the app $($package.Name). The whole app is signed, and Windows keeps it in a protected folder."
        }
    }
    $warnings = @(); $checks = @()

    if ($realFolders.ContainsKey($Name) -and $realFolders[$Name] -notcontains $folder) {
        $warnings += "It has the name of a Windows program, but it runs from the wrong folder."
    }
    if ($signature -and $signature.Status -eq 'HashMismatch') { $warnings += 'Someone changed the file after its maker signed it.' }
    $odd = @($oddFolders | Where-Object { $Path.StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    if (-not $signed) {
        if ($odd) { $warnings += 'It does not have a valid signature. It also runs from a temporary, download or public folder, and that is unusual.' }
        elseif (-not $warnings) { $checks += 'It does not have a valid signature. This is common for free tools. Make sure you know this program.' }
    } elseif ($odd) { $checks += 'It is signed, but it runs from a temporary, download or public folder.' }

    if ($warnings) { return @{ Status = 'WARNING'; Publisher = $publisher; Why = $warnings -join ' ' } }
    if ($checks) { return @{ Status = 'CHECK'; Publisher = $publisher; Why = $checks -join ' ' } }
    return @{ Status = 'OK'; Publisher = $publisher; Why = $fine }
}

# ---- what each program is ----
# programs.json holds the explanations; add your own there. Other programs show what their file says about itself.
$known = @{}
try {
    $list = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'programs.json')) | ConvertFrom-Json
    foreach ($entry in $list.PSObject.Properties) { $known[$entry.Name] = $entry.Value }
} catch { Write-Host 'programs.json could not be read, so the report has fewer explanations.' }

function Get-CommandHtml($Command) { "<pre>$(ConvertTo-SafeHtml $Command)</pre><button type='button' class='copy'>Copy</button>" }

# What to do about a program with warning signs. The report only shows the commands; it never runs them.
function Get-StepsHtml($App) {
    if (-not $App.Path) { return '' }
    $file = "'" + $App.Path.Replace("'", "''") + "'"
    $show = "explorer.exe '/select," + $App.Path.Replace("'", "''") + "'"
    return "<h3>How to stop and delete it</h3><p>Only do this if you do not know the program. Open PowerShell as administrator and run these one at a time.</p><ol>" +
        "<li><b>Scan the file.</b> If Defender finds a threat, let Windows Security remove it.$(Get-CommandHtml "Start-MpScan -ScanType CustomScan -ScanPath $file")</li>" +
        "<li><b>Stop it.</b> This only stops programs that run from this exact file.$(Get-CommandHtml "Get-Process | Where-Object Path -eq $file | Stop-Process -Force")</li>" +
        "<li><b>Show the file,</b> then press Delete. It goes to the Recycle Bin, so you can get it back.$(Get-CommandHtml $show)</li>" +
        "<li><b>Make a new report.</b> If the program is back, something is starting it again. Run a full scan in Windows Security.</li></ol>"
}

function Get-DetailHtml($App) {
    $info = $known[$App.Name]
    $about = $null
    if ($App.Path) { try { $about = [Diagnostics.FileVersionInfo]::GetVersionInfo($App.Path) } catch { } }
    $out = "<h2>$(ConvertTo-SafeHtml $App.Name) <span class='tag $($App.Status)'>$($App.Status)</span></h2>"
    if ($App.Status -eq 'HARMFUL') {
        $out += "<p class='alert'><b>This program is harmful.</b> Microsoft Defender knows it as <b>$(ConvertTo-SafeHtml $App.Threat)</b>. Disconnect from the internet and do not type passwords. Then open Windows Security and run a full scan, so Defender can remove it.</p>"
    } elseif ($App.Status -eq 'WARNING') {
        $out += "<p class='alert'><b>Be careful.</b> The text below is about the real program with this name. This one looks suspicious and may be something else. Scan its file with your antivirus.</p>"
    }
    $out += '<h3>What is it?</h3><p>'
    if ($info) { $out += ConvertTo-SafeHtml $info.what }
    elseif ($about -and $about.FileDescription) {
        $out += "The program describes itself as <b>$(ConvertTo-SafeHtml $about.FileDescription)</b>. Its maker wrote this, so only trust it if you know the maker."
    } else { $out += 'We do not have a description of this program yet. Search the web for its name and publisher.' }
    $out += "</p><h3>$(if ($App.Status -in 'HARMFUL', 'WARNING') { 'Can I close the real one?' } else { 'Can I close it?' })</h3><p>"
    $out += if ($info) { ConvertTo-SafeHtml $info.close } else { 'We are not sure. Leave it running until you know what it is.' }
    $out += "</p><h3>Safety check</h3><p>$(ConvertTo-SafeHtml $App.Why)</p><dl>"
    $facts = [ordered]@{
        Publisher = $App.Publisher
        Product = $(if ($about) { "$($about.ProductName) $($about.ProductVersion)".Trim() })
        Running = "$($App.Count), using $(Format-Size $App.Memory)"
        File = $App.Path
    }
    foreach ($key in $facts.Keys) { if ($facts[$key]) { $out += "<dt>$key</dt><dd>$(ConvertTo-SafeHtml $facts[$key])</dd>" } }
    return $out + '</dl>' + $(if ($App.Status -in 'HARMFUL', 'WARNING') { Get-StepsHtml $App })
}

# ---- running programs ----
function Get-Running {
    if ($OnlyProcessId) { Get-Process -Id $OnlyProcessId -ErrorAction SilentlyContinue }
    else { Get-Process | Where-Object { $_.Id -ne 0 } }
}

Write-Host 'Measuring CPU use...'
$cores = [Environment]::ProcessorCount
$before = @{}
foreach ($p in Get-Running) { try { $before[$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch { } }
$clock = [Diagnostics.Stopwatch]::StartNew()
Start-Sleep -Seconds $SampleSeconds
$running = @(Get-Running)
$elapsed = $clock.Elapsed.TotalMilliseconds

# A program's own memory, as in Task Manager. The plain working set counts shared memory again for every program.
$own = @{}
try {
    $query = @{ ClassName = 'Win32_PerfRawData_PerfProc_Process'; Property = 'IDProcess', 'WorkingSetPrivate'; ErrorAction = 'Stop' }
    if ($OnlyProcessId) { $query.Filter = ($OnlyProcessId | ForEach-Object { "IDProcess=$_" }) -join ' OR ' }
    foreach ($item in Get-CimInstance @query) { $own[[int]$item.IDProcess] = [long]$item.WorkingSetPrivate }
} catch { Write-Host 'Own memory could not be read, so shared memory is counted more than once.' }

$rows = foreach ($p in $running) {
    $path = $null; try { $path = $p.Path } catch { }
    $cpu = 0.0
    try {
        if ($before.ContainsKey($p.Id)) {
            $cpu = [Math]::Max(0.0, ($p.TotalProcessorTime.TotalMilliseconds - $before[$p.Id]) / $elapsed / $cores * 100)
        }
    } catch { }
    [pscustomobject]@{ Name = $p.ProcessName; Path = $path; Memory = $(if ($own.ContainsKey($p.Id)) { $own[$p.Id] } else { $p.WorkingSet64 }); Cpu = $cpu; Window = [bool]$p.MainWindowTitle }
}

Write-Host 'Checking program files. This can take a minute...'
$rank = @{ HARMFUL = -1; WARNING = 0; CHECK = 1; UNKNOWN = 2; OK = 3 }
$apps = @($rows | Group-Object { "$($_.Name)|$($_.Path)" } | ForEach-Object {
    $first = $_.Group[0]
    $safety = Get-SafetyResult $first.Name $first.Path
    [pscustomobject]@{
        Name = $first.Name; Path = $first.Path; Count = $_.Count
        Kind = $(if (@($_.Group | Where-Object Window).Count) { 'App' } else { 'Background' })
        Memory = ($_.Group | Measure-Object Memory -Sum).Sum
        Cpu = ($_.Group | Measure-Object Cpu -Sum).Sum
        Status = $safety.Status; Publisher = $safety.Publisher; Why = $safety.Why; Threat = ''
    }
} | Sort-Object { $rank[$_.Status] }, @{ Expression = 'Memory'; Descending = $true })

# ---- is it really harmful? Microsoft Defender decides ----
# Only looks: -DisableRemediation tells Defender not to remove anything.
function Get-DefenderVerdict($Path) {
    $tool = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (-not (Test-Path -LiteralPath $tool)) { return @{ Result = 'failed' } }
    try {
        $text = (& $tool -Scan -ScanType 3 -File $Path -DisableRemediation | Out-String)
        $code = $LASTEXITCODE
    } catch { return @{ Result = 'failed' } }
    if ($code -eq 0) { return @{ Result = 'clean' } }
    if ($text -match '(?m)^\s*Threat\s*:\s*(\S.*?)\s*$') { return @{ Result = 'harmful'; Threat = $Matches[1] } }
    return @{ Result = 'failed' }   # Defender uses the same exit code for "found" and "could not scan"
}

$suspects = @($apps | Where-Object { $_.Path -and $_.Status -in 'WARNING', 'CHECK' })
if ($suspects.Count) { Write-Host "Asking Microsoft Defender about $($suspects.Count) program(s)..." }
foreach ($app in $suspects) {
    $verdict = Get-DefenderVerdict $app.Path
    if ($verdict.Result -eq 'harmful') {
        $app.Status = 'HARMFUL'; $app.Threat = $verdict.Threat
        $app.Why = "Microsoft Defender says this file is harmful. It calls it $($verdict.Threat). $($app.Why)"
    } elseif ($verdict.Result -eq 'clean') { $app.Why += ' Microsoft Defender scanned the file and did not find a known threat.' }
    else { $app.Why += ' Microsoft Defender could not scan the file.' }
}
$apps = @($apps | Sort-Object { $rank[$_.Status] }, @{ Expression = 'Memory'; Descending = $true })

# ---- websites and servers the programs are connected to ----
Write-Host 'Checking connected websites...'
function Test-LocalAddress($Address) {
    $Address -match '^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|::1?$|::ffff:127\.|f[cd]|fe[89ab])'
}
$badSites = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$listDate = $null
if (Test-Path -LiteralPath $SiteList) {
    foreach ($line in [IO.File]::ReadLines($SiteList)) {
        if ($line -and $line[0] -ne '#') { [void]$badSites.Add($line.Trim()) }
    }
    $listDate = (Get-Item -LiteralPath $SiteList).LastWriteTime
}
# An address must match exactly; a listed name also covers the names under it (bad.com covers x.bad.com).
function Test-BadSite($Name) {
    $part = "$Name".TrimEnd('.') -replace '^::ffff:', ''
    if ($badSites.Contains($part)) { return $true }
    if ($part -match '^[\d.]+$|:') { return $false }
    while (($dot = $part.IndexOf('.')) -ge 0) {
        $part = $part.Substring($dot + 1)
        if ($part.Contains('.') -and $badSites.Contains($part)) { return $true }
    }
    return $false
}

# Windows remembers recent name lookups, which tells which name belongs to an address.
# The direct questions (Get-CimInstance) avoid large Windows modules, whose text would fill the PowerShell log.
$siteNames = @{}; $badLookups = @()
try {
    foreach ($entry in Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_DNSClientCache -ErrorAction Stop) {
        if ($entry.Data -and $entry.Type -in 1, 28) {
            if (-not $siteNames.ContainsKey($entry.Data)) { $siteNames[$entry.Data] = @() }
            if ($siteNames[$entry.Data] -notcontains $entry.Entry) { $siteNames[$entry.Data] += $entry.Entry }
        }
        if ((Test-BadSite $entry.Entry) -and $badLookups -notcontains $entry.Entry) { $badLookups += $entry.Entry }
    }
} catch { }
$programNames = @{}; foreach ($p in $running) { $programNames[$p.Id] = $p.ProcessName }
$connections = @(); $connectionsRead = $true
try {
    $connections = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter 'State=5' -ErrorAction Stop |
        Where-Object { $programNames.ContainsKey([int]$_.OwningProcess) -and -not (Test-LocalAddress $_.RemoteAddress) } | ForEach-Object {
            $names = $siteNames[$_.RemoteAddress]
            foreach ($site in $(if ($names) { $names } else { $_.RemoteAddress })) {
                [pscustomobject]@{ Program = $programNames[[int]$_.OwningProcess]; Site = $site; Bad = (Test-BadSite $site) }
            }
        })
} catch { if ("$($_.CategoryInfo.Category)" -ne 'ObjectNotFound') { $connectionsRead = $false } }
$badSitesFound = @(@($connections | Where-Object Bad | ForEach-Object Site) + $badLookups | Select-Object -Unique)

# ---- the computer ----
Write-Host 'Reading memory, CPU, disks and antivirus status...'
$os = Get-CimInstance Win32_OperatingSystem
$cpus = @(Get-CimInstance Win32_Processor)
$cpuLoad = [Math]::Round(($cpus | Measure-Object LoadPercentage -Average).Average)
$memTotal = $os.TotalVisibleMemorySize * 1KB
$memUsed = $memTotal - $os.FreePhysicalMemory * 1KB
$memPercent = [Math]::Round($memUsed / $memTotal * 100)
$uptime = (Get-Date) - $os.LastBootUpTime

$cards = @(
    @{ Title = 'Memory'; Value = "$memPercent%"; Note = "$(Format-Size $memUsed) used of $(Format-Size $memTotal)"; Level = $memPercent }
    @{ Title = 'CPU'; Value = "$cpuLoad%"; Note = "$($cpus[0].Name.Trim()), $cores threads"; Level = $cpuLoad }
)
foreach ($disk in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') {
    if (-not $disk.Size) { continue }
    $used = [Math]::Round(($disk.Size - $disk.FreeSpace) / $disk.Size * 100)
    $cards += @{ Title = "Disk $($disk.DeviceID)"; Value = "$used%"; Note = "$(Format-Size $disk.FreeSpace) free of $(Format-Size $disk.Size)"; Level = $used }
}

$active = @()
$defender = 'The report could not read it. Maybe you use another antivirus, or you need to run this as administrator.'
$defenderClass = 'CHECK'
try {
    $mp = Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus -ErrorAction Stop
    $active = @(Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpThreat -ErrorAction Stop | Where-Object IsActive)
    if ($active.Count) {
        $defender = 'Active threats found: ' + (($active | ForEach-Object ThreatName) -join ', ') + '. Open Windows Security now.'
        $defenderClass = 'WARNING'
    } elseif (-not $mp.RealTimeProtectionEnabled) {
        $defender = 'Real-time protection is OFF. This is only fine if you use another antivirus.'
    } else {
        $defender = "Real-time protection is on, and Defender does not see any active threats. Its virus list was updated on $($mp.AntivirusSignatureLastUpdated)."
        $defenderClass = 'OK'
    }
} catch { }

# ---- the page ----
$count = @{}; foreach ($s in $rank.Keys) { $count[$s] = @($apps | Where-Object Status -eq $s).Count }
$cardHtml = ($cards | ForEach-Object {
    $class = if ($_.Level -ge 90) { 'WARNING' } elseif ($_.Level -ge 75) { 'CHECK' } else { 'OK' }
    "<div class='card'><h2>$(ConvertTo-SafeHtml $_.Title)</h2><b>$($_.Value)</b><div class='bar'><i class='$class' style='width:$([Math]::Min(100, $_.Level))%'></i></div><small>$(ConvertTo-SafeHtml $_.Note)</small></div>"
}) -join "`n"
function Get-CardsHtml($Group) { ($Group | ForEach-Object {
    $reason = if ($_.Status -in 'HARMFUL', 'WARNING', 'CHECK') { "<p>$(ConvertTo-SafeHtml $_.Why)</p>" } else { '' }
    $maker = if ($_.Publisher) { $_.Publisher } else { 'Publisher not known' }
    "<li class='app b-$($_.Status)'><button type='button' class='name' title='What is this?'>$(ConvertTo-SafeHtml $_.Name)</button><template>$(Get-DetailHtml $_)</template>" +
    "<small>$(ConvertTo-SafeHtml $maker)</small>$reason" +
    "<div class='facts'><span><b>$(Format-Size $_.Memory)</b> memory</span><span><b>$('{0:N1}%' -f $_.Cpu)</b> CPU</span></div><small>$($_.Kind), $($_.Count) running</small></li>"
}) -join "`n" }

# One tab for each status, the most serious first. The first one that has programs is open.
$sections = @(
    @{ Status = 'HARMFUL'; Text = 'Microsoft Defender says these programs are harmful. Act now.' }
    @{ Status = 'WARNING'; Text = 'These programs look suspicious. Scan the files with your antivirus.' }
    @{ Status = 'CHECK'; Text = 'The report is not sure about these programs. Make sure you know them.' }
    @{ Status = 'UNKNOWN'; Text = 'The report could not check these, because Windows hides the file or there is no file.' }
    @{ Status = 'OK'; Text = 'These programs have a valid signature and run from a normal folder.' }
)


$unknownHtml = ''
if ($count.UNKNOWN) {
    $core = @($apps | Where-Object { $_.Status -eq 'UNKNOWN' -and $noFile -contains $_.Name }).Count
    $hidden = $count.UNKNOWN - $core
    $next = if (-not $hidden) { '' }
        elseif ($isAdmin) { 'This report already ran as administrator, so these stay hidden.' }
        else { 'To check most of them, right-click pc-report.bat and choose <b>Run as administrator</b>.' }
    $unknownHtml = "<div class='note'><b>What does UNKNOWN mean?</b> The report could <b>not check</b> these programs. They can be safe or harmful. We do not know.<ul>" +
        "<li><b>$hidden</b> are hidden by Windows. They are usually part of Windows, your antivirus, a driver or a database. $next</li>" +
        "<li><b>$core</b> have the name of a Windows part that does not have a program file, such as System or Registry.</li></ul></div>"
}

$openTab = @($sections | Where-Object { $count[$_.Status] })[0].Status
if (-not $openTab) { $openTab = 'OK' }
$tabsHtml = ($sections | ForEach-Object {
    $id = $_.Status; $on = $id -eq $openTab
    "<button type='button' role='tab' id='tab-$id' class='tab b-$id' aria-controls='panel-$id' aria-selected='$("$on".ToLower())' tabindex='$(if ($on) { 0 } else { -1 })'>$id <b>$($count[$id])</b></button>"
}) -join "`n"
$panelsHtml = ($sections | ForEach-Object {
    $id = $_.Status
    $group = @($apps | Where-Object Status -eq $id)
    $inside = if ($group.Count) {
        $size = Format-Size ($group | Measure-Object Memory -Sum).Sum
        "<p>$($_.Text) They use $size of memory.</p>$(if ($id -eq 'UNKNOWN') { $unknownHtml })<ul class='apps'>`n$(Get-CardsHtml $group)`n</ul>"
    } else { "<p>This list is empty. The report did not put any program here.</p>" }
    "<section role='tabpanel' id='panel-$id' aria-labelledby='tab-$id'$(if ($id -ne $openTab) { ' hidden' })>$inside</section>"
}) -join "`n"

# The last tab: websites.
# The list has names and IPv4 addresses, so an IPv6 address without a name cannot be compared.
$allSites = @($connections | ForEach-Object Site | Select-Object -Unique)
$notCompared = @($allSites | Where-Object { $_.Contains(':') -and -not (Test-BadSite $_) }).Count
$siteState = if (-not $badSites.Count) { 'They are not checked yet. Run <b>update-bad-sites.bat</b> once to get the list of dangerous sites.' }
    else {
        $old = if ($listDate -lt (Get-Date).AddDays(-7)) { ' This list is old. Run <b>update-bad-sites.bat</b> to get a new one.' } else { '' }
        "The report compared them with $('{0:N0}' -f $badSites.Count) known dangerous sites and addresses. The list is from HaGeZi, and you saved it on $($listDate.ToString('yyyy-MM-dd')).$old"
    }
$siteCards = ($connections | Group-Object Program | Sort-Object { -not @($_.Group | Where-Object Bad).Count }, Name | ForEach-Object {
    $sites = @($_.Group | Sort-Object { -not $_.Bad }, Site -Unique)
    $bad = @($sites | Where-Object Bad).Count
    $lines = ($sites | Select-Object -First 15 | ForEach-Object {
        "<li>$(if ($_.Bad) { "<span class='tag HARMFUL'>HARMFUL</span> " })$(ConvertTo-SafeHtml $_.Site)</li>" }) -join ''
    if ($sites.Count -gt 15) { $lines += "<li>and $($sites.Count - 15) more</li>" }
    "<li class='app $(if ($bad) { 'b-HARMFUL' } else { 'b-SITES' })'><b>$(ConvertTo-SafeHtml $_.Name)</b><small>connected to</small><ul class='sites'>$lines</ul></li>"
}) -join "`n"
$siteCount = $allSites.Count
$tabsHtml += "`n<button type='button' role='tab' id='tab-SITES' class='tab b-SITES' aria-controls='panel-SITES' aria-selected='false' tabindex='-1'>WEBSITES <b>$siteCount</b></button>"
$panelsHtml += "`n<section role='tabpanel' id='panel-SITES' aria-labelledby='tab-SITES' hidden><p>Your programs were connected to these websites and servers when the report was made. $siteState</p>" +
    $(if ($badSites.Count -and $notCompared) { "<p class='alert'><b>The report could not check $notCompared of $($allSites.Count).</b> These are long addresses with colons (IPv6). Windows did not give a name for them, and the list does not have this kind of address. The report can miss a harmful website here, so keep your browser protection on.</p>" }) +
    "<p><small>If you see a number, Windows does not know the name of the site. Many sites can share one address, so a match can be wrong.</small></p>" +
    $(if (-not $connectionsRead) { '<p>The report could not read the connections.</p>' } elseif ($siteCards) { "<ul class='apps'>`n$siteCards`n</ul>" } else { '<p>Your programs were not connected to the internet when the report was made.</p>' }) + '</section>'

# This tab explains the difficult words.
. (Join-Path $PSScriptRoot 'learn.ps1')
if ($learnWords) {
    $tabsHtml += "`n<button type='button' role='tab' id='tab-LEARN' class='tab b-LEARN' aria-controls='panel-LEARN' aria-selected='false' tabindex='-1'>LEARN <b>$($learnWords.Count)</b></button>"
    $panelsHtml += "`n<section role='tabpanel' id='panel-LEARN' aria-labelledby='tab-LEARN' hidden>$(Get-LearnHtml @(
        'Read the big box at the top. It tells you if something harmful was found.',
        'Look at <b>HARMFUL</b> and <b>WARNING</b> first. If both show 0, that is good.',
        'Then open <b>CHECK</b>. Click each program and ask yourself: do I know it, and did I install it?',
        '<b>UNKNOWN</b> does not mean bad. It means Windows did not let the report check the file.'))</section>"
}

# The result in one box at the top.
$harmful = @()
foreach ($app in $apps | Where-Object Status -eq 'HARMFUL') { $harmful += "<b>App: $(ConvertTo-SafeHtml $app.Name)</b> is running. Defender calls it $(ConvertTo-SafeHtml $app.Threat).<br><small>$(ConvertTo-SafeHtml $app.Path)</small>" }
foreach ($threat in $active) { $harmful += "<b>Threat: $(ConvertTo-SafeHtml $threat.ThreatName)</b> is still active on this PC. Defender found it." }
foreach ($site in $badSitesFound) {
    $users = @($connections | Where-Object Site -eq $site | ForEach-Object Program | Select-Object -Unique)
    $harmful += "<b>Website: $(ConvertTo-SafeHtml $site)</b> is on the HaGeZi list of dangerous sites. " +
        $(if ($users) { "Connected now: $(ConvertTo-SafeHtml ($users -join ', '))." } else { 'This PC looked it up recently.' })
}
$siteNote = if ($badSites.Count -and $notCompared) { " The report could not check $notCompared of $($allSites.Count) connected websites. See the WEBSITES tab." } elseif ($badSites.Count) { '' } else { ' The report did not check websites yet. Run <b>update-bad-sites.bat</b> once to turn this on.' }
$resultHtml = if ($harmful) {
    "<div class='result b-HARMFUL'><h2>Be careful, $($harmful.Count) harmful $(if ($harmful.Count -eq 1) { 'thing was' } else { 'things were' }) found on this PC</h2><ul><li>$($harmful -join '</li><li>')</li></ul>" +
        "<p><b>What to do now:</b></p><ol><li>Disconnect from the internet.</li><li>Close that program or website.</li><li>Do not type any passwords.</li><li>Run a full scan in Windows Security.</li></ol></div>"
} elseif ($count.WARNING) {
    "<div class='result b-WARNING'><h2>Please check $($count.WARNING) suspicious $(if ($count.WARNING -eq 1) { 'program' } else { 'programs' })</h2><p>This does not prove that something is harmful. Open the WARNING tab and look at each program.$siteNote</p></div>"
} else {
    "<div class='result b-OK'><h2>Good news, nothing harmful was found</h2><p>The report looked for known harmful apps$(if ($badSites.Count -and $connectionsRead) { ' and websites' }). This does not mean your PC is 100% safe, because it can miss new or hidden threats.$(if ($count.UNKNOWN) { " It also could not check $($count.UNKNOWN) running programs. See the UNKNOWN tab." })$siteNote</p></div>"
}

$html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PC report</title><style>
body{font:15px/1.45 'Segoe UI',sans-serif;margin:0;padding:28px;background:#f4f6f8;color:#1c2733}h1{margin:0 0 4px}h2{font-size:14px;margin:0;color:#526070}
small{color:#5d6b7a;overflow-wrap:anywhere}.cards{display:flex;flex-wrap:wrap;gap:14px;margin:20px 0}.card{background:#fff;border:1px solid #dde3e9;border-radius:8px;padding:14px 16px;width:230px}
.card b{font-size:28px}.bar{height:7px;background:#e6ebf0;border-radius:4px;overflow:hidden;margin:6px 0}.bar i{display:block;height:100%}
.apps{list-style:none;margin:8px 0 0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
.app{position:relative;display:flex;flex-direction:column;gap:4px;background:#fff;border:1px solid #dde3e9;border-top-width:4px;border-radius:8px;padding:12px 14px}.app:hover{background:#f0f6fc}.app p{margin:4px 0}
.b-OK.b-OK{border-top-color:#1f7a4d}.b-CHECK.b-CHECK{border-top-color:#a35c00}.b-WARNING.b-WARNING{border-top-color:#b3261e}.b-UNKNOWN.b-UNKNOWN{border-top-color:#5d6b7a}.facts{display:flex;gap:18px;margin-top:auto;padding-top:8px}.facts b{font-size:17px}
.tag{padding:2px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:600}.OK{background:#1f7a4d}.CHECK{background:#a35c00}.WARNING{background:#b3261e}.UNKNOWN{background:#5d6b7a}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0 12px}.tab{font:inherit;font-weight:600;color:inherit;background:#fff;border:1px solid #dde3e9;border-top-width:4px;border-radius:8px;padding:9px 18px;cursor:pointer}.tab b{margin-left:6px}
.tab:hover{background:#f0f6fc}.tab:focus-visible{outline:3px solid #0b5cad;outline-offset:2px}.tab[aria-selected=true]{color:#fff}
.result{background:#fff;border:1px solid #dde3e9;border-left-width:8px;border-radius:8px;padding:14px 18px;margin:18px 0}.result h2{font-size:20px;color:inherit}.result p{margin:6px 0 0}.result ul{margin:8px 0 0;padding-left:20px}
.result.b-HARMFUL,.result.b-WARNING{border-left-color:#b3261e}.result.b-WARNING{border-left-color:#a35c00}.result.b-OK{border-left-color:#1f7a4d}.HARMFUL{background:#7d0f1a}.b-HARMFUL.b-HARMFUL{border-top-color:#7d0f1a}.b-SITES.b-SITES,.b-LEARN.b-LEARN{border-top-color:#0b5cad}
.result.result{border-top-color:#dde3e9}.sites{margin:4px 0 0;padding-left:18px;overflow-wrap:anywhere}.b-HARMFUL[aria-selected=true]{background:#7d0f1a}.b-SITES[aria-selected=true],.b-LEARN[aria-selected=true]{background:#0b5cad}
.b-OK[aria-selected=true]{background:#1f7a4d}.b-CHECK[aria-selected=true]{background:#a35c00}.b-WARNING[aria-selected=true]{background:#b3261e}.b-UNKNOWN[aria-selected=true]{background:#5d6b7a}
.name{font:inherit;font-weight:700;color:#0b5cad;background:none;border:0;padding:0;text-align:left;font-size:17px;overflow-wrap:anywhere;cursor:pointer}.name::after{content:'';position:absolute;inset:0}.name:focus-visible{outline:none}.name:focus-visible::after{outline:3px solid #0b5cad;border-radius:8px}
dialog{border:0;border-radius:10px;padding:22px 24px;width:min(560px,calc(100vw - 32px));box-sizing:border-box;max-height:85vh;overflow:auto;color:inherit}dialog::backdrop{background:rgba(20,30,40,.5)}
dialog h2{font-size:20px;color:inherit}dialog h3{font-size:14px;margin:16px 0 2px}dialog p{margin:0}dl{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;margin:16px 0}dt{color:#5d6b7a}dd{margin:0;overflow-wrap:anywhere}
ol{margin:8px 0 16px;padding-left:20px}li>pre{margin:6px 0;padding:9px 11px;background:#f0f3f6;border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.4 Consolas,monospace}ol li{margin-bottom:12px}
.copy{font:inherit;font-size:13px;padding:3px 12px;border:1px solid #b8c3ce;border-radius:6px;background:#fff;cursor:pointer}
.alert{border:1px solid #b3261e;border-radius:6px;padding:9px 12px;margin-top:12px}.close{font:inherit;padding:7px 18px;border:1px solid #b8c3ce;border-radius:6px;background:#fff;cursor:pointer}
.note{background:#fff;border:1px solid #dde3e9;border-radius:8px;padding:12px 16px;margin:16px 0}.note ul{margin:6px 0 0;padding-left:20px}
dialog{padding:0;overflow:hidden}dialog[open]{display:flex;flex-direction:column}.dialog-head,.dialog-foot{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 24px;background:#eef2f6;flex:none}.dialog-head{border-bottom:1px solid #d5dce4}.dialog-foot{border-top:1px solid #d5dce4}.dialog-foot small{margin:0}.dialog-head h2{margin:0;font-size:20px;min-width:0;overflow-wrap:anywhere}#detail-body{padding:16px 24px;overflow:auto;min-height:0}.cross{font:inherit;font-size:24px;line-height:1;width:36px;height:36px;flex:none;border:0;border-radius:6px;background:none;cursor:pointer}.cross:hover{background:#d5dce4}.cross:focus-visible,.close:focus-visible,#detail-body:focus-visible{outline:3px solid #0b5cad;outline-offset:-3px}
</style>$learnStyle</head><body><h1>PC report</h1><small>$(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; $(ConvertTo-SafeHtml $os.Caption) &middot; on for $($uptime.Days) days $($uptime.Hours) hours</small>
$resultHtml
<div class="cards">$cardHtml</div>
<p><span class="tag $defenderClass">Microsoft Defender</span> $(ConvertTo-SafeHtml $defender)</p>
<p><b>Programs:</b> $($count.HARMFUL) harmful, $($count.WARNING) warning, $($count.CHECK) to check, $($count.UNKNOWN) unknown (not checked), $($count.OK) OK</p>
<p><small>These results are hints, not proof. A program marked OK can still be bad, and one marked WARNING can be safe. If you do not know a program, scan it with your antivirus.</small></p>
<p>Click a card to see what the program does and if you can close it.</p>
$learnLink
<div class="tabs" role="tablist" aria-label="Programs by status">
$tabsHtml
</div>
$panelsHtml
<dialog id="detail" aria-labelledby="detail-title"><div class="dialog-head"><h2 id="detail-title"></h2><button type="button" class="cross close-dialog" aria-label="Close">&times;</button></div><div id="detail-body" tabindex="0" role="region" aria-labelledby="detail-title"></div><div class="dialog-foot"><small>PC report, $(Get-Date -Format 'yyyy-MM-dd HH:mm')</small><button type="button" class="close close-dialog" autofocus>Close</button></div></dialog>
<script>
var box = document.getElementById("detail"), body = document.getElementById("detail-body");
var tabs = Array.from(document.querySelectorAll(".tab"));
function openTab(tab) {
  tabs.forEach(function (one) {
    var on = one === tab;
    one.setAttribute("aria-selected", on);
    one.tabIndex = on ? 0 : -1;
    document.getElementById(one.getAttribute("aria-controls")).hidden = !on;
  });
}
tabs.forEach(function (tab, index) {
  tab.addEventListener("click", function () { openTab(tab); });
  tab.addEventListener("keydown", function (event) {
    var step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    var next = tabs[(index + step + tabs.length) % tabs.length];
    openTab(next);
    next.focus();
  });
});
document.addEventListener("click", function (event) {
  var name = event.target.closest(".name");
  if (!name) return;
  body.replaceChildren(name.nextElementSibling.content.cloneNode(true));
  var heading = body.querySelector("h2"), title = document.getElementById("detail-title");
  title.replaceChildren.apply(title, heading ? Array.from(heading.childNodes) : [name.textContent]);
  if (heading) heading.remove();
  if (window.addDifficultWords) addDifficultWords(body, title.textContent);
  box.showModal();
  body.scrollTop = 0;
});
box.addEventListener("click", function (event) {
  var copy = event.target.closest(".copy");
  if (copy) {
    getSelection().selectAllChildren(copy.previousElementSibling);
    copy.textContent = document.execCommand("copy") ? "Copied" : "Press Ctrl+C";
  }
  if (event.target === box || event.target.closest(".close-dialog")) box.close();
});
</script>$learnScript</body></html>
"@

$folder = Join-Path $PSScriptRoot 'reports'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
$file = Join-Path $folder ("pc-report-{0}.html" -f (Get-Date -Format 'yyyy-MM-dd-HHmmss'))
[IO.File]::WriteAllText($file, $html, (New-Object Text.UTF8Encoding $false))

Write-Host ''
Write-Host "Memory $memPercent%   CPU $cpuLoad%   Harmful: $($harmful.Count)   Programs: $($count.WARNING) warning, $($count.CHECK) to check, $($count.UNKNOWN) unknown, $($count.OK) OK"
Write-Host "Report: $file"
if (-not $NoOpen) { Invoke-Item -LiteralPath $file }

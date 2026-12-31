# Forensic report: USB history, files read from or written to USB drives, and all Windows events in groups.
# It only reads. It never changes or clears a log, and it does not upload anything.
# Double-click forensic-report.bat to run it (it asks for administrator rights, which the Security log needs).
param(
    [ValidateRange(1, 3650)][int]$Days = 7,      # how far back to read events and USB file activity
    [switch]$Ask,        # ask for the number of days (forensic-report.bat does this)
    [switch]$NoOpen,     # do not open the report in the browser
    [switch]$LoadOnly    # only load the functions (used for testing)
)

$ErrorActionPreference = 'Stop'
$MaxPerLog = 300000      # newest events read from one log
$MaxFiles = 3000         # newest file actions shown
if ($Ask) {
    $answer = Read-Host 'How many days do you want to look back? Press Enter for 7, or type a number like 30 or 90'
    $number = 0
    if ([int]::TryParse($answer, [ref]$number) -and $number -ge 1 -and $number -le 3650) { $Days = $number }
    elseif ($answer.Trim()) { Write-Host 'Please type a number from 1 to 3650 next time. This report will cover 7 days.' }
}
$since = (Get-Date).AddDays(-$Days)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$RemovableStorage = '{0CCE9245-69AE-11D9-BED3-505054503030}'   # Windows' own id of the "Removable Storage" audit setting

# Commands such as Get-NetTCPConnection or Get-PnpDevice load large Windows modules, and Windows writes the text of those modules
# to its PowerShell log. That pushed old evidence out of the log, so this script asks Windows directly instead.
function Get-Direct($Namespace, $Class) { Get-CimInstance -Namespace "root/$Namespace" -ClassName $Class -ErrorAction Stop }
function Format-Speed($Bits) { if ($Bits -ge 1e9) { "$([Math]::Round($Bits / 1e9, 1)) Gbps" } elseif ($Bits -gt 0) { "$([Math]::Round($Bits / 1e6, 1)) Mbps" } }
function ConvertTo-SafeHtml($Value) { [System.Net.WebUtility]::HtmlEncode(([string]$Value -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')) }
function Format-Time($Value) { if ($Value) { ([datetime]$Value).ToString('yyyy-MM-dd HH:mm:ss') } else { 'not known' } }
# Reads the answer of "auditpol /get /r". Its words are in the language of Windows, so other languages give 'unknown'.
function Get-AuditState($Lines, $Guid) {
    $setting = ($Lines | Where-Object { "$_".Trim() } | ConvertFrom-Csv | Where-Object 'Subcategory GUID' -eq $Guid | Select-Object -First 1).'Inclusion Setting'
    if ($setting -match 'Success') { 'on' } elseif ($setting -match 'No Auditing|Failure') { 'off' } else { 'unknown' }
}
# A Windows shortcut remembers the number and name of the drive its file was on.
function Get-LinkVolume($Path) {
    try {
        $b = [IO.File]::ReadAllBytes($Path); $flags = [BitConverter]::ToUInt32($b, 20); $at = 76
        if ($flags -band 1) { $at += 2 + [BitConverter]::ToUInt16($b, $at) }
        if (-not ($flags -band 2) -or -not ([BitConverter]::ToUInt32($b, $at + 8) -band 1)) { return }
        $volume = $at + [BitConverter]::ToUInt32($b, $at + 12); $from = [BitConverter]::ToUInt32($b, $volume + 12)
        $end = $volume + [BitConverter]::ToUInt32($b, $volume)
        $label = if ($from -eq 20) { [Text.Encoding]::Unicode.GetString($b, $volume + [BitConverter]::ToUInt32($b, $volume + 16), $end - $volume - [BitConverter]::ToUInt32($b, $volume + 16)) }
            else { [Text.Encoding]::Default.GetString($b, $volume + $from, $end - $volume - $from) }
        [pscustomobject]@{ Number = '{0:X8}' -f [BitConverter]::ToUInt32($b, $volume + 8); Label = ($label -split "`0")[0].Trim() }
    } catch { }
}
# Which USB drives were connected at that time? $Plugs is the list of connections and removals.
# Windows sometimes misses a removal, so without one a connection counts for 7 days only.
function Get-UsbAt($Plugs, $Time) {
    @($Plugs | Group-Object { Get-PlugKey $_ } | ForEach-Object {
        $before = $_.Group | Where-Object Time -le $Time | Sort-Object Time -Descending | Select-Object -First 1
        $after = $_.Group | Where-Object Time -gt $Time | Sort-Object Time | Select-Object -First 1
        if ($before.What -eq 'Connected' -and ($after.What -eq 'Removed' -or $before.Time -gt $Time.AddDays(-7))) { $before.Name }
    } | Select-Object -Unique) -join ' or '
}
# Some drives give no serial number, or only zeros; their name is used then.
function Get-PlugKey($Item) { if ($Item.Serial -and $Item.Serial -notmatch '^0+$') { $Item.Serial.ToUpper() } else { "$($Item.Name)".ToUpper() } }

# ---- camera, microphone, location: helper functions ----
$resourceNames = @{ webcam = 'Camera'; microphone = 'Microphone'; location = 'Location'; graphicsCaptureProgrammatic = 'Screen recording'; graphicsCaptureWithoutBorder = 'Screen recording without a border'
    contacts = 'Contacts'; passkeysEnumeration = 'List of passkeys'; systemAIModels = 'AI models of Windows'; picturesLibrary = 'Pictures folder'; videosLibrary = 'Videos folder'; musicLibrary = 'Music folder'
    documentsLibrary = 'Documents folder'; broadFileSystemAccess = 'All files'; appointments = 'Calendar'; email = 'Email'; chat = 'Messages'; phoneCall = 'Phone calls'; phoneCallHistory = 'Call history'
    userAccountInformation = 'Account information'; userNotificationListener = 'Notifications'; bluetoothSync = 'Bluetooth devices'; radios = 'Radios (Wi-Fi, Bluetooth)'; wifiData = 'Wi-Fi information' }
function Get-ResourceName($Id) { if ($resourceNames[$Id]) { $resourceNames[$Id] } else { $Id } }
function Get-AppShort($App) { if ($App -match '[\\/]') { ($App -split '[\\/]')[-1] } else { $App -replace '_[a-z0-9]{13}$', '' } }
function Get-Duration($Start, $Stop) {
    if (-not $Stop) { return 'still on, or no end recorded' }
    $t = $Stop - $Start
    if ($t.TotalSeconds -lt 1) { 'less than 1 s' } elseif ($t.TotalMinutes -lt 1) { "$([int][Math]::Floor($t.TotalSeconds)) s" } elseif ($t.TotalHours -lt 1) { "$([int][Math]::Floor($t.TotalMinutes)) min $($t.Seconds) s" } else { "$([int][Math]::Floor($t.TotalHours)) h $($t.Minutes) min" }
}
function ConvertFrom-FileTime($Value) { if ([long]$Value -gt 0) { [DateTime]::FromFileTime([long]$Value) } }
# Windows 11 keeps each use of the last weeks in a small database. Only a copy is opened, and the copy is deleted afterwards.
function Read-UsageDatabase($Folder) {
    if (-not ('UsageDb' -as [type])) { Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.IO; using System.Runtime.InteropServices; using System.Text; using Microsoft.Win32.SafeHandles;
public static class UsageDb {
    const string D = "winsqlite3.dll";
    [DllImport(D, CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_open16([MarshalAs(UnmanagedType.LPWStr)] string path, out IntPtr db);
    [DllImport(D, CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_close(IntPtr db);
    [DllImport(D, CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_prepare16_v2(IntPtr db, [MarshalAs(UnmanagedType.LPWStr)] string sql, int bytes, out IntPtr query, IntPtr tail);
    [DllImport(D, CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_step(IntPtr query);
    [DllImport(D, CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_column_count(IntPtr query);
    [DllImport(D, CallingConvention = CallingConvention.StdCall)] static extern IntPtr sqlite3_column_text16(IntPtr query, int column);
    [DllImport(D, CallingConvention = CallingConvention.StdCall)] static extern int sqlite3_finalize(IntPtr query);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
    [DllImport("ntdll.dll")] static extern int RtlAdjustPrivilege(int privilege, bool enable, bool thread, out bool before);
    // Administrators may read protected files the way backup programs do (privilege 17). Nothing is changed.
    public static void AllowBackupRead(bool on) { bool before; RtlAdjustPrivilege(17, on, false, out before); }
    public static bool Copy(string from, string to) {
        using (SafeFileHandle handle = CreateFileW(from, 0x80000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
            int error = Marshal.GetLastWin32Error();
            if (handle.IsInvalid) { if (error == 2 || error == 3) return false; throw new System.ComponentModel.Win32Exception(error); }
            using (FileStream input = new FileStream(handle, FileAccess.Read)) using (FileStream output = File.Create(to)) input.CopyTo(output);
        }
        return true;
    }
    public static List<string[]> Query(string path, string sql) {
        List<string[]> rows = new List<string[]>(); IntPtr db, query;
        int code = sqlite3_open16(path, out db);
        try {
            if (code != 0) throw new IOException("The database could not be opened: " + code);
            code = sqlite3_prepare16_v2(db, sql, -1, out query, IntPtr.Zero);
            if (code != 0) throw new IOException("The database has another layout: " + code);
            try {
                while ((code = sqlite3_step(query)) == 100) {
                    string[] row = new string[sqlite3_column_count(query)];
                    for (int i = 0; i < row.Length; i++) row[i] = Marshal.PtrToStringUni(sqlite3_column_text16(query, i));
                    rows.Add(row);
                }
                if (code != 101) throw new IOException("The database could not be read: " + code);
            } finally { sqlite3_finalize(query); }
        } finally { sqlite3_close(db); }
        return rows;
    }
}
'@ }
    $copy = Join-Path ([IO.Path]::GetTempPath()) "forensic-usage-$([guid]::NewGuid().ToString('N'))"
    [void][IO.Directory]::CreateDirectory($copy)
    try {
        $db = Join-Path $copy 'usage.db'
        if ($isAdmin) { [UsageDb]::AllowBackupRead($true) }
        try {
            if (-not [UsageDb]::Copy((Join-Path $Folder 'CapabilityAccessManager.db'), $db)) { throw 'This Windows has no such database.' }
            [void][UsageDb]::Copy((Join-Path $Folder 'CapabilityAccessManager.db-wal'), "$db-wal")   # the newest entries
        } finally { if ($isAdmin) { [UsageDb]::AllowBackupRead($false) } }
        foreach ($part in @('PackagedUsageHistory', 'PackageFamilyNames', 'PackageFamilyName'), @('NonPackagedUsageHistory', 'BinaryFullPaths', 'BinaryFullPath')) {
            foreach ($row in [UsageDb]::Query($db, "SELECT c.StringValue, a.StringValue, h.LastUsedTimeStart, h.LastUsedTimeStop, h.AccessBlocked FROM $($part[0]) h LEFT JOIN Capabilities c ON c.ID = h.Capability LEFT JOIN $($part[1]) a ON a.ID = h.$($part[2])")) {
                $start = ConvertFrom-FileTime $row[2]; $stop = ConvertFrom-FileTime $row[3]
                if (-not $start) { $start = $stop }
                if ($start) { [pscustomobject]@{ What = $row[0]; App = $row[1]; Start = $start; Stop = $stop; Blocked = "$($row[4])" -ne '0'; From = 'history' } }
            }
        }
    } finally { Remove-Item -LiteralPath $copy -Recurse -Force -ErrorAction SilentlyContinue }
}
# The camera log has one event when the picture starts (state 2) and one when it stops (state 0).
function Join-CameraEvents($Events) {
    $open = @{}
    foreach ($e in $Events | Sort-Object Time) {
        if ($e.State -eq '2') { if ($open[$e.Process]) { [pscustomobject]@{ Start = $open[$e.Process]; Stop = $null } }; $open[$e.Process] = $e.Time }
        elseif ($e.State -eq '0' -and $open[$e.Process]) { [pscustomobject]@{ Start = $open[$e.Process]; Stop = $e.Time }; $open.Remove($e.Process) }
    }
    foreach ($time in $open.Values) { [pscustomobject]@{ Start = $time; Stop = $null } }
}

# From when is the history complete? Windows can keep the last use of a program longer than its other uses,
# so the newest use of each program does not count here.
function Get-HistoryStart($Uses) {
    $older = @($Uses | Where-Object From -eq 'history' | Group-Object App | ForEach-Object { $_.Group | Sort-Object Start -Descending | Select-Object -Skip 1 })
    $older | Sort-Object Start | Select-Object -First 1 -ExpandProperty Start
}
# Which program had the camera on? Windows names it only sometimes, so other traces of the same moment are used too.
function Get-CameraClue($Picture, $CameraUses, $MicUses, $AppStarts, $MayUse, $MicSince) {
    $from = $Picture.Start; $to = if ($Picture.Stop) { $Picture.Stop } else { $Picture.Start }
    $during = { -not $_.Blocked -and $_.Start -le $to.AddSeconds(5) -and $(if ($_.Stop) { $_.Stop } else { $_.Start }) -ge $from.AddSeconds(-5) }
    $apps = @($CameraUses | Where-Object $during | ForEach-Object { Get-AppShort $_.App } | Select-Object -Unique)
    if ($apps) { return [pscustomobject]@{ App = $apps -join ', '; How = 'Windows named it' } }
    $started = @($AppStarts | Where-Object { $_.Time -ge $from.AddSeconds(-15) -and $_.Time -le $from.AddSeconds(2) -and $MayUse -contains $_.App } | ForEach-Object App | Select-Object -Unique)
    if ($started) { return [pscustomobject]@{ App = "Probably $($started -join ', ')"; How = 'It started at that moment and may use the camera' } }
    $mic = @($MicUses | Where-Object $during | ForEach-Object { Get-AppShort $_.App } | Select-Object -Unique)
    if ($mic) { return [pscustomobject]@{ App = "Possibly $($mic -join ', ')"; How = 'It used the microphone at the same time' } }
    [pscustomobject]@{ App = 'Not known'; How = $(if (-not $MicSince -or $from -lt $MicSince) { 'We could not find it. There is no microphone history for this time' } else { 'We could not find it. No program used the microphone at that time' }) }
}

# ---- readiness: what could this PC prove? ----
$ReadyDays = 30   # a question counts as ready when Windows remembers at least this many days
# Newest time that a recording rule was turned on, from the 4719 events (%%8449 means "success added"). Newest event first.
function Get-RuleStart($Changes, $Guid) {
    $Changes | Where-Object { $_.Guid -eq $Guid -and $_.Change -match '%%8449' } | Select-Object -First 1 -ExpandProperty Time
}
function Get-Latest($Times) { $Times | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1 }
# State is on, off, partly (only a part is recorded) or unknown. Since is the moment from which Windows remembers.
function Get-Readiness($State, $Since, $Now) {
    if ($State -eq 'unknown') { return [pscustomobject]@{ Answer = 'NOT CHECKED'; Text = 'Run the report as administrator to check this' } }
    if ($State -eq 'off') { return [pscustomobject]@{ Answer = 'NO'; Text = 'Recording is off' } }
    if (-not $Since) { return [pscustomobject]@{ Answer = 'PARTLY'; Text = 'Recording is on, but nothing is recorded yet' } }
    $age = [int][Math]::Floor(($Now - $Since).TotalDays)
    $text = "since $($Since.ToString('yyyy-MM-dd HH:mm')) ($(if ($age -lt 1) { 'less than a day' } elseif ($age -eq 1) { '1 day' } else { "$age days" }))"
    if ($State -eq 'partly') { return [pscustomobject]@{ Answer = 'PARTLY'; Text = "Windows only records some of this, $text" } }
    [pscustomobject]@{ Answer = $(if ($age -ge $ReadyDays) { 'YES' } else { 'PARTLY' }); Text = "Recorded $text" }
}

# Names that are typical for programs that unlock paid software without a licence. Only the file name is compared.
$riskyNames = 'keygen|keymaker|crack|kms[-_ ]?(pico|auto|vl|tools)|activator|warez|patch\+'
function Get-RiskyName($Text) {
    $name = ("$Text" -split '\\')[-1] -replace ' - .*$', ''
    if ($name -match $riskyNames) { $name.Trim() }
}

# These read the English text of netsh. Passwords are never asked for.
function Get-NearbyWifi($Lines) {
    $one = $null
    foreach ($line in $Lines) {
        if ($line -match '^SSID \d+ :\s?(.*)$') {
            if ($one) { $one }
            $one = [pscustomobject]@{ Name = $(if ($Matches[1].Trim()) { $Matches[1].Trim() } else { '(hidden name)' }); Security = ''; Signal = 0; Bands = @() }
        } elseif ($one -and $line -match '^\s+Authentication\s+: (.+?)\s*$') { $one.Security = $Matches[1] }
        elseif ($one -and $line -match '^\s+Signal\s+: (\d+)%') { $one.Signal = [Math]::Max($one.Signal, [int]$Matches[1]) }
        elseif ($one -and $line -match '^\s+Band\s+: (.+?)\s*$' -and $one.Bands -notcontains $Matches[1]) { $one.Bands += $Matches[1] }
    }
    if ($one) { $one }
}
function Get-SavedWifi($Profile, $Lines) {
    $text = $Lines -join "`n"
    [pscustomobject]@{ Name = $(if ($text -match 'SSID name\s+: "(.+)"') { $Matches[1] } else { $Profile })
        Security = (@([regex]::Matches($text, 'Authentication\s+: (.+)') | ForEach-Object { $_.Groups[1].Value.Trim() } | Sort-Object -Unique) -join ' or '); Auto = $text -match 'Connection mode\s+: Connect automatically' }
}
function New-Reader($Log, $XPath) {
    $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery($Log, [Diagnostics.Eventing.Reader.PathType]::LogName, $XPath)
    $query.ReverseDirection = $true
    New-Object Diagnostics.Eventing.Reader.EventLogReader($query)
}
function Get-EventFields($Xml) {
    $fields = @{}
    foreach ($item in ([xml]$Xml).Event.EventData.Data) { if ($item.Name) { $fields[$item.Name] = [string]$item.'#text' } }
    $fields
}

# ---- files on USB drives ----
# Windows writes event 4663 for these only while the USB file log is on.
$scanners = 'MsMpEng.exe', 'SearchIndexer.exe', 'SearchProtocolHost.exe', 'SearchFilterHost.exe'   # they read every file by themselves
function ConvertTo-FileAction($Xml, $Time) {
    $f = Get-EventFields $Xml
    $path = $f.ObjectName -replace '^\\Device\\HarddiskVolume\d+', ''
    if (-not $path.Trim('\') -or $path -match '\\(System Volume Information|\$RECYCLE\.BIN)(\\|$)') { return }
    $program = Split-Path -Leaf $f.ProcessName
    if ($scanners -contains $program) { return }
    $mask = [Convert]::ToInt64($f.AccessMask, 16)
    $action = if ($mask -band 0x6) { 'WRITTEN' } elseif ($mask -band 0x10000) { 'DELETED' } elseif ($mask -band 0x1) { 'READ' }
    # Opening a folder looks like reading a file; names without an extension are taken as folders.
    if (-not $action -or ($action -eq 'READ' -and -not [IO.Path]::GetExtension($path))) { return }
    [pscustomobject]@{ Time = $Time; Action = $action; File = $path; Program = $program; User = $f.SubjectUserName
        Volume = [regex]::Match($f.ObjectName, 'HarddiskVolume\d+').Value }
}

# ---- event groups ----
$groupsInOrder = 'SIGN-IN', 'SECURITY', 'USB AND DEVICES', 'PROGRAMS', 'POWER AND START', 'UPDATES', 'NETWORK EVENTS', 'OTHER'
function Get-EventGroup($Log, $Provider, $Id) {
    if ($Provider -eq 'Microsoft-Windows-Security-Auditing') {
        if ($Id -in 4624, 4625, 4634, 4647, 4648, 4672, 4740, 4776, 4778, 4779, 4800, 4801) { return 'SIGN-IN' }
        return 'SECURITY'
    }
    switch -Regex ("$Log $Provider") {
        'Winlogon|TerminalServices|User Profile|Authentication|HelloForBusiness|WebAuthN|\bLSA\b' { return 'SIGN-IN' }
        'Defender|Firewall|Security|AppLocker|CodeIntegrity|BitLocker|SmartScreen|CAPI2|AppID' { return 'SECURITY' }
        'PnP|USB|Partition|DriverFrameworks|DeviceSetup|Ntfs|\bdisk\b|Storage|StorPort|volsnap|Bluetooth|PrintService|WPD' { return 'USB AND DEVICES' }
        'WindowsUpdate|MsiInstaller|Servicing|AppXDeployment|Bits-Client|\bSetup\b|\bStore\b' { return 'UPDATES' }
        'Kernel-Power|Kernel-Boot|Kernel-General|Power-Troubleshooter|User32|Diagnostics-Performance|Winin' { return 'POWER AND START' }
        'DNS|DHCP|Tcpip|WLAN|NetworkProfile|NCSI|SMB|Wired|WinINet|WinHttp|Iphlpsvc|WebIO|\bNDIS\b|VPN|RasClient' { return 'NETWORK EVENTS' }
        'Application|PowerShell|Service Control Manager|TaskScheduler|\.NET|WMI|AppModel|DistributedCOM|Hyper-V|PostgreSQL' { return 'PROGRAMS' }
    }
    'OTHER'
}

# Plain words for well-known events. Look = $true puts the event in the "worth a look" list.
$audit = 'Microsoft-Windows-Security-Auditing'; $av = 'Microsoft-Windows-Windows Defender'
$meaning = @{
    "$audit|4624" = 'Someone or something signed in. Most of these are Windows services.'
    "$audit|4625" = 'A sign-in failed, maybe because of a wrong password. Click to see which program tried. Browsers often do this by themselves.'
    "$audit|4634" = 'Someone or something signed out.'
    "$audit|4647" = 'A user signed out.'
    "$audit|4648" = 'A program signed in with a user name and password that someone gave it.'
    "$audit|4672" = 'Someone or something got administrator rights. Windows does this all the time.'
    "$audit|4688" = 'A program was started.'
    "$audit|4697" = 'A service was installed.'
    "$audit|4698" = 'A scheduled task was created.'
    "$audit|4719" = 'Someone changed what Windows records. You also see this when you turn the USB file log on or off.'
    "$audit|4720" = 'A new user account was created on this PC.'
    "$audit|4724" = 'Someone tried to reset the password of an account.'
    "$audit|4726" = 'A user account was deleted.'
    "$audit|4732" = 'An account was added to a group, for example Administrators.'
    "$audit|4740" = 'An account was locked because of too many wrong passwords.'
    "$audit|4663" = 'A program used a file. You see these events when the USB file log is on.'
    "$audit|4798" = 'A program checked which groups a user is in. This is usually normal.'
    "$audit|4799" = 'A program checked who is in a group. This is usually normal.'
    "$audit|5379" = 'A program read saved passwords in Credential Manager. Browsers and Windows do this often.'
    'Microsoft-Windows-Eventlog|1102' = 'Someone cleared the Security log. If it was not you, they may be hiding something.'
    'Microsoft-Windows-Eventlog|104' = 'Someone cleared a Windows log. If it was not you, they may be hiding something.'
    'Service Control Manager|7045' = 'A new service was installed. This is normal when you install a program or driver.'
    'Service Control Manager|7034' = 'A service stopped unexpectedly.'
    'Service Control Manager|7031' = 'A service stopped unexpectedly, and Windows started it again.'
    'Service Control Manager|7040' = 'Someone or something changed how a service starts.'
    "$av|1116" = 'Microsoft Defender found malware or unwanted software.'
    "$av|1117" = 'Microsoft Defender blocked or removed malware or unwanted software.'
    "$av|1118" = 'Microsoft Defender found a threat but could not remove it. Run a full scan.'
    "$av|1119" = 'Microsoft Defender found a threat but had a serious problem removing it. Run a full scan.'
    "$av|5001" = 'Someone or something turned off the real-time protection of Microsoft Defender.'
    "$av|5007" = 'A Microsoft Defender setting changed. This is often just an update.'
    "$av|5013" = 'Tamper Protection blocked a change to Microsoft Defender.'
    'Microsoft-Windows-Kernel-Power|41' = 'The PC did not shut down properly. Maybe it crashed, the power went out, or someone held the power button.'
    'Microsoft-Windows-Kernel-Power|42' = 'The PC went to sleep.'
    'Microsoft-Windows-Power-Troubleshooter|1' = 'The PC woke up from sleep.'
    'User32|1074' = 'A user or program restarted or shut down the PC.'
    'EventLog|6005' = 'Windows started.'
    'EventLog|6006' = 'Windows shut down normally.'
    'EventLog|6008' = 'The PC did not shut down normally last time.'
    'Application Error|1000' = 'A program crashed.'
    'Application Hang|1002' = 'A program stopped responding.'
    'Windows Error Reporting|1001' = 'Windows made a report about a crash or problem.'
    'Microsoft-Windows-WindowsUpdateClient|19' = 'An update was installed.'
    'Microsoft-Windows-WindowsUpdateClient|20' = 'An update could not be installed.'
    'Microsoft-Windows-DistributedCOM|10016' = 'A part of Windows did not have a permission it asked for. This is very common and harmless.'
    'disk|7' = 'A disk has a bad block. Back up your files soon.'
    'Microsoft-Windows-Partition|1006' = 'A disk or USB drive was connected or removed.'
}
$look = @("$audit|4697", "$audit|4698", "$audit|4719", "$audit|4720", "$audit|4724", "$audit|4726", "$audit|4732", "$audit|4740",
    'Microsoft-Windows-Eventlog|1102', 'Microsoft-Windows-Eventlog|104', 'Service Control Manager|7045',
    "$av|1116", "$av|1117", "$av|1118", "$av|1119", "$av|5001", "$av|5013", 'Microsoft-Windows-Kernel-Power|41', 'disk|7')
$signInTypes = @{ '2' = 'at the PC'; '3' = 'over the network'; '4' = 'scheduled task'; '5' = 'Windows service'; '7' = 'unlock'
    '8' = 'network, plain password'; '9' = 'other password for one program'; '10' = 'Remote Desktop'; '11' = 'at the PC, saved password' }
$levels = @{ 1 = 'CRITICAL'; 2 = 'ERROR'; 3 = 'WARNING' }

if ($LoadOnly) { return }
$dayText = if ($Days -eq 1) { 'day' } else { "$Days days" }

# ---- USB devices ----
Write-Host 'Reading USB history...'
$devices = @{}
try {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
// Reads the list of devices that Windows remembers, also those that are not connected now.
public static class DeviceList {
    [StructLayout(LayoutKind.Sequential)] struct Key { public Guid Group; public uint Number; }
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Get_Device_ID_List_SizeW(out int length, string filter, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Get_Device_ID_ListW(string filter, char[] buffer, int length, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Locate_DevNodeW(out uint device, string id, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Get_DevNode_PropertyW(uint device, ref Key key, out uint type, byte[] buffer, ref int size, uint flags);
    public static string[] Ids(string bus) {
        int length; if (CM_Get_Device_ID_List_SizeW(out length, bus, 1) != 0) return new string[0];
        char[] buffer = new char[length]; if (CM_Get_Device_ID_ListW(bus, buffer, length, 1) != 0) return new string[0];
        return new string(buffer).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
    }
    public static object Read(string id, string group, uint number) {
        uint device, type; if (CM_Locate_DevNodeW(out device, id, 1) != 0) return null;
        Key key = new Key { Group = new Guid(group), Number = number }; byte[] buffer = new byte[4096]; int size = buffer.Length;
        if (CM_Get_DevNode_PropertyW(device, ref key, out type, buffer, ref size, 0) != 0) return null;
        if (type == 0x12) return Encoding.Unicode.GetString(buffer, 0, size).TrimEnd('\0');
        if (type == 0x10) return DateTime.FromFileTime(BitConverter.ToInt64(buffer, 0));
        if (type == 0x11) return buffer[0] != 0;
        return null;
    }
}
'@
    $about = 'a45c254e-df1c-4efd-8020-67d146a850e0'; $times = '83da6326-97a6-4088-9453-a1923f573b29'
    $known = foreach ($id in 'USBSTOR', 'USB', 'SWD\WPDBUSENUM' | ForEach-Object { [DeviceList]::Ids($_) }) {
        $class = [DeviceList]::Read($id, $about, 9); if ($class -notin 'DiskDrive', 'WPD') { continue }
        $name = [DeviceList]::Read($id, $about, 14); if (-not $name) { $name = [DeviceList]::Read($id, $about, 2) }
        [pscustomobject]@{ InstanceId = $id; Class = $class; FriendlyName = $name; Present = [bool][DeviceList]::Read($id, '540b947e-8b40-45bc-a8a2-6a0b894cbda2', 5) }
    }
    foreach ($d in $known) {
        if ($d.InstanceId -notmatch '^(USBSTOR|USB)\\|^SWD\\WPDBUSENUM') { continue }
        $isLabel = $d.InstanceId -match '^SWD\\WPDBUSENUM\\.*USBSTOR#[^#]+#([^#]+)#'
        if (-not $isLabel -and $d.InstanceId -match '^SWD') { continue }
        $serial = if ($isLabel) { $Matches[1] } else { ($d.InstanceId -split '\\')[-1] }
        $key = $serial.ToUpper()
        if (-not $devices[$key]) { $devices[$key] = [pscustomobject]@{ Name = $null; Label = $null; Serial = $serial -replace '&\d+$', ''; Kind = 'USB drive'
            First = $null; Last = $null; Removed = $null; Present = $false; Id = $d.InstanceId } }
        $item = $devices[$key]
        if ($isLabel) { $item.Label = $d.FriendlyName; continue }
        $item.Name = $d.FriendlyName; $item.Id = $d.InstanceId; $item.Present = $d.Present
        if ($d.Class -eq 'WPD') { $item.Kind = 'Phone, camera or player' }
        $item.First = [DeviceList]::Read($d.InstanceId, $times, 100); $item.Last = [DeviceList]::Read($d.InstanceId, $times, 102); $item.Removed = [DeviceList]::Read($d.InstanceId, $times, 103)
    }
} catch { Write-Host "USB devices could not be read completely: $($_.Exception.Message)" }

# Every connection and removal that Windows still remembers. Bus type 7 is USB; no capacity means it was removed.
$plugs = @(); $plugsRead = $true
try {
    $reader = New-Reader 'Microsoft-Windows-Partition/Diagnostic' '*[System[EventID=1006]]'
    while ($e = $reader.ReadEvent()) {
        $f = Get-EventFields $e.ToXml()
        if ($f.BusType -eq '7') {
            $size = 0.0; [void][double]::TryParse($f.Capacity, [ref]$size)
            $plugs += [pscustomobject]@{ Time = $e.TimeCreated; What = $(if ($size) { 'Connected' } else { 'Removed' }); Size = $size
                Name = "$($f.Manufacturer) $($f.Model)".Trim(); Serial = "$($f.SerialNumber)".Trim() }
        }
        $e.Dispose()
    }
} catch { $plugsRead = $false }

# Fast USB drives (UAS) are registered like internal disks, so they are added from the connection list.
$known = @($devices.Values | ForEach-Object { $_.Serial.ToUpper() })
foreach ($group in $plugs | Group-Object { Get-PlugKey $_ }) {
    if ($known -contains $group.Name) { continue }
    $on = @($group.Group | Where-Object What -eq 'Connected' | Sort-Object Time); $off = @($group.Group | Where-Object What -eq 'Removed' | Sort-Object Time)
    $one = $group.Group[0]
    $devices["LOG $($group.Name)"] = [pscustomobject]@{ Name = $(if ($one.Name) { $one.Name } else { 'USB drive without a name' }); Label = $null
        Serial = $one.Serial; Kind = 'USB drive, times from the connection list'; Id = $null
        First = $(if ($on) { $on[0].Time }); Last = $(if ($on) { $on[-1].Time }); Removed = $(if ($off) { $off[-1].Time })
        Present = [bool]($on -and (-not $off -or $on[-1].Time -gt $off[-1].Time)) }
}

# ---- files ----
Write-Host 'Reading USB file activity...'
$fileLog = 'unknown'; $auditLines = @()
if ($isAdmin) {
    try { $auditLines = & auditpol.exe /get '/category:*' /r; $fileLog = Get-AuditState $auditLines $RemovableStorage } catch { }
}
$files = @(); $filesRead = $isAdmin
$window = "TimeCreated[@SystemTime>='$($since.ToUniversalTime().ToString('o'))']"
if ($isAdmin) {
    try {
        $seen = New-Object 'Collections.Generic.HashSet[string]'
        $reader = New-Reader 'Security' "*[System[EventID=4663 and Task=12812 and $window]]"
        $files = @(while (($seen.Count -lt $MaxFiles) -and ($e = $reader.ReadEvent())) {
            $a = ConvertTo-FileAction $e.ToXml() $e.TimeCreated
            # one line per file, action and minute: Windows writes many events for one copy
            if ($a -and $seen.Add("$($a.Volume)|$($a.File)|$($a.Action)|$($a.Program)|$($a.Time.ToString('yyyyMMddHHmm'))")) { $a }
            $e.Dispose()
        })
    } catch { $filesRead = $false }
}

# Older traces: shortcuts Windows made for files that were opened from a drive that is not a fixed disk of this PC.
$fixed = @([IO.DriveInfo]::GetDrives() | Where-Object DriveType -eq 'Fixed' | ForEach-Object { $_.Name.Substring(0, 2) })
# An external hard disk calls itself "fixed" too, so drives on USB are taken out of that list.
try {
    $usbDisks = @(Get-Direct 'Microsoft/Windows/Storage' 'MSFT_Disk' | Where-Object BusType -eq 7 | ForEach-Object Number)   # 7 is USB
    $usbLetters = @(Get-Direct 'Microsoft/Windows/Storage' 'MSFT_Partition' | Where-Object { [int]$_.DriveLetter -and $usbDisks -contains $_.DiskNumber } | ForEach-Object { "$($_.DriveLetter):" })
    $fixed = @($fixed | Where-Object { $usbLetters -notcontains $_ })
} catch { }
$opened = @()
try {
    $shell = New-Object -ComObject WScript.Shell
    $opened = @(Get-ChildItem -LiteralPath ([Environment]::GetFolderPath('Recent')) -Filter *.lnk | Sort-Object LastWriteTime -Descending | ForEach-Object {
        $target = $shell.CreateShortcut($_.FullName).TargetPath
        if ($target -match '^[A-Z]:\\.' -and $fixed -notcontains $target.Substring(0, 2)) {
            $volume = Get-LinkVolume $_.FullName
            [pscustomobject]@{ Time = $_.LastWriteTime; File = $target; Number = $volume.Number; Label = $volume.Label; Usb = (Get-UsbAt $plugs $_.LastWriteTime) }
        }
    })
} catch { }

# ---- network ----
Write-Host 'Reading network details...'
function Test-Loopback($Address) { $Address -match '^(127\.|::1$|::ffff:127\.)' }
$adapters = @(); $links = @(); $doors = @(); $wifi = @(); $seenNetworks = @(); $lookups = @()
try {
    $profiles = @(try { Get-Direct 'StandardCimv2' 'MSFT_NetConnectionProfile' } catch { })
    $adapters = @(foreach ($card in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ("$($card.OperationalStatus)" -ne 'Up' -or "$($card.NetworkInterfaceType)" -in 'Loopback', 'Tunnel') { continue }
        $config = $card.GetIPProperties(); $number = try { $config.GetIPv4Properties().Index } catch { try { $config.GetIPv6Properties().Index } catch { } }
        $on = $profiles | Where-Object InterfaceIndex -eq $number | Select-Object -First 1
        [pscustomobject]@{ Name = $card.Name; Card = $card.Description; Network = $on.Name; Kind = $(if ($on) { @('Public', 'Private', 'DomainAuthenticated')[[int]$on.NetworkCategory] })
            Address = @($config.UnicastAddresses | ForEach-Object { "$($_.Address)" } | Sort-Object { $_ -match ':' }); Gateway = @($config.GatewayAddresses | ForEach-Object { "$($_.Address)" })
            Dns = @($config.DnsAddresses | ForEach-Object { "$_" -replace '%\d+$', '' } | Select-Object -Unique); Mac = $card.GetPhysicalAddress().ToString() -replace '(..)(?!$)', '$1-'; Speed = (Format-Speed $card.Speed) }
    })
} catch { }
try {
    $names = @{}; foreach ($d in $(try { Get-Direct 'StandardCimv2' 'MSFT_DNSClientCache' } catch { })) { if ($d.Data -and -not $names["$($d.Data)"]) { $names["$($d.Data)"] = $d.Entry } }
    $programs = @{}; foreach ($process in Get-Process) { $programs[[int]$process.Id] = $process.ProcessName }
    $tcp = @(Get-Direct 'StandardCimv2' 'MSFT_NetTCPConnection')   # state 5 is connected, 2 is waiting
    $links = @($tcp | Where-Object { $_.State -eq 5 -and -not (Test-Loopback $_.RemoteAddress) } |
        Group-Object { "$($programs[[int]$_.OwningProcess])|$($_.RemoteAddress)|$($_.RemotePort)" } | ForEach-Object {
            $one = $_.Group[0]
            [pscustomobject]@{ Program = $programs[[int]$one.OwningProcess]; Address = $one.RemoteAddress; Site = $names[$one.RemoteAddress]; Port = $one.RemotePort; Count = $_.Count }
        } | Sort-Object Program, Address)
    $doors = @($tcp | Where-Object { $_.State -eq 2 -and -not (Test-Loopback $_.LocalAddress) } |
        ForEach-Object { [pscustomobject]@{ Program = $programs[[int]$_.OwningProcess]; Port = $_.LocalPort } } | Sort-Object Port, Program -Unique)
} catch { }
# These logs are small, so everything Windows still remembers is read, not only the last days.
try {
    $reader = New-Reader 'Microsoft-Windows-WLAN-AutoConfig/Operational' '*[System[EventID=8001 or EventID=8002 or EventID=8003]]'
    $wifi = @(while ($e = $reader.ReadEvent()) {
        $f = Get-EventFields $e.ToXml()
        [pscustomobject]@{ Time = $e.TimeCreated; Network = $f.SSID; What = @{ 8001 = 'Connected'; 8002 = 'Failed to connect'; 8003 = 'Disconnected' }[[int]$e.Id]
            Detail = $(if ($e.Id -eq 8001) { "$($f.AuthenticationAlgorithm), $($f.PHYType)" } else { "$($f.FailureReason)$($f.Reason)" }) }
        $e.Dispose()
    })
} catch { }
try {
    $reader = New-Reader 'Microsoft-Windows-NetworkProfile/Operational' '*[System[EventID=10000]]'
    $all = @(while ($e = $reader.ReadEvent()) { $f = Get-EventFields $e.ToXml(); [pscustomobject]@{ Time = $e.TimeCreated; Name = $f.Name; Kind = @{ '0' = 'Public'; '1' = 'Private'; '2' = 'Work (domain)' }[$f.Category] }; $e.Dispose() })
    $seenNetworks = @($all | Group-Object Name | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Kind = $_.Group[0].Kind; First = $_.Group[-1].Time; Last = $_.Group[0].Time } } | Sort-Object Last -Descending)
} catch { }
# All Wi-Fi: saved on this PC, near it now, and in the log. Windows is asked to search first, or it knows only the current one.
$wifiList = @()
try {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class WifiSearch {
    [DllImport("wlanapi.dll")] static extern int WlanOpenHandle(uint version, IntPtr reserved, out uint used, out IntPtr handle);
    [DllImport("wlanapi.dll")] static extern int WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")] static extern int WlanScan(IntPtr handle, ref Guid card, IntPtr ssid, IntPtr data, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr memory);
    [DllImport("wlanapi.dll")] static extern int WlanCloseHandle(IntPtr handle, IntPtr reserved);
    public static int Start() {
        uint used; IntPtr handle, list; int started = 0;
        if (WlanOpenHandle(2, IntPtr.Zero, out used, out handle) != 0) return 0;
        if (WlanEnumInterfaces(handle, IntPtr.Zero, out list) == 0) {
            int count = Marshal.ReadInt32(list);
            for (int i = 0; i < count; i++) {   // the list starts after 8 bytes; each card takes 532 bytes and begins with its id
                Guid card = (Guid)Marshal.PtrToStructure(IntPtr.Add(list, 8 + i * 532), typeof(Guid));
                if (WlanScan(handle, ref card, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) == 0) started++;
            }
            WlanFreeMemory(list);
        }
        WlanCloseHandle(handle, IntPtr.Zero);
        return started;
    }
}
'@
    if ([WifiSearch]::Start()) { Start-Sleep -Seconds 5 }
} catch { }
try {
    $nearby = @(Get-NearbyWifi (& netsh.exe wlan show networks mode=bssid))
    $saved = @(& netsh.exe wlan show profiles | Where-Object { $_ -match '^\s+(All|Current) User Profile\s+: (.+)$' } | ForEach-Object { $name = $Matches[2]; Get-SavedWifi $name (& netsh.exe wlan show profile "name=$name") })
    $wifiList = @(@($nearby.Name) + @($saved.Name) + @($wifi.Network) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object {
        $name = $_; $near = $nearby | Where-Object Name -eq $name | Sort-Object Signal -Descending | Select-Object -First 1; $kept = $saved | Where-Object Name -eq $name | Select-Object -First 1
        $last = $wifi | Where-Object { $_.Network -eq $name -and $_.What -eq 'Connected' } | Select-Object -First 1
        [pscustomobject]@{ Name = $name; Signal = [int]$near.Signal; Near = $(if ($near) { "$($near.Signal)%, $($near.Bands -join ' and ')" } else { 'no' })
            Saved = $(if (-not $kept) { 'no' } elseif ($kept.Auto) { 'yes, connects by itself' } else { 'yes, connects when you choose it' })
            Security = $(if ($near.Security) { $near.Security } else { $kept.Security }); Last = $last.Time; Risk = [bool]($kept.Auto -and $kept.Security -match 'Open|WEP') }
    } | Sort-Object @{ Expression = 'Signal'; Descending = $true }, @{ Expression = 'Last'; Descending = $true }, Name)
} catch { }
# Website names: only there when the DNS log is on. Event 3008 is a finished lookup.
function Get-Lookups($Items) {
    $Items | Where-Object { $_.Name -and $_.Name -notmatch '\.(arpa|local)\.?$' } | Group-Object { $_.Name.TrimEnd('.').ToLower() } | ForEach-Object {
        $times = @($_.Group | Sort-Object Time)
        [pscustomobject]@{ Name = $_.Name; Count = $_.Count; First = $times[0].Time; Last = $times[-1].Time }
    } | Sort-Object Last -Descending
}
try {
    $reader = New-Reader 'Microsoft-Windows-DNS-Client/Operational' "*[System[EventID=3008 and $window]]"
    $lookups = @(Get-Lookups @(while ($e = $reader.ReadEvent()) { [pscustomobject]@{ Time = $e.TimeCreated; Name = (Get-EventFields $e.ToXml()).QueryName }; $e.Dispose() }))
} catch { }

# ---- camera, microphone, location ----
Write-Host 'Reading which programs used the camera, microphone and location...'
$uses = New-Object Collections.ArrayList; $usageError = $null; $allowed = @{}
try { foreach ($use in Read-UsageDatabase "$env:ProgramData\Microsoft\Windows\CapabilityAccessManager") { [void]$uses.Add($use) } } catch { $usageError = $_.Exception.GetBaseException().Message }
# The registry keeps only the last use of each program, but for a longer time.
$seenUses = @{}; foreach ($use in $uses) { $seenUses["$($use.What)|$($use.App)|$($use.Start.ToString('yyyyMMddHHmmss'))"] = $true }
$stores = @('HKEY_LOCAL_MACHINE') + @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' | ForEach-Object Name)
foreach ($store in $stores) {
    foreach ($resource in Get-ChildItem "Registry::$store\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore" -ErrorAction SilentlyContinue) {
        $what = $resource.PSChildName
        foreach ($key in @(Get-ChildItem $resource.PSPath -ErrorAction SilentlyContinue | Where-Object PSChildName -ne 'NonPackaged') + @(Get-ChildItem "$($resource.PSPath)\NonPackaged" -ErrorAction SilentlyContinue)) {
            $app = $key.PSChildName -replace '#', '\'
            if ($key.GetValue('Value') -eq 'Allow') { $allowed[$what] = @($allowed[$what]) + (Get-AppShort $app) }
            $start = ConvertFrom-FileTime $key.GetValue('LastUsedTimeStart'); if (-not $start) { continue }
            if ($seenUses["$what|$app|$($start.ToString('yyyyMMddHHmmss'))"]) { continue }
            [void]$uses.Add([pscustomobject]@{ What = $what; App = $app; Start = $start; Stop = (ConvertFrom-FileTime $key.GetValue('LastUsedTimeStop')); Blocked = $false; From = 'last use' })
        }
    }
}
$cameraTimes = @(); $cameraRead = $true
try {
    $reader = New-Reader 'Microsoft-Windows-MF-FrameServer/Camera_DeviceMFT' '*[System[EventID=54]]'
    $cameraTimes = @(Join-CameraEvents @(while ($e = $reader.ReadEvent()) { [pscustomobject]@{ Time = $e.TimeCreated; Process = $e.ProcessId; State = (Get-EventFields $e.ToXml()).PinState }; $e.Dispose() }) | Sort-Object Start -Descending)
} catch { $cameraRead = $false }
# Windows notes in the System log when it tidies the settings file of a Store app, which often happens as the app starts.
$appStarts = @()
if ($cameraTimes) {
    try {
        $reader = New-Reader 'System' "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=16]]"
        $appStarts = @(while ($e = $reader.ReadEvent()) { if ((Get-EventFields $e.ToXml()).HiveName -match '\\Packages\\([^\\]+)\\') { [pscustomobject]@{ Time = $e.TimeCreated; App = (Get-AppShort $Matches[1]) } }; $e.Dispose() })
    } catch { }
}

# ---- settings that help a forensic report ----
function Get-RegistryState($Path, $Name) { if ((Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue).$Name -eq 1) { 'on' } else { 'off' } }
function Get-LogState($Log) { try { if ((Get-WinEvent -ListLog $Log -ErrorAction Stop).IsEnabled) { 'on' } else { 'off' } } catch { 'unknown' } }
$settings = New-Object Collections.ArrayList
function Add-Setting($Name, $State, $Advice, $Why, $On, $Off, $Care) {
    [void]$settings.Add([pscustomobject]@{ Name = $Name; State = $State; Advice = $Advice; Why = $Why; On = $On; Off = $Off; Care = $Care; Change = ($State -ne 'unknown' -and $State -ne $Advice) })
}
function Add-AuditSetting($Name, $Guid, $Advice, $Why, $Care) {
    Add-Setting $Name (Get-AuditState $auditLines $Guid) $Advice $Why "auditpol /set `"/subcategory:$Guid`" /success:enable /failure:enable" "auditpol /set `"/subcategory:$Guid`" /success:disable /failure:disable" $Care
}
function Add-LogSetting($Name, $Log, $Why, $Care) {
    Add-Setting $Name (Get-LogState $Log) 'on' $Why "wevtutil sl `"$Log`" /e:true /ms:67108864" "wevtutil sl `"$Log`" /e:false" $Care
}
Add-AuditSetting 'USB file log' $RemovableStorage 'on' 'Records which files are read, written or deleted on USB drives. Without it, you cannot see which files were copied.' 'You can also double-click usb-file-log-on.bat or usb-file-log-off.bat.'
Add-AuditSetting 'Started programs' '{0CCE922B-69AE-11D9-BED3-505054503030}' 'on' 'Records every program that starts, the time, and which program started it (event 4688). It helps you find out what keeps starting a program.' 'It writes a lot of events, so make the Security log bigger too.'
$auditKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
Add-Setting 'Full command of started programs' (Get-RegistryState "HKLM:\$auditKey" 'ProcessCreationIncludeCmdLine_Enabled') 'on' 'Adds the full command to "Started programs", so you can see exactly what a program was asked to do.' `
    "reg add `"HKLM\$auditKey`" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f" "reg delete `"HKLM\$auditKey`" /v ProcessCreationIncludeCmdLine_Enabled /f" `
    'Some commands have passwords in them. An administrator could then read them in the Security log. Leave this off if you type passwords in commands.'
Add-LogSetting 'Website names (DNS log)' 'Microsoft-Windows-DNS-Client/Operational' 'Records the website names your programs look up. The CONNECTIONS tab then lists them.' 'This is a history of the sites you visit, even in a private window. It misses browsers that use their own "secure DNS".'
Add-AuditSetting 'Sign-ins' '{0CCE9215-69AE-11D9-BED3-505054503030}' 'on' 'Records who signed in and who failed, so you can see if someone tried to get in.'
Add-AuditSetting 'New devices' '{0CCE9248-69AE-11D9-BED3-505054503030}' 'on' 'Records every new device you connect, including keyboards and phones (event 6416).'
Add-AuditSetting 'Changes to user accounts' '{0CCE9235-69AE-11D9-BED3-505054503030}' 'on' 'Records new, changed and deleted accounts. Attackers like to add their own account.'
Add-AuditSetting 'Changes to recording rules' '{0CCE922F-69AE-11D9-BED3-505054503030}' 'on' 'Shows if someone turned off recording to hide something.'
$scriptKey = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
Add-Setting 'PowerShell scripts' (Get-RegistryState "HKLM:\$scriptKey" 'EnableScriptBlockLogging') 'on' 'Records the text of all PowerShell scripts that run. Many attacks use PowerShell. When this is off, Windows records only the suspicious ones.' `
    "reg add `"HKLM\$scriptKey`" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f" "reg delete `"HKLM\$scriptKey`" /v EnableScriptBlockLogging /f" 'Some scripts have passwords in them. Other people could then read them in the log.'
Add-LogSetting 'Scheduled tasks' 'Microsoft-Windows-TaskScheduler/Operational' 'Records tasks that start by themselves. Bad programs often use a task to come back after a restart.'
Add-LogSetting 'Printed documents' 'Microsoft-Windows-PrintService/Operational' 'Records what was printed, when, and who printed it.'
$firewallState = 'unknown'; try { $firewallState = if (@('DomainProfile', 'StandardProfile', 'PublicProfile' | Where-Object {
    (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$_\Logging" -ErrorAction Stop).LogDroppedPackets -ne 1 })) { 'off' } else { 'on' } } catch { }
Add-Setting 'Blocked connections' $firewallState 'on' 'Windows Firewall writes blocked connections to C:\Windows\System32\LogFiles\Firewall\pfirewall.log.' 'Set-NetFirewallProfile -All -LogBlocked True' 'Set-NetFirewallProfile -All -LogBlocked False' 'This report does not show that file.'
$sizeState = 'unknown'; try { $sizeState = if ((Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes -ge 256MB) { 'on' } else { 'off' } } catch { }
Add-Setting 'Bigger Security log (256 MB)' $sizeState 'on' 'When this log is full, Windows deletes the oldest events. A bigger log keeps more days.' 'wevtutil sl Security /ms:268435456' 'wevtutil sl Security /ms:20971520' 'If you make it smaller again, you can lose old events.'
$defenderState = 'unknown'; $tamperState = 'unknown'; $defenderIsMain = $false
try {
    $defender = Get-Direct 'Microsoft/Windows/Defender' 'MSFT_MpComputerStatus'
    $defenderState = if ($defender.RealTimeProtectionEnabled) { 'on' } else { 'off' }
    $defenderIsMain = $defender.AMRunningMode -eq 'Normal'   # not when another antivirus program does the work
    if ($defenderIsMain) { $tamperState = if ($defender.IsTamperProtected) { 'on' } else { 'off' } }
} catch { }
Add-Setting 'Microsoft Defender real-time protection' $defenderState 'on' 'Stops harmful files and keeps a list of what it found. Always keep it on.' 'Start-Process windowsdefender://threatsettings' $null 'If you use another antivirus, this is off. That is normal.'
Add-Setting 'Tamper Protection' $tamperState 'on' 'Stops other programs from turning off Microsoft Defender.' 'Start-Process windowsdefender://threatsettings' $null 'The command only opens the page. Turn on Tamper Protection there yourself.'
Add-AuditSetting 'Every single network connection' '{0CCE9226-69AE-11D9-BED3-505054503030}' 'off' 'Records every connection. That sounds useful, but it fills the log so fast that you lose older and more important events.' 'Turn it on only for a short investigation.'

# ---- readiness: 10 questions ----
Write-Host 'Checking what this PC could prove...'
function Get-OldestTime($Log, $XPath = '*') {
    try {
        $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader((New-Object Diagnostics.Eventing.Reader.EventLogQuery($Log, [Diagnostics.Eventing.Reader.PathType]::LogName, $XPath)))
        $e = $reader.ReadEvent(); if ($e) { $e.TimeCreated }
    } catch { }
}
function Get-SettingState($Name) { ($settings | Where-Object Name -eq $Name).State }
$ruleChanges = @(); $securityStart = $null
if ($isAdmin) {
    $securityStart = Get-OldestTime 'Security'
    try {
        $reader = New-Reader 'Security' '*[System[EventID=4719]]'
        $ruleChanges = @(while ($e = $reader.ReadEvent()) { $f = Get-EventFields $e.ToXml(); [pscustomobject]@{ Time = $e.TimeCreated; Guid = $f.SubcategoryGuid; Change = $f.AuditPolicyChanges }; $e.Dispose() })
    } catch { }
}
function Get-RuleSince($Guid) { Get-Latest @($securityStart, (Get-RuleStart $ruleChanges $Guid)) }
$questions = New-Object Collections.ArrayList
function Add-Question($Question, $State, $Since, $Source, $Limit, $SettingNames, $LogName) {
    $ready = Get-Readiness $State $Since (Get-Date)
    [void]$questions.Add([pscustomobject]@{ Question = $Question; Answer = $ready.Answer; Text = $ready.Text; State = $State; Source = $Source; Limit = $Limit; Settings = @($SettingNames); Log = $LogName
        LongEnough = [bool]($Since -and ((Get-Date) - $Since).TotalDays -ge $ReadyDays) })
}
Add-Question 'Which files were used on USB drives?' (Get-SettingState 'USB file log') (Get-RuleSince $RemovableStorage) 'Security log, event 4663' 'If a file was read, someone opened it or copied it. Windows does not say which. Phones and some external hard disks are not recorded.' 'USB file log' 'Security'
$plugSince = Get-OldestTime 'Microsoft-Windows-Partition/Diagnostic'
Add-Question 'Which USB drives were connected, and when?' $(if (-not $plugsRead) { 'unknown' } else { Get-LogState 'Microsoft-Windows-Partition/Diagnostic' }) $plugSince 'Partition/Diagnostic log, event 1006' 'Phones are not in this log. Large Windows updates can clear it.' @() 'Microsoft-Windows-Partition/Diagnostic'
Add-Question 'Who signed in, or tried to?' (Get-SettingState 'Sign-ins') (Get-RuleSince '{0CCE9215-69AE-11D9-BED3-505054503030}') 'Security log, events 4624 and 4625' 'It shows which account was used, not which person used it.' 'Sign-ins' 'Security'
Add-Question 'Which programs ran, and what started them?' (Get-SettingState 'Started programs') (Get-RuleSince '{0CCE922B-69AE-11D9-BED3-505054503030}') 'Security log, event 4688' 'To see what a program was asked to do, you also need "Full command of started programs".' 'Started programs' 'Security'
Add-Question 'Which websites did programs look up?' (Get-SettingState 'Website names (DNS log)') (Get-OldestTime 'Microsoft-Windows-DNS-Client/Operational') 'DNS Client log, event 3008' 'This is a history of the sites you visit, so think about privacy before you turn it on. It misses browsers that use their own secure DNS.' 'Website names (DNS log)' 'Microsoft-Windows-DNS-Client/Operational'
Add-Question 'Which Wi-Fi networks were used?' (Get-LogState 'Microsoft-Windows-WLAN-AutoConfig/Operational') (Get-OldestTime 'Microsoft-Windows-WLAN-AutoConfig/Operational') 'WLAN-AutoConfig log, events 8001 to 8003' 'It does not show what someone did on the network.' @() 'Microsoft-Windows-WLAN-AutoConfig/Operational'
$tasks = Get-SettingState 'Scheduled tasks'
Add-Question 'Was something installed that starts by itself?' $(if ($tasks -eq 'on') { 'on' } else { 'partly' }) (Get-Latest @((Get-OldestTime 'System'), $(if ($tasks -eq 'on') { Get-OldestTime 'Microsoft-Windows-TaskScheduler/Operational' }))) "System log, event 7045 (services, since $(Format-Time (Get-OldestTime 'System'))), and the Task Scheduler log" 'It does not check the Startup folder or the registry.' 'Scheduled tasks' 'Microsoft-Windows-TaskScheduler/Operational'
Add-Question 'Did someone add or change an account?' (Get-SettingState 'Changes to user accounts') (Get-RuleSince '{0CCE9235-69AE-11D9-BED3-505054503030}') 'Security log, events 4720, 4724 and 4726' 'It shows which account made the change, not which person.' 'Changes to user accounts' 'Security'
Add-Question 'Did someone turn off protection or recording?' (Get-SettingState 'Changes to recording rules') (Get-Latest @((Get-RuleSince '{0CCE922F-69AE-11D9-BED3-505054503030}'), (Get-OldestTime 'Microsoft-Windows-Windows Defender/Operational'))) 'Microsoft Defender log, event 5001, and Security log, event 4719' 'If you use another antivirus, look in that program too.' 'Changes to recording rules' 'Security'
# Windows always records suspicious scripts (level 3). All scripts (level 5) are recorded only when the setting is on.
$scripts = Get-SettingState 'PowerShell scripts'
Add-Question 'Did a harmful PowerShell script run?' $(if ($scripts -eq 'on') { 'on' } else { 'partly' }) (Get-OldestTime 'Microsoft-Windows-PowerShell/Operational' $(if ($scripts -eq 'on') { '*[System[EventID=4104 and Level=5]]' } else { '*' })) 'PowerShell log, event 4104' 'When the setting is off, Windows only records scripts that look suspicious.' 'PowerShell scripts' 'Microsoft-Windows-PowerShell/Operational'
$readyCount = @($questions | Where-Object Answer -eq 'YES').Count; $partCount = @($questions | Where-Object Answer -eq 'PARTLY').Count
$noCount = @($questions | Where-Object Answer -eq 'NO').Count; $openCount = @($questions | Where-Object Answer -eq 'NOT CHECKED').Count
$readyText = "Ready for $readyCount of $($questions.Count) questions"

# ---- all events ----
Write-Host "Reading all events of the last $dayText. This can take a few minutes..."
# This part is C#, because it handles hundreds of thousands of events.
Add-Type -ReferencedAssemblies System.Core -TypeDefinition @'
using System; using System.Collections.Generic; using System.Diagnostics.Eventing.Reader;
public class EventKind {
    public string Log, Provider; public int Id, Level, Count; public EventRecord Newest; public DateTime? First;
    public List<DateTime?> Times = new List<DateTime?>(); public Dictionary<DateTime, int> Days = new Dictionary<DateTime, int>(); public Dictionary<string, int> Who = new Dictionary<string, int>();
}
public class ProgramSeen { public DateTime? Time; public string Path, How; }
public static class EventCounter {
    public static List<ProgramSeen> Risky = new List<ProgramSeen>();
    // Reads one log, newest first, and adds each event to its kind. Returns how many events were read.
    public static int Read(string log, string xpath, int most, Dictionary<string, EventKind> found, string riskyNames) {
        var risky = new System.Text.RegularExpressions.Regex(riskyNames, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        var query = new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true };
        int n = 0;
        using (var reader = new EventLogReader(query) { BatchSize = 512 }) {
            for (EventRecord e = reader.ReadEvent(); e != null; e = n < most ? reader.ReadEvent() : null) {
                n++;
                string provider = e.ProviderName ?? "unknown"; int id = e.Id, level = e.Level ?? 0;
                string key = log + "|" + provider + "|" + id + "|" + level;
                EventKind kind;
                if (!found.TryGetValue(key, out kind))
                    found[key] = kind = new EventKind { Log = log, Provider = provider, Id = id, Level = level, Newest = e };
                kind.Count++; kind.First = e.TimeCreated;
                if (kind.Times.Count < 50) kind.Times.Add(e.TimeCreated);
                if (e.TimeCreated.HasValue) { int soFar; DateTime day = e.TimeCreated.Value.Date; kind.Days.TryGetValue(day, out soFar); kind.Days[day] = soFar + 1; }
                if ((id == 4624 || id == 4625) && provider == "Microsoft-Windows-Security-Auditing") {
                    var values = e.Properties; int at = id == 4624 ? 8 : 10;
                    if (values.Count > at) {
                        string who = values[5].Value + "|" + values[at].Value; int before;
                        if (id == 4625 && values.Count > 18) who = values[5].Value + ", from " + values[18].Value + "|" + values[at].Value;
                        kind.Who.TryGetValue(who, out before); kind.Who[who] = before + 1;
                    }
                }
                bool started = id == 4688 && provider == "Microsoft-Windows-Security-Auditing";
                if (started || (id == 1000 && provider == "Application Error")) {
                    var values = e.Properties; int at = started ? 5 : 0;
                    string path = values.Count > at ? values[at].Value as string : null;
                    if (path != null && risky.IsMatch(path.Substring(path.LastIndexOf('\\') + 1)))
                        Risky.Add(new ProgramSeen { Time = e.TimeCreated, Path = path, How = started ? "Started" : "Started and crashed" });
                }
                if (kind.Newest != e) e.Dispose();
            }
        }
        return n;
    }
}
'@
$found = New-Object 'Collections.Generic.Dictionary[string,EventKind]'; $total = 0; $cut = @(); $closed = @()
$logs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount -and $_.LogType -in 'Administrative', 'Operational' })
foreach ($log in $logs) {
    try {
        $n = [EventCounter]::Read($log.LogName, "*[System[$window]]", $MaxPerLog, $found, $riskyNames)
        $total += $n
        if ($n -ge $MaxPerLog) { $cut += $log.LogName }
    } catch { $closed += $log.LogName }
}

# Error windows of such programs. There are few, so everything Windows still remembers is read, not only the last days.
$risky = @([EventCounter]::Risky | ForEach-Object { [pscustomobject]@{ Time = $_.Time; Name = (Get-RiskyName $_.Path); How = $_.How; Detail = $_.Path } })
try {
    $reader = New-Reader 'System' "*[System[Provider[@Name='Application Popup'] and EventID=26]]"
    $risky += @(while ($e = $reader.ReadEvent()) {
        $name = Get-RiskyName $e.Properties[0].Value
        if ($name) { [pscustomobject]@{ Time = $e.TimeCreated; Name = $name; How = 'Start failed with an error'; Detail = "$($e.Properties[1].Value)".Trim() } }
        $e.Dispose()
    })
} catch { }

Write-Host "Explaining $($found.Count) kinds of events..."
$kinds = @($found.Values | ForEach-Object {
    $message = $null; try { $message = $_.Newest.FormatDescription() } catch { }
    if (-not $message) { $message = 'Windows does not explain this event. It only gives these values: ' + (@($_.Newest.Properties | ForEach-Object { "$($_.Value)" }) -join '; ') }
    if ($message.Length -gt 1500) { $message = $message.Substring(0, 1500) + '...' }
    $name = "$($_.Provider)|$($_.Id)"
    $_ | Add-Member -PassThru -NotePropertyMembers @{
        Message = $message; Meaning = $meaning[$name]; Group = (Get-EventGroup $_.Log $_.Provider $_.Id)
        Look = ($look -contains $name) -or ($name -eq "$audit|4625" -and $_.Count -ge 10)
        LevelName = $(if ($levels[$_.Level]) { $levels[$_.Level] } else { 'INFO' })
        Rank = $(if ($_.Level -in 1, 2, 3) { $_.Level } else { 4 })
    }
})

# ---- the page ----
function Get-EventCard($Kind) {
    $title = if ($Kind.Meaning) { $Kind.Meaning } else { (($Kind.Message -split "`r?`n")[0]) }
    if ($title.Length -gt 130) { $title = $title.Substring(0, 130) + '...' }
    $detail = "<h2>Event $($Kind.Id) <span class='tag $($Kind.LevelName)'>$($Kind.LevelName)</span></h2>"
    if ($Kind.Meaning) { $detail += "<h3>What does it mean?</h3><p>$(ConvertTo-SafeHtml $Kind.Meaning)</p>" }
    $detail += "<h3>What Windows wrote (newest event)</h3><pre>$(ConvertTo-SafeHtml $Kind.Message)</pre>"
    if ($Kind.Who.Count) {
        $detail += '<h3>Which user, and how</h3><ul>' + (($Kind.Who.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 20 | ForEach-Object {
            $user, $type = $_.Key -split '\|(?=[^|]*$)'
            "<li>$(ConvertTo-SafeHtml $user), $(if ($signInTypes[$type]) { $signInTypes[$type] } else { "type $type" }): $($_.Value) times</li>" }) -join '') + '</ul>'
    }
    $detail += "<h3>How many each day</h3>$(Get-Table @('Day', 'Count') (Get-Rows ($Kind.Days.GetEnumerator() | Sort-Object Key -Descending) { param($x) $x.Key.ToString('yyyy-MM-dd'); '{0:N0}' -f $x.Value }))" +
        "<h3>$(if ($Kind.Count -gt $Kind.Times.Count) { "Newest $($Kind.Times.Count) times" } else { 'All times' })</h3><p class='times'>$(($Kind.Times | ForEach-Object { "<span>$(Format-Time $_)</span>" }) -join ' ')</p>" +
        "<dl><dt>Count</dt><dd>$($Kind.Count) in the last $dayText</dd><dt>Oldest</dt><dd>$(Format-Time $Kind.First)</dd><dt>Source</dt><dd>$(ConvertTo-SafeHtml $Kind.Provider)</dd><dt>Log</dt><dd>$(ConvertTo-SafeHtml $Kind.Log)</dd></dl>"
    "<li class='item b-$($Kind.LevelName)'><button type='button' class='name'>$(ConvertTo-SafeHtml $title)</button><template>$detail</template>" +
        "<small>$(ConvertTo-SafeHtml ($Kind.Provider -replace '^Microsoft-Windows-', '')), event $($Kind.Id)</small><div class='facts'><b>$('{0:N0}' -f $Kind.Count)</b> times, last $(Format-Time $Kind.Times[0])</div></li>"
}
# One card with a count; a click opens all details.
function Get-Card($Title, $Small, $Facts, $Detail, $Class) {
    "<li class='item$(if ($Class) { " b-$Class" })'><button type='button' class='name'>$(ConvertTo-SafeHtml $Title)</button><template><h2>$(ConvertTo-SafeHtml $Title)</h2>$Detail</template><small>$(ConvertTo-SafeHtml $Small)</small><div class='facts'>$Facts</div></li>"
}
function Get-Cards($Cards) { "<ul class='items'>$($Cards -join "`n")</ul>" }
function Get-Rows($Items, $Cells) {
    $Items | ForEach-Object { '<tr>' + ((& $Cells $_ | ForEach-Object { "<td>$(ConvertTo-SafeHtml $_)</td>" }) -join '') + '</tr>' }
}
function Get-Facts($Pairs) { '<dl>' + (($Pairs.GetEnumerator() | Where-Object Value | ForEach-Object { "<dt>$($_.Key)</dt><dd>$(ConvertTo-SafeHtml $_.Value)</dd>" }) -join '') + '</dl>' }
function Get-Many($Count, $One, $More) { "<b>$('{0:N0}' -f $Count)</b> $(if ($Count -eq 1) { $One } else { $More })" }
# www.shop.example.co.uk belongs to example.co.uk
function Get-MainSite($Name) {
    $parts = $Name.Split('.')
    $keep = if ($parts.Count -gt 2 -and $parts[-1].Length -eq 2 -and $parts[-2] -match '^(co|com|net|org|gov|edu|ac)$') { 3 } else { 2 }
    if ($parts.Count -le $keep) { $Name } else { $parts[-$keep..-1] -join '.' }
}
function Get-Table($Heads, $Rows) {
    "<div class='scroll'><table><thead><tr>$(($Heads | ForEach-Object { "<th>$_</th>" }) -join '')</tr></thead><tbody>$($Rows -join "`n")</tbody></table></div>"
}
$tabs = New-Object Collections.ArrayList
function Add-Tab($Name, $Count, $Body) { [void]$tabs.Add(@{ Name = $Name; Count = $Count; Body = $Body }) }

$attention = @($kinds | Where-Object Look | Sort-Object Rank, @{ Expression = 'Count'; Descending = $true })
$alertCards = @($risky | Group-Object Name | ForEach-Object {
    $times = @($_.Group | Sort-Object Time -Descending)
    Get-Card "Risky program: $($_.Name)" 'Its name looks like a tool that unlocks paid software' "$(Get-Many @($times | ForEach-Object { Format-Time $_.Time } | Select-Object -Unique).Count 'time' 'times'), last $(Format-Time $times[0].Time)" (
        '<h3>Why is this here?</h3><p>Cracks and keygens often contain malware. Many of them ask you to turn off your antivirus first. <b>The report only looked at the name,</b> so this could also be a safe program with a similar name.</p>' +
        '<h3>What to do</h3><ol><li>Do not open it again. Delete it and everything that came with it.</li><li>Check that Tamper Protection and real-time protection are on.</li><li>Run a <b>Full scan</b> in Windows Security, then the <b>offline scan</b>.</li><li>If a scan finds something, use another device to change your important passwords.</li></ol>' +
        '<h3>Each time</h3>' + (Get-Table @('Time', 'What', 'Details') (Get-Rows $times { param($x) (Format-Time $x.Time); $x.How; $x.Detail }))) 'CRITICAL'
})
if ($tamperState -eq 'off') {
    $alertCards += Get-Card 'Tamper Protection is OFF' 'Microsoft Defender' '<b>Now</b>, when this report was made' ('<h3>Why does it matter?</h3><p>Tamper Protection stops other programs from turning off Microsoft Defender. It is normally on. If you did not turn it off, a program may have done it.</p>' +
        '<h3>What to do</h3><p>Open <b>Windows Security</b>, <b>Virus &amp; threat protection</b>, <b>Manage settings</b>, and turn on <b>Tamper Protection</b>. On a work PC, ask the IT department.</p>') 'ERROR'
}
$attentionCount = $alertCards.Count + $attention.Count
Add-Tab 'WORTH A LOOK' $attentionCount $(if ($attentionCount) {
    "<p>Look at these first. <b>Most of them have a normal reason,</b> like installing a program. Ask yourself: was I doing this at that time?</p>" + (Get-Cards @($alertCards + @($attention | ForEach-Object { Get-EventCard $_ })))
} else { "<p>The report found nothing special in the last $dayText.</p>" })

$answerClass = @{ 'YES' = 'YES'; 'PARTLY' = 'PARTLY'; 'NO' = 'NO'; 'NOT CHECKED' = 'OPEN' }
$readyCards = @(foreach ($answer in 'NO', 'PARTLY', 'NOT CHECKED', 'YES') { $questions | Where-Object Answer -eq $answer }) | ForEach-Object {
    $one = $_; $class = $answerClass[$one.Answer]; $bigger = ConvertTo-SafeHtml ('wevtutil sl "{0}" /ms:268435456' -f $one.Log)
    $better = if ($one.Answer -eq 'YES') { "<p>You are ready. Windows has at least $ReadyDays days of this.</p>" }
        elseif ($one.Answer -eq 'NOT CHECKED') { '<p>Run the report as administrator.</p>' }
        elseif ($one.State -in 'off', 'partly') { ($settings | Where-Object { $one.Settings -contains $_.Name } | ForEach-Object { "<p>Turn on <b>$(ConvertTo-SafeHtml $_.Name)</b>. Right-click the Start button, choose <b>Terminal (Admin)</b>, and paste this:</p><pre>$(ConvertTo-SafeHtml $_.On)</pre>$(if ($_.Care) { "<p>$(ConvertTo-SafeHtml $_.Care)</p>" })" }) -join '' }
    if ($one.Answer -eq 'PARTLY' -and -not $one.LongEnough) { $better += "<p>Windows has less than $ReadyDays days of this. Wait and check again later. If the number of days stops growing, the log is full. This command makes it bigger (256 MB):</p><pre>$bigger</pre>" }
    Get-Card $one.Question $one.Text "<span class='tag A-$class'>$($one.Answer)</span>" ("<p><span class='tag A-$class'>$($one.Answer)</span> $(ConvertTo-SafeHtml $one.Text)</p><h3>Where Windows records it</h3><p>$(ConvertTo-SafeHtml $one.Source)</p><h3>What it cannot show</h3><p>$(ConvertTo-SafeHtml $one.Limit)</p><h3>How to get ready</h3>$better") $class
}
Add-Tab 'READINESS' "$readyCount/$($questions.Count)" ("<h2>If something happened today, what could this PC prove?</h2><p class='score'><b>$readyText</b></p><p>PARTLY: $partCount. NO: $noCount.$(if ($openCount) { " NOT CHECKED: $openCount. Run the report as administrator to check these." })</p>" +
    "<p><b>YES</b> means Windows records this and has at least $ReadyDays days of it. <b>PARTLY</b> means it has fewer days, or only some of it. Click a question to see what you can do. The score is about records. It does not tell you how safe the PC is.</p>" + (Get-Cards $readyCards))

$none = '<p>The report did not find any.</p>'
$deviceCards = @($devices.Values | Where-Object Name | Sort-Object { if ($_.Last) { $_.Last } else { [datetime]::MinValue } } -Descending | ForEach-Object {
    $device = $_; $key = Get-PlugKey $device
    $mine = @($plugs | Where-Object { (Get-PlugKey $_) -eq $key }); $times = @($mine | Where-Object What -eq 'Connected').Count
    $size = ($mine | Measure-Object Size -Maximum).Maximum
    $from = @($opened | Where-Object { $_.Usb -and $_.Usb -eq $device.Name })
    $detail = (Get-Facts ([ordered]@{ Name = $(if ($device.Label) { $device.Label } else { @($from.Label | Where-Object { $_ } | Select-Object -Unique) -join ', ' }); Kind = $device.Kind; Size = $(if ($size) { '{0:N1} GB' -f ($size / 1GB) }); 'First connected' = (Format-Time $device.First); 'Last connected' = (Format-Time $device.Last)
        'Last removed' = (Format-Time $device.Removed); 'Serial number' = $device.Serial })) + $(if ($mine) { '<h3>Each connection and removal</h3>' + (Get-Table @('Time', 'What') (Get-Rows $mine { param($x) (Format-Time $x.Time); $x.What })) }
        else { '<p>Windows did not save when this device was connected.</p>' }) +
        $(if ($from) { '<h3>Files opened while it was connected</h3>' + (Get-Table @('Last opened', 'File') (Get-Rows $from { param($x) (Format-Time $x.Time); $x.File })) })
    Get-Card $device.Name $device.Kind "$(if ($device.Present) { '<b>Connected now</b><br>' })$(if ($times) { "$(Get-Many $times 'connection' 'connections'), " })last $(Format-Time $device.Last)" $detail
})
Add-Tab 'USB DEVICES' $deviceCards.Count ('<p>These are the USB drives and phones Windows remembers. Click one to see when it was connected.</p>' + $(if (-not $plugsRead) { '<p>The report could not read when they were connected. Run it as administrator.</p>' }) + $(if ($deviceCards) { Get-Cards $deviceCards } else { $none }))

$words = @{ WRITTEN = 'Written to USB'; READ = 'Read from USB'; DELETED = 'Deleted or moved on USB' }
# One card for each day, action and program: a large copy is one card, and a click shows every file.
$fileCards = @($files | Group-Object { "$($_.Time.ToString('yyyy-MM-dd'))|$($_.Action)|$($_.Program)|$($_.Volume)" } | ForEach-Object {
    $one = $_.Group[0]; $different = @($_.Group.File | Select-Object -Unique).Count
    $usb = Get-UsbAt $plugs $one.Time
    Get-Card "$($words[$one.Action]), $($one.Time.ToString('yyyy-MM-dd'))" "$(if ($usb) { "$usb, " })by $($one.Program), user $($one.User)" "$(Get-Many $different 'file' 'files'), last $(Format-Time $one.Time)" (
        (Get-Facts ([ordered]@{ Program = $one.Program; User = $one.User; 'USB drive' = (Get-UsbAt $plugs $one.Time); Volume = $one.Volume })) + (Get-Table @('Time', 'File on the USB drive') (Get-Rows $_.Group { param($x) (Format-Time $x.Time); $x.File }))) $one.Action
})
# One card for each drive. The number stays the same until the drive is formatted, so it tells drives apart.
$openedCards = @($opened | Group-Object { "$($_.Number)|$($_.Label)" } | ForEach-Object {
    $usb = @($_.Group | Where-Object Usb | Group-Object Usb | Sort-Object Count -Descending); $all = $_.Count; $one = $_.Group[0]
    $match = if ($usb) { "$($usb[0].Name) was connected for $($usb[0].Count) of $all" } else { 'we do not know, because no saved USB connection fits these times' }
    Get-Card $(if ($one.Label) { "Drive `"$($one.Label)`"" } else { 'Drive without a name' }) $(if ($usb) { "Probably the USB drive $($usb[0].Name)" } else { 'We do not know which USB drive' }) "$(Get-Many $all 'file or folder' 'files or folders') opened, last $(Format-Time $one.Time)" (
        (Get-Facts ([ordered]@{ 'Drive name' = $one.Label; 'Drive number' = $one.Number; 'USB drive' = $match })) +
        '<p>Someone opened these files from the drive. This does not show if they were copied.</p>' +
        (Get-Table @('Last opened', 'USB drive connected then', 'File') (Get-Rows $_.Group { param($x) (Format-Time $x.Time); $(if ($x.Usb) { $x.Usb } else { 'not known' }); $x.File })))
})
$logText = switch ($fileLog) {
    'on' { '<p class="note"><b>The USB file log is ON.</b> Windows now records the files you use on USB drives.</p>' }
    'off' { '<p class="note alert"><b>The USB file log is OFF,</b> so Windows is not recording which files are copied. Run <b>usb-file-log-on.bat</b> to start. You cannot see copies from before that.</p>' }
    default { if ($isAdmin) { '<p class="note alert"><b>The report could not find out if the USB file log is on.</b> If Windows recorded any files, you see them below.</p>' }
        else { '<p class="note alert"><b>Run this report as administrator</b> to see the USB file log.</p>' } }
}
Add-Tab 'USB FILES' @($files).Count ("$logText<p><b>Written to USB</b> means a file was copied or saved to the USB drive. <b>Read from USB</b> means a file was opened <i>or</i> copied to the PC. Windows does not say which. Phones are not recorded. Some external hard disks and SSDs are not recorded either, because Windows sees them as normal disks.</p>" +
    $(if ($fileCards) { Get-Cards $fileCards } elseif ($isAdmin -and -not $filesRead) { '<p>The report could not read the Security log.</p>' } elseif ($isAdmin) { "<p>Windows did not record any files on USB drives in the last $dayText.</p>" }) +
    $(if (@($files).Count -ge $MaxFiles) { "<p>There are too many files to show, so you only see the newest $MaxFiles.</p>" }) +
    '<h2>Older traces: files opened from other drives</h2><p>Windows saves a shortcut when you open a file. These files were on a drive that is not part of this PC now, usually a USB drive.</p>' +
    $(if ($openedCards) { Get-Cards $openedCards } else { $none }))

$portNames = @{ 443 = '443, secure web'; 80 = '80, web (not encrypted)'; 53 = '53, DNS'; 22 = '22, SSH'; 21 = '21, FTP'; 445 = '445, Windows file sharing'; 3389 = '3389, Remote Desktop'; 135 = '135, Windows RPC'; 139 = '139, Windows file sharing'
    5040 = '5040, Windows device service'; 5357 = '5357, Windows device discovery'; 7680 = '7680, Windows update sharing'; 5228 = '5228, Google notifications'; 5432 = '5432, PostgreSQL database' }
# ---- the camera and microphone tab ----
$resourceOrder = @('webcam', 'microphone', 'location', 'graphicsCaptureProgrammatic', 'graphicsCaptureWithoutBorder')
$resourceIds = $resourceOrder + @($uses | ForEach-Object What | Where-Object { $_ -and $resourceOrder -notcontains $_ } | Sort-Object -Unique)
$resourceCards = @(foreach ($id in $resourceIds) {
    $list = @($uses | Where-Object What -eq $id | Sort-Object Start -Descending)
    $pictures = if ($id -eq 'webcam') { $cameraTimes } else { @() }
    if (-not $list -and -not $pictures -and $id -like 'graphics*') { continue }
    $last = Get-Latest (@($list | ForEach-Object Start) + @($pictures | ForEach-Object Start))
    $detail = ''
    if ($pictures) {
        $micUses = @($uses | Where-Object What -eq 'microphone'); $micSince = Get-HistoryStart $micUses; $clues = @{}
        foreach ($picture in $pictures) { $clues[$picture.Start] = Get-CameraClue $picture $list $micUses $appStarts @($allowed['webcam']) $micSince }
        $detail += "<h3>When the camera was on</h3><p>These times come from the Windows camera log. The log does not name the program, so the last column shows how the report found it. <b>Probably</b> and <b>Possibly</b> are good guesses, not proof.</p><p>$(if ($micSince) { "<b>The microphone history starts on $(Format-Time $micSince).</b> For older camera times, the report cannot check who used the microphone." } elseif ($usageError) { '<b>This report could not read the microphone history,</b> so it cannot check who used the microphone at the same time.' } else { '<b>Windows has no microphone history on this PC,</b> so the report cannot check who used the microphone at the same time.' })</p>" +
            (Get-Table @('Turned on', 'How long', 'Program', 'How we know') (Get-Rows $pictures { param($x) (Format-Time $x.Start); (Get-Duration $x.Start $x.Stop); $clues[$x.Start].App; $clues[$x.Start].How }))
        if (@($clues.Values | Where-Object App -eq 'Not known')) {
            $detail += '<h3>How to find the unknown ones</h3><ol><li>Check your calls in WhatsApp, Teams, Zoom or on your phone. Was there one at that time?</li><li>Open <b>Pictures</b>, then <b>Camera Roll</b>, and look for a photo or video from that time.</li><li>Open your browser history (Ctrl+H) and look for a video call website.</li>' +
                '<li>Ask other people who use this PC.</li></ol><p>Unknown does not mean bad. Windows does not always save the name of the program.</p>' +
                '<p><b>For the future:</b> keep "Started programs" on in the SETTINGS tab, and make this report once a week. If the camera light turns on and you are not using the camera, open <b>Settings</b>, <b>Privacy &amp; security</b>, <b>Camera</b> to see which app uses it.</p>'
        }
    }
    if ($list) {
        $detail += "<h3>Programs that used it</h3>$(Get-Table @('Program', 'Uses found', 'Last use') (Get-Rows ($list | Group-Object App) { param($x) $x.Name; $x.Count; (Format-Time $x.Group[0].Start) }))" +
            "<h3>$(if ($list.Count -gt 100) { 'Newest 100 uses' } else { 'Each use' })</h3>$(Get-Table @('Program', 'Start', 'End', 'How long', 'Result') (Get-Rows ($list | Select-Object -First 100) { param($x) (Get-AppShort $x.App); (Format-Time $x.Start); (Format-Time $x.Stop); (Get-Duration $x.Start $x.Stop); $(if ($x.Blocked) { 'Blocked by Windows' } else { 'Used' }) }))"
    } else { $detail += "<h3>Programs that used it</h3><p>The report did not find any. $(if ($usageError) { 'That does not mean it was never used, because this report could not read the full history.' } else { 'That does not mean it was never used. Windows only keeps this history for a short time.' })</p>" }
    $may = @($allowed[$id] | Where-Object { $_ } | Sort-Object -Unique)
    if ($may -and $id -in 'webcam', 'microphone', 'location') { $detail += "<h3>Store apps that have permission</h3><p>$(ConvertTo-SafeHtml ($may -join ', '))</p>" }
    $facts = @()
    if ($pictures) { $facts += "On $(Get-Many $pictures.Count 'time' 'times')" }
    if ($list) { $facts += "$(Get-Many @($list | ForEach-Object App | Select-Object -Unique).Count 'program' 'programs'), $(Get-Many $list.Count 'use' 'uses')" }
    if ($last) { $facts += "last $(Format-Time $last)" } else { $facts += 'We did not find any use' }
    Get-Card (Get-ResourceName $id) $(if ($id -eq 'webcam' -and -not $cameraRead) { 'The report could not read the camera log' } else { 'Used by programs' }) ($facts -join '<br>') $detail
})
Add-Tab 'CAMERA AND MIC' $resourceCards.Count ('<p>See which programs used your camera, microphone, location and more. Click a card to see each time. The report does not know what was seen or recorded.</p>' +
    $(if ($usageError) { "<p class='note'><b>The report could not read the full history.</b> $(if ($isAdmin) { ConvertTo-SafeHtml $usageError } else { 'Run the report as administrator to see it.' }) For now you only see the last use of each program. On newer versions of Windows, this list can be old.</p>" } else { '<p>Windows only keeps every use for a short time. This can be about a week, or a few weeks. It keeps the last use of each program for longer.</p>' }) +
    (Get-Cards $resourceCards) + '<h2>To stop a program</h2><p>Open <b>Settings</b>, <b>Privacy &amp; security</b>, then <b>Camera</b>, <b>Microphone</b> or <b>Location</b>, and turn the program off.</p>')

function Get-Port($Port) { if ($portNames[[int]$Port]) { $portNames[[int]$Port] } else { "$Port" } }
$adapterHtml = ($adapters | ForEach-Object {
    "<li class='item'><b>$(ConvertTo-SafeHtml $_.Name)</b><small>$(ConvertTo-SafeHtml $_.Card)</small><dl><dt>Network</dt><dd>$(if ($_.Network) { ConvertTo-SafeHtml "$($_.Network) ($($_.Kind))" } else { 'no internet network' })</dd><dt>Addresses</dt><dd>$(($_.Address | ForEach-Object { ConvertTo-SafeHtml $_ }) -join '<br>')</dd>" +
    "<dt>Router</dt><dd>$(ConvertTo-SafeHtml ($_.Gateway -join ', '))</dd><dt>DNS</dt><dd>$(ConvertTo-SafeHtml ($_.Dns -join ', '))</dd><dt>MAC</dt><dd>$(ConvertTo-SafeHtml $_.Mac)</dd><dt>Speed</dt><dd>$(ConvertTo-SafeHtml $_.Speed)</dd></dl></li>"
}) -join "`n"
$dnsState = ($settings | Where-Object Name -like 'Website names*').State
$linkCards = @($links | Group-Object Program | Sort-Object Count -Descending | ForEach-Object {
    Get-Card $_.Name 'Program' "$(Get-Many $_.Count 'address' 'addresses'), $(Get-Many ($_.Group | Measure-Object Count -Sum).Sum 'connection' 'connections')" (Get-Table @('Address', 'Name', 'Port', 'Connections') (
        Get-Rows $_.Group { param($x) $x.Address; $(if ($x.Site) { $x.Site } else { 'not known' }); (Get-Port $x.Port); $x.Count }))
})
$doorCards = @($doors | Group-Object Program | Sort-Object Count -Descending | ForEach-Object {
    Get-Card $_.Name 'Program' "$(Get-Many $_.Count 'open port' 'open ports')" (Get-Table @('Port') (Get-Rows $_.Group { param($x) (Get-Port $x.Port) }))
})
$siteCards = @($lookups | Select-Object -First 3000 | Group-Object { Get-MainSite $_.Name } | ForEach-Object {
    Get-Card $_.Name $(if ($_.Count -eq 1) { '1 name' } else { "$($_.Count) names" }) "$(Get-Many ($_.Group | Measure-Object Count -Sum).Sum 'lookup' 'lookups'), last $(Format-Time $_.Group[0].Last)" (
        Get-Table @('Name', 'Lookups', 'First', 'Last') (Get-Rows $_.Group { param($x) $x.Name; $x.Count; (Format-Time $x.First); (Format-Time $x.Last) }))
})
# Windows calls the same network "Cafe", "Cafe 2", "Cafe 3": these go together when the plain name exists.
$networkCards = @($seenNetworks | Group-Object { $plain = $_.Name -replace ' \d+$', ''; if ($seenNetworks.Name -contains $plain) { $plain } else { $_.Name } } | ForEach-Object {
    Get-Card $_.Name "$($_.Group[0].Kind) network" "$(if ($_.Count -gt 1) { "$(Get-Many $_.Count 'entry' 'entries'), " })last $(Format-Time $_.Group[0].Last)" (
        Get-Table @('Network', 'Kind', 'First seen in the log', 'Last connected') (Get-Rows $_.Group { param($x) $x.Name; $x.Kind; (Format-Time $x.First); (Format-Time $x.Last) }))
})
Add-Tab 'CONNECTIONS' $links.Count ("<h2>Your network now</h2>$(if ($adapterHtml) { "<ul class='items'>$adapterHtml</ul>" } else { $none })" +
    '<h2>Connected now</h2><p>These programs were connected when the report was made. Click one to see its addresses. To check them against known dangerous sites, run <b>pc-report.bat</b>.</p>' + $(if ($linkCards) { Get-Cards $linkCards } else { $none }) +
    '<h2>Open doors</h2><p>These programs wait for other devices to connect. Many are part of Windows, and Windows Firewall decides who can get in. Look for programs you do not know.</p>' + $(if ($doorCards) { Get-Cards $doorCards } else { $none }) +
    '<h2>Website names looked up</h2>' + $(if ($siteCards) { "<p>Your programs looked up $($lookups.Count) names in the last $dayText.$(if ($lookups.Count -gt 3000) { ' You see the newest 3000.' }) Many of these are ads and other things that websites load by themselves.</p>" + (Get-Cards $siteCards) }
        elseif ($dnsState -eq 'off') { '<p class="note alert"><b>Windows is not recording website names.</b> To start, turn on <b>Website names (DNS log)</b> in the SETTINGS tab.</p>' } else { $none }) +
    '<h2>Networks this PC used</h2>' + $(if ($networkCards) { Get-Cards $networkCards } else { $none }))

$openWifi = @($wifiList | Where-Object Risk | ForEach-Object { $_.Name })
function Get-WifiCards($List) { @($List | ForEach-Object {
    $one = $_; $mine = @($wifi | Where-Object Network -eq $one.Name)
    $on = @($mine | Where-Object What -eq 'Connected').Count; $off = @($mine | Where-Object What -eq 'Disconnected').Count; $bad = @($mine | Where-Object What -eq 'Failed to connect').Count
    $why = @($mine | Where-Object What -ne 'Connected' | Group-Object What, Detail | Sort-Object Count -Descending)
    $detail = (Get-Facts ([ordered]@{ 'Near now' = $one.Near; Saved = $one.Saved; Security = $one.Security; 'Last connected' = $(if ($one.Last) { Format-Time $one.Last } else { 'not in the log' }); Connected = "$on times"; Disconnected = "$off times"; 'Failed to connect' = "$bad times" })) +
        $(if ($why) { '<h3>Reasons</h3>' + (Get-Table @('Count', 'What', 'Reason') (Get-Rows $why { param($x) $x.Count; $x.Group[0].What; $x.Group[0].Detail })) }) +
        $(if ($mine) { '<h3>Everything Windows remembers</h3>' + (Get-Table @('Time', 'What', 'Details') (Get-Rows $mine { param($x) (Format-Time $x.Time); $x.What; $x.Detail })) } else { '<p>Windows does not remember that this PC ever connected to it.</p>' })
    Get-Card $one.Name "$(if ($one.Signal) { "Near now, $($one.Signal)%. " })$(if ($one.Saved -eq 'no') { 'Not saved' } else { 'Saved' }). $($one.Security)" $(if ($mine) { "<b>$on</b> connected, <b>$off</b> disconnected, <b>$bad</b> failed$(if ($one.Last) { "<br>last connected $(Format-Time $one.Last)" })" } else { 'No history' }) $detail $(if ($one.Risk) { 'WARNING' })
}) }
$ownWifi = @($wifiList | Where-Object { $_.Saved -ne 'no' -or $wifi.Network -contains $_.Name }); $otherWifi = @($wifiList | Where-Object { $ownWifi -notcontains $_ })
Add-Tab 'WI-FI' $wifiList.Count ('<p>These are the networks you saved, the networks near you now, and old ones Windows remembers. Click one to see each connection. The report never reads your passwords.</p>' +
    $(if ($openWifi) { "<p class='note alert'><b>Be careful with $(ConvertTo-SafeHtml ($openWifi -join ', ')).</b> This Wi-Fi does not have real protection, and your PC connects to it by itself. Anyone can make a fake Wi-Fi with the same name. If you do not need it, remove it. Open <b>Settings</b>, <b>Network &amp; internet</b>, <b>Wi-Fi</b>, <b>Manage known networks</b>.</p>" }) +
    $(if ($ownWifi) { "<h2>Your networks ($($ownWifi.Count))</h2>" + (Get-Cards (Get-WifiCards $ownWifi)) }) +
    $(if ($otherWifi) { "<h2>Other networks near you ($($otherWifi.Count))</h2>" + (Get-Cards (Get-WifiCards $otherWifi)) }) +
    $(if (-not $wifiList) { '<p>Windows did not give a list. Check that Wi-Fi is on and that Location is allowed in the Windows privacy settings.</p>' }))

$toChange = @($settings | Where-Object Change)
$settingCards = $toChange + @($settings | Where-Object { -not $_.Change }) | ForEach-Object {
    $state = $_.State.ToUpper()
    $detail = "<h2>$(ConvertTo-SafeHtml $_.Name) <span class='tag S-$state'>$state</span></h2><h3>Why?</h3><p>$(ConvertTo-SafeHtml $_.Why)</p><p>Best: <b>$($_.Advice.ToUpper())</b></p>" +
        $(if ($_.Care) { "<h3>Good to know</h3><p>$(ConvertTo-SafeHtml $_.Care)</p>" }) +
        "<h3>Turn on</h3><pre>$(ConvertTo-SafeHtml $_.On)</pre>" + $(if ($_.Off) { "<h3>Turn off</h3><pre>$(ConvertTo-SafeHtml $_.Off)</pre>" }) +
        '<p>Right-click the Start button, choose <b>Terminal (Admin)</b>, paste the command and press Enter.</p>'
    "<li class='item$(if ($_.Change) { ' b-WARNING' })'><button type='button' class='name'>$(ConvertTo-SafeHtml $_.Name)</button><template>$detail</template><div><span class='tag S-$state'>$state</span>$(if ($_.Change) { " best: <b>$($_.Advice.ToUpper())</b>" })</div><small>$(ConvertTo-SafeHtml $_.Why)</small></li>"
}
Add-Tab 'SETTINGS' $toChange.Count ("<p>These settings decide how much this report can show you. <b>$($toChange.Count) of $($settings.Count) could be better.</b> Windows starts recording when you turn a setting on, not before. The report does not change anything. Click a setting to see the command.</p><p><b>The easy way:</b> double-click <b>forensic-settings-on.bat</b> to turn on Started programs, Scheduled tasks and Website names. <b>forensic-settings-off.bat</b> turns them off.</p><p>To help other people with these settings, share the <a href='../settings-guide.html'>settings guide</a>, not this private report.</p>" +
    $(if (-not $isAdmin) { '<p class="note alert"><b>UNKNOWN</b> means the report needs administrator rights to read this setting.</p>' }) + "<ul class='items'>$($settingCards -join "`n")</ul>")

foreach ($name in $groupsInOrder) {
    $inside = @($kinds | Where-Object Group -eq $name | Sort-Object Rank, @{ Expression = 'Count'; Descending = $true })
    $sum = ($inside | Measure-Object Count -Sum).Sum
    Add-Tab $name $inside.Count $(if ($inside) { "<p>There are $('{0:N0}' -f $sum) events of $($inside.Count) kinds. The most serious ones are first. Click one to read more.</p><ul class='items'>$(($inside | ForEach-Object { Get-EventCard $_ }) -join "`n")</ul>" } else { '<p>This group is empty. Windows did not record any events here.</p>' })
}

# The last tab explains the difficult words.
. (Join-Path $PSScriptRoot 'learn.ps1')
if ($learnWords) {
    Add-Tab 'LEARN' $learnWords.Count (Get-LearnHtml @(
        'Read the boxes at the top. They tell you if something is missing from this report.',
        'Open <b>WORTH A LOOK</b>. Click each card and ask yourself: was I doing this at that time?',
        'Open <b>READINESS</b>. It shows what your PC records, and what you can turn on.',
        'Look at the other tabs when you want to know more. Most of what you see there is normal.'))
}

$i = 0; $tabHtml = ''; $panelHtml = ''
foreach ($tab in $tabs) {
    $on = $i -eq 0
    $tabHtml += "<button type='button' role='tab' id='t$i' class='tab' aria-controls='p$i' aria-selected='$("$on".ToLower())' tabindex='$(if ($on) { 0 } else { -1 })'>$($tab.Name) <b>$($tab.Count)</b></button>`n"
    $panelHtml += "<section role='tabpanel' id='p$i' aria-labelledby='t$i'$(if (-not $on) { ' hidden' })>$($tab.Body)</section>`n"
    $i++
}
$gaps = @()
# Windows removes old events when a log is full, so a long report can start later than asked.
$reach = foreach ($log in @('Security', 'sign-ins, USB files and started programs'), @('System', 'Windows, devices and power'), @('Application', 'programs')) {
    try {
        $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader($log[0]); $e = $reader.ReadEvent()
        if ($e -and $e.TimeCreated -gt $since) { "$($log[0]) ($($log[1])): since $(Format-Time $e.TimeCreated)" }
    } catch { }
}
if ($reach) { $gaps += "<b>Windows does not remember all $Days days.</b> These logs start later:<br>$(($reach | ForEach-Object { ConvertTo-SafeHtml $_ }) -join '<br>')<br>Other logs can start later too." }
if (-not $isAdmin) { $gaps += '<b>You did not run this report as administrator,</b> so some parts are missing. You cannot see sign-ins, accounts and files used on USB drives.' }
elseif ($closed) { $gaps += "The report could not read $($closed.Count) logs." }
if ($cut) { $gaps += "Some logs are very big, so the report only read their newest $('{0:N0}' -f $MaxPerLog) events: $(ConvertTo-SafeHtml ($cut -join ', '))." }
$gapHtml = if ($gaps) { "<p class='note alert'>$($gaps -join '<br>')</p>" } else { '' }

$html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Forensic report</title><style>
body{font:15px/1.45 'Segoe UI',sans-serif;margin:0;padding:28px;background:#f4f6f8;color:#1c2733}h1{margin:0 0 4px}h2{font-size:18px;margin:22px 0 8px}h3{font-size:14px;margin:16px 0 2px}p{margin:8px 0}small{color:#5d6b7a;overflow-wrap:anywhere}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin:20px 0 12px}.tab{font:inherit;font-weight:600;color:inherit;background:#fff;border:1px solid #dde3e9;border-radius:8px;padding:9px 15px;cursor:pointer}.tab b{margin-left:5px}.tab:hover{background:#e9f1f9}.tab[aria-selected=true]{background:#0b5cad;color:#fff}.tab:focus-visible{outline:3px solid #0b5cad;outline-offset:2px}
.items{list-style:none;margin:12px 0 0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:12px}.item{position:relative;display:flex;flex-direction:column;gap:5px;background:#fff;border:1px solid #dde3e9;border-top:4px solid #5d6b7a;border-radius:8px;padding:12px 14px}.item:hover{background:#f0f6fc}
.b-CRITICAL{border-top-color:#7d0f1a}.b-ERROR{border-top-color:#b3261e}.b-WARNING{border-top-color:#a35c00}.facts{margin-top:auto}
.name{font:inherit;font-weight:600;color:#0b5cad;background:none;border:0;padding:0;text-align:left;overflow-wrap:anywhere;cursor:pointer}.name::after{content:'';position:absolute;inset:0}.name:focus-visible{outline:none}.name:focus-visible::after{outline:3px solid #0b5cad;border-radius:8px}
.tag{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:600;background:#5d6b7a}.CRITICAL{background:#7d0f1a}.ERROR,.DELETED{background:#b3261e}.WARNING,.WRITTEN{background:#a35c00}.READ{background:#0b5cad}.A-YES{background:#1f7a4d}.A-PARTLY{background:#a35c00}.A-NO{background:#b3261e}.b-YES{border-top-color:#1f7a4d}.b-PARTLY{border-top-color:#a35c00}.b-NO{border-top-color:#b3261e}.score{font-size:24px}.S-ON{background:#1f7a4d}.S-OFF{background:#a35c00}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:760px;background:#fff;border:1px solid #dde3e9}th,td{text-align:left;vertical-align:top;padding:8px 11px;border-bottom:1px solid #e6ebf0;overflow-wrap:break-word}th{white-space:nowrap}td:last-child{overflow-wrap:anywhere}
.note{background:#fff;border:1px solid #dde3e9;border-left:6px solid #1f7a4d;border-radius:8px;padding:11px 15px}.note.alert{border-left-color:#a35c00}
dialog{border:0;border-radius:10px;padding:22px 24px;width:min(780px,calc(100vw - 32px));box-sizing:border-box;max-height:85vh;overflow:auto;color:inherit}dialog::backdrop{background:rgba(20,30,40,.5)}dialog h2{margin-top:0;overflow-wrap:anywhere}dialog table{min-width:0;margin:6px 0 14px}.times{display:flex;flex-wrap:wrap;gap:4px 18px}.b-WRITTEN{border-top-color:#a35c00}.b-DELETED{border-top-color:#b3261e}.b-READ{border-top-color:#0b5cad}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f0f3f6;border-radius:6px;padding:10px 12px;font:13px/1.45 Consolas,monospace;margin:4px 0}dl{display:grid;grid-template-columns:auto 1fr;gap:4px 14px}dt{color:#5d6b7a}dd{margin:0;overflow-wrap:anywhere}.close{font:inherit;padding:7px 18px;border:1px solid #b8c3ce;border-radius:6px;background:#fff;cursor:pointer}
dialog{padding:0;overflow:hidden}dialog[open]{display:flex;flex-direction:column}.dialog-head,.dialog-foot{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 24px;background:#eef2f6;flex:none}.dialog-head{border-bottom:1px solid #d5dce4}.dialog-foot{border-top:1px solid #d5dce4}.dialog-foot small{margin:0}.dialog-head h2{margin:0;font-size:20px;min-width:0;overflow-wrap:anywhere}#detail-body{padding:16px 24px;overflow:auto;min-height:0}.cross{font:inherit;font-size:24px;line-height:1;width:36px;height:36px;flex:none;border:0;border-radius:6px;background:none;cursor:pointer}.cross:hover{background:#d5dce4}.cross:focus-visible,.close:focus-visible,#detail-body:focus-visible{outline:3px solid #0b5cad;outline-offset:-3px}
</style>$learnStyle</head><body><h1>Forensic report</h1><small>$(ConvertTo-SafeHtml $env:COMPUTERNAME) &middot; made $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; events since $(Format-Time $since)</small>
<p>The report read $('{0:N0}' -f $total) events of $('{0:N0}' -f $kinds.Count) kinds. This page has private information, like file names and sign-ins. Think before you share it.</p>
<p class='note'><b>$readyText</b> if something happened today. See the READINESS tab.</p>
$learnLink
$gapHtml
<div class="tabs" role="tablist" aria-label="Parts of the report">
$tabHtml</div>
$panelHtml
<dialog id="detail" aria-labelledby="detail-title"><div class="dialog-head"><h2 id="detail-title"></h2><button type="button" class="cross close-dialog" aria-label="Close">&times;</button></div><div id="detail-body" tabindex="0" role="region" aria-labelledby="detail-title"></div><div class="dialog-foot"><small>Forensic report, $(Get-Date -Format 'yyyy-MM-dd HH:mm'). Private, so think before you share it.</small><button type="button" class="close close-dialog" autofocus>Close</button></div></dialog>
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
  if (event.target === box || event.target.closest(".close-dialog")) box.close();
});
</script>$learnScript</body></html>
"@

$folder = Join-Path $PSScriptRoot 'reports'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
$file = Join-Path $folder ("forensic-report-{0}.html" -f (Get-Date -Format 'yyyy-MM-dd-HHmmss'))
[IO.File]::WriteAllText($file, $html, (New-Object Text.UTF8Encoding $false))
Write-Host ''
Write-Host "$readyText"
Write-Host "Worth a look: $attentionCount   USB devices: $($deviceCards.Count)   USB file actions: $(@($files).Count)   Events: $total"
Write-Host "Report: $file"
if (-not $NoOpen) { Invoke-Item -LiteralPath $file }

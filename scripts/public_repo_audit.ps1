# Looks for private files, secrets and personal data before the repository is published.
#   powershell -ExecutionPolicy Bypass -File scripts\public_repo_audit.ps1 -Strict
# Without -Strict only errors fail the check; with it, warnings do too.
# Same rules (audit_rules.json) and same result as public_repo_audit.py. Found values are never printed.
# Pictures cannot be searched. A person looks at each one and adds its SHA-256 to approved_pictures in the rules.
param([switch]$Strict)
$root = Split-Path $PSScriptRoot
$maxBytes = 5000000
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { Write-Verbose 'No console' }

$files = @(git -C $root -c core.quotepath=off ls-files --cached --others --exclude-standard | Sort-Object -Unique)
if ($LASTEXITCODE -ne 0 -or -not $files) { Write-Host 'Git could not list the files.'; exit 2 }

$rules = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'audit_rules.json')) | ConvertFrom-Json
$content = @($rules.content)
if (-not $env:CI) {   # names that belong to this computer; a build server has no personal names
    $own = [ordered]@{
        'Your Windows user name' = $env:USERNAME
        'Your computer name'     = $env:COMPUTERNAME
        'Your Git email address' = "$(git -C $root config user.email)".Trim()
    }
    foreach ($rule in $own.Keys) {
        $value = $own[$rule]
        if ($value.Length -lt 4) { continue }
        $either = [regex]::Escape($value) + '|' + [regex]::Escape([Net.WebUtility]::HtmlEncode($value))
        $content += [pscustomobject]@{ rule = $rule; level = 'WARNING'; regex = "(?i)(?<!\w)(?:$either)(?!\w)" }
    }
}
$nameRules = foreach ($r in $rules.names) { [pscustomobject]@{ Level = $r.level; Rule = $r.rule; Regex = [regex]$r.regex } }
$textRules = foreach ($r in $content) { [pscustomobject]@{ Level = $r.level; Rule = $r.rule; Regex = [regex]$r.regex } }

function New-Finding($Level, $Place, $Rule) { [pscustomobject]@{ Level = $Level; Place = $Place; Rule = $Rule } }

$found = @(foreach ($name in $files) {
    foreach ($r in $nameRules) { if ($r.Regex.IsMatch($name)) { New-Finding $r.Level $name $r.Rule } }
    $path = "$root\$name"
    if ([IO.Directory]::Exists($path)) { continue }
    try {
        if ((New-Object IO.FileInfo $path).Length -gt $maxBytes) { New-Finding 'WARNING' $name 'Large file, not searched'; continue }
        $text = [IO.File]::ReadAllText($path)   # understands UTF-8 and UTF-16
    } catch { New-Finding 'ERROR' $name 'Could not be read'; continue }
    if ($text.Contains([string][char]0)) {
        $approved = $rules.approved_pictures.PSObject.Properties[$name]
        if ($approved -and $approved.Value -eq (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash) { continue }
        New-Finding 'WARNING' $name 'Not a text file, not searched'; continue
    }
    $number = 0
    foreach ($line in $text -split "`r`n|`n|`r") {
        $number++
        foreach ($r in $textRules) { if ($r.Regex.IsMatch($line)) { New-Finding $r.Level "${name}:$number" $r.Rule } }
    }
})

foreach ($f in $found | Sort-Object Level, Place, Rule) { Write-Host ('{0,-8} {1}  {2}' -f $f.Level, $f.Place, $f.Rule) }
$errorCount = @($found | Where-Object Level -eq 'ERROR').Count
$warningCount = $found.Count - $errorCount
$failed = $errorCount -gt 0 -or ($Strict -and $warningCount -gt 0)
Write-Host "$(if ($failed) { 'FAILED' } else { 'PASSED' }): $($files.Count) files, $errorCount errors, $warningCount warnings"
exit [int]$failed

# The LEARN tab and the "Difficult words" part of the pop-ups. Both reports use this file.
# words.json holds the words; add your own there. "find" is a regular expression for the word in a text.
$learnWords = @()
try {
    $learnWords = @([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'words.json')) | ConvertFrom-Json | ForEach-Object { $_ })
} catch { Write-Host 'words.json could not be read, so the report does not explain difficult words.' }

function Get-LearnText($Word) {
    "<p>$(ConvertTo-SafeHtml $Word.means)</p><p><b>Think of it like this:</b> $(ConvertTo-SafeHtml $Word.like)</p><p><b>Tip:</b> $(ConvertTo-SafeHtml $Word.tip)</p>"
}

# $Steps are the "start here" sentences of the report, already written as HTML.
function Get-LearnHtml($Steps) {
    '<h2 class="learn-title">New here? Start with these steps</h2><ol class="learn-steps">' + (($Steps | ForEach-Object { "<li>$_</li>" }) -join '') + '</ol>' +
    '<p>You do not need to learn all these words. When you open a card, the difficult words in it are explained at the bottom.</p>' +
    (($learnWords | Group-Object group | ForEach-Object {
        "<h2 class='learn-title'>$(ConvertTo-SafeHtml $_.Name)</h2><div class='learn-words'>" +
            (($_.Group | ForEach-Object { "<article><h3>$(ConvertTo-SafeHtml $_.word)</h3>$(Get-LearnText $_)</article>" }) -join "`n") + '</div>'
    }) -join "`n")
}

$learnLink = if ($learnWords) { '<p>New to this? <button type="button" class="open-learn">Open the LEARN tab</button>. It explains the difficult words in easy English.</p>' }

$learnStyle = @'
<style>
.learn-title.learn-title{font-size:18px;color:inherit;margin:22px 0 8px}.learn-steps{margin:8px 0;padding-left:22px}.learn-steps li{margin-bottom:6px}
.learn-words{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(290px,100%),1fr));gap:12px}.learn-words article{background:#fff;border:1px solid #dde3e9;border-radius:8px;padding:12px 16px}.learn-words h3{font-size:16px;margin:0}.learn-words p{margin:8px 0 0}
.open-learn{font:inherit;font-weight:600;color:#0b5cad;background:none;border:0;padding:0;text-decoration:underline;cursor:pointer}.open-learn:focus-visible,.hard summary:focus-visible{outline:3px solid #0b5cad;outline-offset:2px}
.hard{margin-top:20px;border-top:1px solid #d5dce4}.hard details{border:1px solid #dde3e9;border-radius:6px;margin:6px 0;padding:8px 12px}.hard summary{font-weight:600;color:#0b5cad;cursor:pointer}.hard details p{margin:8px 0 0}
</style>
'@

# Looks for difficult words in the pop-up that just opened. Commands, file names and the texts of Windows are left out.
$learnScript = '<script>var learnWords = ' + (ConvertTo-Json -Compress -InputObject @($learnWords | ForEach-Object { @{ word = $_.word; find = $_.find; html = (Get-LearnText $_) } })) + @'
;
function addDifficultWords(body, title) {
  var copy = body.cloneNode(true);
  copy.querySelectorAll("pre,td,dd,code").forEach(function (part) { part.remove(); });
  copy.querySelectorAll("p,li,h3,th,dt,div").forEach(function (part) { part.append(" "); });
  var text = title + " " + copy.textContent;
  var found = learnWords.filter(function (one) { return new RegExp("\\b(" + one.find + ")\\b", "i").test(text); });
  if (!found.length) return;
  var part = document.createElement("div");
  part.className = "hard";
  part.innerHTML = "<h3>Difficult words, click to open</h3>" + found.map(function (one) {
    return "<details><summary></summary>" + one.html + "</details>";
  }).join("");
  part.querySelectorAll("summary").forEach(function (line, index) { line.textContent = found[index].word; });
  body.append(part);
}
document.addEventListener("click", function (event) {
  if (!event.target.closest(".open-learn")) return;
  var tab = tabs.find(function (one) { return one.textContent.trim().indexOf("LEARN") === 0; });
  openTab(tab);
  tab.focus();
  tab.scrollIntoView({ block: "start" });
});
</script>
'@

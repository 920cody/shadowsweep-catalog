# Copies the catalog files from Work (the master copy) to the GitHub repository and pushes them.
# Publishing then runs on GitHub by itself: the catalog is checked, signed and put on GitHub Pages.
# Uses the Git and GitHub sign-in that "Set up catalog.cmd" made. Safe to run again.
$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)   # ...\catalog-repo
$solution = Split-Path -Parent $here
function Step($t) { Write-Host ""; Write-Host "==> $t" -ForegroundColor Cyan }
function Done($t) { Write-Host "    $t" -ForegroundColor Green }
function Fail($t) { Write-Host ""; Write-Host "    $t" -ForegroundColor Red; Write-Host ""; Read-Host "Press Enter to close"; exit 1 }

Step "Checking Git and the GitHub sign-in"
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail "Git isn't installed. Run 'Set up catalog.cmd' first." }
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { Fail "The GitHub CLI isn't installed. Run 'Set up catalog.cmd' first." }
gh auth status *> $null
if ($LASTEXITCODE -ne 0) { gh auth login --hostname github.com --git-protocol https --web; if ($LASTEXITCODE -ne 0) { Fail "GitHub sign-in didn't finish." } }
# Changing the workflow files on GitHub needs the "workflow" permission. Ask for it once if it's missing.
if (-not ((gh auth status 2>&1 | Out-String) -match "workflow")) {
    Write-Host "    GitHub needs one more permission (to update the automatic jobs). A browser window will open." -ForegroundColor Yellow
    gh auth refresh --hostname github.com --scopes workflow
}
gh auth setup-git *> $null
$owner = "$(gh api user --jq .login)".Trim()
$repo = "$owner/shadowsweep-catalog"
Done "Signed in as $owner"

Step "Getting the current catalog from GitHub"
$work = Join-Path $env:TEMP ("shadowsweep-catalog-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
git clone --quiet "https://github.com/$repo.git" $work
if ($LASTEXITCODE -ne 0) { Fail "Couldn't download https://github.com/$repo." }
Done "Downloaded"

Step "Bringing in AI tools the weekly job added on GitHub"
$localPath = Join-Path $here 'catalog.json'
$localText = [IO.File]::ReadAllText($localPath, [Text.Encoding]::UTF8)
$local = $localText | ConvertFrom-Json
$remote = Get-Content (Join-Path $work 'catalog.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$localIds = @($local.signatures | ForEach-Object { $_.id })
# Tools taken out on purpose have their names in safe-app-names.txt.
$safe = @(Get-Content (Join-Path $here 'safe-app-names.txt') -Encoding UTF8 | Where-Object { $_ -and -not $_.StartsWith('#') } | ForEach-Object { $_.Trim() })
# A tool counts as already in Work when one of Work's entries recognizes its name (it may have a different id there).
function Recognized($name) {
    foreach ($sig in $local.signatures) {
        if ([regex]::IsMatch($name, $sig.pattern, 'IgnoreCase') -and -not ($sig.exclude -and [regex]::IsMatch($name, $sig.exclude, 'IgnoreCase'))) { return $true }
    }
    return $false
}
$missing = @($remote.signatures | Where-Object { ($localIds -notcontains $_.id) -and ($safe -notcontains $_.name) -and -not (Recognized $_.name) })
if ($missing.Count -gt 0) {
    # Add them at the top of Work's list (new, specific entries go first), keeping the rest of the file exactly as it is.
    $marker = '"signatures": ['
    $at = $localText.IndexOf($marker)
    if ($at -lt 0) { Fail "Couldn't find the signatures list in Work's catalog.json. Nothing was pushed." }
    $entries = ($missing | ForEach-Object { '    ' + ($_ | ConvertTo-Json -Depth 6 -Compress) + ',' }) -join "`n"
    $localText = $localText.Insert($at + $marker.Length, "`n" + $entries)
    $null = $localText | ConvertFrom-Json   # stops here if the result isn't valid
    Copy-Item $localPath (Join-Path $here 'catalog.before-github-merge.json') -Force
    [IO.File]::WriteAllText($localPath, $localText, (New-Object Text.UTF8Encoding $false))
    $missing | ForEach-Object { Done "Added to Work: $($_.name)" }
    Write-Host "    (Work's previous catalog.json is saved as catalog.before-github-merge.json.)"
} else {
    Done "Nothing new on GitHub"
}

Step "Copying the files from Work"
foreach ($f in 'catalog.json', 'safe-app-names.txt', 'README.md', 'last-checked.txt') {
    Copy-Item (Join-Path $here $f) (Join-Path $work $f) -Force
}
Copy-Item (Join-Path $here 'scripts\*') (Join-Path $work 'scripts') -Recurse -Force
# The automatic jobs. Their master copies live in catalog-repo\workflows (not .github) so they're easy to edit in Work.
New-Item -ItemType Directory -Force -Path (Join-Path $work '.github\workflows') | Out-Null
Copy-Item (Join-Path $here 'workflows\*.yml') (Join-Path $work '.github\workflows') -Force
New-Item -ItemType Directory -Force -Path (Join-Path $work 'signer\Core') | Out-Null
# The checker and signer always come from the current KeyGen code in the solution, like the setup script does.
Copy-Item (Join-Path $solution 'tools\ShadowSweepWindows.KeyGen\Core\*.cs') (Join-Path $work 'signer\Core') -Force

Push-Location $work
git add -A
git diff --cached --quiet
if ($LASTEXITCODE -eq 0) { Pop-Location; Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue; Done "GitHub already matches Work. Nothing to do."; Read-Host "Press Enter to close"; exit 0 }
git -c user.name="$owner" -c user.email="$owner@users.noreply.github.com" commit --quiet -m "Update catalog from Work"
git push --quiet origin HEAD:main
$pushed = ($LASTEXITCODE -eq 0)
Pop-Location
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
if (-not $pushed) { Fail "GitHub refused the push. Run this again; if it keeps failing, send the message above to Claude." }
Done "Pushed"

Step "Publishing"
Write-Host "    GitHub is checking and publishing the catalog now (about two minutes)."
Write-Host "    Watch it at https://github.com/$repo/actions . A green tick means customers get it within a day;"
Write-Host "    a red X means a check failed and nothing changed for customers: click it to see why."
Write-Host ""
Read-Host "Press Enter to close"

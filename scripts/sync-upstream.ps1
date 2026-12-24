<#
.SYNOPSIS
  Fetches the upstream hypervkit repository and reports what is new since the last sync point.
.DESCRIPTION
  With a fetch (the default), fetches the upstream repository's main into
  refs/hypervkit-heads/upstream-<sha7>, the same ref convention the 20ba5d4 merge used. With -NoFetch,
  reads refs/hypervkit-heads/* only (no upstream access; the repository has no git remote, so the
  upstream path is given here or by -Upstream).
  Reports, since the sync point (the upstream commit last merged into this repository's main):
  the new upstream commits, the fork commits the sync point does not contain, uncommitted changes,
  and whether the last merge's upstream commit is an ancestor of the newest upstream commit.
  The merge itself is not done by this script: the fork history diverged from upstream before
  20ba5d4, so a plain git pull is not possible; the owner merges with `git merge refs/hypervkit-heads/upstream-<sha7>`.
.PARAMETER Upstream
  Path or URL of the upstream repository. Default: D:\code\hypervkit (the path 20ba5d4 was fetched from).
.PARAMETER NoFetch
  Do not fetch; use the newest local refs/hypervkit-heads/* ref.
.EXAMPLE
  scripts\sync-upstream.ps1              # fetch, then report
  scripts\sync-upstream.ps1 -NoFetch     # report only
#>
[CmdletBinding()]
param([string]$Upstream = 'D:\code\hypervkit', [switch]$NoFetch)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $root 'Cargo.toml')) -or -not (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^\s*\[workspace\]' -Quiet)) {
    Write-Error "sync: $root has no workspace Cargo.toml; run from the repository root."; exit 2
}
$top = (& git -C $root rev-parse --show-toplevel 2>$null)
if (-not $top -or ((Resolve-Path $top).Path.TrimEnd('\','/') -ne (Resolve-Path $root).Path.TrimEnd('\','/'))) {
    Write-Error "sync: git toplevel '$top' is not the hyperhurd root '$root'; refusing."; exit 2
}

# Runs git and returns exit code plus output lines. Under PS 5.1 $ErrorActionPreference='Stop'
# turns a native command's stderr record into a terminating error, so it is relaxed for the
# call; git's exit code is the real signal.
function Invoke-Git {
    param([string[]]$Arguments)
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & git -C $root @Arguments 2>&1
    } finally {
        $ErrorActionPreference = $saved
    }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Output = @($out) }
}

function Get-FullRef($rev) {
    if (-not $rev) { return $null }
    $r = Invoke-Git @('rev-parse', '--verify', "$rev^{commit}")
    if ($r.Code -ne 0) { return $null }
    return ($r.Output | Select-Object -First 1).Trim()
}

function Test-Ancestor($a, $b) {
    $r = Invoke-Git @('merge-base', '--is-ancestor', $a, $b)
    return ($r.Code -eq 0)
}

# --- The sync point: the upstream commit last merged into main -------------------
# By convention (20ba5d4), a sync merge's second parent is the upstream commit that was merged.
$mainHead = Get-FullRef 'HEAD'
if (-not $mainHead) { Write-Error "sync: no HEAD; is this a git repository?"; exit 2 }
$syncPoint = $null
$merges = (Invoke-Git @('rev-list', '--merges', '--max-count=50', 'HEAD')).Output
foreach ($c in $merges) {
    $parents = ((Invoke-Git @('log', '-1', '--format=%P', $c)).Output[0] -split ' ') | Where-Object { $_ }
    if ($parents.Count -ge 2) {
        $candidate = $parents[1]
        # The candidate counts as an upstream commit if any upstream ref contains it.
        $refs = (Invoke-Git @('for-each-ref', '--format=%(objectname)', 'refs/hypervkit-heads/upstream-*', 'refs/remotes/upstream/*')).Output
        foreach ($r in $refs) {
            if (Test-Ancestor $candidate $r.Trim()) { $syncPoint = $candidate; break }
        }
    }
    if ($syncPoint) { break }
}

Write-Host "== sync-upstream: hyperhurd (fork) <- $Upstream"
Write-Host "   main HEAD:    $((Invoke-Git @('log', '--oneline', '-1', 'HEAD')).Output[0])"

# --- Fetch -----------------------------------------------------------------------
if (-not $NoFetch) {
    if (-not (Test-Path $Upstream) -and $Upstream -notmatch '^[a-z]+://|^[^@]+@') {
        Write-Warning "sync: '$Upstream' is not a local path; pass a reachable path or URL with -Upstream, or use -NoFetch."
    } else {
        Write-Host "== fetching $Upstream (main) ..."
        # Only main is synced; the upstream repository's other branches are agent worktrees
        # and feature branches. Invoke-Git captures stderr so progress lines do not become errors.
        $fetch = Invoke-Git @('fetch', $Upstream, '+refs/heads/main:refs/hypervkit-heads/fetched-main')
        if ($fetch.Code -ne 0) { $fetch.Output | ForEach-Object { Write-Host $_ }; Write-Error "sync: fetch failed (exit $($fetch.Code))."; exit 1 }
        $fetched = Get-FullRef 'refs/hypervkit-heads/fetched-main'
        if (-not $fetched) {
            Write-Warning "sync: fetch brought no refs/heads/main; keeping the existing upstream-* refs."
        } else {
            $sha7 = $fetched.Substring(0, 7)
            $target = "refs/hypervkit-heads/upstream-$sha7"
            Invoke-Git @('update-ref', $target, $fetched) | Out-Null
            Write-Host "== stored upstream main $($sha7) as $target"
        }
        # Drop the fetched scratch ref.
        $scratch = (Invoke-Git @('for-each-ref', '--format=%(refname)', 'refs/hypervkit-heads/fetched-*')).Output
        foreach ($r in $scratch) { Invoke-Git @('update-ref', '-d', $r.Trim()) | Out-Null }
    }
}

# --- Newest upstream ref ---------------------------------------------------------
# The newest is the commit that contains every other upstream-* ref; refs are never
# compared by SHA text, only by ancestry.
$upstreamRefList = @()
foreach ($line in (Invoke-Git @('for-each-ref', '--format=%(refname:short) %(objectname)', 'refs/hypervkit-heads/upstream-*')).Output) {
    $parts = "$line".Trim() -split ' '
    if ($parts.Count -ge 2 -and $parts[1]) { $upstreamRefList += ,@($parts[0], $parts[1]) }
}
if ($upstreamRefList.Count -eq 0) {
    Write-Warning "sync: no refs/hypervkit-heads/upstream-* ref found; nothing to compare."
    exit 0
}
$newestUpstream = $null
$newestRef = $null
foreach ($entry in $upstreamRefList) {
    $containsAll = $true
    foreach ($other in $upstreamRefList) {
        if ($other[1] -eq $entry[1]) { continue }
        if (-not (Test-Ancestor $other[1] $entry[1])) { $containsAll = $false; break }
    }
    if ($containsAll) { $newestUpstream = $entry[1]; $newestRef = $entry[0]; break }
}
if (-not $newestUpstream) {
    Write-Warning "sync: the upstream-* refs are unrelated (no single newest); comparing against the first one. Check by hand:"
    Write-Warning "  git log --oneline --graph $($upstreamRefList | ForEach-Object { $_[0] })"
    $newestUpstream = $upstreamRefList[0][1]
    $newestRef = $upstreamRefList[0][0]
}
Write-Host "   newest upstream: $((Invoke-Git @('log', '--oneline', '-1', $newestUpstream)).Output[0]) ($newestRef)"

if (-not $syncPoint) {
    Write-Warning "sync: could not find the sync point (a merge into main whose second parent is an upstream ref); comparing against the newest upstream ref instead."
    $syncPoint = $newestUpstream
}
Write-Host "   sync point:    $((Invoke-Git @('log', '--oneline', '-1', $syncPoint)).Output[0])"

# --- The report -------------------------------------------------------------------
$newCount = [int](Invoke-Git @('rev-list', '--count', "$syncPoint..$newestUpstream")).Output[0]
Write-Host ""
if ($newCount -eq 0) {
    Write-Host "up to date: no new upstream commits since $($syncPoint.Substring(0,7))." -ForegroundColor Green
} else {
    Write-Host "$newCount new upstream commit(s) since $($syncPoint.Substring(0,7)):" -ForegroundColor Yellow
    $shown = (Invoke-Git @('log', '--oneline', "$syncPoint..$newestUpstream")).Output | Select-Object -First 40
    foreach ($l in $shown) { Write-Host "   $l" }
    if ($newCount -gt $shown.Count) { Write-Host "   ... and $($newCount - $shown.Count) more (git log --oneline $($syncPoint.Substring(0,7))..$($newestUpstream.Substring(0,7)))" }
}

$forkCount = [int](Invoke-Git @('rev-list', '--count', "$newestUpstream..HEAD")).Output[0]
Write-Host ""
Write-Host "$forkCount commit(s) on main that upstream does not have (fork-only history)."

$dirty = (Invoke-Git @('status', '--short')).Output
Write-Host ""
if ($dirty.Count -eq 0) {
    Write-Host "working tree clean." -ForegroundColor Green
} else {
    Write-Host "working tree has $($dirty.Count) uncommitted change(s):" -ForegroundColor Yellow
    $dirty | Select-Object -First 10 | ForEach-Object { Write-Host "   $_" }
    if ($dirty.Count -gt 10) { Write-Host "   ... and $($dirty.Count - 10) more" }
}

if (Test-Ancestor $syncPoint $newestUpstream) {
    Write-Host ""
    Write-Host "to sync:  git merge refs/hypervkit-heads/upstream-$($newestUpstream.Substring(0,7))"
    Write-Host "          (the merge is a decision for the owner; this script does not merge)"
} else {
    Write-Host ""
    Write-Host "note: the sync point is NOT an ancestor of the newest upstream commit;" -ForegroundColor Yellow
    Write-Host "      upstream history was rewritten or the refs diverged. Compare by hand:" -ForegroundColor Yellow
    Write-Host "      git log --oneline --left-right --graph $($syncPoint.Substring(0,7))...$($newestUpstream.Substring(0,7))" -ForegroundColor Yellow
}
exit 0
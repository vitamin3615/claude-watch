# Launch interactive Goal B (Code mode) Claude Code in an isolated git worktree under
# $HOME\claude-watch-worktrees, with co-running /remote-control, scoped --settings watch hooks,
# deny rules and sandbox, --strict-mcp-config, and the isolated `python.exe -I` MCP shim.
# Usage: .\host\scripts\launch_code.ps1 C:\path\to\git\repo
param([Parameter(Mandatory = $true)][string]$ProjectDir)
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Python = if ($env:CLAUDE_WATCH_PYTHON) { $env:CLAUDE_WATCH_PYTHON } else { Join-Path $RepoRoot '.venv\Scripts\python.exe' }
if (-not (Test-Path $Python)) { throw "[launch_code] Install the venv first ($Python missing)." }

# No trailing "\": PowerShell 5.1 would pass "C:\a b\" to native programs, which read \" as a literal quote.
$ProjectDir = (Resolve-Path -LiteralPath $ProjectDir).Path.TrimEnd('\')
# Windows PowerShell 5.1 turns redirected native stderr into terminating errors under 'Stop'.
$ErrorActionPreference = 'Continue'
git -C $ProjectDir rev-parse --is-inside-work-tree 2>$null | Out-Null
$IsRepo = $LASTEXITCODE -eq 0
$ErrorActionPreference = 'Stop'
if (-not $IsRepo) { throw "[launch_code] $ProjectDir is not a git repository." }

$WorktreeBase = if ($env:CLAUDE_WATCH_WORKTREE_BASE) { $env:CLAUDE_WATCH_WORKTREE_BASE } else { Join-Path $HOME 'claude-watch-worktrees' }
New-Item -ItemType Directory -Force $WorktreeBase | Out-Null
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$RepoName = (Split-Path -Leaf $ProjectDir) -replace '[^A-Za-z0-9._-]', ''
$WorktreeDir = Join-Path $WorktreeBase "$RepoName-$Stamp"

Write-Host "[launch_code] Creating isolated worktree: $WorktreeDir"
git -C $ProjectDir worktree add -b "watch/$RepoName-$Stamp" $WorktreeDir HEAD
if ($LASTEXITCODE -ne 0) { throw "[launch_code] git worktree add failed." }

$SessionName = if ($env:CLAUDE_WATCH_SESSION_NAME) { $env:CLAUDE_WATCH_SESSION_NAME } else { "watch-code-$RepoName" }
# %TEMP% is already private to this user; the folder is removed when claude exits.
$ConfigDir = Join-Path $env:TEMP "claude-watch-code-$Stamp-$PID"
New-Item -ItemType Directory $ConfigDir | Out-Null
try {
    & $Python -I -m claude_watch.session_config code $ConfigDir $WorktreeDir
    if ($LASTEXITCODE -ne 0) { throw "[launch_code] Failed to write session config." }

    $env:DISABLE_AUTOUPDATER = '1'
    Write-Host "[launch_code] Starting interactive Claude Code in worktree: $WorktreeDir"
    Write-Host "[launch_code] Remember: keep the bridge daemon running!"
    Push-Location $WorktreeDir
    try {
        claude --permission-mode default `
            --remote-control $SessionName `
            --settings (Join-Path $ConfigDir 'settings.json') `
            --strict-mcp-config `
            --mcp-config (Join-Path $ConfigDir 'mcp.json') `
            --dangerously-load-development-channels server:watch-channel
    } finally {
        Pop-Location
    }
} finally {
    Remove-Item -Recurse -Force $ConfigDir -ErrorAction SilentlyContinue
}

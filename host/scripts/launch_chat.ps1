# Launch ultrafast isolated Goal A (Chat Restricted mode) Claude Code in an empty directory
# with ZERO built-in tools (`--restricted --tools ""`), fast `--effort low`, scoped `--settings`,
# and ONLY the watch-channel reply tool. `--tools=` passes the empty tool list in every PowerShell
# version (Windows PowerShell 5.1 silently drops a bare "" argument to native programs).
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Python = if ($env:CLAUDE_WATCH_PYTHON) { $env:CLAUDE_WATCH_PYTHON } else { Join-Path $RepoRoot '.venv\Scripts\python.exe' }
if (-not (Test-Path $Python)) { throw "[launch_chat] Install the venv first ($Python missing)." }

$ChatDir = if ($env:CLAUDE_WATCH_CHAT_DIR) { $env:CLAUDE_WATCH_CHAT_DIR } else { Join-Path $HOME 'claude-watch-chat-empty' }
New-Item -ItemType Directory -Force $ChatDir | Out-Null
# No trailing "\": PowerShell 5.1 would pass "C:\a b\" to native programs, which read \" as a literal quote.
$ChatDir = (Resolve-Path -LiteralPath $ChatDir).Path.TrimEnd('\')

# %TEMP% is already private to this user; the folder is removed when claude exits.
$ConfigDir = Join-Path $env:TEMP ("claude-watch-chat-{0}-{1}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $PID)
New-Item -ItemType Directory $ConfigDir | Out-Null
try {
    & $Python -I -m claude_watch.session_config chat $ConfigDir $ChatDir
    if ($LASTEXITCODE -ne 0) { throw "[launch_chat] Failed to write session config." }

    $Model = if ($env:CLAUDE_WATCH_CHAT_MODEL) { $env:CLAUDE_WATCH_CHAT_MODEL } else { 'claude-sonnet-5-5' }
    $Effort = if ($env:CLAUDE_WATCH_CHAT_EFFORT) { $env:CLAUDE_WATCH_CHAT_EFFORT } else { 'low' }
    $env:DISABLE_AUTOUPDATER = '1'
    Write-Host "[launch_chat] Starting fast locked-down Chat (Restricted) session in: $ChatDir"
    Push-Location $ChatDir
    try {
        claude --model $Model `
            --effort $Effort `
            --restricted `
            '--tools=' `
            --permission-mode default `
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

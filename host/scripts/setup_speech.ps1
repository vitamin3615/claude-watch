# Download the compact Piper voice model (~63 MB) into %USERPROFILE%\.claude-watch\voices\.
$ErrorActionPreference = 'Stop'

$CwHome = if ($env:CLAUDE_WATCH_HOME) { $env:CLAUDE_WATCH_HOME } else { Join-Path $HOME '.claude-watch' }
$VoiceDir = Join-Path $CwHome 'voices'
$VoiceBase = 'en_US-lessac-medium'
$BaseUrl = 'https://huggingface.co/rhasspy/piper-voices/resolve/v1.0.0/en/en_US/lessac/medium'
New-Item -ItemType Directory -Force $VoiceDir | Out-Null

$Onnx = Join-Path $VoiceDir "$VoiceBase.onnx"
if (-not (Test-Path $Onnx)) {
    Write-Host "[setup_speech] Downloading Piper voice $VoiceBase..."
    curl.exe -fL "$BaseUrl/$VoiceBase.onnx" -o $Onnx
    if ($LASTEXITCODE -ne 0) { throw "[setup_speech] Voice download failed." }
    curl.exe -fL "$BaseUrl/$VoiceBase.onnx.json" -o "$Onnx.json"
    if ($LASTEXITCODE -ne 0) { throw "[setup_speech] Voice config download failed." }
}

Write-Host "[setup_speech] Voice installed at: $Onnx"
Write-Host "[setup_speech] Set before starting the daemon:"
Write-Host "  `$env:CLAUDE_WATCH_PIPER_VOICE = `"$Onnx`""

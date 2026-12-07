# Install a Claude Watch APK on the Galaxy Watch over Wi-Fi (adb Wireless debugging).
# Usage: .\android\install_watch.ps1 [path\to\app.apk]   (or drop an APK on the desktop shortcut)
# Without a path it installs the newest of android\wear\build\outputs\apk\debug\wear-debug.apk and
# ~\Downloads\claude-watch*.apk. On the Watch, turn on Developer options > Wireless debugging (same Wi-Fi as the PC).
# The first run pairs this PC with the Watch; later runs find the Watch on the network by mDNS.
param([string]$Apk)
$ErrorActionPreference = 'Stop'

$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$HOME\Android\Sdk" }
$adb = "$sdk\platform-tools\adb.exe"
if (-not (Test-Path $adb)) { throw "adb not found at $adb. Install Android SDK platform-tools or set ANDROID_HOME." }

function Invoke-Adb {
    # Run adb with the given arguments; return stdout and stderr as one string.
    # Merging stderr keeps Windows PowerShell from turning adb's messages into exceptions.
    $ErrorActionPreference = 'Continue'
    (& $adb @args 2>&1 | ForEach-Object { "$_" }) -join "`n"
}

function Find-Watch {
    # Return the serial of a connected adb device, first connecting to any Wireless-debugging device that
    # mDNS finds on the network. Waits up to 10 s; returns nothing when no device connects.
    for ($i = 0; $i -lt 10; $i++) {
        $serial = ((Invoke-Adb devices) -split "`n" -match "`tdevice$" | Select-Object -First 1) -replace "`t.*"
        if ($serial) { return $serial }
        if ((Invoke-Adb mdns services) -match '_adb-tls-connect\._tcp\.?\s+(\d+\.\d+\.\d+\.\d+:\d+)') {
            Invoke-Adb connect $Matches[1] | Out-Null
        }
        Start-Sleep 1
    }
}

## Pick the APK
if (-not $Apk) {
    $Apk = Get-Item "$PSScriptRoot\wear\build\outputs\apk\debug\wear-debug.apk", "$HOME\Downloads\claude-watch*.apk" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (-not $Apk) { throw "No APK found. Build one with android\build_apks.ps1 or pass a path." }
}
$Apk = (Resolve-Path $Apk).Path
Write-Host "APK: $Apk ($((Get-Item $Apk).LastWriteTime))"

## Connect to the Watch, pairing on first use
Invoke-Adb start-server | Out-Null
$serial = Find-Watch
if (-not $serial) {
    Write-Host "No paired Watch found. On the Watch: Developer options > Wireless debugging > Pair new device."
    $pairAt = Read-Host "IP address & port shown in the pairing dialog"
    $code = Read-Host "Wi-Fi pairing code"
    Write-Host (Invoke-Adb pair $pairAt $code)
    $serial = Find-Watch
}
if (-not $serial) {
    $at = Read-Host "IP address & port shown on the Wireless debugging screen"
    Write-Host (Invoke-Adb connect $at)
    $serial = Find-Watch
}
if (-not $serial) { throw "Could not connect to the Watch. Check that it is on the same Wi-Fi with Wireless debugging on." }

## Install, keeping app data (the Watch's host pairing)
Write-Host "Installing on $serial ..."
$out = Invoke-Adb -s $serial install -r $Apk
Write-Host $out
if ($out -match 'INSTALL_FAILED_UPDATE_INCOMPATIBLE') {
    Write-Host "This APK is signed with a different key than the app on the Watch. Installing it needs an uninstall first," -ForegroundColor Yellow
    Write-Host "which deletes the app's pairing with the host (re-pair with host\scripts\pair_watch.py)." -ForegroundColor Yellow
}
if ($out -match 'INSTALL_FAILED_VERSION_DOWNGRADE') {
    Write-Host "The app on the Watch has a higher versionCode than this APK." -ForegroundColor Yellow
}
if ($out -notmatch '\bSuccess\b') { throw "Install failed." }

$version = (Invoke-Adb -s $serial shell dumpsys package com.claudewatch.watch) -split "`n" -match 'versionName=' | Select-Object -First 1
Write-Host "Installed $($version.Trim()). Turn off Wireless debugging on the Watch to save battery." -ForegroundColor Green

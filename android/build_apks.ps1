# Run shared protocol tests and build the debug Wear OS APK.
# Defaults to the portable toolchain layout: JDK 21 in ~\.local\jdks\jdk-21, Gradle 8.11.1 in
# ~\.local\gradle-8.11.1 and Android SDK 35 in ~\Android\Sdk (override with JAVA_HOME / ANDROID_HOME).
$ErrorActionPreference = 'Stop'

if (-not $env:JAVA_HOME -and (Test-Path "$HOME\.local\jdks\jdk-21")) { $env:JAVA_HOME = "$HOME\.local\jdks\jdk-21" }
if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = "$HOME\Android\Sdk" }
$Gradle = "$HOME\.local\gradle-8.11.1\bin\gradle.bat"
if (-not (Test-Path $Gradle)) { $Gradle = 'gradle' }

# Push/Pop so the caller's shell stays where it was (the README's adb command uses repo-relative paths).
Push-Location $PSScriptRoot
try {
    if (-not (Test-Path local.properties) -and (Test-Path $env:ANDROID_HOME)) {
        "sdk.dir=$($env:ANDROID_HOME -replace '\\', '/')" | Set-Content -Encoding ascii local.properties
    }
    & $Gradle --no-daemon :shared:test :wear:assembleDebug
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code

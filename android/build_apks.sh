#!/usr/bin/env bash
set -euo pipefail
if [[ -z "${JAVA_HOME:-}" && -d "$HOME/.local/jdks/jdk-21" ]]; then
  export JAVA_HOME="$HOME/.local/jdks/jdk-21"
fi
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
if [[ -n "${JAVA_HOME:-}" ]]; then
  export PATH="$JAVA_HOME/bin:$PATH"
fi
if [[ -d "$HOME/.local/gradle-8.11.1/bin" ]]; then
  export PATH="$HOME/.local/gradle-8.11.1/bin:$PATH"
fi
cd "$(dirname "${BASH_SOURCE[0]}")"
if [[ ! -f local.properties && -d "$ANDROID_HOME" ]]; then
  printf 'sdk.dir=%s\n' "$ANDROID_HOME" > local.properties
fi
gradle --no-daemon :shared:test :wear:assembleDebug

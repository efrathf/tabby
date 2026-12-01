#!/usr/bin/env bash
# Builds the shared Go SSH engine into android/app/libs/sshcore.aar.
# Needs: Go, a full JDK 17 (JAVA_HOME), the Android SDK (ANDROID_HOME) and NDK.
set -euo pipefail
cd "$(dirname "$0")/sshcore"
export PATH="$PATH:$(go env GOPATH)/bin"
command -v gomobile >/dev/null || go install golang.org/x/mobile/cmd/gomobile@latest
command -v gobind >/dev/null || go install golang.org/x/mobile/cmd/gobind@latest
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    ANDROID_NDK_HOME="$(ls -d "${ANDROID_HOME:?set ANDROID_HOME}"/ndk/* | sort -V | tail -1)"
    export ANDROID_NDK_HOME
fi
go test ./...
mkdir -p ../../android/app/libs
gomobile bind -target=android/arm64,android/arm,android/amd64 -androidapi 23 \
    -ldflags="-s -w" -trimpath -o ../../android/app/libs/sshcore.aar .
rm -f ../../android/app/libs/sshcore-sources.jar
echo "built android/app/libs/sshcore.aar"

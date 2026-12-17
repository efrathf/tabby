#!/usr/bin/env bash
# Builds the shared Go SSH engine into android/app/libs/sshcore.aar.
# Needs: Go, a full JDK 17 (JAVA_HOME), the Android SDK (ANDROID_HOME) and NDK.
set -euo pipefail
cd "$(dirname "$0")/sshcore"
tool_bin="$(go env GOBIN)"
export PATH="${tool_bin:-$(go env GOPATH)/bin}:$PATH"
go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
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

#!/usr/bin/env bash
# Builds the shared Go SSH engine into ios/App/Sshcore.xcframework (run on a Mac with Xcode).
set -euo pipefail
cd "$(dirname "$0")/sshcore"
export PATH="$PATH:$(go env GOPATH)/bin"
command -v gomobile >/dev/null || go install golang.org/x/mobile/cmd/gomobile@latest
command -v gobind >/dev/null || go install golang.org/x/mobile/cmd/gobind@latest
go test ./...
gomobile bind -target=ios,iossimulator -iosversion 13.0 \
    -ldflags="-s -w" -trimpath -o ../../ios/App/Sshcore.xcframework .
echo "built ios/App/Sshcore.xcframework"

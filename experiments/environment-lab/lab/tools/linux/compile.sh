#!/bin/sh
set -eu
here=$(CDPATH='' cd "$(dirname "$0")" && pwd)
dest="$1"
mkdir -p "$dest"
xcrun swiftc -swift-version 5 -parse-as-library -target arm64-apple-macos14.0 -warnings-as-errors -O "$here/Boot.swift" -o "$dest/boot"
printf '%s' '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>' > "$dest/boot.entitlements"
codesign --force --sign - --entitlements "$dest/boot.entitlements" "$dest/boot"
codesign --verify --strict "$dest/boot"

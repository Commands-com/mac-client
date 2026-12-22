#!/bin/bash
set -euo pipefail

PACKAGE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${COMMANDS_BUILD_DIR:-$PACKAGE_DIR/.build}"
OUTPUT_DIR="${COMMANDS_OUTPUT_DIR:-$PACKAGE_DIR/out}"
APP_PATH="$OUTPUT_DIR/Commands Menu.app"

swift build --package-path "$PACKAGE_DIR" --scratch-path "$BUILD_DIR" -c release --product CommandsMenu -debug-info-format none
BIN_DIR="$(swift build --package-path "$PACKAGE_DIR" --scratch-path "$BUILD_DIR" -c release --show-bin-path)"
mkdir -p "$APP_PATH/Contents/MacOS" "$APP_PATH/Contents/Resources"
cp "$BIN_DIR/CommandsMenu" "$APP_PATH/Contents/MacOS/CommandsMenu"
cp "$PACKAGE_DIR/Resources/Info.plist" "$APP_PATH/Contents/Info.plist"
cp "$PACKAGE_DIR/Resources/AppIcon.icns" "$APP_PATH/Contents/Resources/AppIcon.icns"
codesign --force --sign "${COMMANDS_SIGNING_IDENTITY:--}" --options runtime "$APP_PATH"
codesign --verify --strict "$APP_PATH"
printf 'Built %s\n' "$APP_PATH"

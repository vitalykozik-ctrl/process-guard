#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="$ROOT_DIR/build/ProcessGuard.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"
ASSETS_DIR="$ROOT_DIR/assets"
INSTALL_DIR="$HOME/Applications"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

echo "Сборка ProcessGuard..."
swiftc \
  -O \
  -framework AppKit \
  -framework SwiftUI \
  -framework Foundation \
  "$ROOT_DIR/src/main.swift" \
  -o "$MACOS_DIR/ProcessGuard"

cp "$ROOT_DIR/Info.plist" "$CONTENTS_DIR/Info.plist"
chmod +x "$MACOS_DIR/ProcessGuard"

# Поддержка пользовательской иконки из assets/
if [[ -f "$ASSETS_DIR/icon.png" ]]; then
  echo "Встраивание иконки из assets/icon.png..."
  ICONSET="$ROOT_DIR/build/AppIcon.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$ASSETS_DIR/icon.png" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "$sz2" "$sz2" "$ASSETS_DIR/icon.png" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$RESOURCES_DIR/AppIcon.icns"
  rm -rf "$ICONSET"
  /usr/libexec/PlistBuddy -c "Delete :CFBundleIconFile" "$CONTENTS_DIR/Info.plist" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$CONTENTS_DIR/Info.plist"
elif [[ -f "$ASSETS_DIR/AppIcon.icns" ]]; then
  echo "Встраивание иконки из assets/AppIcon.icns..."
  cp "$ASSETS_DIR/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"
  /usr/libexec/PlistBuddy -c "Delete :CFBundleIconFile" "$CONTENTS_DIR/Info.plist" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$CONTENTS_DIR/Info.plist"
fi

# Локальная ad-hoc подпись, чтобы macOS не ругался на бандл
codesign --force --deep --sign - "$APP_DIR"

mkdir -p "$INSTALL_DIR"
rm -rf "$INSTALL_DIR/ProcessGuard.app"
cp -R "$APP_DIR" "$INSTALL_DIR/ProcessGuard.app"

echo "Готово:"
echo "  $APP_DIR"
echo "  $INSTALL_DIR/ProcessGuard.app"

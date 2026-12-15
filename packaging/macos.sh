#!/bin/sh
# Evrensel (arm64 + x86_64) SignMate.app ve .dmg üretir.
# Kullanım: packaging/macos.sh <sürüm>   (her iki hedef önceden derlenmiş olmalı)
set -eu
cd "$(dirname "$0")/.."
V=$1
APP=dist/dmg/SignMate.app
rm -rf dist/dmg dist/icon.iconset
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" dist/icon.iconset

lipo -create -output "$APP/Contents/MacOS/signmate" \
  target/aarch64-apple-darwin/release/signmate target/x86_64-apple-darwin/release/signmate

for s in 16 32 128 256; do
  sips -z $s $s assets/icon.png --out "dist/icon.iconset/icon_${s}x${s}.png" >/dev/null
done
iconutil -c icns dist/icon.iconset -o "$APP/Contents/Resources/icon.icns"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>SignMate</string>
  <key>CFBundleIdentifier</key><string>io.github.signmate</string>
  <key>CFBundleExecutable</key><string>signmate</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$V</string>
  <key>CFBundleVersion</key><string>$V</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSBluetoothAlwaysUsageDescription</key>
  <string>Bluetooth imza token'larını ve kart okuyucuları bulmak için.</string>
</dict></plist>
EOF

# Geliştirici kimliği olmadan yalnızca ad-hoc imza; Gatekeeper ilk açılışta uyarır.
codesign --force --sign - "$APP"
hdiutil create -volname SignMate -srcfolder dist/dmg -ov -format UDZO "dist/SignMate-$V-macos-universal.dmg"

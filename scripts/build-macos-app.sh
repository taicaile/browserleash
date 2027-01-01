#!/usr/bin/env bash
set -euo pipefail

# Build BrowserLeash.app via Wails and preserve the full 10-frame Apple HIG iconfile.icns
# (including native 16x16, 32x32, 128x128, 256x256, 512x512 and all @2x frames).
# Wails v2 regenerates a 5-frame @2x-only icns from appicon.png during packaging, so we
# restore desktop/build/darwin/iconfile.icns and re-sign ad-hoc before finishing.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DESKTOP_DIR="${ROOT_DIR}/desktop"
APP_PATH="${DESKTOP_DIR}/build/bin/BrowserLeash.app"
WAILS_BIN="${WAILS_BIN:-$(command -v wails || echo "${HOME}/go/bin/wails")}"

if [[ ! -x "${WAILS_BIN}" ]]; then
  echo "error: wails CLI not found (set WAILS_BIN or install github.com/wailsapp/wails/v2/cmd/wails)" >&2
  exit 1
fi

(
  cd "${DESKTOP_DIR}"
  "${WAILS_BIN}" build -s "$@"
)

cp "${DESKTOP_DIR}/build/darwin/iconfile.icns" "${APP_PATH}/Contents/Resources/iconfile.icns"

VERIFY_DIR="$(mktemp -d)"
trap 'rm -rf "${VERIFY_DIR}"' EXIT
iconutil -c iconset "${APP_PATH}/Contents/Resources/iconfile.icns" -o "${VERIFY_DIR}/app.iconset"

REQUIRED_FRAMES=(
  icon_16x16.png
  icon_16x16@2x.png
  icon_32x32.png
  icon_32x32@2x.png
  icon_128x128.png
  icon_128x128@2x.png
  icon_256x256.png
  icon_256x256@2x.png
  icon_512x512.png
  icon_512x512@2x.png
)
for frame in "${REQUIRED_FRAMES[@]}"; do
  if [[ ! -s "${VERIFY_DIR}/app.iconset/${frame}" ]]; then
    echo "error: missing required ICNS frame ${frame} in ${APP_PATH}/Contents/Resources/iconfile.icns" >&2
    exit 1
  fi
done

if [[ "${SKIP_ADHOC_SIGN:-0}" != "1" ]]; then
  codesign --force --deep --sign - "${APP_PATH}"
  codesign --verify --strict "${APP_PATH}"
fi

plutil -lint "${APP_PATH}/Contents/Info.plist"
echo "OK: Built ${APP_PATH} with all 10 ICNS frames verified."

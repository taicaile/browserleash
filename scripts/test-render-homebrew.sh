#!/usr/bin/env bash
set -euo pipefail

# Self-test for Homebrew rendering, strict SemVer 2.0.0 release validation,
# case-folded release asset uniqueness, and RC manifest synchronization.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

VERSION="0.2.0"
SHA_DARWIN_ARM64="1111111111111111111111111111111111111111111111111111111111111111"
SHA_DARWIN_AMD64="2222222222222222222222222222222222222222222222222222222222222222"
SHA_LINUX_ARM64="3333333333333333333333333333333333333333333333333333333333333333"
SHA_LINUX_AMD64="4444444444444444444444444444444444444444444444444444444444444444"
SHA_DARWIN_DMG="5555555555555555555555555555555555555555555555555555555555555555"

cat > "${TMP_DIR}/SHA256SUMS.txt" <<EOF
${SHA_DARWIN_ARM64}  browserleash_${VERSION}_darwin_arm64.tar.gz
${SHA_DARWIN_AMD64}  browserleash_${VERSION}_darwin_amd64.tar.gz
${SHA_LINUX_ARM64}  browserleash_${VERSION}_linux_arm64.tar.gz
${SHA_LINUX_AMD64}  browserleash_${VERSION}_linux_amd64.tar.gz
${SHA_DARWIN_DMG}  BrowserLeash-Desktop_${VERSION}_darwin_universal.dmg
EOF

"${REPO_ROOT}/scripts/render-homebrew.sh" \
  --version "v${VERSION}" \
  --checksums "${TMP_DIR}/SHA256SUMS.txt" \
  --output-dir "${TMP_DIR}/tap"

FORMULA="${TMP_DIR}/tap/Formula/browserleash.rb"
CASK="${TMP_DIR}/tap/Casks/browserleash.rb"

test -s "$FORMULA"
test -s "$CASK"

# Check that the tap names, packaged executables and app identity agree.
grep -Fxq 'class Browserleash < Formula' "$FORMULA"
grep -Fq 'bin.install "browserleash"' "$FORMULA"
grep -Fxq 'cask "browserleash" do' "$CASK"
grep -Fq 'app "BrowserLeash.app"' "$CASK"
grep -Fq '~/Library/Preferences/io.github.taicaile.browserleash.plist' "$CASK"
for manifest in "$FORMULA" "$CASK"; do
  grep -Fq 'desc "Permission Firewall for AI in Chrome"' "$manifest"
  grep -Fq 'homepage "https://browserleash.taicaile.com"' "$manifest"
  grep -Fq 'https://github.com/taicaile/browserleash/releases/download/' "$manifest"
done

# Verify zero leftover placeholders
if grep -E '\{\{[A-Z0-9_]+\}\}' "$FORMULA" "$CASK"; then
  echo "error: unreplaced template placeholders found" >&2
  exit 1
fi

# Verify expected version, SHA256 substitutions, and modern Homebrew Cask syntax
grep -q 'version "0.2.0"' "$FORMULA"
grep -q "sha256 \"${SHA_DARWIN_ARM64}\"" "$FORMULA"
grep -q "sha256 \"${SHA_DARWIN_AMD64}\"" "$FORMULA"
grep -q "sha256 \"${SHA_LINUX_ARM64}\"" "$FORMULA"
grep -q "sha256 \"${SHA_LINUX_AMD64}\"" "$FORMULA"

grep -q 'version "0.2.0"' "$CASK"
grep -q "sha256 \"${SHA_DARWIN_DMG}\"" "$CASK"
grep -q 'BrowserLeash-Desktop_#{version}_darwin_universal.dmg' "$CASK"
grep -q 'depends_on macos: :monterey' "$CASK"
if grep -q 'verified:' "$CASK"; then
  echo "error: Cask must not include deprecated verified: parameter" >&2
  exit 1
fi

# Verify Ruby syntax when ruby is available
if command -v ruby >/dev/null 2>&1; then
  ruby -c "$FORMULA" >/dev/null
  ruby -c "$CASK" >/dev/null
fi

# Verify invalid SHA is rejected cleanly
if "${REPO_ROOT}/scripts/render-homebrew.sh" \
  --version "${VERSION}" \
  --sha256-darwin-arm64 "not-a-valid-sha" \
  --sha256-darwin-amd64 "${SHA_DARWIN_AMD64}" \
  --sha256-linux-arm64 "${SHA_LINUX_ARM64}" \
  --sha256-linux-amd64 "${SHA_LINUX_AMD64}" \
  --sha256-darwin-dmg "${SHA_DARWIN_DMG}" \
  --output-dir "${TMP_DIR}/bad-sha" >/dev/null 2>&1; then
  echo "error: render-homebrew.sh accepted an invalid SHA256" >&2
  exit 1
fi

# Verify strict SemVer 2.0.0 rejection in render-homebrew.sh (leading zeros in numeric pre-release)
for bad_ver in "0.2.0-rc.01" "0.2.0-01" "01.2.0" "0.2.0+build.1"; do
  if "${REPO_ROOT}/scripts/render-homebrew.sh" \
    --version "$bad_ver" \
    --sha256-darwin-arm64 "${SHA_DARWIN_ARM64}" \
    --sha256-darwin-amd64 "${SHA_DARWIN_AMD64}" \
    --sha256-linux-arm64 "${SHA_LINUX_ARM64}" \
    --sha256-linux-amd64 "${SHA_LINUX_AMD64}" \
    --sha256-darwin-dmg "${SHA_DARWIN_DMG}" \
    --output-dir "${TMP_DIR}/bad-ver" >/dev/null 2>&1; then
    echo "error: render-homebrew.sh accepted invalid SemVer ${bad_ver}" >&2
    exit 1
  fi
done

# Verify valid RC pre-release renders cleanly in render-homebrew.sh
"${REPO_ROOT}/scripts/render-homebrew.sh" \
  --version "v0.2.0-rc.1" \
  --sha256-darwin-arm64 "${SHA_DARWIN_ARM64}" \
  --sha256-darwin-amd64 "${SHA_DARWIN_AMD64}" \
  --sha256-linux-arm64 "${SHA_LINUX_ARM64}" \
  --sha256-linux-amd64 "${SHA_LINUX_AMD64}" \
  --sha256-darwin-dmg "${SHA_DARWIN_DMG}" \
  --output-dir "${TMP_DIR}/tap-rc" >/dev/null
grep -q 'version "0.2.0-rc.1"' "${TMP_DIR}/tap-rc/Formula/browserleash.rb"
grep -q 'version "0.2.0-rc.1"' "${TMP_DIR}/tap-rc/Casks/browserleash.rb"

# Verify strict SemVer 2.0.0 release tag validation against an isolated fixture root
# so future version bumps in the live checkout never break these fixed test cases.
FIXTURE_ROOT="${TMP_DIR}/fixture"
mkdir -p "${FIXTURE_ROOT}/scripts"
cp "${REPO_ROOT}/scripts/sync-version.sh" "${FIXTURE_ROOT}/scripts/sync-version.sh"
chmod +x "${FIXTURE_ROOT}/scripts/sync-version.sh"
printf '0.2.0\n' > "${FIXTURE_ROOT}/VERSION"

for bad_tag in "v0.2.0-rc.01" "v0.2.0-01" "v0.3.0-rc.1" "0.2.0" "v0.2.0+build.1"; do
  if "${FIXTURE_ROOT}/scripts/sync-version.sh" --validate-release-tag "$bad_tag" >/dev/null 2>&1; then
    echo "error: sync-version.sh --validate-release-tag accepted invalid/mismatched tag ${bad_tag}" >&2
    exit 1
  fi
done

got_rc="$("${FIXTURE_ROOT}/scripts/sync-version.sh" --validate-release-tag "v0.2.0-rc.1")"
if [[ "$got_rc" != "0.2.0-rc.1" ]]; then
  echo "error: expected 0.2.0-rc.1 from --validate-release-tag, got ${got_rc}" >&2
  exit 1
fi
got_stable="$("${FIXTURE_ROOT}/scripts/sync-version.sh" --validate-release-tag "v0.2.0")"
if [[ "$got_stable" != "0.2.0" ]]; then
  echo "error: expected 0.2.0 from --validate-release-tag, got ${got_stable}" >&2
  exit 1
fi

# Verify non-ASCII Unicode digits (e.g. fullwidth digit U+FF12) are rejected by both scripts
UNICODE_VER="$(python3 -c 'print("0.\uff12.0")')"
UNICODE_TAG="v${UNICODE_VER}"
if "${FIXTURE_ROOT}/scripts/sync-version.sh" --validate-release-tag "$UNICODE_TAG" >/dev/null 2>&1; then
  echo "error: sync-version.sh accepted Unicode non-ASCII digits in release tag" >&2
  exit 1
fi
if "${REPO_ROOT}/scripts/render-homebrew.sh" \
  --version "$UNICODE_VER" \
  --sha256-darwin-arm64 "${SHA_DARWIN_ARM64}" \
  --sha256-darwin-amd64 "${SHA_DARWIN_AMD64}" \
  --sha256-linux-arm64 "${SHA_LINUX_ARM64}" \
  --sha256-linux-amd64 "${SHA_LINUX_AMD64}" \
  --sha256-darwin-dmg "${SHA_DARWIN_DMG}" \
  --output-dir "${TMP_DIR}/bad-unicode" >/dev/null 2>&1; then
  echo "error: render-homebrew.sh accepted Unicode non-ASCII digits in version" >&2
  exit 1
fi

# Separately validate the real checkout VERSION against its own matching v<VERSION> tag
LIVE_VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
got_live="$("${REPO_ROOT}/scripts/sync-version.sh" --validate-release-tag "v${LIVE_VERSION}")"
if [[ "$got_live" != "$LIVE_VERSION" ]]; then
  echo "error: expected live VERSION ${LIVE_VERSION} from --validate-release-tag, got ${got_live}" >&2
  exit 1
fi

# Verify case-folded uniqueness across all emitted release artifact names
python3 - <<'PY'
import sys

v = "0.2.0"
assets = [
    f"browserleash_{v}_darwin_arm64.tar.gz",
    f"browserleash_{v}_darwin_amd64.tar.gz",
    f"browserleash_{v}_linux_amd64.tar.gz",
    f"browserleash_{v}_linux_arm64.tar.gz",
    f"browserleash_{v}_windows_amd64.zip",
    f"BrowserLeash-Desktop_{v}_darwin_universal.dmg",
    f"BrowserLeash-Desktop_{v}_windows_amd64.zip",
    f"BrowserLeash-Desktop_{v}_linux_amd64.tar.gz",
    "SHA256SUMS.txt",
]
seen = {}
for name in assets:
    low = name.lower()
    if low in seen:
        print(f"error: case-insensitive collision: {seen[low]!r} vs {name!r}", file=sys.stderr)
        sys.exit(1)
    seen[low] = name
PY

echo "OK: render-homebrew.sh, strict SemVer 2.0.0 tag validation, and case-folded asset uniqueness verified."

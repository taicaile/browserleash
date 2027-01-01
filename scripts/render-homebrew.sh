#!/usr/bin/env bash
set -euo pipefail

# Renders the Homebrew Formula (Formula/browserleash.rb) and Cask (Casks/browserleash.rb)
# from packaging/homebrew/*.tmpl using either a SHA256SUMS.txt file or explicit SHA256 flags.
#
# Usage:
#   ./scripts/render-homebrew.sh --version 0.2.0 --checksums SHA256SUMS.txt --output-dir ./tap
#   ./scripts/render-homebrew.sh --version 0.2.0 \
#     --sha256-darwin-arm64 <hex> \
#     --sha256-darwin-amd64 <hex> \
#     --sha256-linux-arm64 <hex> \
#     --sha256-linux-amd64 <hex> \
#     --sha256-darwin-dmg <hex> \
#     --output-dir ./tap

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION=""
CHECKSUMS_FILE=""
OUTPUT_DIR=""
SHA_DARWIN_ARM64=""
SHA_DARWIN_AMD64=""
SHA_LINUX_ARM64=""
SHA_LINUX_AMD64=""
SHA_DARWIN_DMG=""

usage() {
  sed -n '4,16p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --checksums)
      CHECKSUMS_FILE="${2:-}"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="${2:-}"
      shift 2
      ;;
    --sha256-darwin-arm64)
      SHA_DARWIN_ARM64="${2:-}"
      shift 2
      ;;
    --sha256-darwin-amd64)
      SHA_DARWIN_AMD64="${2:-}"
      shift 2
      ;;
    --sha256-linux-arm64)
      SHA_LINUX_ARM64="${2:-}"
      shift 2
      ;;
    --sha256-linux-amd64)
      SHA_LINUX_AMD64="${2:-}"
      shift 2
      ;;
    --sha256-darwin-dmg)
      SHA_DARWIN_DMG="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  if [[ -f "${REPO_ROOT}/VERSION" ]]; then
    VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
  else
    echo "error: --version is required when root VERSION file is absent" >&2
    exit 2
  fi
fi

# Strip optional leading "v" so URLs (v#{version}) never double-prefix.
VERSION="${VERSION#v}"

if [[ -z "$OUTPUT_DIR" ]]; then
  echo "error: --output-dir is required" >&2
  exit 2
fi

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "error: python3 (or python) is required to run render-homebrew.sh" >&2
  exit 1
fi

"$PYTHON_BIN" - \
  "$REPO_ROOT" \
  "$VERSION" \
  "$CHECKSUMS_FILE" \
  "$OUTPUT_DIR" \
  "$SHA_DARWIN_ARM64" \
  "$SHA_DARWIN_AMD64" \
  "$SHA_LINUX_ARM64" \
  "$SHA_LINUX_AMD64" \
  "$SHA_DARWIN_DMG" <<'PY'
import os
import re
import sys

(
    repo_root,
    version,
    checksums_file,
    output_dir,
    sha_darwin_arm64,
    sha_darwin_amd64,
    sha_linux_arm64,
    sha_linux_amd64,
    sha_darwin_dmg,
) = sys.argv[1:10]

# Strict SemVer 2.0.0 validation matching scripts/sync-version.sh and internal/updater:
# rejects leading zeros in numeric core and pre-release identifiers (e.g. 0.2.0-rc.01, 0.2.0-01).
strict_semver_re = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?$",
    re.ASCII,
)
if not strict_semver_re.match(version):
    print(
        f"error: invalid strict SemVer 2.0.0 version {version!r} "
        "(expected MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-prerelease with no leading zeros in numeric identifiers)",
        file=sys.stderr,
    )
    sys.exit(1)

checksum_map = {}
if checksums_file:
    if not os.path.isfile(checksums_file):
        print(f"error: checksums file not found: {checksums_file}", file=sys.stderr)
        sys.exit(1)
    with open(checksums_file, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                print(f"error: malformed checksum line {line_no} in {checksums_file}", file=sys.stderr)
                sys.exit(1)
            digest = parts[0].lower()
            filename = os.path.basename(parts[-1].lstrip("*"))
            checksum_map[filename] = digest

# The first public DMG supports Apple silicon only. Automated builds produce
# universal images, including dry runs at the same version.
arm_dmg = "BrowserLeash-#{version}-arm64.dmg"
universal_dmg = "BrowserLeash-Desktop_#{version}_darwin_universal.dmg"
arm_only = (
    f"BrowserLeash-{version}-arm64.dmg" in checksum_map
    if checksums_file else version == "0.1.3"
)
dmg_filename = arm_dmg if arm_only else universal_dmg

expected_files = {
    "SHA256_DARWIN_ARM64": (sha_darwin_arm64, f"browserleash_{version}_darwin_arm64.tar.gz"),
    "SHA256_DARWIN_AMD64": (sha_darwin_amd64, f"browserleash_{version}_darwin_amd64.tar.gz"),
    "SHA256_LINUX_ARM64": (sha_linux_arm64, f"browserleash_{version}_linux_arm64.tar.gz"),
    "SHA256_LINUX_AMD64": (sha_linux_amd64, f"browserleash_{version}_linux_amd64.tar.gz"),
    "SHA256_DARWIN_DMG": (sha_darwin_dmg, dmg_filename.replace("#{version}", version)),
}

sha_re = re.compile(r"^[0-9a-f]{64}$")
replacements = {
    "VERSION": version,
    "DMG_FILENAME": dmg_filename,
    "DMG_ARCH": "  depends_on arch: :arm64\n" if arm_only else "",
}
for key, (explicit_val, asset_name) in expected_files.items():
    val = explicit_val.strip().lower() if explicit_val else checksum_map.get(asset_name, "")
    if not val:
        print(
            f"error: missing SHA256 for {key} (expected asset {asset_name!r} in --checksums or explicit flag)",
            file=sys.stderr,
        )
        sys.exit(1)
    if not sha_re.match(val):
        print(f"error: invalid SHA256 for {key}: {val!r} (expected 64 lowercase hex chars)", file=sys.stderr)
        sys.exit(1)
    replacements[key] = val


def render_template(src_rel: str, dst_rel: str):
    src_path = os.path.join(repo_root, src_rel)
    if not os.path.isfile(src_path):
        print(f"error: template not found: {src_path}", file=sys.stderr)
        sys.exit(1)
    with open(src_path, "r", encoding="utf-8") as f:
        content = f.read()

    for placeholder, value in replacements.items():
        content = content.replace(f"{{{{{placeholder}}}}}", value)

    leftover = re.findall(r"\{\{[A-Z0-9_]+\}\}", content)
    if leftover:
        print(f"error: unreplaced placeholders in {src_rel}: {leftover}", file=sys.stderr)
        sys.exit(1)

    dst_path = os.path.join(output_dir, dst_rel)
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    with open(dst_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    return dst_path


formula_out = render_template(
    "packaging/homebrew/browserleash.rb.tmpl",
    os.path.join("Formula", "browserleash.rb"),
)
cask_out = render_template(
    "packaging/homebrew/Casks/browserleash.rb.tmpl",
    os.path.join("Casks", "browserleash.rb"),
)

print(f"Rendered Homebrew manifests for v{version}:")
print(f"  - {formula_out}")
print(f"  - {cask_out}")
PY

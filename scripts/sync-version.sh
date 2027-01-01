#!/usr/bin/env bash
set -euo pipefail

# Synchronizes or verifies the BrowserLeash version from the root VERSION file
# across all Go, Wails, npm, macOS Info.plist, and Windows manifest files, and
# provides strict SemVer 2.0.0 release tag validation shared by release workflows.
#
# Usage:
#   ./scripts/sync-version.sh                          # Sync all targets from root VERSION
#   ./scripts/sync-version.sh --check                  # Verify all targets match root VERSION (exit 1 on drift)
#   ./scripts/sync-version.sh --validate-release-tag <vX.Y.Z[-rc.N]>
#                                                      # Validate strict SemVer 2.0.0 tag & VERSION alignment

MODE="sync"
VALIDATE_TAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      MODE="check"
      shift
      ;;
    --validate-release-tag)
      MODE="validate-tag"
      VALIDATE_TAG="${2:-}"
      if [[ -z "$VALIDATE_TAG" ]]; then
        echo "error: --validate-release-tag requires a tag argument (e.g. v0.2.0 or v0.2.0-rc.1)" >&2
        exit 2
      fi
      shift 2
      ;;
    -h|--help)
      sed -n '4,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      echo "usage: $0 [--check | --validate-release-tag <tag>]" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "error: python3 (or python) is required to run sync-version.sh" >&2
  exit 1
fi

"$PYTHON_BIN" - "$REPO_ROOT" "$MODE" "$VALIDATE_TAG" <<'PY'
import json
import os
import re
import sys

repo_root = sys.argv[1]
mode = sys.argv[2]
validate_tag = sys.argv[3]

# Strict SemVer 2.0.0 regex (matching internal/updater/updater.go):
# - Rejects leading zeros in MAJOR, MINOR, PATCH
# - Rejects leading zeros in numeric pre-release identifiers (e.g. 0.2.0-01, 0.2.0-rc.01)
# - Allows alphanumeric pre-release identifiers starting with digits (e.g. 0.2.0-0a)
STRICT_SEMVER_NO_BUILD_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?$",
    re.ASCII,
)

version_file = os.path.join(repo_root, "VERSION")
if not os.path.isfile(version_file):
    print(f"error: missing root VERSION file at {version_file}", file=sys.stderr)
    sys.exit(1)

with open(version_file, "r", encoding="utf-8") as f:
    raw_version = f.read().strip()

m = STRICT_SEMVER_NO_BUILD_RE.match(raw_version)
if not m:
    print(
        f"error: VERSION file contains invalid strict SemVer 2.0.0 {raw_version!r} "
        "(expected MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-prerelease without leading 'v' "
        "or leading zeros in numeric identifiers, e.g. 0.2.0 or 0.3.0-rc.1)",
        file=sys.stderr,
    )
    sys.exit(1)

base_version = f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
full_version = raw_version
file_is_prerelease = m.group(4) is not None

if mode == "validate-tag":
    tag = validate_tag.strip()
    if not tag.startswith("v"):
        print(
            f"error: release tag {tag!r} must start with 'v' (e.g. v0.2.0 or v0.2.0-rc.1)",
            file=sys.stderr,
        )
        sys.exit(1)
    tag_version = tag[1:]
    tm = STRICT_SEMVER_NO_BUILD_RE.match(tag_version)
    if not tm:
        print(
            f"error: release tag {tag!r} is not valid strict SemVer 2.0.0 "
            "(leading zeros in numeric identifiers such as -rc.01 or -01 are forbidden)",
            file=sys.stderr,
        )
        sys.exit(1)

    tag_base = f"{tm.group(1)}.{tm.group(2)}.{tm.group(3)}"
    tag_is_prerelease = tm.group(4) is not None

    # Stable tags must match VERSION exactly.
    # Pre-release tags (-rc.N, etc.) must either match VERSION exactly or match a stable
    # VERSION equal to the pre-release base (MAJOR.MINOR.PATCH).
    if tag_version == full_version:
        pass
    elif tag_is_prerelease and not file_is_prerelease and tag_base == full_version:
        pass
    else:
        print(
            f"error: release tag {tag!r} ({tag_version}) does not align with root VERSION ({full_version})",
            file=sys.stderr,
        )
        sys.exit(1)

    print(tag_version)
    sys.exit(0)

check_only = mode == "check"
drift = []
updated = []


def apply_text_update(rel_path: str, transform):
    abs_path = os.path.join(repo_root, rel_path)
    if not os.path.isfile(abs_path):
        drift.append(f"{rel_path}: file not found")
        return
    with open(abs_path, "r", encoding="utf-8") as f:
        original = f.read()
    new_content, desc = transform(original)
    if new_content != original:
        if check_only:
            drift.append(f"{rel_path}: {desc}")
        else:
            with open(abs_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(new_content)
            updated.append(f"{rel_path}: {desc}")


# 1. internal/version/version.go
def sync_go_version(content: str):
    pattern = re.compile(r'(^\s*(?:var\s+)?Version\s*=\s*")([^"]+)(")', re.MULTILINE)
    match = pattern.search(content)
    if not match:
        raise RuntimeError("could not locate Version assignment in internal/version/version.go")
    current = match.group(2)
    if current == full_version:
        return content, "in sync"
    new_content = pattern.sub(rf"\g<1>{full_version}\g<3>", content, count=1)
    return new_content, f"expected Version={full_version!r}, found {current!r}"


# 2. desktop/wails.json (info.productVersion)
def sync_wails_json(content: str):
    data = json.loads(content)
    current = data.get("info", {}).get("productVersion")
    if current == full_version:
        return content, "in sync"
    pattern = re.compile(r'("productVersion"\s*:\s*")([^"]+)(")')
    if not pattern.search(content):
        raise RuntimeError("could not locate info.productVersion in desktop/wails.json")
    new_content = pattern.sub(rf"\g<1>{full_version}\g<3>", content, count=1)
    return new_content, f"expected info.productVersion={full_version!r}, found {current!r}"


# 3. desktop/frontend/package.json (root version)
def sync_package_json(content: str):
    data = json.loads(content)
    current = data.get("version")
    if current == full_version:
        return content, "in sync"
    pattern = re.compile(r'(^  "version"\s*:\s*")([^"]+)(")', re.MULTILINE)
    if not pattern.search(content):
        raise RuntimeError("could not locate root version in desktop/frontend/package.json")
    new_content = pattern.sub(rf"\g<1>{full_version}\g<3>", content, count=1)
    return new_content, f"expected version={full_version!r}, found {current!r}"


# 4. desktop/frontend/package-lock.json (root version and packages[""].version)
def sync_package_lock_json(content: str):
    data = json.loads(content)
    root_ver = data.get("version")
    pkg_root_ver = data.get("packages", {}).get("", {}).get("version")
    if root_ver == full_version and pkg_root_ver == full_version:
        return content, "in sync"

    new_content = content
    top_pat = re.compile(r'(^  "version"\s*:\s*")([^"]+)(")', re.MULTILINE)
    if not top_pat.search(new_content):
        raise RuntimeError("could not locate top-level version in package-lock.json")
    new_content = top_pat.sub(rf"\g<1>{full_version}\g<3>", new_content, count=1)

    pkg_pat = re.compile(
        r'("packages"\s*:\s*\{\s*\n\s*""\s*:\s*\{[^{}]*?"version"\s*:\s*")([^"]+)(")',
        re.DOTALL,
    )
    if not pkg_pat.search(new_content):
        raise RuntimeError('could not locate packages[""].version in package-lock.json')
    new_content = pkg_pat.sub(rf"\g<1>{full_version}\g<3>", new_content, count=1)

    return (
        new_content,
        f"expected version={full_version!r} & packages[''].version={full_version!r}, "
        f"found {root_ver!r} & {pkg_root_ver!r}",
    )


# 5. desktop/build/darwin/Info.plist (CFBundleShortVersionString & CFBundleVersion)
def sync_info_plist(content: str):
    new_content = content
    mismatches = []
    for key in ("CFBundleVersion", "CFBundleShortVersionString"):
        pat = re.compile(
            rf"(<key>{key}</key>\s*\n\s*<string>)([^<]+)(</string>)",
            re.MULTILINE,
        )
        match = pat.search(new_content)
        if not match:
            raise RuntimeError(f"could not locate {key} in desktop/build/darwin/Info.plist")
        current = match.group(2).strip()
        if current != base_version:
            mismatches.append(f"{key}={current!r} (expected {base_version!r})")
            new_content = pat.sub(rf"\g<1>{base_version}\g<3>", new_content, count=1)
    if not mismatches:
        return content, "in sync"
    return new_content, "; ".join(mismatches)


# 6. desktop/build/windows/info.json (fixed.file_version & info.0000.ProductVersion)
def sync_windows_info_json(content: str):
    data = json.loads(content)
    fixed_ver = data.get("fixed", {}).get("file_version")
    prod_ver = data.get("info", {}).get("0000", {}).get("ProductVersion")
    if fixed_ver == base_version and prod_ver == full_version:
        return content, "in sync"

    new_content = content
    mismatches = []
    if fixed_ver != base_version:
        pat = re.compile(r'("file_version"\s*:\s*")([^"]+)(")')
        if not pat.search(new_content):
            raise RuntimeError("could not locate fixed.file_version in desktop/build/windows/info.json")
        new_content = pat.sub(rf"\g<1>{base_version}\g<3>", new_content, count=1)
        mismatches.append(f"fixed.file_version={fixed_ver!r} (expected {base_version!r})")
    if prod_ver != full_version:
        pat = re.compile(r'("ProductVersion"\s*:\s*")([^"]+)(")')
        if not pat.search(new_content):
            raise RuntimeError("could not locate info.0000.ProductVersion in desktop/build/windows/info.json")
        new_content = pat.sub(rf"\g<1>{full_version}\g<3>", new_content, count=1)
        mismatches.append(f"info.0000.ProductVersion={prod_ver!r} (expected {full_version!r})")
    return new_content, "; ".join(mismatches)


targets = [
    ("internal/version/version.go", sync_go_version),
    ("desktop/wails.json", sync_wails_json),
    ("desktop/frontend/package.json", sync_package_json),
    ("desktop/frontend/package-lock.json", sync_package_lock_json),
    ("desktop/build/darwin/Info.plist", sync_info_plist),
    ("desktop/build/windows/info.json", sync_windows_info_json),
]

syso_targets = [
    "desktop/rsrc_windows_amd64.syso",
    "desktop/rsrc_windows_arm64.syso",
]


def _read_utf16le_nul(buf: bytes, off: int, limit: int):
    end = off
    while end + 1 < limit:
        if buf[end] == 0 and buf[end + 1] == 0:
            return buf[off:end].decode("utf-16-le"), end + 2
        end += 2
    raise ValueError("unterminated UTF-16LE string in RT_VERSION")


def _parse_version_strings(payload: bytes) -> dict:
    import struct

    def align4(n: int) -> int:
        return (n + 3) & ~3

    def parse_block(off: int, limit: int):
        if off + 6 > limit:
            raise ValueError("truncated version block header")
        w_len, w_val_len, w_type = struct.unpack_from("<HHH", payload, off)
        if w_len < 6 or off + w_len > limit:
            raise ValueError(f"invalid version block wLength={w_len}")
        block_end = off + w_len
        key, pos = _read_utf16le_nul(payload, off + 6, block_end)
        pos = off + align4(pos - off)
        val_byte_len = w_val_len * 2 if w_type == 1 else w_val_len
        if pos + val_byte_len > block_end:
            raise ValueError(f"version block value out of bounds for key={key!r}")
        val_bytes = payload[pos : pos + val_byte_len]
        child_off = off + align4((pos + val_byte_len) - off)
        return key, w_type, val_bytes, child_off, block_end

    root_key, _, _, child_off, root_end = parse_block(0, len(payload))
    if root_key != "VS_VERSION_INFO":
        raise ValueError(f"unexpected root version key {root_key!r}")

    out = {}
    cur = child_off
    while cur < root_end:
        k1, _, _, c1, e1 = parse_block(cur, root_end)
        if k1 == "StringFileInfo":
            tcur = c1
            while tcur < e1:
                _, _, _, c2, e2 = parse_block(tcur, e1)
                scur = c2
                while scur < e2:
                    sk, stype, sval, _, se = parse_block(scur, e2)
                    if stype == 1:
                        decoded = sval.decode("utf-16-le")
                        if decoded.endswith("\x00"):
                            decoded = decoded[:-1]
                        out[sk] = decoded
                    scur = align4(se)
                tcur = align4(e2)
        cur = align4(e1)
    return out


def extract_syso_product_version(rel_path: str):
    import struct

    abs_path = os.path.join(repo_root, rel_path)
    if not os.path.isfile(abs_path):
        return None
    with open(abs_path, "rb") as f:
        raw = f.read()
    if len(raw) < 60:
        return None
    num_sections = struct.unpack_from("<H", raw, 2)[0]
    if num_sections < 1:
        return None
    sec_name = raw[20:28].rstrip(b"\x00").decode("ascii", errors="ignore")
    if sec_name != ".rsrc":
        return None
    size_raw, ptr_raw = struct.unpack_from("<II", raw, 36)
    if ptr_raw + size_raw > len(raw):
        return None
    rsrc = raw[ptr_raw : ptr_raw + size_raw]

    def read_dir(off: int):
        if off + 16 > len(rsrc):
            return []
        named, ids = struct.unpack_from("<HH", rsrc, off + 12)
        entries = []
        for i in range(named + ids):
            eoff = off + 16 + i * 8
            if eoff + 8 > len(rsrc):
                return []
            eid, val = struct.unpack_from("<II", rsrc, eoff)
            entries.append((eid, val & 0x7FFFFFFF, bool(val & 0x80000000)))
        return entries

    for tid, toff, tsub in read_dir(0):
        if tid != 16 or not tsub:
            continue
        for nid, noff, nsub in read_dir(toff):
            if nid != 1 or not nsub:
                continue
            for _, loff, lsub in read_dir(noff):
                if lsub or loff + 16 > len(rsrc):
                    continue
                doff, dsz = struct.unpack_from("<II", rsrc, loff)
                if doff + dsz > len(rsrc):
                    continue
                try:
                    return _parse_version_strings(rsrc[doff : doff + dsz])
                except ValueError:
                    return None
    return None


def expected_syso_version_fields() -> dict:
    info_path = os.path.join(repo_root, "desktop/build/windows/info.json")
    with open(info_path, "r", encoding="utf-8") as f:
        info_data = json.load(f)
    meta = info_data.get("info", {}).get("0000", {})
    product_name = (meta.get("ProductName") or "").strip()
    if not product_name:
        raise RuntimeError("desktop/build/windows/info.json is missing info.0000.ProductName")
    file_ver_parts = [p.strip() for p in base_version.split(".")]
    while len(file_ver_parts) < 4:
        file_ver_parts.append("0")
    file_version_full = ".".join(file_ver_parts[:4])
    return {
        "ProductVersion": full_version,
        "FileVersion": file_version_full,
        "ProductName": product_name,
    }


def syso_field_mismatches(rel_path: str, expected: dict) -> list:
    strings = extract_syso_product_version(rel_path)
    if not isinstance(strings, dict):
        return ["missing or unreadable RT_VERSION StringFileInfo"]
    bad = []
    for key in ("ProductVersion", "FileVersion", "ProductName"):
        got = strings.get(key)
        want = expected[key]
        if got != want:
            bad.append(f"{key}={got!r} (expected {want!r})")
    return bad


try:
    for rel_path, fn in targets:
        apply_text_update(rel_path, fn)

    expected_syso = expected_syso_version_fields()
    syso_drifted = []
    for p in syso_targets:
        mismatches = syso_field_mismatches(p, expected_syso)
        if mismatches:
            syso_drifted.append((p, mismatches))
    if syso_drifted:
        if check_only:
            for p, mismatches in syso_drifted:
                drift.append(f"{p}: RT_VERSION mismatch ({'; '.join(mismatches)})")
        else:
            import subprocess

            desktop_dir = os.path.join(repo_root, "desktop")
            res = subprocess.run(
                ["go", "run", "./scripts/generate_icon.go", "-syso-only"],
                cwd=desktop_dir,
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                raise RuntimeError(
                    f"failed to regenerate Windows .syso files: {res.stderr.strip() or res.stdout.strip()}"
                )
            for p, _ in syso_drifted:
                remaining = syso_field_mismatches(p, expected_syso)
                if remaining:
                    raise RuntimeError(f"regenerated {p} still has RT_VERSION mismatch ({'; '.join(remaining)})")
                updated.append(
                    f"{p}: regenerated RT_VERSION (ProductVersion={expected_syso['ProductVersion']!r}, "
                    f"FileVersion={expected_syso['FileVersion']!r}, ProductName={expected_syso['ProductName']!r})"
                )
except Exception as exc:
    print(f"error: {exc}", file=sys.stderr)
    sys.exit(1)

if check_only:
    if drift:
        print(
            f"Version drift detected (root VERSION={full_version}, base={base_version}):",
            file=sys.stderr,
        )
        for item in drift:
            print(f"  - {item}", file=sys.stderr)
        print("Run ./scripts/sync-version.sh to synchronize all version metadata.", file=sys.stderr)
        sys.exit(1)
    print(
        f"OK: all {len(targets) + len(syso_targets)} version targets match "
        f"VERSION={full_version} (plist/win base={base_version})."
    )
else:
    if updated:
        print(f"Synchronized {len(updated)} file(s) to VERSION={full_version} (plist/win base={base_version}):")
        for item in updated:
            print(f"  - {item}")
    else:
        print(f"Already in sync with VERSION={full_version} (plist/win base={base_version}).")
PY

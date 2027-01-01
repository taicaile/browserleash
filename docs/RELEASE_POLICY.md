# BrowserLeash Versioning, Release, and Update Policy

This document defines the authoritative versioning, release automation, code signing, Homebrew distribution, and zero-telemetry update policy for BrowserLeash.

---

## 1. Versioning Policy

BrowserLeash follows [Semantic Versioning 2.0.0](https://semver.org/) (`vMAJOR.MINOR.PATCH`):

- **Preview Series (`v0.x.y`, starting at `v0.2.0`)**:
  - `0.MINOR.0` increments for user-visible features, desktop UX updates, or CLI/policy schema changes.
  - `0.MINOR.PATCH` increments for bug fixes, security hardening, and compatibility fixes.
- **General Availability (`v1.0.0+`)**:
  - `MAJOR`: breaking CLI, policy YAML, or Control API changes.
  - `MINOR`: backward-compatible features.
  - `PATCH`: backward-compatible bug and security fixes.
- **Pre-Releases (`vX.Y.Z-rc.N`)**:
  - Release candidates use `-rc.1`, `-rc.2`, etc. (for example, `v0.3.0-rc.1`).
  - GitHub Releases marks any tag containing `-` as a **Pre-release**.
  - Stable update checks (Desktop and CLI) ignore pre-releases and drafts.
  - Pre-releases never trigger Homebrew Tap updates.

### Single Source of Truth (`VERSION`)

The root [`VERSION`](../VERSION) file contains the canonical SemVer string without a leading `v` (for example, `0.2.0`). All versioned files are synchronized from `VERSION` via [`scripts/sync-version.sh`](../scripts/sync-version.sh) and enforced in CI and releases via `./scripts/sync-version.sh --check`:

| Target File | Fields Synchronized | Notes |
| --- | --- | --- |
| `internal/version/version.go` | `var Version` | Overridable at link time with `-ldflags -X` alongside `Commit` and `BuildDate` |
| `desktop/wails.json` | `info.productVersion` | Full SemVer string |
| `desktop/frontend/package.json` | `version` | Full SemVer string |
| `desktop/frontend/package-lock.json` | `version`, `packages[""].version` | Full SemVer string |
| `desktop/build/darwin/Info.plist` | `CFBundleShortVersionString`, `CFBundleVersion` | Strictly numeric base `MAJOR.MINOR.PATCH` (see Apple plist rules below) |
| `desktop/build/windows/info.json` | `fixed.file_version`, `info.0000.ProductVersion` | `fixed.file_version` uses numeric base `MAJOR.MINOR.PATCH`; `ProductVersion` uses full SemVer |

**Platform Manifest Rules**:
- **Apple `Info.plist`**: Apple tooling requires `CFBundleShortVersionString` and `CFBundleVersion` to be period-separated numeric tuples (`MAJOR.MINOR.PATCH`). Stripping pre-release suffixes guarantees valid plists and prevents a pre-release build number from sorting higher than the final stable release.
- **Windows `info.json`**: `VS_FIXEDFILEINFO` (`fixed.file_version`) only accepts numeric tuples, while `ProductVersion` retains the full SemVer string.
- **Desktop UI**: The Wails frontend never hardcodes the application version. It hydrates the version badge dynamically from the Go backend (`App.GetVersion()` and `StatusSnapshot.Version`).

### Build-Time Metadata Injection

Release builds inject exact metadata into `internal/version` via Go `-ldflags`:

```text
-s -w \
  -X github.com/taicaile/browserleash/internal/version.Version=<VERSION> \
  -X github.com/taicaile/browserleash/internal/version.Commit=<SHORT_SHA> \
  -X github.com/taicaile/browserleash/internal/version.BuildDate=<RFC3339_UTC>
```

Inspect active metadata with `browserleash version` (or `--short` / `--json`).

---

## 2. Tag-Only Release Pipeline

The initial [v0.1.3 release](https://github.com/taicaile/browserleash/releases/tag/v0.1.3) includes a separately notarized Apple silicon DMG and four CLI archives for macOS and Linux on Arm64 and x86-64. The tag is excluded from automation to preserve the signed artifact. The Homebrew renderer uses the DMG filename in `SHA256SUMS.txt` to distinguish the Apple silicon cask from subsequent universal builds.

Subsequent releases are automated by [`.github/workflows/release.yml`](../.github/workflows/release.yml) and are published **exclusively** from SemVer tag pushes matching `v*.*.*`.

A manual `workflow_dispatch` trigger is also available with `dry_run: true` to build all artifacts, generate `SHA256SUMS.txt`, and verify Homebrew template rendering without creating a GitHub Release or pushing to the Homebrew tap.

### Stage 1: Release Gate (`gate`)

Before any release artifact is built:
1. **Strict SemVer 2.0.0 tag & `VERSION` alignment** (`./scripts/sync-version.sh --validate-release-tag`):
   - Rejects leading zeros in numeric core or pre-release identifiers (for example, `v0.2.0-rc.01` and `v0.2.0-01`) so built binaries always match `internal/updater`'s strict SemVer parser.
   - Stable tag `vX.Y.Z`: must match root `VERSION` (`X.Y.Z`) **exactly**.
   - Pre-release tag `vX.Y.Z-rc.N`: must either match root `VERSION` exactly (`X.Y.Z-rc.N`) or match a stable root `VERSION` equal to its base (`X.Y.Z`).
   - Desktop build jobs synchronize checkout manifests to the effective `RELEASE_VERSION` via `./scripts/sync-version.sh` before `wails build` so Windows PE `ProductVersion` embeds `-rc.N` while `fixed.file_version` and macOS `Info.plist` keys stay strictly numeric `MAJOR.MINOR.PATCH`.
2. **Metadata verification**: runs `./scripts/sync-version.sh --check` and `./scripts/test-render-homebrew.sh`.
3. **Test gate**: runs `go vet ./...`, `go test -race -count=1 ./...`, desktop frontend `npm ci && npm test && npm run build`, and desktop Go `go vet` + `go test -race`.

### Stage 2: Cross-Platform Build Matrix

| Job | Runner | Artifacts |
| --- | --- | --- |
| `build-cli` | `ubuntu-latest` (`CGO_ENABLED=0`) | `browserleash_<VER>_darwin_arm64.tar.gz`, `browserleash_<VER>_darwin_amd64.tar.gz`, `browserleash_<VER>_linux_amd64.tar.gz`, `browserleash_<VER>_linux_arm64.tar.gz`, `browserleash_<VER>_windows_amd64.zip` |
| `build-desktop-macos` | `macos-latest` (`darwin/universal`) | `BrowserLeash-Desktop_<VER>_darwin_universal.dmg` |
| `build-desktop-windows` | `windows-latest` | `BrowserLeash-Desktop_<VER>_windows_amd64.zip` |
| `build-desktop-linux` | `ubuntu-latest` (`webkit2_41`) | `BrowserLeash-Desktop_<VER>_linux_amd64.tar.gz` |

All release asset filenames are guaranteed unique even after case-folding (safe on case-insensitive APFS and NTFS filesystems).

### Stage 3: Checksums & GitHub Release (`publish`)

- Computes `SHA256SUMS.txt` over all release archives and validates it with `sha256sum -c SHA256SUMS.txt`.
- Validates Homebrew Formula and Cask rendering against `SHA256SUMS.txt` using `scripts/render-homebrew.sh`.
- On tag push (`github.event_name == 'push'`), creates the GitHub Release via `gh release create --generate-notes` using the English category grouping in [`.github/release.yml`](../.github/release.yml), sets `--prerelease` for tags containing `-`, and attaches all binaries plus `SHA256SUMS.txt`.

---

## 3. macOS Developer ID Signing, Notarization, and Stapling

The `build-desktop-macos` job supports full Apple Developer ID signing, DMG signing, `xcrun notarytool` notarization, and `xcrun stapler` stapling via GitHub Actions repository secrets (never committed to source control).

### Secrets Contract

| Secret Name | Purpose |
| --- | --- |
| `APPLE_CERTIFICATE_P12_BASE64` | Base64-encoded Developer ID Application `.p12` certificate |
| `APPLE_CERTIFICATE_PASSWORD` | Password protecting the `.p12` certificate |
| `APPLE_SIGNING_IDENTITY` | Signing identity string (for example, `Developer ID Application: Example Name (TEAMID)`) |
| `APPLE_NOTARY_APPLE_ID` | Apple ID email authorized for notarization |
| `APPLE_NOTARY_APP_PASSWORD` | App-specific password for `xcrun notarytool` |
| `APPLE_NOTARY_TEAM_ID` | 10-character Apple Developer Team ID |

### Behavior & Safety Guarantees

- **All 6 secrets set**: imports the `.p12` into an ephemeral per-run keychain with a random password, signs `BrowserLeash.app` with `--options runtime --timestamp`, packages and signs the universal `.dmg`, submits to `xcrun notarytool submit --wait`, staples with `xcrun stapler staple`, and verifies with `xcrun stapler validate` and `spctl --assess`.
- **Signing secrets set without notarization secrets**: signs `BrowserLeash.app` and the `.dmg` with Developer ID and logs a notice that notarization was skipped.
- **No Apple secrets configured**: cleanly falls back to ad-hoc signing (`codesign --force --deep --sign -`) and logs a notice so pre-production or contributor dry runs still succeed.
- **Partial secret group configured**: fails fast with an explicit error so a misconfigured secret never silently produces an unsigned release.
- **Guaranteed cleanup**: an `if: always()` step deletes the ephemeral keychain and temporary `.p12` file regardless of build outcome.

---

## 4. Homebrew Tap Distribution (`taicaile/homebrew-tap`)

Templates live in [`packaging/homebrew/`](../packaging/homebrew/):
- CLI Formula: [`packaging/homebrew/browserleash.rb.tmpl`](../packaging/homebrew/browserleash.rb.tmpl) -> `Formula/browserleash.rb`
- macOS Desktop Cask: [`packaging/homebrew/Casks/browserleash.rb.tmpl`](../packaging/homebrew/Casks/browserleash.rb.tmpl) -> `Casks/browserleash.rb`

Rendered deterministically by [`scripts/render-homebrew.sh`](../scripts/render-homebrew.sh) from `SHA256SUMS.txt`.

When a **stable** tag (`vX.Y.Z` without `-`) is published and the repository secret `HOMEBREW_TAP_TOKEN` (a fine-grained PAT with `Contents: Read and write` scoped strictly to `taicaile/homebrew-tap`) is configured, the `homebrew-tap` job renders both manifests and commits them to `taicaile/homebrew-tap`. When `HOMEBREW_TAP_TOKEN` is unset, the job logs a notice and skips cleanly.

Use the full package names to install and upgrade from the public tap.

```bash
brew tap taicaile/tap
brew install taicaile/tap/browserleash          # CLI
brew install --cask taicaile/tap/browserleash   # macOS desktop app

# Manual upgrades:
brew upgrade taicaile/tap/browserleash
brew upgrade --cask taicaile/tap/browserleash
```

---

## 5. Zero-Telemetry Update Policy

BrowserLeash enforces strict privacy and user agency for all update checks:

- **Zero telemetry**: requests send only `Accept: application/vnd.github+json` and the fixed, versionless `User-Agent: BrowserLeash-Updater`. BrowserLeash never transmits installed version, OS, architecture, machine IDs, hostnames, or query parameters.
- **Strictly caller-triggered**: zero startup update checks, zero background timers, zero auto-start or system service registration.
- **Zero silent downloads or self-modification**: BrowserLeash never downloads binaries in the background or overwrites itself on disk.
- **Hardened transport & link validation**:
  - HTTPS-only endpoint (`https://api.github.com/repos/taicaile/browserleash/releases/latest`).
  - Refuses all HTTP redirects (`http.ErrUseLastResponse`).
  - Enforces a 5-second default timeout and 256 KiB response size cap.
  - Skips GitHub drafts and pre-releases (`draft: true`, `prerelease: true`, or SemVer pre-release identifiers).
  - Strictly compares versions with SemVer 2.0.0.
  - Validates `html_url` strictly against `https://github.com/taicaile/browserleash/releases/` before displaying or opening in the user's browser.
- **Shared implementation**: both the Desktop App (*Check for Updates…* button) and CLI (`browserleash check-update`) share `internal/updater`.

---

## 6. Quota-Safe CI Policy

In [`.github/workflows/ci.yml`](../.github/workflows/ci.yml):
- On `push` and `pull_request`, all Linux jobs (`verify-metadata`, `test-linux`, `e2e-chromium`, `desktop-gui-linux`) run by default on `ubuntu-latest`.
- Higher-multiplier `macos-latest` and `windows-latest` jobs are gated by:
  `github.event.repository.visibility == 'public' || (github.event_name == 'workflow_dispatch' && inputs.full_matrix == true)`
- While the repository is private, full cross-OS CI can be triggered on demand via `workflow_dispatch` with `full_matrix: true`. Once public, the full macOS/Windows/Linux matrix runs automatically on every push and PR.

---

## 7. Maintainer Release Checklist

1. Update root `VERSION` (for example, `0.3.0`) and run:
   ```bash
   ./scripts/sync-version.sh
   ./scripts/sync-version.sh --check
   ```
2. Run local verification:
   ```bash
   go vet ./... && go test -race -count=1 ./...
   (cd desktop/frontend && npm ci && npm test && npm run build)
   (cd desktop && go vet ./... && go test -race -count=1 ./...)
   ./scripts/test-render-homebrew.sh
   ```
3. Commit the version bump via pull request and merge into `master`.
4. Tag and push from the merged `master` commit:
   ```bash
   git tag -a v0.3.0 -m "Release v0.3.0"
   git push origin v0.3.0
   ```
5. Monitor `.github/workflows/release.yml` through `gate`, cross-platform builds, `publish`, and (for stable tags) `homebrew-tap`.

#!/bin/bash
# HHOP T3 pilot image build definition (artifact A10; packet v3.0 I1-I6, N8; M-0247 section 0).
# NOT EXECUTED by ED-T3-0001. Runs only inside the disposable build environment for D, after the
# owner's route/spend approval. Every step is fail-closed (set -euo pipefail, no "||" fallbacks).
# Codex: the named SIGNED package only. There is no unsigned fallback path in this file (OTX-08).
set -euo pipefail
# D12: steps 4-8 below are comments only (not executable). Until they are written as executable
# steps and re-reviewed, this definition refuses to run, before any download or directory creation.
echo "build-image: REFUSING: build steps 4-8 are unimplemented (comments only); see MAPPING.md D12" >&2
exit 90
umask 022
STAGE=/build/rootfs            # the image root being assembled (route-specific base image underneath)
DL=/build/dl
LOG=/build/build-log.json
COSIGN=/usr/bin/cosign          # OPEN: cosign provenance pin (PINS.json cosign_tool)

T3_VER=0.1.13
T3_URL=https://github.com/pingdotgg/t3code/releases/download/v0.1.13/t3-0.1.13-linux-x64.tar.gz
T3_SUMS_URL=https://github.com/pingdotgg/t3code/releases/download/v0.1.13/SHA256SUMS
T3_SHA256=64e0f8446d3f618b157d4e5a0a6808ab3c8bf1a1b3e44eab3100e554be05e5d7
T3_SIZE=185312913

CODEX_VER=0.174.0
CODEX_PKG=codex-package-x86_64-unknown-linux-musl.tar.gz
CODEX_URL=https://github.com/openai/codex/releases/download/rust-v0.174.0/codex-package-x86_64-unknown-linux-musl.tar.gz
CODEX_BUNDLE_URL=https://github.com/openai/codex/releases/download/rust-v0.174.0/codex-package-x86_64-unknown-linux-musl.tar.gz.sigstore
CODEX_SHA256=c354d08714521549f1b7f68de00c1eceab1672ef621f421e803ba056a7a51013
CODEX_SIZE=187892105
CODEX_IDENTITY=https://github.com/openai/codex/.github/workflows/rust-release.yml@refs/tags/rust-v0.174.0
CODEX_ISSUER=https://token.actions.githubusercontent.com

mkdir -p "$DL"
# 1. T3: official release channel only; size + pinned digest + the release's own SHA256SUMS must all agree.
curl --fail --location --proto '=https' --tlsv1.2 -o "$DL/t3.tar.gz" "$T3_URL"
curl --fail --location --proto '=https' --tlsv1.2 -o "$DL/T3_SHA256SUMS" "$T3_SUMS_URL"
[ "$(stat -c %s "$DL/t3.tar.gz")" = "$T3_SIZE" ]
echo "$T3_SHA256  $DL/t3.tar.gz" | sha256sum -c -
grep -qx "$T3_SHA256  t3-0.1.13-linux-x64.tar.gz" "$DL/T3_SHA256SUMS"

# 2. Codex: signed package. cosign verification MUST pass before the digest check and before extraction.
curl --fail --location --proto '=https' --tlsv1.2 -o "$DL/$CODEX_PKG" "$CODEX_URL"
curl --fail --location --proto '=https' --tlsv1.2 -o "$DL/$CODEX_PKG.sigstore" "$CODEX_BUNDLE_URL"
"$COSIGN" verify-blob --bundle "$DL/$CODEX_PKG.sigstore" \
  --certificate-identity "$CODEX_IDENTITY" --certificate-oidc-issuer "$CODEX_ISSUER" "$DL/$CODEX_PKG"
[ "$(stat -c %s "$DL/$CODEX_PKG")" = "$CODEX_SIZE" ]
echo "$CODEX_SHA256  $DL/$CODEX_PKG" | sha256sum -c -

# 3. Root-owned install trees; nothing executable in the pilot home (I5).
install -d -o root -g root -m 0755 "$STAGE/opt/t3/$T3_VER" "$STAGE/opt/codex/$CODEX_VER" \
  "$STAGE/opt/t3/sbin" "$STAGE/opt/t3/etc" "$STAGE/opt/codex/etc" "$STAGE/etc/t3code" "$STAGE/etc/codex" "$STAGE/etc/t3boundary"
tar -xzf "$DL/t3.tar.gz" -C "$STAGE/opt/t3/$T3_VER" --no-same-owner --no-same-permissions
tar -xzf "$DL/$CODEX_PKG" -C "$STAGE/opt/codex/$CODEX_VER" --no-same-owner --no-same-permissions
# The in-archive locations of the t3 and codex executables are UNVERIFIED until extraction; the build
# maps them to these fixed paths (they are the values in A2 argv and A3 binaryPath) and fails if absent.
test -f "$STAGE/opt/t3/$T3_VER/bin/t3"
test -f "$STAGE/opt/codex/$CODEX_VER/bin/codex"
chown -R root:root "$STAGE/opt/t3" "$STAGE/opt/codex"
chmod -R go-w "$STAGE/opt/t3" "$STAGE/opt/codex"

# 4. Control files from this bundle (hashes in HASHES.sha256 of ED-T3-0001).
#    sbin 0555; etc 0444; policy 0444 (A3 in the production image ONLY; A4 only in the test image).
#    route.conf and unbound-route.conf come from the owner route decision, never from the .PENDING templates.
#    /etc/t3boundary/c7-peek.pem is generated here inside the build/D and never exported (class C7).

# 5. Manifests (A5, A9): path<TAB>uid<TAB>mode<TAB>sha256 for every file under /opt/t3, /opt/codex,
#    /etc/t3code, /etc/codex, /etc/t3boundary and the sshd drop-in; then chmod 0444 both manifests.
# 6. Record the systemd manager environment into /opt/t3/etc/manager-env.expected (L5).
# 7. Build log (A10 build-log.template.json): inputs and hashes, cosign result, T3<->Codex compatibility
#    result for 0.174.0 (N8) before any E0 baseline, both manifest hashes.
# 8. Users: t3pilot (no sudo, home 0750, .t3 and .codex 0700), t3fwd (nologin, forward only).
# 9. N4: base image packages REQUIRED at runtime by the guard (A1): python3 >= 3.11 at /usr/bin/python3
#    (stdlib tomllib; the guard runs it as `python3 -I -S` and refuses 43 if tomllib is missing), plus
#    coreutils (sha256sum, stat, cut, cat, timeout), findutils (find), grep, nftables (nft), jq (t3-revoke),
#    acl (getfacl, t3-acl-sweep). Their paths are SITE CONSTANTS / absolute in the scripts. Pinning the
#    python3 package version and hash in the build log is part of step 7 (OPEN with steps 4-8).

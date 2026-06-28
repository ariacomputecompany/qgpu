#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"

mkdir -p "${DIST_DIR}"
cargo build --release -p qgpu --manifest-path "${REPO_ROOT}/Cargo.toml"

BIN="${REPO_ROOT}/target/release/qgpu"
VERSION="$("${BIN}" version)"
TARGET="$(rustc -vV | awk '/host:/ {print $2}')"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
OUT_BIN="${DIST_DIR}/qgpu-${TARGET}"
OUT_SHA="${OUT_BIN}.sha256"
MANIFEST="${DIST_DIR}/manifest.json"

cp "${BIN}" "${OUT_BIN}"
chmod 0755 "${OUT_BIN}"
SHA256="$(sha256sum "${OUT_BIN}" | awk '{print $1}')"
SIZE_BYTES="$(wc -c < "${OUT_BIN}" | tr -d ' ')"
printf '%s  %s\n' "${SHA256}" "$(basename "${OUT_BIN}")" > "${OUT_SHA}"

cat > "${MANIFEST}" <<EOF
{
  "version": "${VERSION}",
  "target": "${TARGET}",
  "os": "${OS}",
  "arch": "${ARCH}",
  "artifact_name": "$(basename "${OUT_BIN}")",
  "sha256": "${SHA256}",
  "size_bytes": ${SIZE_BYTES},
  "attestation": {
    "kind": "sha256-manifest",
    "generated_by": "scripts/build-release-manifest.sh"
  }
}
EOF

printf 'wrote %s\n' "${MANIFEST}"

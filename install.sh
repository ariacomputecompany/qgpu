#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${SCRIPT_DIR}"
INSTALL_ROOT="${HOME}/.local/share/qgpu"
BIN_DIR="${HOME}/.local/bin"

mkdir -p "${INSTALL_ROOT}" "${BIN_DIR}"

cargo build --release -p qgpu --manifest-path "${REPO_ROOT}/Cargo.toml"

VERSION="$("${REPO_ROOT}/target/release/qgpu" version)"
DEST_DIR="${INSTALL_ROOT}/${VERSION}"
DEST_BIN="${DEST_DIR}/qgpu"

mkdir -p "${DEST_DIR}"
cp "${REPO_ROOT}/target/release/qgpu" "${DEST_BIN}"
chmod 0755 "${DEST_BIN}"
ln -sfn "${DEST_BIN}" "${BIN_DIR}/qgpu"

printf 'installed qgpu %s at %s\n' "${VERSION}" "${DEST_BIN}"

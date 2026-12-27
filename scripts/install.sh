#!/usr/bin/env bash
set -euo pipefail

REPO="Himan-D/safesh"
INSTALL_DIR="${SAFESH_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  linux-x86_64)  ASSET="safesh-linux-x86_64.tar.gz" ;;
  darwin-arm64)  ASSET="safesh-macos-arm64.tar.gz" ;;
  darwin-x86_64) ASSET="safesh-macos-x86_64.tar.gz" ;;
  *) ASSET="" ;;
esac

mkdir -p "$INSTALL_DIR"

if [[ -n "$ASSET" ]]; then
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
  if curl -fsSL "$URL" -o "/tmp/$ASSET" 2>/dev/null; then
    tar -xzf "/tmp/$ASSET" -C "$INSTALL_DIR"
    chmod +x "$INSTALL_DIR/safesh"
    rm -f "/tmp/$ASSET"
    echo "✓ Installed prebuilt safesh to $INSTALL_DIR/safesh"
    exit 0
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  echo "Prebuilt binary not found for ${OS}-${ARCH}; building via cargo..."
  cargo install --git "https://github.com/${REPO}.git"
else
  echo "Please install Rust (https://rustup.rs) or download a release binary from https://github.com/${REPO}/releases"
  exit 1
fi

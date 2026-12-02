#!/bin/sh
# bridgex client installer (Linux and macOS).
#   curl -fsSL https://bakhod1r.github.io/bridgex/install.sh | sh
# Options (env): BRIDGEX_VERSION=v0.1.0  BRIDGEX_DIR=~/.local/bin  BRIDGEX_BASE_URL=<mirror or file:// dir>
set -eu

REPO="bakhod1r/bridgex"
VERSION="${BRIDGEX_VERSION:-latest}"
die() { echo "error: $*" >&2; exit 1; }

case "$(uname -s)" in
  Linux)  os="unknown-linux-musl" ;;
  Darwin) os="apple-darwin" ;;
  *) die "unsupported OS: $(uname -s) (Windows: download the .zip from the releases page)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch="x86_64" ;;
  aarch64|arm64) arch="aarch64" ;;
  *) die "unsupported CPU: $(uname -m)" ;;
esac
target="$arch-$os"
name="bridgex-$target.tar.gz"

if [ -n "${BRIDGEX_BASE_URL:-}" ]; then base="$BRIDGEX_BASE_URL"
elif [ "$VERSION" = latest ]; then base="https://github.com/$REPO/releases/latest/download"
else base="https://github.com/$REPO/releases/download/$VERSION"; fi

if [ -n "${BRIDGEX_DIR:-}" ]; then dir="$BRIDGEX_DIR"
elif [ "$(id -u)" -eq 0 ]; then dir=/usr/local/bin
else dir="$HOME/.local/bin"; fi

command -v curl >/dev/null 2>&1 || die "curl is required"
if command -v sha256sum >/dev/null 2>&1; then sum() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "sha256sum or shasum is required"; fi

tmp="$(mktemp -d)"   # lives in /tmp, cleaned by the OS
echo "downloading $name ($VERSION)"
curl -fsSL "$base/$name" -o "$tmp/$name" || die "download failed (no release published yet? try: cargo install --locked --git https://github.com/$REPO bridgex-client)"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS" || die "could not download SHA256SUMS"
want="$(grep " $name\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)"
[ -n "$want" ] || die "$name is not listed in SHA256SUMS"
[ "$(sum "$tmp/$name")" = "$want" ] || die "checksum mismatch, refusing to install"

tar -xzf "$tmp/$name" -C "$tmp" --strip-components=1
mkdir -p "$dir"
install -m 755 "$tmp/bridgex" "$dir/bridgex"
[ -f "$tmp/bridgex-debug" ] && install -m 755 "$tmp/bridgex-debug" "$dir/bridgex-debug"
echo "installed: $dir/bridgex"
case ":$PATH:" in *":$dir:"*) ;; *) echo "add to PATH:  export PATH=\"$dir:\$PATH\"" ;; esac
echo "next:  bridgex auth <token> --server your.server:4321"

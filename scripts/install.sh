#!/bin/sh
# Install connd from the latest GitHub release, start connd at login, print a
# pairing code. Linux and macOS, x86_64 and arm64. No root needed.
#
#   curl -fsSL https://github.com/OWNER/REPO/releases/latest/download/install.sh | sh
#   … | sh -s -- --relay wss://relay.example.com      register with a relay (pair from anywhere)
#   … | sh -s -- --no-service                          just install the binaries
#   … | sh -s -- --version v0.2.0                      a specific release
set -eu

REPO="${CONN_REPO:-__CONN_REPO__}"
VERSION=latest
RELAY=""
SERVICE=1
BIN_DIR="${CONN_BIN_DIR:-$HOME/.local/bin}"

while [ $# -gt 0 ]; do
  case "$1" in
    --relay) RELAY="$2"; shift 2 ;;
    --no-service) SERVICE=0; shift ;;
    --version) VERSION="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$REPO" in
  __CONN_REPO__|"") echo "Set CONN_REPO=owner/repo (this script wasn't stamped by a release)." >&2; exit 1 ;;
esac

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) echo "Unsupported OS $(uname -s). On Windows use install.ps1." >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x86_64 ;;
  arm64|aarch64) arch=aarch64 ;;
  *) echo "Unsupported CPU $(uname -m)." >&2; exit 1 ;;
esac

name="conn-$os-$arch"
if [ -n "${CONN_DOWNLOAD_BASE:-}" ]; then
  base="$CONN_DOWNLOAD_BASE"   # a mirror, or a local directory served over HTTP for testing
elif [ "$VERSION" = latest ]; then
  base="https://github.com/$REPO/releases/latest/download"
else
  base="https://github.com/$REPO/releases/download/$VERSION"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $name from $REPO ($VERSION)…"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$base/$name.tar.gz" -o "$tmp/$name.tar.gz"
  curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
else
  wget -q "$base/$name.tar.gz" -O "$tmp/$name.tar.gz"
  wget -q "$base/SHA256SUMS" -O "$tmp/SHA256SUMS"
fi

# Check the archive against the release's checksums.
expected="$(grep " $name.tar.gz\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$name.tar.gz" | cut -d' ' -f1)"
else
  actual="$(shasum -a 256 "$tmp/$name.tar.gz" | cut -d' ' -f1)"
fi
if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
  echo "Checksum mismatch for $name.tar.gz; not installing." >&2
  exit 1
fi

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$BIN_DIR"
install -m 755 "$tmp/$name/connd" "$BIN_DIR/connd"
echo "Installed connd to $BIN_DIR"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Note: $BIN_DIR isn't on your PATH. Add it in your shell profile." ;;
esac

if [ "$SERVICE" = 1 ]; then
  if [ -n "$RELAY" ]; then
    "$BIN_DIR/connd" service install --relay "$RELAY"
  else
    "$BIN_DIR/connd" service install
  fi
  # Give the daemon a moment to come up, then show a pairing code.
  i=0
  while [ $i -lt 10 ]; do
    if "$BIN_DIR/connd" pair 2>/dev/null; then exit 0; fi
    i=$((i + 1))
    sleep 1
  done
  echo "connd is installed but didn't answer yet. Run: connd pair"
else
  echo "Start it with: connd serve   (then: connd pair)"
fi

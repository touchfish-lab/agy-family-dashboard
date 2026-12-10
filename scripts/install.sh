#!/usr/bin/env sh
set -eu

REPO="touchfish-lab/agy-family-dashboard"
INSTALL_DIR="${AGYFD_INSTALL_DIR:-$HOME/.local/bin}"
JOIN_URI=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --join)
      JOIN_URI="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS-$ARCH" in
  linux-x86_64)   TARGET="agyfd-linux-x86_64-musl" ;;
  linux-aarch64|linux-arm64) TARGET="agyfd-linux-aarch64-musl" ;;
  darwin-arm64)   TARGET="agyfd-macos-arm64" ;;
  darwin-x86_64)  TARGET="agyfd-macos-x86_64" ;;
  *)
    echo "Unsupported platform: $OS-$ARCH" >&2
    exit 1
    ;;
esac

mkdir -p "$INSTALL_DIR"
URL="https://github.com/$REPO/releases/latest/download/$TARGET"
echo "Downloading $URL ..."
curl -fsSL "$URL" -o "$INSTALL_DIR/agyfd"
chmod +x "$INSTALL_DIR/agyfd"

echo "Installed agyfd to $INSTALL_DIR/agyfd"
if [ -n "$JOIN_URI" ]; then
  "$INSTALL_DIR/agyfd" join "$JOIN_URI"
fi

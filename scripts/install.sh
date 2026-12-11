#!/usr/bin/env sh
set -eu

REPO="touchfish-lab/agy-family-dashboard"
INSTALL_DIR="${AGYFD_INSTALL_DIR:-$HOME/.local/bin}"
JOIN_URI=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --join)
      if [ "$#" -lt 2 ]; then
        echo "Missing value for --join" >&2
        exit 1
      fi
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
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

BASE_URL="https://github.com/$REPO/releases/latest/download"
URL="$BASE_URL/$TARGET"
SHA_URL="$BASE_URL/$TARGET.sha256"

echo "Downloading $URL ..."
curl -fsSL "$URL" -o "$TMP_DIR/$TARGET"

echo "Verifying SHA-256 checksum ..."
if ! curl -fsSL "$SHA_URL" -o "$TMP_DIR/$TARGET.sha256"; then
  echo "Checksum sidecar unavailable; refusing to install an unverified binary" >&2
  exit 1
fi
EXPECTED="$(awk '{print $1}' "$TMP_DIR/$TARGET.sha256")"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP_DIR/$TARGET" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP_DIR/$TARGET" | awk '{print $1}')"
else
  echo "No SHA-256 utility found; refusing to install an unverified binary" >&2
  exit 1
fi
if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "Checksum mismatch! expected=$EXPECTED actual=$ACTUAL" >&2
  exit 1
fi

chmod +x "$TMP_DIR/$TARGET"
mv "$TMP_DIR/$TARGET" "$INSTALL_DIR/agyfd"

echo "Installed agyfd to $INSTALL_DIR/agyfd"
if [ -n "$JOIN_URI" ]; then
  "$INSTALL_DIR/agyfd" join "$JOIN_URI"
fi

#!/usr/bin/env sh
# Download, verify SHA-256, and install a prebuilt HV ("H Vigil") release archive.
set -eu

REPO="hlangdev/hv-lang"
PREFIX="${PREFIX:-$HOME/.local}"
VERSION="${HV_VERSION:-}"

usage() {
  cat <<'EOF'
Usage: install.sh [--version <tag>] [--prefix <dir>] [-h|--help]

Installs prebuilt HV compiler (hvc) and runtime/stdlib into PREFIX (default: ~/.local).
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "error: missing argument after --version" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#--version=}"
      shift
      ;;
    --prefix)
      [ "$#" -ge 2 ] || { echo "error: missing argument after --prefix" >&2; exit 1; }
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "error: required command '$1' not found" >&2
    exit 1
  }
}

need_cmd curl
need_cmd tar
need_cmd uname

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Linux) OS_ID="linux" ;;
  Darwin) OS_ID="macos" ;;
  FreeBSD) OS_ID="freebsd" ;;
  *)
    echo "error: unsupported OS '$OS_RAW' (download manually from https://github.com/$REPO/releases)" >&2
    exit 1
    ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64) ARCH_ID="x86_64" ;;
  aarch64|arm64) ARCH_ID="aarch64" ;;
  *)
    echo "error: unsupported architecture '$ARCH_RAW'" >&2
    exit 1
    ;;
esac

case "${OS_ID}-${ARCH_ID}" in
  linux-x86_64|linux-aarch64|freebsd-x86_64)
    TARGET="${OS_ID}-${ARCH_ID}"
    ;;
  macos-aarch64)
    TARGET="macos-arm64"
    ;;
  *)
    echo "error: no prebuilt archive for ${OS_ID}-${ARCH_ID} (see https://github.com/$REPO/releases)" >&2
    exit 1
    ;;
esac

if [ -z "$VERSION" ]; then
  LATEST_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")"
  VERSION="${LATEST_URL##*/}"
  case "$VERSION" in
    v*) ;;
    *)
      echo "error: failed to resolve latest HV release tag (got '$VERSION')" >&2
      exit 1
      ;;
  esac
fi

VER_NUM="${VERSION#v}"
ASSET="hv-${VER_NUM}-${TARGET}.tar.gz"
BASE_URL="https://github.com/$REPO/releases/download/$VERSION"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "Downloading HV ${VERSION} (${TARGET})..."
curl -fsSL "$BASE_URL/$ASSET" -o "$TMP_DIR/$ASSET"
curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f || $2 == ("./" f) || $2 == ("*" f) { print $1; exit }' "$TMP_DIR/SHA256SUMS.txt")"
[ -n "$EXPECTED_SHA" ] || {
  echo "error: checksum entry for '$ASSET' not found in SHA256SUMS.txt" >&2
  exit 1
}

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "$TMP_DIR/$ASSET" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "$TMP_DIR/$ASSET" | awk '{ print $1 }')"
elif command -v sha256 >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256 -q "$TMP_DIR/$ASSET")"
else
  echo "error: no SHA-256 verification utility found (sha256sum, shasum, or sha256)" >&2
  exit 1
fi

[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || {
  echo "error: SHA-256 mismatch for $ASSET (expected $EXPECTED_SHA, got $ACTUAL_SHA)" >&2
  exit 1
}

mkdir -p "$PREFIX"
tar -xzf "$TMP_DIR/$ASSET" -C "$PREFIX" --strip-components=1

echo "Installed HV ${VERSION} to $PREFIX"
if [ -x "$PREFIX/bin/hvc" ]; then
  "$PREFIX/bin/hvc" --version
fi

if ! command -v hlc >/dev/null 2>&1 && [ ! -x "$HOME/.local/bin/hlc" ]; then
  echo "Note: 'hvc build' requires the H toolchain (hlc):"
  echo "  curl -fsSL https://h-lang.dev/install.sh | sh"
fi

case ":${PATH:-}:" in
  *:"$PREFIX/bin":*) ;;
  *)
    echo "Add $PREFIX/bin to PATH to invoke hvc directly:"
    echo "  export PATH=\"$PREFIX/bin:\$PATH\""
    ;;
esac

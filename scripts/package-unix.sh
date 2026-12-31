#!/usr/bin/env sh
# Package a standalone Unix (Linux, macOS, or FreeBSD) release tarball of HV.
set -eu

VERSION="${1:-0.1.2}"
TARGET="${2:-}"
OUT_DIR="${3:-dist}"

if [ -z "$TARGET" ]; then
  OS_RAW="$(uname -s)"
  ARCH_RAW="$(uname -m)"
  case "$OS_RAW" in
    Linux) OS_ID="linux" ;;
    Darwin) OS_ID="macos" ;;
    FreeBSD) OS_ID="freebsd" ;;
    *) echo "error: unsupported OS '$OS_RAW'" >&2; exit 1 ;;
  esac
  case "$ARCH_RAW" in
    x86_64|amd64) ARCH_ID="x86_64" ;;
    aarch64|arm64)
      if [ "$OS_ID" = "macos" ]; then ARCH_ID="arm64"; else ARCH_ID="aarch64"; fi
      ;;
    *) echo "error: unsupported arch '$ARCH_RAW'" >&2; exit 1 ;;
  esac
  TARGET="${OS_ID}-${ARCH_ID}"
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build}"

case "$OUT_DIR" in
  /*) ;;
  *) OUT_DIR="$REPO_ROOT/$OUT_DIR" ;;
esac

if [ ! -x "$BUILD_DIR/bin/hvc" ] || [ ! -f "$BUILD_DIR/lib/hv_os.o" ] || [ ! -f "$BUILD_DIR/lib/libhv_runtime.a" ]; then
  echo "error: build artifacts missing in $BUILD_DIR (run 'make build' first)" >&2
  exit 1
fi

PKG_NAME="hv-${VERSION}-${TARGET}"
STAGE_ROOT="$(mktemp -d)"
SMOKE_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGE_ROOT" "$SMOKE_ROOT"' EXIT
PKG_DIR="$STAGE_ROOT/$PKG_NAME"

mkdir -p "$PKG_DIR/bin" "$PKG_DIR/share/hv-lang/runtime" "$PKG_DIR/share/hv-lang/std" "$PKG_DIR/share/hv-lang/lib"
cp "$BUILD_DIR/bin/hvc" "$PKG_DIR/bin/hvc"
chmod +x "$PKG_DIR/bin/hvc"
cp "$REPO_ROOT"/runtime/*.hln "$REPO_ROOT"/runtime/*.c "$REPO_ROOT"/runtime/*.h "$PKG_DIR/share/hv-lang/runtime/"
cp "$REPO_ROOT"/std/*.hln "$PKG_DIR/share/hv-lang/std/"
cp "$BUILD_DIR/lib/hv_os.o" "$PKG_DIR/share/hv-lang/lib/hv_os.o"
cp "$BUILD_DIR/lib/libhv_runtime.a" "$PKG_DIR/share/hv-lang/lib/libhv_runtime.a"
cp "$REPO_ROOT/LICENSE" "$REPO_ROOT/NOTICE" "$REPO_ROOT/THIRD_PARTY_NOTICES.txt" "$REPO_ROOT/README.md" "$REPO_ROOT/SPEC.md" "$PKG_DIR/"

mkdir -p "$OUT_DIR"
TARBALL="$OUT_DIR/$PKG_NAME.tar.gz"
tar -czf "$TARBALL" -C "$STAGE_ROOT" "$PKG_NAME"

# Smoke-test extracted archive completely outside the repo checkout.
tar -xzf "$TARBALL" -C "$SMOKE_ROOT"
(
  cd "$SMOKE_ROOT"
  env -u HV_HOME "./$PKG_NAME/bin/hvc" --version
  env -u HV_HOME "./$PKG_NAME/bin/hvc" check "$REPO_ROOT/examples/service_guard.hlv"
  env -u HV_HOME "./$PKG_NAME/bin/hvc" build --attest "$REPO_ROOT/examples/staged_demo.hlv" -o "$SMOKE_ROOT/staged_demo"
  env -u HV_HOME "./$PKG_NAME/bin/hvc" inspect-bc "$SMOKE_ROOT/staged_demo" | grep -q "VERIFIED OK"
)

if command -v sha256sum >/dev/null 2>&1; then
  SHA="$(sha256sum "$TARBALL" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  SHA="$(shasum -a 256 "$TARBALL" | awk '{ print $1 }')"
elif command -v sha256 >/dev/null 2>&1; then
  SHA="$(sha256 -q "$TARBALL")"
else
  echo "error: no SHA-256 tool found" >&2
  exit 1
fi

printf '%s  %s.tar.gz\n' "$SHA" "$PKG_NAME" > "$OUT_DIR/SHA256SUMS-${TARGET}.txt"
if command -v sha384sum >/dev/null 2>&1; then
  SHA384="$(sha384sum "$TARBALL" | awk '{ print $1 }')"
  printf '%s  %s.tar.gz\n' "$SHA384" "$PKG_NAME" > "$OUT_DIR/SHA384SUMS-${TARGET}.txt"
elif command -v shasum >/dev/null 2>&1; then
  SHA384="$(shasum -a 384 "$TARBALL" | awk '{ print $1 }')"
  printf '%s  %s.tar.gz\n' "$SHA384" "$PKG_NAME" > "$OUT_DIR/SHA384SUMS-${TARGET}.txt"
fi
if command -v sha512sum >/dev/null 2>&1; then
  SHA512="$(sha512sum "$TARBALL" | awk '{ print $1 }')"
  printf '%s  %s.tar.gz\n' "$SHA512" "$PKG_NAME" > "$OUT_DIR/SHA512SUMS-${TARGET}.txt"
elif command -v shasum >/dev/null 2>&1; then
  SHA512="$(shasum -a 512 "$TARBALL" | awk '{ print $1 }')"
  printf '%s  %s.tar.gz\n' "$SHA512" "$PKG_NAME" > "$OUT_DIR/SHA512SUMS-${TARGET}.txt"
fi
echo "Packaged $TARBALL ($SHA)"

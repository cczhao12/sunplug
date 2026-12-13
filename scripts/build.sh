#!/usr/bin/env bash
# Build a fnOS FPK for SunPlug.
#   scripts/build.sh [version] [amd64|arm64]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${ROOT}/build"
VERSION="${1:-0.1.0}"
ARCH="${2:-amd64}"
case "${ARCH}" in
  amd64) PLATFORM=x86 ;;
  arm64) PLATFORM=arm ;;
  *) echo "unsupported arch: ${ARCH}" >&2; exit 1 ;;
esac
FNPACK="${FNPACK:-fnpack}"

if ! command -v "${FNPACK}" >/dev/null 2>&1; then
  mkdir -p "${BUILD}"
  FNPACK="${BUILD}/fnpack"
  echo "downloading fnpack..."
  curl -fsSL -o "${FNPACK}" \
    "https://static2.fnnas.com/fnpack/fnpack-1.3.3-linux-amd64"
  chmod +x "${FNPACK}"
fi

mkdir -p "${BUILD}/bin"
CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" \
  go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
  -o "${BUILD}/bin/sunplug-linux-${ARCH}" .

STAGE="${BUILD}/stage-${ARCH}/sunplug"
rm -rf "${BUILD}/stage-${ARCH}"
mkdir -p "$(dirname "${STAGE}")"
cp -r "${ROOT}/fpk" "${STAGE}"
mkdir -p "${STAGE}/app/bin"
cp "${BUILD}/bin/sunplug-linux-${ARCH}" "${STAGE}/app/bin/sunplug"
chmod 755 "${STAGE}/app/bin/sunplug" "${STAGE}"/cmd/*

sed -i -E "s/^(version[[:space:]]*=).*/\1 ${VERSION}/; s/^(platform[[:space:]]*=).*/\1 ${PLATFORM}/" \
  "${STAGE}/manifest"

(cd "$(dirname "${STAGE}")" && "${FNPACK}" build -d sunplug --nosign)
OUT="$(find "$(dirname "${STAGE}")" -maxdepth 1 -name '*.fpk' | head -n 1)"
[ -n "${OUT}" ] || { echo "fnpack did not produce an fpk" >&2; exit 1; }
mv "${OUT}" "${BUILD}/sunplug_${VERSION}_${PLATFORM}.fpk"
echo "built: ${BUILD}/sunplug_${VERSION}_${PLATFORM}.fpk"

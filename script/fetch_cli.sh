#!/usr/bin/env bash
# Downloads the slicc CLI release that Sliccy bundles, checked against the
# SHA-256 pinned here and the Developer ID requirement below.
#
# Renovate (renovate.json, github-release-attachments) bumps each pin: it finds
# the pinned digest in the current release's SHA256SUMS and writes the new
# release's tag and digest for the same asset. Both pins must name one release.
#
# Usage: script/fetch_cli.sh [arm64|amd64]   (default: this Mac's architecture)
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# renovate: datasource=github-release-attachments depName=ai-ecoverse/slicc-cli
SLICC_CLI_ARM64='v1.101.0 6209b539dc9a0cf186e01522f40e1c39a88ba72ae78f7a058d9417743f2d6df9'
# renovate: datasource=github-release-attachments depName=ai-ecoverse/slicc-cli
SLICC_CLI_AMD64='v1.101.0 f13843ca55c64ecb04df88c57a3e00eecf5c370c2fc379b53037f030d921cd81'

if [[ "${SLICC_CLI_ARM64%% *}" != "${SLICC_CLI_AMD64%% *}" ]]; then
  echo 'The arm64 and amd64 CLI pins name different releases.' >&2; exit 1
fi

ARCH="${1:-$(uname -m)}"
case "$ARCH" in
  arm64) ARCH=arm64; PIN="$SLICC_CLI_ARM64" ;;
  x86_64|amd64) ARCH=amd64; PIN="$SLICC_CLI_AMD64" ;;
  *) echo 'Unsupported architecture' >&2; exit 1 ;;
esac
VERSION="${PIN%% *}"
SHA="${PIN##* }"

mkdir -p "$ROOT_DIR/.build/tools"
CLI_TEMP="$(mktemp "$ROOT_DIR/.build/tools/slicc.XXXXXX")"
trap 'rm -f "$CLI_TEMP"' EXIT
curl --fail --location --silent --show-error --max-time 120 \
  "https://github.com/ai-ecoverse/slicc-cli/releases/download/$VERSION/slicc-darwin-$ARCH" -o "$CLI_TEMP"
printf '%s  %s\n' "$SHA" "$CLI_TEMP" | shasum -a 256 --check
/usr/bin/codesign --verify --strict \
  -R '=anchor apple generic and identifier "ai.sliccy.slicc" and certificate leaf[subject.OU] = "S8LB56P782"' "$CLI_TEMP"
chmod 755 "$CLI_TEMP"
mv "$CLI_TEMP" "$ROOT_DIR/.build/tools/slicc"
echo "slicc $VERSION ($ARCH) ready for bundling. The system CLI is unchanged."

#!/usr/bin/env bash
# Downloads the playwright-cli release (ai-ecoverse/slicc-cdp) that Sliccy bundles
# for browser tabs, checked against the SHA-256 pinned here and the Developer ID
# requirement below. Moving tabs needs `teleport`, first released in v2.17.0.
#
# Renovate (renovate.json, github-release-attachments) bumps each pin: it finds
# the pinned digest in the current release's SHA256SUMS and writes the new
# release's tag and digest for the same asset. Both pins must name one release.
#
# Usage: script/fetch_playwright_cli.sh [arm64|amd64]   (default: this Mac's architecture)
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# renovate: datasource=github-release-attachments depName=ai-ecoverse/slicc-cdp
PLAYWRIGHT_CLI_ARM64='v2.18.0 294d0fcadcd13bcb0a50aee943982685c361f9cfe822150071662a2814008902'
# renovate: datasource=github-release-attachments depName=ai-ecoverse/slicc-cdp
PLAYWRIGHT_CLI_AMD64='v2.18.0 423c264affdb6c33cb2d8d428fb0efc49d20b607740ce9f98ace433e61d2ac66'

if [[ "${PLAYWRIGHT_CLI_ARM64%% *}" != "${PLAYWRIGHT_CLI_AMD64%% *}" ]]; then
  echo 'The arm64 and amd64 playwright-cli pins name different releases.' >&2; exit 1
fi

ARCH="${1:-$(uname -m)}"
case "$ARCH" in
  arm64) ARCH=arm64; PIN="$PLAYWRIGHT_CLI_ARM64" ;;
  x86_64|amd64) ARCH=amd64; PIN="$PLAYWRIGHT_CLI_AMD64" ;;
  *) echo 'Unsupported architecture' >&2; exit 1 ;;
esac
VERSION="${PIN%% *}"
SHA="${PIN##* }"

mkdir -p "$ROOT_DIR/.build/tools"
CLI_TEMP="$(mktemp "$ROOT_DIR/.build/tools/playwright-cli.XXXXXX")"
trap 'rm -f "$CLI_TEMP"' EXIT
curl --fail --location --silent --show-error --max-time 120 \
  "https://github.com/ai-ecoverse/slicc-cdp/releases/download/$VERSION/playwright-cli-darwin-$ARCH" -o "$CLI_TEMP"
printf '%s  %s\n' "$SHA" "$CLI_TEMP" | shasum -a 256 --check
/usr/bin/codesign --verify --strict \
  -R '=anchor apple generic and identifier "ai.sliccy.playwright-cli" and certificate leaf[subject.OU] = "S8LB56P782"' "$CLI_TEMP"
chmod 755 "$CLI_TEMP"
mv "$CLI_TEMP" "$ROOT_DIR/.build/tools/playwright-cli"
echo "playwright-cli $VERSION ($ARCH) ready for bundling. The system playwright-cli is unchanged."

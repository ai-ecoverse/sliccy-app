#!/bin/bash
# Run after the approved release workflow imports its Developer ID certificate.
# Uses the same secret names as ai-ecoverse/slicc; never copies signing secrets.
set +x
set -euo pipefail
umask 077

if [[ "${GITHUB_ACTIONS:-}" != true || "${GITHUB_REPOSITORY:-}" != ai-ecoverse/sliccy-app || "${GITHUB_EVENT_NAME:-}" != push || "${GITHUB_REF:-}" != refs/heads/main ]]; then
  echo 'Run signing through the approved GitHub Actions signing workflow.' >&2
  exit 2
fi
if [[ $# != 2 ]]; then
  echo 'usage: sign_and_notarize.sh <built-Sliccy.app> <new-artifact-directory>' >&2
  exit 2
fi
: "${APPLE_TEAM_ID:?Signing workflow must supply APPLE_TEAM_ID}"
: "${APPLE_API_KEY_ID:?Signing workflow must supply APPLE_API_KEY_ID}"
: "${APPLE_API_KEY_ISSUER_ID:?Signing workflow must supply APPLE_API_KEY_ISSUER_ID}"
: "${APPLE_API_KEY_P8_BASE64:?Signing workflow must supply APPLE_API_KEY_P8_BASE64}"
: "${RUNNER_TEMP:?Runner temporary directory is required}"
[[ "$APPLE_TEAM_ID" == S8LB56P782 ]] || { echo 'Unexpected signing team.' >&2; exit 2; }

input_app="$1"
artifact_dir="$2"
plist="$input_app/Contents/Info.plist"
[[ -d "$input_app" && -f "$plist" ]] || { echo 'Built app bundle is missing.' >&2; exit 2; }
[[ ! -e "$artifact_dir" ]] || { echo 'Use a new artifact directory.' >&2; exit 2; }
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")" == ai.sliccy.mac ]] || { echo 'Unexpected app identifier.' >&2; exit 2; }
app_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist")"
if [[ "${SLICCY_RELEASE:-0}" == 1 ]]; then
  [[ "$app_version" == "$(python3 "$(dirname "$0")/release_metadata.py" --version)" ]] || { echo 'Release version mismatch.' >&2; exit 2; }
  [[ ! -e "$input_app/Contents/Helpers" ]] || { echo 'Proof helpers cannot ship in a release.' >&2; exit 2; }
else
  [[ "$app_version" == 0.1.0 ]] || { echo 'Proof build must use approved version 0.1.0.' >&2; exit 2; }
fi
[[ -x "$input_app/Contents/MacOS/Sliccy" ]] || { echo 'App executable is missing.' >&2; exit 2; }
[[ -x "$input_app/Contents/Resources/slicc" ]] || { echo 'Bundled CLI is missing.' >&2; exit 2; }
/usr/bin/codesign --verify --strict "$input_app/Contents/Resources/slicc"
# release_metadata.py replaces CFBundleVersion with the release build in production
# bundles, so tell them apart from proof fixtures by the key it adds only to them.
production_bundle=0
[[ "$(/usr/libexec/PlistBuddy -c 'Print :SliccyHandlesWebLinks' "$plist" 2>/dev/null)" == true ]] && production_bundle=1
playwright_requirement='=anchor apple generic and identifier "ai.sliccy.playwright-cli" and certificate leaf[subject.OU] = "S8LB56P782"'
if [[ "$production_bundle" == 1 ]]; then
  [[ -x "$input_app/Contents/Resources/playwright-cli" ]] || { echo 'Bundled playwright-cli is missing.' >&2; exit 2; }
  /usr/bin/codesign --verify --strict -R "$playwright_requirement" "$input_app/Contents/Resources/playwright-cli"
elif [[ -e "$input_app/Contents/Resources/playwright-cli" ]]; then
  echo 'Diagnostic fixtures must not bundle playwright-cli.' >&2; exit 2
fi

mkdir -p "$artifact_dir"
artifact_dir="$(cd "$artifact_dir" && pwd)"
signed_app="$artifact_dir/Sliccy.app"
/usr/bin/ditto "$input_app" "$signed_app"
# No debug, injection, JIT, capture, or accessibility entitlement is inherited.
# OS recording consent is separate and this script never requests it.
cat > "$artifact_dir/entitlements.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict/></plist>
PLIST
# Releases may add iCloud key-value storage so join URLs sync with Sliccstart and the
# iOS follower. That needs an embedded Developer ID profile for ai.sliccy.mac with
# iCloud; without the optional secret the app keeps empty entitlements and saves
# join URLs in the keychain only. Proof builds never get it.
app_entitlements="$artifact_dir/entitlements.plist"
if [[ "${SLICCY_RELEASE:-0}" == 1 && -n "${SLICCY_MAC_PROVISIONING_PROFILE_BASE64:-}" ]]; then
  profile_dir=$(mktemp -d "$RUNNER_TEMP/sliccy-profile.XXXXXX")
  printf '%s' "$SLICCY_MAC_PROVISIONING_PROFILE_BASE64" | /usr/bin/base64 --decode > "$profile_dir/profile.provisionprofile"
  /usr/bin/security cms -D -i "$profile_dir/profile.provisionprofile" > "$profile_dir/profile.plist"
  python3 "$(dirname "$0")/icloud_entitlements.py" "$profile_dir/profile.plist" "$artifact_dir/app-entitlements.plist"
  /usr/bin/ditto "$profile_dir/profile.provisionprofile" "$signed_app/Contents/embedded.provisionprofile"
  rm -rf "$profile_dir"
  app_entitlements="$artifact_dir/app-entitlements.plist"
fi
# Releases share the app group S8LB56P782.ai.sliccy with Sliccy Browser for Mac, whose
# socket there is how the browser reaches Sliccy (docs/BROWSER-LINK.md). A team-prefixed
# group needs no provisioning profile under Developer ID. Proof builds never get it.
# The helpers keep "$artifact_dir/entitlements.plist", which stays empty.
if [[ "${SLICCY_RELEASE:-0}" == 1 ]]; then
  /usr/bin/ditto "$app_entitlements" "$artifact_dir/release-entitlements.plist"
  /usr/libexec/PlistBuddy -c 'Add :com.apple.security.application-groups array' \
    -c 'Add :com.apple.security.application-groups:0 string S8LB56P782.ai.sliccy' "$artifact_dir/release-entitlements.plist"
  app_entitlements="$artifact_dir/release-entitlements.plist"
fi
unset SLICCY_MAC_PROVISIONING_PROFILE_BASE64
identity="Developer ID Application: Lars Trieloff ($APPLE_TEAM_ID)"
sparkle="$signed_app/Contents/Frameworks/Sparkle.framework"
if [[ -d "$sparkle" ]]; then
  # Sign nested Sparkle code inside-out, retaining the downloader's own entitlements.
  /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" "$sparkle/Versions/B/XPCServices/Installer.xpc"
  /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" --preserve-metadata=entitlements "$sparkle/Versions/B/XPCServices/Downloader.xpc"
  /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" "$sparkle/Versions/B/Autoupdate"
  /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" "$sparkle/Versions/B/Updater.app"
  /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" "$sparkle"
fi
for helper_name in ScreenProofExecHelper ScreenProofHandoffHelper; do
helper="$signed_app/Contents/Helpers/$helper_name"
if [[ -e "$helper" ]]; then
  [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")" == 6 ]] || { echo 'Unexpected diagnostic helper.' >&2; exit 2; }
  /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" \
    --identifier ai.sliccy.proof-helper --entitlements "$artifact_dir/entitlements.plist" "$helper"
  /usr/bin/codesign --verify --strict -R '=anchor apple generic and identifier "ai.sliccy.proof-helper" and certificate leaf[subject.OU] = "S8LB56P782"' "$helper"
  if /usr/bin/codesign --verify --strict -R '=identifier "ai.sliccy.mac"' "$helper" >/dev/null 2>&1; then
    echo 'Diagnostic helper must not have app peer identity.' >&2; exit 2
  fi
fi
done
surface_app="$signed_app/Contents/Helpers/ScreenProofSurface.app"
if [[ -e "$surface_app" ]]; then
  [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")" == 17 ]] || { echo 'Unexpected synthetic surface bundle.' >&2; exit 2; }
  python3 "$(dirname "$0")/surface_pin.py" "$surface_app"
fi
/usr/bin/codesign --force --options runtime --timestamp --sign "$identity" \
  --entitlements "$app_entitlements" "$signed_app"
# Preserve the upstream CLI signature and exact artifact bytes; never re-sign it.
/usr/bin/cmp "$input_app/Contents/Resources/slicc" "$signed_app/Contents/Resources/slicc"
if [[ "$production_bundle" == 1 ]]; then
  /usr/bin/cmp "$input_app/Contents/Resources/playwright-cli" "$signed_app/Contents/Resources/playwright-cli"
  /usr/bin/codesign --verify --strict -R "$playwright_requirement" "$signed_app/Contents/Resources/playwright-cli"
fi
if [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")" == 8 ]]; then
  /usr/bin/cmp "$input_app/Contents/Resources/slicc-snapshot-amd64" "$signed_app/Contents/Resources/slicc-snapshot-amd64"
  python3 "$(dirname "$0")/snapshot_manifest.py" "$signed_app" "$artifact_dir/snapshot-manifest.json"
fi
if [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")" == 10 ]]; then
  python3 "$(dirname "$0")/hosted_pid_manifest.py" "$signed_app" "$artifact_dir/hosted-pid-manifest.json"
fi
if [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")" == 17 ]]; then
  python3 "$(dirname "$0")/surface_pin.py" "$surface_app"
  python3 "$(dirname "$0")/capture_manifest.py" "$signed_app" "$artifact_dir/capture-manifest.json"
fi
requirement='anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[subject.OU] = "S8LB56P782" and identifier "ai.sliccy.mac"'
/usr/bin/codesign --verify --deep --strict -R "=$requirement" "$signed_app"
if [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")" == 7 ]]; then
  /usr/bin/codesign --verify --deep --strict --all-architectures -R "=$requirement" "$signed_app"
  python3 "$(dirname "$0")/universal_manifest.py" "$signed_app" "$artifact_dir/universal-manifest.json"
fi
embedded_profile="$signed_app/Contents/embedded.provisionprofile"
if [[ -e "$embedded_profile" ]]; then
  pair_dir=$(mktemp -d "$RUNNER_TEMP/sliccy-pair.XXXXXX")
  trap 'rm -rf "$pair_dir"' EXIT
  if ! /usr/bin/codesign -d --extract-certificates="$pair_dir/certificate" "$signed_app" >/dev/null 2>&1 ||
    ! /usr/bin/security cms -D -i "$embedded_profile" > "$pair_dir/profile.plist" 2>/dev/null; then
    echo "The provisioning profile doesn't list the signing certificate: the signature or profile is unreadable." >&2
    exit 1
  fi
  python3 "$(dirname "$0")/profile_certificate.py" "$pair_dir/profile.plist" "$pair_dir/certificate0"
  rm -rf "$pair_dir"
  trap - EXIT
fi
/usr/bin/ditto -c -k --keepParent "$signed_app" "$artifact_dir/Sliccy-notarize.zip"
private_dir=$(mktemp -d "$RUNNER_TEMP/sliccy-notary.XXXXXX")
trap 'rm -rf "$private_dir"' EXIT
printf '%s' "$APPLE_API_KEY_P8_BASE64" | /usr/bin/base64 --decode > "$private_dir/key.p8"
if ! /usr/bin/xcrun notarytool submit "$artifact_dir/Sliccy-notarize.zip" \
  --key "$private_dir/key.p8" --key-id "$APPLE_API_KEY_ID" \
  --issuer "$APPLE_API_KEY_ISSUER_ID" --wait --timeout 30m \
  --output-format json > "$artifact_dir/notarization.json" 2> "$private_dir/notary.log"; then
  echo 'Notarization submission failed or timed out.' >&2
  exit 1
fi
/usr/bin/plutil -extract status raw -o - "$artifact_dir/notarization.json" | /usr/bin/grep -qx Accepted
/usr/bin/xcrun stapler staple "$signed_app"
/usr/bin/xcrun stapler validate "$signed_app"
/usr/bin/codesign --verify --deep --strict -R "=$requirement" "$signed_app"
/usr/sbin/spctl --assess --type execute "$signed_app"
/usr/bin/ditto -c -k --keepParent "$signed_app" "$artifact_dir/Sliccy-$app_version.zip"
/usr/bin/codesign -dvvv "$signed_app" 2> "$artifact_dir/signing.txt"
for helper_name in ScreenProofExecHelper ScreenProofHandoffHelper; do
  helper="$signed_app/Contents/Helpers/$helper_name"
  if [[ -e "$helper" ]]; then /usr/bin/codesign -dvvv "$helper" 2>> "$artifact_dir/signing.txt"; fi
done
(cd "$artifact_dir" && /usr/bin/shasum -a 256 "Sliccy-$app_version.zip" > SHA256SUMS)
printf 'Verified signed app: %s\n' "$signed_app"

if [[ "${SLICCY_RELEASE:-0}" == 1 ]]; then
  "$(dirname "$0")/sign_dmg.sh" "$signed_app" "$artifact_dir"
fi
unset APPLE_API_KEY_P8_BASE64

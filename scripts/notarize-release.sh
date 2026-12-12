#!/bin/sh
set -eu

project_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
. "$project_root/scripts/release-helpers.sh"

if [ "$#" -ne 2 ]; then
    echo "usage: DNSRIVET_NOTARY_PROFILE=<profile> $0 PATH.pkg PATH.zip" >&2
    exit 2
fi
if [ -z "${DNSRIVET_NOTARY_PROFILE:-}" ]; then
    echo "DNSRIVET_NOTARY_PROFILE is required" >&2
    exit 2
fi

package=$1
archive=$2
checksum_dir=$(validate_release_pair "$package" "$archive")
package_name=$(basename -- "$package")
archive_name=$(basename -- "$archive")

for artifact in "$package" "$archive"; do
    /usr/bin/xcrun notarytool submit "$artifact" \
        --keychain-profile "$DNSRIVET_NOTARY_PROFILE" \
        --wait \
        --timeout 30m
done

# Stapling mutates the PKG bytes. Remove any prior manifest for this release
# pair before stapling so a later failure never leaves a stale SHA256SUMS.
invalidate_release_checksums "$checksum_dir" "$archive_name" "$package_name"

# Installer tickets can be stapled. ZIP tickets are looked up online by
# Gatekeeper using the signed binary's code directory hash.
/usr/bin/xcrun stapler staple "$package"
/usr/bin/xcrun stapler validate "$package"
/usr/sbin/spctl --assess --type install --verbose=2 "$package"

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/dnsrivet-notary-check.XXXXXX")
trap 'rm -rf "$work_dir"' EXIT HUP INT TERM
/usr/bin/unzip -q "$archive" -d "$work_dir"
binary=$(find "$work_dir" -type f -name dnsrivet -perm -111 -print -quit)
if [ -z "$binary" ]; then
    echo "notarized archive does not contain an executable named dnsrivet" >&2
    exit 1
fi
/usr/bin/codesign --verify --strict --verbose=2 "$binary"

# A bare command-line tool is not an app bundle, so `spctl --assess --type execute`
# reports "the code is valid but does not seem to be an app" even when the binary is
# correctly signed, notarized, and accepted by Gatekeeper. Tolerate exactly that
# outcome; every other rejection is a real failure. Letting the raw exit status abort
# the script here also skipped the checksum regeneration below, which silently left
# SHA256SUMS holding the pre-staple PKG digest.
assess_status=0
assess_output=$(/usr/sbin/spctl --assess --type execute --verbose=2 "$binary" 2>&1) \
    || assess_status=$?
printf '%s\n' "$assess_output"
if [ "$assess_status" -ne 0 ]; then
    case $assess_output in
        *"does not seem to be an app"*) ;;
        *)
            echo "Gatekeeper rejected the notarized binary" >&2
            exit 1
            ;;
    esac
fi

# Publish SHA256SUMS only after notarization, stapling, and Gatekeeper checks
# have all passed, using a verified temp file and atomic rename.
write_release_checksums "$checksum_dir" "$archive_name" "$package_name"

echo "notarization and Gatekeeper validation passed"
/bin/ls -lh "$archive" "$package" "$checksum_dir/SHA256SUMS"

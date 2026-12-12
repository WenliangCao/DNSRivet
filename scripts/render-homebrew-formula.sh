#!/bin/sh
set -eu

# Shared with the release workflow, before it downloads any assets.
check_version() {
    case "$1" in
        ''|*[!0-9.]*|.*|*.|*..*|*.*.*.*) ;;
        *.*.*) return 0 ;;
    esac
    echo "invalid version: $1 (expected MAJOR.MINOR.PATCH)" >&2
    exit 2
}

if [ "$#" -eq 2 ] && [ "$1" = "--check-version" ]; then
    check_version "$2"
    exit 0
fi
if [ "$#" -ne 3 ]; then
    echo "usage: $0 VERSION ARCHIVE_SHA256 OUTPUT.rb | --check-version VERSION" >&2
    exit 2
fi

version=$1
check_version "$version"
sha256=$2
output=$3
project_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
template="$project_root/packaging/homebrew/dnsrivet.rb.in"

case "$sha256" in
    *[!0-9a-f]*|'') echo "invalid SHA-256: $sha256" >&2; exit 2 ;;
esac
if [ "${#sha256}" -ne 64 ]; then
    echo "invalid SHA-256 length" >&2
    exit 2
fi

/bin/mkdir -p "$(dirname -- "$output")"
/usr/bin/sed \
    -e "s/@VERSION@/$version/g" \
    -e "s/@SHA256@/$sha256/g" \
    "$template" > "$output"

echo "wrote Homebrew formula: $output"

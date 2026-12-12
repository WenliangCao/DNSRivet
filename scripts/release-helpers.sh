# Sourced by build-release.sh and notarize-release.sh, and exercised independently of signing.
verify_native_version() {
    actual=$("$1" version) || return 1
    if [ "$actual" != "DNSRivet $2" ]; then
        echo "release binary does not match Cargo.toml version $2" >&2
        return 1
    fi
}

# Xcode 27 can interpret a second architecture as a second input file.
verify_universal_architectures() {
    "$1" "$2" -verify_arch arm64 && "$1" "$2" -verify_arch x86_64
}

# Use the exact artifact Cargo reported, even on a fresh (cached) build.
# Do not pipe Cargo into the parser: POSIX sh would hide a failed build.
release_executable() {
    "$1" +stable build --release --locked --target "$2" --bin dnsrivet \
        --message-format=json --message-format=json-render-diagnostics >"$3" || return "$?"
    python3 - "$3" <<'PYTHON'
import json
import sys

paths = []
with open(sys.argv[1], encoding="utf-8") as messages:
    for line in messages:
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target", {})
        path = message.get("executable")
        if (target.get("name") == "dnsrivet" and target.get("kind") == ["bin"]
                and isinstance(path, str) and path):
            paths.append(path)
if len(paths) != 1:
    sys.exit(f"expected exactly one dnsrivet binary from Cargo, found {len(paths)}")
print(paths[0])
PYTHON
}

# Refuse to remove or overwrite a SHA256SUMS file that does not belong solely
# to this release's ZIP and PKG artifacts.
verify_owned_checksums() {
    checksum_file=$1
    archive_name=$2
    package_name=$3
    if [ ! -e "$checksum_file" ] && [ ! -L "$checksum_file" ]; then
        return 0
    fi
    if [ -L "$checksum_file" ] || [ ! -f "$checksum_file" ]; then
        echo "refusing to replace non-regular checksum file: $checksum_file" >&2
        return 1
    fi
    while IFS= read -r line || [ -n "$line" ]; do
        digest=${line%%  *}
        rest=${line#"$digest  "}
        if [ "$rest" = "$line" ] || [ "${#digest}" -ne 64 ]; then
            echo "refusing to overwrite unrecognized SHA256SUMS in $(dirname -- "$checksum_file"); use a dedicated release directory" >&2
            return 1
        fi
        case $digest in
            *[!0-9a-fA-F]*)
                echo "refusing to overwrite unrecognized SHA256SUMS in $(dirname -- "$checksum_file"); use a dedicated release directory" >&2
                return 1
                ;;
        esac
        if [ "$rest" != "$archive_name" ] && [ "$rest" != "$package_name" ]; then
            echo "refusing to overwrite unrelated SHA256SUMS in $(dirname -- "$checksum_file"); use a dedicated release directory" >&2
            return 1
        fi
    done < "$checksum_file"
}

# Validate the PKG/ZIP pair and shared release directory before submitting to
# Apple or modifying any file bytes. Prints the canonical directory path.
validate_release_pair() {
    package=$1
    archive=$2
    for artifact in "$package" "$archive"; do
        if [ ! -f "$artifact" ]; then
            echo "artifact not found: $artifact" >&2
            return 1
        fi
    done
    case $package in
        *.pkg) ;;
        *)
            echo "expected a .pkg installer path as the first argument: $package" >&2
            return 1
            ;;
    esac
    case $archive in
        *.zip) ;;
        *)
            echo "expected a .zip archive path as the second argument: $archive" >&2
            return 1
            ;;
    esac
    checksum_dir=$(CDPATH='' cd -- "$(dirname -- "$package")" && pwd -P)
    archive_dir=$(CDPATH='' cd -- "$(dirname -- "$archive")" && pwd -P)
    if [ "$archive_dir" != "$checksum_dir" ]; then
        echo "PKG and ZIP must be in the same release directory" >&2
        return 1
    fi
    package_name=$(basename -- "$package")
    archive_name=$(basename -- "$archive")
    verify_owned_checksums "$checksum_dir/SHA256SUMS" "$archive_name" "$package_name" || return 1
    printf '%s\n' "$checksum_dir"
}

invalidate_release_checksums() {
    checksum_dir=$1
    archive_name=$2
    package_name=$3
    checksum_file="$checksum_dir/SHA256SUMS"
    verify_owned_checksums "$checksum_file" "$archive_name" "$package_name" || return 1
    if [ -f "$checksum_file" ]; then
        /bin/rm -f "$checksum_file"
    fi
}

write_release_checksums() {
    checksum_dir=$1
    archive_name=$2
    package_name=$3
    tmp_file=$(mktemp "$checksum_dir/.SHA256SUMS.tmp.XXXXXX")
    # Chain every step with && because POSIX sh disables `set -e` inside an `if` condition.
    if ! (
        cd "$checksum_dir" &&
            /usr/bin/shasum -a 256 "$archive_name" "$package_name" > "$tmp_file" &&
            [ "$(/usr/bin/wc -l < "$tmp_file" | /usr/bin/tr -d ' ')" -eq 2 ] &&
            /usr/bin/shasum -a 256 -c "$tmp_file" >/dev/null
    ); then
        /bin/rm -f "$tmp_file"
        return 1
    fi
    if ! /bin/chmod 0644 "$tmp_file" || ! /bin/mv -f "$tmp_file" "$checksum_dir/SHA256SUMS"; then
        /bin/rm -f "$tmp_file"
        return 1
    fi
}

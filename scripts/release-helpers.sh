# Sourced by build-release.sh and exercised independently of signing.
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

# Inspect the staged copy. Propagate nm failure before counting its output.
verify_stripped_slice() {
    "$1" -U "$2" > "$3" || return "$?"
    symbols=$(/usr/bin/awk 'NF { n++ } END { print n+0 }' "$3") || return "$?"
    if [ "$symbols" -gt 64 ]; then
        echo "unstripped release slice: $2 ($symbols defined symbols)" >&2
        return 1
    fi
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

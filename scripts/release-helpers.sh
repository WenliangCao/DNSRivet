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

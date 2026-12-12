# Sourced by build-release.sh and exercised independently of signing.
verify_native_version() {
    actual=$("$1" version) || return 1
    if [ "$actual" != "DNSRivet $2" ]; then
        echo "release binary does not match Cargo.toml version $2" >&2
        return 1
    fi
}

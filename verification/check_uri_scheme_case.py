"""Check that config validation treats URI schemes case-insensitively.

Run with an already built DNSRivet binary, for example:

    python3 verification/check_uri_scheme_case.py target/debug/dnsrivet
"""

from pathlib import Path
import subprocess
import sys
import tempfile


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="dnsrivet-uri-scheme-") as temporary:
        path = Path(temporary) / "config.toml"
        results = {}
        for scheme in ("https", "HTTPS"):
            path.write_text(
                '[upstream.0]\ntype = "doh"\n'
                f'endpoint = "{scheme}://resolver.example/dns-query"\n',
                encoding="utf-8",
            )
            results[scheme] = subprocess.run(
                [str(binary), "config", "check", "--config", str(path)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )

    if all(result.returncode == 0 for result in results.values()):
        print("PASS lowercase and uppercase HTTPS schemes validate")
        return 0

    for scheme, result in results.items():
        if result.returncode != 0:
            print(f"FAIL {scheme} rejected: {result.stderr.strip()}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

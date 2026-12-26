"""Check that the stats client rejects an oversized control response header.

Run with an already built DNSRivet binary, for example:

    python3 verification/control_header_limit.py target/debug/dnsrivet

The local peer sends one line just over the 256 KiB control response limit.
The client must reject it before buffering the entire line.
"""

from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 2

    header_size = 256 * 1024 + 1
    with tempfile.TemporaryDirectory(prefix="dnsrivet-control-header-") as temporary:
        socket_path = Path(temporary) / "control.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(socket_path))
            listener.listen(1)

            def serve_once() -> None:
                connection, _ = listener.accept()
                with connection:
                    connection.recv(128)
                    try:
                        connection.sendall(b"X" * header_size + b"\n")
                    except (BrokenPipeError, ConnectionResetError):
                        # The bounded client closes after the first 257 bytes.
                        pass

            server = threading.Thread(target=serve_once, daemon=True)
            server.start()
            result = subprocess.run(
                [str(binary), "stats", "--socket", str(socket_path)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            server.join(timeout=1)

    error = result.stderr.strip()
    if result.returncode != 0 and "control response header too large" in error:
        print(f"PASS rejected {header_size}-byte control response header")
        return 0

    print(
        f"FAIL expected bounded-header rejection, got exit={result.returncode}: {error}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

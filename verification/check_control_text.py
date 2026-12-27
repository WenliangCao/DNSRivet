"""Check that plain-text control output escapes terminal control characters.

Run with an already built DNSRivet binary, for example:

    python3 verification/check_control_text.py target/debug/dnsrivet
"""

from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 2

    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    with tempfile.TemporaryDirectory(prefix="dnsrivet-control-text-") as temporary:
        root = Path(temporary)
        control = root / "control.sock"
        config = root / "config.toml"
        config.write_text(
            "[service]\n"
            f"control_socket = {str(control)!r}\n"
            "[listener.0]\n"
            'ip = "127.0.0.1"\n'
            f"port = {port}\n"
            "[upstream.0]\n"
            'name = "\\u001b[2Jspoofed"\n'
            'type = "legacy"\n'
            'endpoint = "192.0.2.1"\n',
            encoding="utf-8",
        )
        daemon = subprocess.Popen(
            [str(binary), "run", "--config", str(config)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 3
            while not control.exists() and daemon.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            if not control.exists():
                print("FAIL daemon did not create its control socket", file=sys.stderr)
                return 1
            result = subprocess.run(
                [str(binary), "stats", "--socket", str(control)],
                capture_output=True,
                timeout=3,
                check=False,
            )
        finally:
            if daemon.poll() is None:
                daemon.send_signal(signal.SIGINT)
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.terminate()
                    daemon.wait(timeout=3)

    unsafe = [byte for byte in result.stdout if byte < 0x20 and byte not in (0x09, 0x0A, 0x0D) or byte == 0x7F]
    if result.returncode == 0 and not unsafe:
        print("PASS plain-text stats contains no raw terminal control characters")
        return 0

    print(
        f"FAIL stats output contains raw control bytes {unsafe!r}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

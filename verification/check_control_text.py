"""Check that stats and debug logs escape terminal control characters.

Run with an already built DNSRivet binary, for example:

    python3 verification/check_control_text.py target/debug/dnsrivet
"""

from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


def has_unsafe_control(data: bytes) -> bool:
    return any(byte < 0x20 and byte not in (0x09, 0x0A, 0x0D) or byte == 0x7F for byte in data)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 2

    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream.bind(("127.0.0.1", 0))
    upstream_port = upstream.getsockname()[1]
    upstream.settimeout(0.2)
    stopped = threading.Event()

    def serve_once() -> None:
        while not stopped.is_set():
            try:
                query, peer = upstream.recvfrom(4096)
            except socket.timeout:
                continue
            reply = bytearray(query)
            reply[2] |= 0x80
            reply[3] |= 0x80
            reply[6:8] = struct.pack("!H", 1)
            reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + bytes((192, 0, 2, 1))
            upstream.sendto(reply, peer)

    responder = threading.Thread(target=serve_once, daemon=True)
    responder.start()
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
            'name = "\\u001b[2Jspoofed"\ntype = "legacy"\n'
            f'endpoint = "127.0.0.1:{upstream_port}"\n'
            "[upstream.1]\n"
            'name = "backup"\ntype = "legacy"\n'
            f'endpoint = "127.0.0.1:{upstream_port}"\n',
            encoding="utf-8",
        )
        daemon = subprocess.Popen(
            [str(binary), "run", "--config", str(config), "--verbose"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 3
            while not control.exists() and daemon.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            if not control.exists():
                print("FAIL daemon did not create its control socket", file=sys.stderr)
                return 1

            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(2)
            query = (
                struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
                + b"\x05alias\x04test\0"
                + struct.pack("!HH", 1, 1)
            )
            response = None
            while response is None and time.monotonic() < deadline:
                try:
                    client.sendto(query, ("127.0.0.1", port))
                    response, _ = client.recvfrom(4096)
                except (socket.timeout, OSError):
                    continue
            if response is None:
                print("FAIL daemon did not answer the loopback query", file=sys.stderr)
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
            _, logs = daemon.communicate(timeout=3)
            stopped.set()
            responder.join(timeout=1)
            upstream.close()

    text_unsafe = has_unsafe_control(result.stdout)
    log_unsafe = has_unsafe_control(logs)
    if result.returncode == 0 and not text_unsafe and not log_unsafe:
        print("PASS stats and debug logs contain no raw terminal controls")
        return 0

    print(
        f"FAIL stats_controls={text_unsafe} log_controls={log_unsafe}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

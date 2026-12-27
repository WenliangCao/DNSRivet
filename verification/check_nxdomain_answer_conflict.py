"""Check that NXDOMAIN responses with positive answers are not cached.

Run with an already built DNSRivet binary, for example:

    python3 verification/check_nxdomain_answer_conflict.py target/debug/dnsrivet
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


def dns_query(identifier: int) -> bytes:
    return (
        struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0)
        + b"\x05alias\x04test\0"
        + struct.pack("!HH", 1, 1)
    )


def contradictory_reply(query: bytes) -> bytes:
    reply = bytearray(query)
    reply[2] = 0x81
    reply[3] = 0x83
    reply[6:8] = struct.pack("!H", 1)
    reply[8:10] = struct.pack("!H", 1)
    reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes((192, 0, 2, 9))
    soa = b"\xc0\x0c\xc0\x0c" + struct.pack("!IIIII", 1, 2, 3, 4, 300)
    reply += b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 300, len(soa)) + soa
    return bytes(reply)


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
    upstream.settimeout(0.2)
    upstream_port = upstream.getsockname()[1]
    upstream_count = [0]
    stopped = threading.Event()

    def serve_once() -> None:
        while not stopped.is_set():
            try:
                query, peer = upstream.recvfrom(4096)
            except socket.timeout:
                continue
            upstream_count[0] += 1
            upstream.sendto(contradictory_reply(query), peer)

    responder = threading.Thread(target=serve_once, daemon=True)
    responder.start()
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        listen_port = reservation.getsockname()[1]

    with tempfile.TemporaryDirectory(prefix="dnsrivet-nxdomain-answer-") as temporary:
        config = Path(temporary) / "config.toml"
        config.write_text(
            "[service]\ncache_enable = true\ncache_size = 16\n"
            "[listener.0]\nip = \"127.0.0.1\"\n"
            f"port = {listen_port}\n"
            "[upstream.0]\nname = \"local\"\ntype = \"legacy\"\n"
            f"endpoint = \"127.0.0.1:{upstream_port}\"\n",
            encoding="utf-8",
        )
        daemon = subprocess.Popen(
            [str(binary), "run", "--config", str(config)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(0.2)
            deadline = time.monotonic() + 3
            replies = []
            for identifier in (1, 2):
                query = dns_query(identifier)
                response = None
                while response is None and time.monotonic() < deadline:
                    try:
                        client.sendto(query, ("127.0.0.1", listen_port))
                        candidate, _ = client.recvfrom(4096)
                        if candidate[:2] == struct.pack("!H", identifier):
                            response = candidate
                    except (socket.timeout, OSError):
                        continue
                if response is None:
                    print(f"FAIL no response for query {identifier}", file=sys.stderr)
                    return 1
                replies.append(response)
                if identifier == 1:
                    time.sleep(0.05)
        finally:
            if daemon.poll() is None:
                daemon.send_signal(signal.SIGINT)
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.terminate()
                    daemon.wait(timeout=3)
            stopped.set()
            responder.join(timeout=1)
            upstream.close()

    if upstream_count[0] == 2:
        print("PASS contradictory NXDOMAIN response was fetched for both queries")
        return 0
    print(
        f"FAIL two contradictory NXDOMAIN replies produced only {upstream_count[0]} "
        f"upstream request(s) and {len(replies)} client replies",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

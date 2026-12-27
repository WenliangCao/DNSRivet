"""Small foreground fixture for CLI checks using only local DNS peers."""

from contextlib import contextmanager
from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time


HOST = "127.0.0.1"


def binary_path(path):
    binary = Path(path).resolve(strict=True)
    version = subprocess.check_output(["cargo", "-V"], text=True, timeout=10)
    if "huacnlee/cargo" not in version:
        raise RuntimeError(f"unexpected cargo version: {version}")
    return binary


def query(ident, name, qtype=1):
    labels = [label.encode("ascii") for label in name.rstrip(".").split(".")]
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


def answer(packet, ttl=60, ip=b"\xc0\x00\x02\x01"):
    rr = struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + ip
    return packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:] + rr


def free_address():
    for _ in range(32):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((HOST, 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError as error:
                if error.errno == errno.EADDRINUSE:
                    continue
                raise
            return tcp.getsockname()
    raise RuntimeError("no free UDP/TCP loopback port")


@contextmanager
def upstream(respond):
    """Yield an IP:port. A response of None models a silent peer."""
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((HOST, 0))
        sock.settimeout(0.2)
        done = threading.Event()
        errors = []

        def serve():
            try:
                while not done.is_set():
                    try:
                        packet, peer = sock.recvfrom(65535)
                    except TimeoutError:
                        continue
                    reply = respond(packet)
                    if reply is not None:
                        sock.sendto(reply, peer)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield f"{HOST}:{sock.getsockname()[1]}"
        finally:
            done.set()
            thread.join(timeout=3)
            if thread.is_alive():
                raise RuntimeError("test peer did not stop")
            if errors:
                raise errors[0]


@dataclass
class Foreground:
    address: tuple[str, int]
    control: Path
    pid: int

    def command(self, command):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(3)
            client.connect(str(self.control))
            client.sendall(command.encode() + b"\n")
            with client.makefile("rb") as stream:
                reply = stream.read().decode()
        if not reply.startswith("OK"):
            raise ValueError(reply)
        return reply[2:].strip()

    def stats(self):
        return json.loads(self.command("STATS JSON"))

    def udp(self, packet):
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.connect(self.address)
            client.send(packet)
            return client.recv(65535)


@contextmanager
def foreground(path, *options):
    binary = binary_path(path)
    with tempfile.TemporaryDirectory(prefix="dr-verify-", dir="/tmp") as tmp:
        control = Path(tmp) / "control.sock"
        log_path = Path(tmp) / "daemon.log"
        address = free_address()
        args = [str(binary), "run", "--listen", f"{HOST}:{address[1]}",
                "--control-socket", str(control), *options]
        with log_path.open("wb") as log:
            process = subprocess.Popen(args, stdout=log, stderr=log,
                                       env={**os.environ, "DNSRIVET_SERVICE": "0"})
            try:
                deadline = time.monotonic() + 5
                while not control.exists() or b"listening on" not in log_path.read_bytes():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("daemon startup failed\n" + log_path.read_text())
                    time.sleep(0.01)
                yield Foreground(address, control, process.pid)
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
                if process.returncode != 0:
                    raise RuntimeError(f"daemon exited {process.returncode}\n" + log_path.read_text())

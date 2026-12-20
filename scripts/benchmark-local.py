#!/usr/bin/env python3
"""Compare foreground DNSRivet binaries using loopback-only DNS traffic.

Example: python3 scripts/benchmark-local.py --binary before=PATH --binary after=PATH
No service commands, root access, public DNS queries, or third-party packages.
CPU includes daemon startup/shutdown; use enough queries to amortize those costs.
"""

import argparse
import asyncio
import contextlib
import errno
import json
import os
from pathlib import Path
import socket
import statistics
import struct
import subprocess
import tempfile
import time


QUERY = struct.pack("!6H", 0, 0x0100, 1, 0, 0, 0) + b"\x05bench\x07invalid\0\0\x01\0\x01"
ANSWER = (
    struct.pack("!6H", 0, 0x8180, 1, 1, 0, 0)
    + QUERY[12:]
    + b"\xc0\x0c\0\x01\0\x01"
    + struct.pack("!IH", 120, 4)
    + bytes([192, 0, 2, 1])
)


# Populate with a 4096-byte EDNS budget. A subsequent 512-byte client for
# the same key must receive exactly one question, TC and a minimal OPT.
OPT = struct.pack("!BHHIH", 0, 41, 4096, 0, 0)
WIDE = QUERY[:11] + b"\x01" + QUERY[12:] + OPT
NARROW = WIDE[:-8] + struct.pack("!H", 512) + WIDE[-6:]
LARGE = ANSWER[:6] + struct.pack("!H", 250) + ANSWER[8:len(QUERY)] + ANSWER[-16:] * 250
TRUNCATED = struct.pack("!6H", 0, 0x8380, 1, 0, 0, 1) + QUERY[12:] + OPT


def query_template(padding):
    if not padding:
        return QUERY
    # An empty-content EDNS Padding option (RFC 7830) after the question.
    opt = struct.pack("!BHHIHHH", 0, 41, 4096, 0, padding + 4, 12, padding)
    return QUERY[:11] + b"\x01" + QUERY[12:] + opt + bytes(padding)


def valid_answer(packet, query):
    if query == WIDE:
        return packet == LARGE
    # Only TTL aging is allowed to change the answer.
    return (len(packet) == len(ANSWER) and packet[:2] == query[:2]
            and packet[2:12] == ANSWER[2:12] and packet[12:len(QUERY)] == query[12:len(QUERY)]
            and packet[-16:-10] == ANSWER[-16:-10] and packet[-6:] == ANSWER[-6:]
            and 0 < int.from_bytes(packet[-10:-6], "big") <= 120)


class Responder(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.queries = 0
        self.delay = 0
        self.held = None

    def datagram_received(self, packet, peer):
        if packet[2:13] != self.template[2:13] or packet[18:] != self.template[18:]:
            raise ValueError("unexpected benchmark query")
        self.queries += 1
        if self.template == WIDE:
            reply = packet[:2] + LARGE[2:]
        else:
            reply = packet[:2] + ANSWER[2:12] + packet[12:len(QUERY)] + ANSWER[len(QUERY):]
        if self.held is not None:
            self.held.put_nowait((reply, peer))
        elif self.delay:
            asyncio.get_running_loop().call_later(self.delay, self.transport.sendto, reply, peer)
        else:
            self.transport.sendto(reply, peer)


class Client(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.pending = {}

    def datagram_received(self, packet, _peer):
        ident = int.from_bytes(packet[:2], "big")
        pending, query = self.pending.get(ident, (None, None))
        if pending is not None and not pending.done():
            if not valid_answer(packet, query):
                pending.set_exception(ValueError("unexpected benchmark answer"))
            else:
                pending.set_result(None)

    async def exchange(self, port, ident, template=QUERY):
        pending = asyncio.get_running_loop().create_future()
        query = ident.to_bytes(2, "big") + template[2:]
        self.pending[ident] = pending, query
        started = time.perf_counter_ns()
        self.transport.sendto(query, ("127.0.0.1", port))
        try:
            await pending
            return time.perf_counter_ns() - started
        finally:
            self.pending.pop(ident, None)


def listener_port():
    # TCP and UDP have independent port namespaces. Check both before the
    # daemon takes over, including when a responder already owns a UDP port.
    for _ in range(32):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError as error:
                if error.errno == errno.EADDRINUSE:
                    continue
                raise
            return tcp.getsockname()[1]
    raise OSError("no free loopback port for both TCP and UDP")


@contextlib.asynccontextmanager
async def daemon(binary, upstreams, cached, directory):
    port = listener_port()
    args = [str(binary), "run", "--listen", f"127.0.0.1:{port}"]
    for upstream in upstreams:
        args += ["--upstream", f"legacy=127.0.0.1:{upstream}"]
    if not cached:
        args.append("--no-cache")
    log_path = directory / "daemon.log"
    result = {}
    with log_path.open("wb") as log:
        process = subprocess.Popen(args, stdout=log, stderr=log, env={**os.environ, "DNSRIVET_SERVICE": "0"})
        try:
            deadline = time.monotonic() + 5
            while b"listening on" not in log_path.read_bytes():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("benchmark daemon did not start: " + log_path.read_text())
                await asyncio.sleep(0.01)
            yield process.pid, port, result
        finally:
            if process.returncode is None:
                process.terminate()
                # wait4 accounts only this daemon, not the Python load generator.
                _, status, usage = await asyncio.to_thread(os.wait4, process.pid, 0)
                process.returncode = os.waitstatus_to_exitcode(status)
                result["cpu_seconds"] = usage.ru_utime + usage.ru_stime
                result["peak_rss_kib"] = usage.ru_maxrss / 1024 if os.uname().sysname == "Darwin" else usage.ru_maxrss


def rss_kib(pid):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True))


async def inflight(binary, upstreams, concurrency, responder, client, directory):
    """Measure resident growth with exactly N transactions awaiting replies."""
    before = responder.queries
    async with daemon(binary, upstreams, False, directory) as (pid, port, _):
        await asyncio.wait_for(client.exchange(port, 0, responder.template), 5)
        idle = rss_kib(pid)
        responder.held = asyncio.Queue()
        replies = []
        requests = []
        try:
            # Wait for each group to reach the upstream so kernel queue sizes
            # don't become the limiting factor. Reject any extra messages from
            # the 300 ms hedge or the 1 s retry, including late arrivals.
            async with asyncio.timeout(0.9):
                group = min(32, 16384 // len(responder.template))
                for start in range(0, concurrency, group):
                    for i in range(start, min(start + group, concurrency)):
                        template = responder.template[:13] + f"{i:05x}".encode() + responder.template[18:]
                        requests.append(asyncio.create_task(client.exchange(port, i + 1, template)))
                    while len(replies) < len(requests):
                        replies.append(await responder.held.get())
                if len({reply[13:18] for reply, _ in replies}) != concurrency:
                    raise ValueError("expected distinct outstanding names")
                busy = rss_kib(pid)
                for start in range(0, concurrency, 32):
                    for reply, peer in replies[start:start + 32]:
                        responder.transport.sendto(reply, peer)
                    await asyncio.gather(*requests[start:start + 32])
                if not responder.held.empty():
                    raise ValueError("unexpected retransmission")
        finally:
            responder.held = None
            for request in requests:
                request.cancel()
            await asyncio.gather(*requests, return_exceptions=True)
    if responder.queries - before != concurrency + 1:
        raise ValueError("expected exactly one upstream request per client query")
    return {"idle_kib": idle, "busy_kib": busy, "growth_kib": busy - idle, "forwarded": len(replies)}


def udp_window(port, concurrency, queries, truncated):
    """Closed-loop UDP load without per-message asyncio tasks or timers."""
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", port))
        sock.settimeout(3)
        template = NARROW if truncated else QUERY
        packets = [(i + 1).to_bytes(2, "big") + template[2:] for i in range(min(queries, concurrency))]
        sent = {}
        samples = []
        start = time.perf_counter_ns()
        for packet in packets:
            sent[packet[:2]] = time.perf_counter_ns()
            sock.send(packet)
        remaining = queries - len(packets)
        while sent:
            response = sock.recv(4097)
            received = time.perf_counter_ns()
            key = response[:2]
            samples.append(received - sent.pop(key))
            packet = packets[int.from_bytes(key, "big") - 1]
            if truncated:
                if response != key + TRUNCATED[2:]:
                    raise ValueError("unexpected truncated UDP answer")
            elif not valid_answer(response, packet):
                raise ValueError("unexpected windowed UDP answer")
            if remaining:
                remaining -= 1
                sent[key] = time.perf_counter_ns()
                sock.send(packet)
        return [samples], time.perf_counter_ns() - start


async def run_case(binary, mode, concurrency, queries, responder, client, directory):
    upstream = responder.transport.get_extra_info("sockname")[1]
    # The second responder shares the same endpoint; a healthy primary must
    # receive exactly one forwarded copy, never speculative background traffic.
    upstreams = [upstream] * (2 if mode in ("legacy2", "inflight2") else 1)
    responder.delay = 0.010 if mode == "burst" else 0
    if mode in ("inflight", "inflight2"):
        return await inflight(binary, upstreams, concurrency, responder, client, directory)
    cached = mode not in ("legacy1", "legacy2")
    before = responder.queries
    async with daemon(binary, upstreams, cached, directory) as (pid, port, metrics):
        await asyncio.wait_for(client.exchange(port, 0, responder.template), 5)

        async def bursts():
            # Each wave uses a new cold QNAME. The local responder waits 10 ms.
            samples = []
            for start in range(0, queries, concurrency):
                template = QUERY[:13] + f"{start // concurrency:05x}".encode() + QUERY[18:]
                samples.extend(await asyncio.gather(*(
                    client.exchange(port, i + 1, template)
                    for i in range(min(concurrency, queries - start))
                )))
            return [samples]

        async def load(worker):
            samples = []
            if mode in ("tcp-cached", "pipeline"):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                depth = 32 if mode == "pipeline" else 1
                packets = [(i + 1).to_bytes(2, "big") + QUERY[2:] for i in range(depth)]
                framed = b"".join(len(q).to_bytes(2, "big") + q for q in packets)
                try:
                    count = len(range(worker, queries, concurrency))
                    for offset in range(0, count, depth):
                        batch = min(depth, count - offset)
                        pending = {q[:2]: q for q in packets[:batch]}
                        started = time.perf_counter_ns()
                        writer.write(framed[:batch * (len(QUERY) + 2)])
                        await writer.drain()
                        while pending:
                            size = int.from_bytes(await reader.readexactly(2), "big")
                            response = await reader.readexactly(size)
                            if not valid_answer(response, pending.pop(response[:2])):
                                raise ValueError("unexpected TCP answer")
                            samples.append(time.perf_counter_ns() - started)
                finally:
                    writer.close()
                    await writer.wait_closed()
            else:
                for _ in range(worker, queries, concurrency):
                    samples.append(await client.exchange(port, worker + 1, responder.template))
            return samples
        if mode in ("window", "truncated"):
            batches, elapsed = await asyncio.to_thread(udp_window, port, concurrency, queries, mode == "truncated")
        else:
            started = time.perf_counter_ns()
            batches = await asyncio.wait_for(
                bursts() if mode == "burst" else asyncio.gather(*(load(worker) for worker in range(concurrency))),
                120 + (queries // concurrency) * responder.delay * 2,
            )
            elapsed = time.perf_counter_ns() - started
        rss = rss_kib(pid)
    expected = 1 if cached else queries + 1
    forwarded = responder.queries - before - 1  # exclude warmup
    if mode == "burst":
        if not (queries + concurrency - 1) // concurrency <= forwarded <= queries:
            raise ValueError(f"invalid burst count {forwarded}")
    elif forwarded != expected - 1:
        raise ValueError(f"unexpected upstream count {forwarded}")
    samples = sorted(value for batch in batches for value in batch)
    return {
        "forwarded": forwarded,
        "p99_us": round(samples[int(len(samples) * 0.99)] / 1000, 2),
        "qps": round(queries * 1e9 / elapsed),
        "p50_us": round(statistics.median(samples) / 1000, 2),
        "p95_us": round(samples[int(len(samples) * 0.95)] / 1000, 2),
        "cpu_us_per_query": round(metrics["cpu_seconds"] * 1e6 / queries, 3),
        "rss_kib": rss,
        "peak_rss_kib": round(metrics["peak_rss_kib"]),
    }


async def benchmark(args):
    binaries = []
    for item in args.binary:
        label, separator, path = item.partition("=")
        if not separator:
            path, label = item, Path(item).name
        binary = Path(path).resolve(strict=True)
        binaries.append((label, binary))
    loop = asyncio.get_running_loop()
    server_transport, responder = await loop.create_datagram_endpoint(Responder, local_addr=("127.0.0.1", 0))
    client_transport, client = await loop.create_datagram_endpoint(Client, local_addr=("127.0.0.1", 0))
    rows = []
    try:
        with tempfile.TemporaryDirectory(prefix="dnsrivet-bench-") as temporary:
            for mode in args.mode:
                responder.template = WIDE if mode == "truncated" else query_template(args.padding)
                for concurrency in args.concurrency:
                    for sample in range(args.samples):
                        # Alternate order to reduce drift from warmup and thermal effects.
                        ordered = binaries if sample % 2 == 0 else list(reversed(binaries))
                        for label, binary in ordered:
                            values = await run_case(binary, mode, concurrency, args.queries, responder, client, Path(temporary))
                            row = {"binary": label, "mode": mode, "concurrency": concurrency, "sample": sample + 1, **values}
                            if args.padding:
                                row["padding_bytes"] = args.padding
                            rows.append(row)
                            print(json.dumps(row), flush=True)
    finally:
        client_transport.close()
        server_transport.close()
    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", action="append", required=True, help="LABEL=PATH; repeat to compare")
    parser.add_argument("--mode", nargs="+", choices=["cached", "window", "truncated", "tcp-cached", "legacy1", "legacy2", "burst", "pipeline", "inflight", "inflight2"], default=["cached", "legacy1", "legacy2"])
    parser.add_argument("--concurrency", nargs="+", type=int, default=[1, 32])
    parser.add_argument("--queries", type=int, default=20000)
    parser.add_argument("--padding", type=int, default=0, help="EDNS padding bytes for uncached UDP or inflight")
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--json", help="also save measurements to this file")
    args = parser.parse_args()
    if args.padding and (not 1 <= args.padding <= 4096 - len(QUERY) - 15
                         or set(args.mode) - {"inflight", "inflight2", "legacy1", "legacy2"}):
        parser.error(f"padding requires uncached UDP and 1 to {4096 - len(QUERY) - 15} bytes")
    limit = 512 if set(args.mode) <= {"inflight", "inflight2"} else 128
    if args.queries < 1 or args.samples < 1 or any(not 1 <= n <= limit for n in args.concurrency):
        parser.error(f"positive query/sample counts and concurrency between 1 and {limit} are required")
    # Each TCP worker owns one persistent connection. UDP workers share a socket.
    if "burst" in args.mode and args.queries > min(args.concurrency) * 2**20:
        parser.error("burst supports at most 2^20 distinct names")
    if {"tcp-cached", "pipeline"}.intersection(args.mode) and any(n > 64 for n in args.concurrency):
        parser.error("TCP concurrency cannot exceed 64 (server TCP connection limit)")
    asyncio.run(benchmark(args))


if __name__ == "__main__":
    main()

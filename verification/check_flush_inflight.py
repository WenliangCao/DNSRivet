"""An empty cache flush must not fail a healthy, uncached split-DNS query."""

import argparse
import socket
from threading import Event

from loopback_fixture import answer, foreground, query, upstream


def check(binary, direct):
    arrived, release = Event(), Event()

    def respond(packet):
        arrived.set()
        if not release.wait(timeout=3):
            raise TimeoutError("test did not release the response")
        return answer(packet)

    with upstream(respond) as peer, foreground(
        binary, "--upstream", "legacy=" + peer, "--no-cache",
        "--split-dns", "test=" + (peer if direct else "upstream.0"),
    ) as daemon, socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(4)
        client.connect(daemon.address)
        packet = query(1, "flush.test")
        client.send(packet)
        try:
            assert arrived.wait(timeout=2), "query never arrived at the local peer"
            assert daemon.command("FLUSH").startswith("flushed 0 ")
        finally:
            release.set()
        first = client.recv(4096)
        control = query(2, "flush.test")
        client.send(control)
        assert client.recv(4096) == answer(control)
        stats = daemon.stats()
        assert not stats["cache"]["enabled"] and stats["routing"]["system_fallback"] == 0
        if not direct:
            assert stats["upstreams"][0]["ok"] == 2, stats
        print(f"direct={direct}, RCODE with flush={first[3] & 15}, without flush=0")
        return first == answer(packet)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    args = parser.parse_args()
    results = [check(args.binary, direct) for direct in (False, True)]
    raise SystemExit(0 if all(results) else 1)

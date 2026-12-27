"""Compare client-visible SERVFAIL replies with the foreground stats counters."""

import argparse

from loopback_fixture import foreground, query, upstream


def servfail(packet):
    return packet[:2] + b"\x81\x82" + packet[4:]


def check(binary, cached):
    options = [] if cached else ["--no-cache"]
    with upstream(servfail) as peer, foreground(
        binary, "--upstream", "legacy=" + peer, "--split-dns", "test=upstream.0", *options
    ) as daemon:
        count = 2 if cached else 1
        for ident in range(count):
            packet = query(ident, "counter.test")
            reply = daemon.udp(packet)
            assert reply == servfail(packet), reply
        stats = daemon.stats()
        assert stats["queries"]["total"] == count, stats
        assert stats["upstreams"][0]["servfail"] == 1, stats
        assert stats["cache"]["hits"] == count - 1, stats
        reported = stats["queries"]["servfail_sent"]
        print(f"cache={cached} client SERVFAIL={count} stats.servfail_sent={reported}")
        return reported == count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    args = parser.parse_args()
    results = [check(args.binary, cached) for cached in (False, True)]
    raise SystemExit(0 if all(results) else 1)

"""Check README claims against a real local control socket and two DNS peers."""

import argparse
import json
from pathlib import Path
import subprocess
import time

from loopback_fixture import answer, binary_path, foreground, query, upstream


def control(binary, readme):
    with upstream(answer) as peer, foreground(
        binary, "--upstream", "legacy=" + peer, "--split-dns", "test=upstream.0"
    ) as daemon:
        def request(*args):
            return subprocess.check_output(
                [binary_path(binary), *args, "--socket", daemon.control], timeout=5, text=True
            ).strip()

        packet = query(1, "local.test")
        assert daemon.udp(packet) == answer(packet)
        before = json.loads(request("stats", "--json"))
        flushed = request("cache", "flush")
        after = json.loads(request("stats", "--json"))
        assert before["cache"]["entries"] == 1 and after["cache"]["entries"] == 0
        print(f"stats --json recorded {before['queries']['total']} query, cache flush returned {flushed!r}")
    return [text for text in ("No control plane.", "无控制平面。") if text in readme]


def hedging(binary, readme):
    started = []

    def primary(packet):
        if packet[12:] == query(0, "goal.test")[12:]:
            started.append(time.monotonic())
            time.sleep(0.175)
        return answer(packet)

    def backup(packet):
        started.append(time.monotonic())
        return answer(packet, ip=bytes([192, 0, 2, 2]))

    with upstream(primary) as first, upstream(backup) as second, foreground(
        binary, "--upstream", "legacy=" + first, "--upstream", "legacy=" + second, "--no-cache"
    ) as daemon:
        for i in range(12):
            packet = query(i, f"warm{i}.test")
            assert daemon.udp(packet) == answer(packet)
        assert not started, "unexpected backup request during warmup"
        packet = query(12, "goal.test")
        assert daemon.udp(packet) == answer(packet, ip=bytes([192, 0, 2, 2]))
        assert daemon.stats()["upstreams"][1]["hedges_won"] == 1
        elapsed = (started[1] - started[0]) * 1000
        assert 0 < elapsed < 300, elapsed
        print(f"backup received the query after {elapsed:.1f} ms")
    claims = ("when an upstream has not answered within 300 ms", "某个上游 300 毫秒内未应答时")
    return [text for text in claims if text in readme]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("scenario", choices=("control", "hedging"))
    args = parser.parse_args()
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    test = control if args.scenario == "control" else hedging
    stale = test(args.binary, readme)
    if stale:
        raise SystemExit(f"README still contains {stale!r}")

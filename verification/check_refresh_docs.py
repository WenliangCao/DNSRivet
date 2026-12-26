"""Check that README route-refresh cadence matches the running scheduler.

Run with:

    python3 verification/check_refresh_docs.py
"""

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    source = (ROOT / "src/proxy/network.rs").read_text()
    readme = (ROOT / "README.md").read_text()
    safety = re.search(
        r"const SAFETY_CHECK_INTERVAL: Duration = Duration::from_secs\((\d+)\)",
        source,
    )
    fallback = re.search(
        r"const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs\((\d+)\)",
        source,
    )
    scoped = re.search(
        r"const FALLBACK_SCOPED_REFRESH: Duration = Duration::from_secs\((\d+)\)",
        source,
    )
    if not (safety and fallback and scoped):
        print("FAIL route refresh constants need a manual documentation review", file=sys.stderr)
        return 1

    seconds = safety.group(1)
    fallback_seconds = fallback.group(1)
    scoped_seconds = scoped.group(1)
    tick = chr(96)
    route_section = readme.split("A route-source check", maxsplit=1)[-1].split("## Configuration", maxsplit=1)[0]
    vpn_section = readme.split("Set " + tick + "vpn_split_dns = true" + tick, maxsplit=1)[-1].split("Set " + tick + "nat64_discovery = true" + tick, maxsplit=1)[0]
    chinese_service_section = readme.split("如果 macOS 报告了启动后新出现", maxsplit=1)[-1].split("首次成功启动后", maxsplit=1)[0]
    chinese_route_section = chinese_service_section
    chinese_vpn_section = readme.rsplit("vpn_split_dns = true", maxsplit=1)[-1].split("nat64_discovery = true", maxsplit=1)[0]

    problems = []
    if "once per second" in route_section:
        problems.append("English route discovery claims a one-second check")
    if "every second" in vpn_section:
        problems.append("English VPN discovery claims a one-second check")
    if "AF_ROUTE" not in route_section or f"{seconds}-second" not in route_section:
        problems.append("English route discovery omits the event watcher safety cadence")
    if f"{fallback_seconds}-second" not in route_section:
        problems.append("English route discovery omits the fallback polling cadence")
    if f"{scoped_seconds} seconds" not in vpn_section:
        problems.append("English VPN discovery omits the scoped snapshot fallback cadence")
    if "每秒一次的" in chinese_route_section:
        problems.append("Chinese route discovery claims a one-second check")
    if "每秒检查" in chinese_vpn_section:
        problems.append("Chinese VPN discovery claims a one-second check")
    if "AF_ROUTE" not in chinese_route_section or f"{seconds} 秒" not in chinese_route_section:
        problems.append("Chinese route discovery omits the event watcher safety cadence")
    if f"{fallback_seconds} 秒" not in chinese_route_section:
        problems.append("Chinese route discovery omits the fallback polling cadence")
    if f"{scoped_seconds} 秒" not in chinese_vpn_section:
        problems.append("Chinese VPN discovery omits the scoped snapshot fallback cadence")

    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    print("PASS README route refresh cadence matches the scheduler")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

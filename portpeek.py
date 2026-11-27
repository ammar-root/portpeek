#!/usr/bin/env python3
"""portpeek - a small TCP port scanner for checking machines you own.

It opens a plain TCP connection to each port and reports the ones that accept
it. Nothing else: no packets are forged, no exploits, no OS fingerprinting.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

__version__ = "1.0.0"

MAX_PORT = 65535

# A short, common service map. Only used to label output.
SERVICES: Dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    587: "submission",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
    27017: "mongodb",
}

DEFAULT_PORTS = [22, 80, 443, 3000, 3306, 5432, 8000, 8080, 8443]


def parse_ports(spec: str) -> List[int]:
    """Parse a port specification like '22,80,8000-8010' into sorted ports."""
    ports = set()
    if not spec or not spec.strip():
        raise ValueError("no ports given")
    for chunk in spec.split(","):
        part = chunk.strip()
        if not part:
            raise ValueError("empty entry in port list")
        if "-" in part:
            start_text, _, end_text = part.partition("-")
            try:
                start, end = int(start_text), int(end_text)
            except ValueError as exc:
                raise ValueError(f"not a port range: {part}") from exc
            if start > end:
                raise ValueError(f"range starts after it ends: {part}")
            candidates = range(start, end + 1)
        else:
            try:
                candidates = [int(part)]
            except ValueError as exc:
                raise ValueError(f"not a port: {part}") from exc
        for port in candidates:
            if not 1 <= port <= MAX_PORT:
                raise ValueError(f"port out of range 1-{MAX_PORT}: {port}")
            ports.add(port)
    return sorted(ports)


def service_name(port: int) -> str:
    """Return a short service label for a port, or an empty string."""
    return SERVICES.get(port, "")


def scan_port(host: str, port: int, timeout: float = 0.5) -> bool:
    """Return True when a TCP connection to host:port succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def grab_banner(host: str, port: int, timeout: float = 1.0) -> Optional[str]:
    """Connect and read up to 80 bytes the service sends unprompted."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            conn.settimeout(timeout)
            try:
                data = conn.recv(80)
            except (OSError, socket.timeout):
                return None
    except (OSError, socket.timeout):
        return None
    if not data:
        return None
    return data.decode("utf-8", errors="replace").strip().splitlines()[0][:80]


def scan(host: str, ports: List[int], timeout: float = 0.5,
         workers: int = 100, banners: bool = False) -> List[Dict[str, object]]:
    """Scan *ports* on *host* and return the open ones, ordered by port."""
    workers = max(1, min(workers, len(ports) or 1))
    open_ports: List[int] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda port: (port, scan_port(host, port, timeout)), ports)
        for port, is_open in results:
            if is_open:
                open_ports.append(port)
    open_ports.sort()

    rows: List[Dict[str, object]] = []
    for port in open_ports:
        row: Dict[str, object] = {"port": port, "service": service_name(port)}
        if banners:
            row["banner"] = grab_banner(host, port, timeout)
        rows.append(row)
    return rows


def resolve(host: str) -> str:
    """Resolve a hostname to one IPv4 address."""
    try:
        return socket.gethostbyname(host)
    except OSError as exc:
        raise ValueError(f"cannot resolve {host}: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portpeek",
        description="Check which TCP ports answer on a host you own.",
    )
    parser.add_argument("host", nargs="?", default="127.0.0.1",
                        help="host or address to scan (default: 127.0.0.1)")
    parser.add_argument("-p", "--ports", default=",".join(str(p) for p in DEFAULT_PORTS),
                        help="ports, e.g. 22,80,8000-8010 (default: a short common list)")
    parser.add_argument("-t", "--timeout", type=float, default=0.5,
                        help="connect timeout in seconds (default: 0.5)")
    parser.add_argument("-w", "--workers", type=int, default=100,
                        help="parallel connections (default: 100)")
    parser.add_argument("--banner", action="store_true",
                        help="read the first line the service sends, when it sends one")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--version", action="version", version=f"portpeek {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"portpeek: {exc}", file=sys.stderr)
        return 2

    try:
        address = resolve(args.host)
    except ValueError as exc:
        print(f"portpeek: {exc}", file=sys.stderr)
        return 2

    rows = scan(address, ports, timeout=args.timeout, workers=args.workers,
                banners=args.banner)

    if args.json:
        print(json.dumps({
            "host": args.host,
            "address": address,
            "scanned": len(ports),
            "open": rows,
        }, indent=2))
        return 0

    print(f"scanned {len(ports)} ports on {args.host} ({address})")
    if not rows:
        print("no open ports")
        return 0
    for row in rows:
        label = f"  {row['service']}" if row["service"] else ""
        banner = f"  {row['banner']}" if row.get("banner") else ""
        print(f"  open  {row['port']:<6}{label}{banner}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

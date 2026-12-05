#!/usr/bin/env python3
"""NetPulse AI — standalone CLI (stdlib only, no FastAPI import).

Usage:
    python tools/netpulse.py ping --host localhost
    python tools/netpulse.py scan --hosts localhost 127.0.0.1
    python tools/netpulse.py ports --host localhost --ports 80 443 8000
    python tools/netpulse.py anomalies --samples 12.1 11.8 12.5 95.0 12.0

Safety: only the hosts you supply are checked, never ranges/subnets.
Default timeout is 1s; at most 10 hosts and 10 ports per call.
The small socket helpers below deliberately duplicate src/net.py so
this file works standalone.
"""

from __future__ import annotations

import argparse
import json
import socket
import statistics
import subprocess
import sys
import time

DEFAULT_TIMEOUT = 1.0
MAX_HOSTS = 10
MAX_PORTS = 10


def ping_host(host: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """TCP probe of port 80 (refused == host up) with ICMP fallback."""
    host = host.strip()
    try:
        socket.gethostbyname(host)
    except socket.gaierror:
        return {"host": host, "reachable": False, "latency_ms": None, "method": "dns-failed"}
    start = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, 80))
        return {"host": host, "reachable": True,
                "latency_ms": round((time.monotonic() - start) * 1000, 2), "method": "tcp:80"}
    except ConnectionRefusedError:
        return {"host": host, "reachable": True,
                "latency_ms": round((time.monotonic() - start) * 1000, 2), "method": "tcp:80-refused"}
    except OSError:
        pass
    finally:
        sock.close()
    try:
        proc = subprocess.run(["ping", "-c1", "-W1", host],
                              capture_output=True, text=True, timeout=timeout + 2)
        if proc.returncode == 0:
            latency = None
            for token in proc.stdout.split():
                if token.startswith("time="):
                    latency = round(float(token.split("=", 1)[1]), 2)
            return {"host": host, "reachable": True, "latency_ms": latency, "method": "icmp"}
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError, ValueError):
        pass
    return {"host": host, "reachable": False, "latency_ms": None, "method": "tcp-error"}


def check_port(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> dict:
    start = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        rc = sock.connect_ex((host, port))
        return {"port": port, "open": rc == 0,
                "latency_ms": round((time.monotonic() - start) * 1000, 2)}
    finally:
        sock.close()


def detect_anomalies(samples: list[float], threshold: float = 2.0) -> dict:
    """Local heuristic: baseline mean + z-score, flags |z| >= threshold.

    Population std (pstdev); z-scores rounded to 3 decimals before the
    comparison, so a value exactly on the boundary counts as anomalous.
    """
    values = [float(s) for s in samples]
    mean = statistics.mean(values) if values else 0.0
    std = statistics.pstdev(values) if len(values) > 1 else 0.0
    anomalies = []
    if std > 0:
        for idx, value in enumerate(values):
            z = round((value - mean) / std, 3)
            if abs(z) >= threshold:
                anomalies.append({"index": idx, "value": value, "z_score": z})
    return {"mean_ms": round(mean, 3), "std_ms": round(std, 3), "anomalies": anomalies}


def _emit(payload) -> None:
    print(json.dumps(payload, indent=2))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="netpulse", description="NetPulse AI CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ping", help="Ping one host")
    p.add_argument("--host", default="localhost")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)

    s = sub.add_parser("scan", help="Ping several hosts (max 10)")
    s.add_argument("--hosts", nargs="+", required=True)
    s.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)

    po = sub.add_parser("ports", help="Check TCP ports on a host (max 10)")
    po.add_argument("--host", default="localhost")
    po.add_argument("--ports", nargs="+", type=int, required=True)
    po.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)

    a = sub.add_parser("anomalies", help="Detect latency outliers (local heuristic)")
    a.add_argument("--samples", nargs="+", type=float, required=True)
    a.add_argument("--threshold", type=float, default=2.0)

    args = parser.parse_args(argv)
    if args.cmd == "ping":
        _emit(ping_host(args.host, args.timeout))
    elif args.cmd == "scan":
        if len(args.hosts) > MAX_HOSTS:
            print(f"error: at most {MAX_HOSTS} hosts per scan", file=sys.stderr)
            return 2
        results = [ping_host(h, args.timeout) for h in args.hosts]
        _emit({"results": results, "summary": {
            "total": len(results),
            "reachable": sum(1 for r in results if r["reachable"]),
            "unreachable": sum(1 for r in results if not r["reachable"]),
        }})
    elif args.cmd == "ports":
        if len(args.ports) > MAX_PORTS:
            print(f"error: at most {MAX_PORTS} ports per check", file=sys.stderr)
            return 2
        _emit({"host": args.host,
               "results": [check_port(args.host, p, args.timeout) for p in args.ports]})
    elif args.cmd == "anomalies":
        _emit(detect_anomalies(args.samples, args.threshold))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

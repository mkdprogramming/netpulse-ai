"""Network helpers. Safety: only user-supplied hosts (typically localhost)
are checked — no ranges/subnets/sweeps. Default timeout 1s; max 10 hosts
and 10 ports per request (enforced in src/main.py)."""

from __future__ import annotations

import errno
import socket
import subprocess
import time

DEFAULT_TIMEOUT = 1.0
MAX_HOSTS = 10
MAX_PORTS = 10
TCP_PROBE_PORT = 80


def _tcp_probe(host: str, port: int, timeout: float) -> dict:
    """TCP connect; a refused connection still proves the host is up."""
    start = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        latency = (time.monotonic() - start) * 1000
        return {"reachable": True, "latency_ms": round(latency, 2),
                "method": f"tcp:{port}"}
    except ConnectionRefusedError:
        # Host answered (RST) — it is reachable, the port is just closed.
        latency = (time.monotonic() - start) * 1000
        return {"reachable": True, "latency_ms": round(latency, 2),
                "method": f"tcp:{port}-refused"}
    except (socket.timeout, TimeoutError):
        return {"reachable": False, "latency_ms": None, "method": "tcp-timeout"}
    except OSError as exc:
        if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return {"reachable": False, "latency_ms": None, "method": "tcp-unreachable"}
        return {"reachable": False, "latency_ms": None, "method": "tcp-error"}
    finally:
        sock.close()


def _icmp_probe(host: str, timeout: float) -> dict:
    """Fallback: one ICMP echo via the system ``ping`` binary, if available."""
    try:
        proc = subprocess.run(
            ["ping", "-c1", f"-W{max(1, int(timeout))}", host],
            capture_output=True, text=True, timeout=timeout + 2,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return {"reachable": False, "latency_ms": None, "method": "none"}
    if proc.returncode != 0:
        return {"reachable": False, "latency_ms": None, "method": "icmp-failed"}
    latency = None
    # Parse "time=0.042 ms" from ping output.
    for token in proc.stdout.split():
        if token.startswith("time="):
            try:
                latency = round(float(token.split("=", 1)[1]), 2)
            except ValueError:
                latency = None
    return {"reachable": True, "latency_ms": latency, "method": "icmp"}


def ping_host(host: str, timeout_sec: float = DEFAULT_TIMEOUT) -> dict:
    """Check ``host``: resolve, TCP connect to port 80 (refused == host up),
    fall back to ICMP ``ping -c1``. Returns {host, reachable, latency_ms, method}.
    """
    host = (host or "").strip()
    if not host:
        return {"host": host, "reachable": False, "latency_ms": None,
                "method": "none"}
    try:
        socket.gethostbyname(host)
    except socket.gaierror:
        return {"host": host, "reachable": False, "latency_ms": None,
                "method": "dns-failed"}
    result = _tcp_probe(host, TCP_PROBE_PORT, timeout_sec)
    if result["reachable"]:
        return {"host": host, **result}
    # TCP timed out / was unreachable — give ICMP one chance.
    icmp = _icmp_probe(host, timeout_sec)
    if icmp["reachable"]:
        return {"host": host, **icmp}
    return {"host": host, "reachable": False,
            "latency_ms": result["latency_ms"], "method": result["method"]}


def check_port(host: str, port: int, timeout_sec: float = DEFAULT_TIMEOUT) -> dict:
    """Check one TCP port via connect_ex. Returns {port, open, latency_ms};
    ``open`` is True only when connect succeeds (return code 0)."""
    start = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        rc = sock.connect_ex((host, int(port)))
        latency = round((time.monotonic() - start) * 1000, 2)
        return {"port": int(port), "open": rc == 0, "latency_ms": latency}
    finally:
        sock.close()

"""Tests for NetPulse AI — FastAPI TestClient + CLI subprocess."""

import socket
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from src.main import app

ROOT = Path(__file__).resolve().parents[1]
client = TestClient(app)


def test_root_and_health():
    assert client.get("/").status_code == 200
    assert client.get("/").json()["name"] == "NetPulse AI"
    assert client.get("/health").json() == {"status": "ok"}


def test_ping_localhost_reachable():
    resp = client.get("/ping", params={"host": "localhost"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["host"] == "localhost"
    assert data["reachable"] is True
    assert data["latency_ms"] is not None
    assert data["method"]


def test_scan_localhost_summary():
    resp = client.post("/scan", json={"hosts": ["localhost"], "timeout_sec": 1})
    assert resp.status_code == 200
    data = resp.json()
    assert data["summary"] == {"total": 1, "reachable": 1, "unreachable": 0}
    assert data["results"][0]["reachable"] is True


def test_ports_open_on_locally_bound_socket():
    # Bind a real socket on an ephemeral port, then assert it reports open.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]
    try:
        resp = client.post("/ports", json={"host": "localhost", "ports": [open_port]})
        assert resp.status_code == 200
        result = resp.json()["results"][0]
        assert result["port"] == open_port
        assert result["open"] is True
    finally:
        srv.close()


def test_anomalies_detects_95_outlier():
    resp = client.post(
        "/anomalies", json={"samples": [12.1, 11.8, 12.5, 95.0, 12.0]})
    assert resp.status_code == 200
    data = resp.json()
    assert data["mean_ms"] == 28.68
    flagged = {a["index"]: a for a in data["anomalies"]}
    assert 3 in flagged and flagged[3]["value"] == 95.0
    assert abs(flagged[3]["z_score"]) >= 2.0
    # Normal values must not be flagged.
    assert set(flagged) == {3}


def test_scan_more_than_10_hosts_rejected():
    hosts = [f"host{i}.example" for i in range(11)]
    resp = client.post("/scan", json={"hosts": hosts, "timeout_sec": 1})
    assert resp.status_code == 422


def test_ports_more_than_10_ports_rejected():
    resp = client.post(
        "/ports", json={"host": "localhost", "ports": list(range(8000, 8011))})
    assert resp.status_code == 422


def test_report_counts_checks():
    before = client.get("/report").json()["total_checks"]
    client.get("/ping", params={"host": "localhost"})
    after = client.get("/report").json()
    assert after["total_checks"] == before + 1
    assert after["reachable"] >= 1
    assert 0 <= after["uptime_pct"] <= 100


def test_cli_ping_localhost():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "netpulse.py"),
         "ping", "--host", "localhost"],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "localhost" in proc.stdout
    assert '"reachable": true' in proc.stdout

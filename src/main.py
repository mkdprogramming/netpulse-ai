"""NetPulse AI — FastAPI app. Network scanner, latency monitor, port checker,
local-heuristic anomaly detector. No database: history is an in-memory list.
Safety: only localhost / user-supplied hosts, never ranges/subnets.
Default timeout 1s; max 10 hosts and 10 ports per request."""

from __future__ import annotations

import os

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .ai import detect_anomalies
from .net import DEFAULT_TIMEOUT, MAX_HOSTS, MAX_PORTS, check_port, ping_host

app = FastAPI(
    title="NetPulse AI",
    description="Network scanner, latency monitor, port checker, AI anomaly detector.",
    version="0.1.0",
)

# In-memory history only — no database. Each entry: {"host": str, "reachable": bool}
history: list[dict] = []


class ScanRequest(BaseModel):
    hosts: list[str] = Field(..., min_length=1, max_length=MAX_HOSTS)
    timeout_sec: float = Field(DEFAULT_TIMEOUT, ge=0.1, le=5.0)


class PortsRequest(BaseModel):
    host: str = Field(..., min_length=1)
    ports: list[int] = Field(..., min_length=1, max_length=MAX_PORTS)
    timeout_sec: float = Field(DEFAULT_TIMEOUT, ge=0.1, le=5.0)


class AnomaliesRequest(BaseModel):
    samples: list[float] = Field(..., min_length=1)
    threshold: float = Field(2.0, gt=0)


@app.get("/")
def root():
    return {
        "name": "NetPulse AI",
        "tagline": "Network scanner, latency monitor, port checker, AI anomaly detector.",
        "version": "0.1.0",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ping")
def ping(host: str = Query("localhost"), timeout_sec: float = Query(DEFAULT_TIMEOUT, ge=0.1, le=5.0)):
    result = ping_host(host, timeout_sec)
    history.append({"host": result["host"], "reachable": result["reachable"]})
    return result


@app.post("/scan")
def scan(req: ScanRequest):
    results = [ping_host(host, req.timeout_sec) for host in req.hosts]
    for r in results:
        history.append({"host": r["host"], "reachable": r["reachable"]})
    reachable = sum(1 for r in results if r["reachable"])
    return {
        "results": results,
        "summary": {
            "total": len(results),
            "reachable": reachable,
            "unreachable": len(results) - reachable,
        },
    }


@app.post("/ports")
def ports(req: PortsRequest):
    return {
        "host": req.host,
        "results": [check_port(req.host, p, req.timeout_sec) for p in req.ports],
    }


@app.post("/anomalies")
def anomalies(req: AnomaliesRequest):
    return detect_anomalies(req.samples, req.threshold)


@app.get("/report")
def report():
    total = len(history)
    reachable = sum(1 for h in history if h["reachable"])
    uptime = round((reachable / total * 100), 2) if total else 0.0
    return {
        "total_checks": total,
        "reachable": reachable,
        "uptime_pct": uptime,
    }

@app.get("/ui")
def ui():
    return FileResponse(os.path.join(os.path.dirname(__file__), "..", "static", "index.html"))

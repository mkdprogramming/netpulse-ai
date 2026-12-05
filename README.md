# NetPulse AI

![Python](https://img.shields.io/badge/Python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED)
![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-CI-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

**NetPulse AI — network scanner, latency monitor, port checker, AI anomaly detector.**

## What is it?

NetPulse AI is a small, focused network health service. Point it at a host you own or administer and it tells you, in milliseconds, whether the host is reachable, which TCP ports are open, and whether recent latency samples look anomalous — all through a clean JSON API or a standalone CLI. There is no database: check history lives only in an in-memory list for the lifetime of the process.

## Features

- **Ping / latency check** — TCP probe of port 80 (a refused connection still proves the host is up) with an ICMP `ping -c1` fallback
- **Multi-host scan** — ping several hosts in one request, with a reachable/unreachable summary
- **Port checker** — `connect_ex`-based TCP port checks with per-port latency
- **AI anomaly detector** — local heuristic (baseline mean + z-score, flags |z| ≥ 2); no API key, no external model, no network call
- **Uptime report** — totals and uptime % from the in-memory check history
- **Standalone CLI** — `tools/netpulse.py` uses only the standard library, so it works without FastAPI installed

## Architecture

```
                ┌─────────────────────┐
                │  Client / Browser   │
                │  (curl, CLI, docs)  │
                └──────────┬──────────┘
                           │ HTTP / JSON
                ┌──────────▼──────────┐
                │  FastAPI  src/main  │──▶ in-memory history list
                │  /ping /scan /ports │
                │  /anomalies /report │
                └──────┬───────┬──────┘
                       │       │
            ┌──────────▼──┐ ┌──▼──────────────┐
            │ src/net.py  │ │ src/ai.py       │
            │ TCP + ICMP  │ │ mean + z-score  │
            │ port checks │ │ local heuristic │
            └─────────────┘ └─────────────────┘

CLI: tools/netpulse.py (stdlib only) duplicates the small socket
helpers so it runs standalone — same logic, no FastAPI import.
```

## Tech Stack

| Layer | Technology |
| --- | --- |
| Language | Python 3.12 |
| API framework | FastAPI |
| Server | Uvicorn |
| Anomaly detection | Local heuristic — baseline mean + z-score (`src/ai.py`), no external model |
| Storage | In-memory history list only — no database |
| Tests | pytest + FastAPI TestClient |
| Containers | Docker, Docker Compose |
| CI | GitHub Actions (Python 3.12, pytest) |
| CLI | Standard library only (`argparse`, `socket`, `statistics`) |

## Quickstart

```bash
git clone https://github.com/mkdprogramming/netpulse-ai.git
cd netpulse-ai
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn src.main:app --reload
```

Open http://127.0.0.1:8000/docs for the interactive API docs.

CLI examples (no server needed):

```bash
python tools/netpulse.py ping --host localhost
python tools/netpulse.py scan --hosts localhost 127.0.0.1
python tools/netpulse.py ports --host localhost --ports 80 443 8000
python tools/netpulse.py anomalies --samples 12.1 11.8 12.5 95.0 12.0
```

Run the tests:

```bash
pip install pytest httpx
pytest -q
```

## Docker

```bash
docker build -t netpulse-ai .
docker run -p 8000:8000 netpulse-ai
# or
docker compose up --build
```

Then visit http://localhost:8000/health.

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| GET | `/` | Service info and tagline |
| GET | `/health` | `{"status": "ok"}` |
| GET | `/ping?host=localhost` | Ping one host → `{host, reachable, latency_ms, method}` |
| POST | `/scan` | `{"hosts": ["localhost"], "timeout_sec": 1}` → per-host results + `{total, reachable, unreachable}` summary |
| POST | `/ports` | `{"host": "localhost", "ports": [80, 443, 8000]}` → per-port `{port, open, latency_ms}` |
| POST | `/anomalies` | `{"samples": [12.1, 11.8, 12.5, 95.0, 12.0]}` → `{mean_ms, std_ms, anomalies: [{index, value, z_score}]}` |
| GET | `/report` | Uptime summary from in-memory history → `{total_checks, reachable, uptime_pct}` |

Example:

```bash
curl "http://127.0.0.1:8000/ping?host=localhost"
curl -X POST http://127.0.0.1:8000/anomalies \
  -H "Content-Type: application/json" \
  -d '{"samples": [12.1, 11.8, 12.5, 95.0, 12.0]}'
# → mean_ms 28.68, anomalies: [{index: 3, value: 95.0, z_score: 2.0}]
```

## Project Structure

```
netpulse-ai/
├── src/
│   ├── __init__.py      # package, __version__ = "0.1.0"
│   ├── main.py          # FastAPI app, endpoints, in-memory history
│   ├── net.py           # ping_host(), check_port() — TCP + ICMP
│   └── ai.py            # detect_anomalies() — local mean + z-score heuristic
├── tools/
│   └── netpulse.py      # standalone stdlib-only CLI
├── tests/
│   └── test_app.py      # pytest + TestClient (9 tests)
├── .github/workflows/ci.yml
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
├── LICENSE
└── README.md
```

## Safety

NetPulse AI only checks **localhost or hosts you explicitly supply** in a request. It never scans ranges, subnets, or address sweeps, and it performs no aggressive scanning: each check is a single TCP connect (plus at most one ICMP echo as a fallback) with a **default timeout of 1 second**. Requests are capped at **10 hosts** and **10 ports** (anything larger is rejected with HTTP 422). Only run it against hosts and networks you own or are authorised to test.

## Roadmap

- [ ] Optional hosted-model anomaly analysis behind `OPENAI_API_KEY` (opt-in only; the local heuristic stays the default and the key is never required)
- [ ] Persistent history (SQLite) behind a flag, keeping the in-memory default
- [ ] Latency history chart endpoint (`/history`) and a small dashboard page
- [ ] Scheduled background checks with alerting thresholds

## License

MIT — see [LICENSE](LICENSE).

---

Built by Md Muktadir Rahman — AI Software Engineer | DevOps

## Demo UI

A static demo page is included at `static/index.html`, served by the app at **GET `/ui`**
(e.g. `http://localhost:8000/ui`). It calls only the endpoints already defined in `src/main.py`
and needs no build step or CDN. Full API docs remain at `/docs`.

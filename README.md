# UniNetGuard-IDS

> Real-time Network Intrusion Detection System with ML classification and live WebSocket dashboard.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-blue.svg" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Flask-3.x-green.svg" alt="Flask 3.x" />
  <img src="https://img.shields.io/badge/Socket.IO-5.x-orange.svg" alt="Socket.IO 5.x" />
  <img src="https://img.shields.io/badge/ML-Random%20Forest-purple.svg" alt="Random Forest" />
  <img src="https://img.shields.io/badge/License-MIT-lightgrey.svg" alt="MIT" />
</p>

---

## Overview

Aura-IDS is a real-time network intrusion detection system that captures packets from a system interface using Scapy, extracts 5 features per packet, classifies traffic with a Random Forest ML model, and streams live events to a browser dashboard via Socket.IO.

```
Network Interface (wlan0 / eth0)
      │
      ▼
PacketSniffer          [app/sniffer/packet_sniffer.py]   background thread
      │  packet_queue
      ▼
FeatureExtractor        [app/processor/feature_extractor.py]  5 features
      │
      ▼
IDSModel               [app/ml/model.py]  Random Forest → label + confidence
      │
      ▼
DetectionService       [app/services/detection_service.py]  aggregator + stats
      │
      ▼
Socket.IO              WebSocket push to all connected browsers
      │
      ▼
Browser Dashboard      [templates/index.html]  live charts + packet stream
```

---

## Quick Start

### Windows

**1 — Install Npcap** (required for live packet capture):
- Download from: https://npcap.com/#download
- **Run the installer as Administrator**
- **CHECK "WinPcap API-compatible Mode"** — this is critical for Scapy
- **Reboot after installation**

**2 — Enable script execution** (open PowerShell as Administrator):

```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope CurrentUser -Force
```

**3 — Run the setup script** (in the same PowerShell window, in the project folder):

```powershell
cd "C:\Path\to\uni-net"    # ← replace with your actual folder path
.\setup.ps1
```

This creates the `.venv`, installs all packages, generates training data, and trains the ML model.

**4 — Activate and run:**

```powershell
.\.venv\Scripts\Activate.ps1
python run.py
```

> **Important:** Always use `python` — not `python3`. On Windows, `python3` resolves to a broken Windows Store stub that has no packages installed.

Open **http://localhost:5050** in your browser.

For full packet capture (recommended):

```powershell
.\setup.ps1 -WithAdmin
```

---

### Linux / macOS

**1 — Clone and setup:**

```bash
git clone https://github.com/<your-user>/uni-net.git
cd uni-net
chmod +x setup.sh
./setup.sh
```

`setup.sh` will:
1. Create a `.venv` virtual environment
2. Install all Python dependencies
3. Generate 12,000 synthetic training samples
4. Train and save the ML model
5. Attempt to grant `cap_net_raw` to the Python binary

**2 — Run:**

```bash
source .venv/bin/activate
python3 run.py
```

Open **http://localhost:5050** in your browser.

> **Root required for packet capture.** If `setcap` succeeded you can run as a normal user. Otherwise:
> ```bash
> sudo python3 run.py
> ```

**3 — Find your network interface:**

```bash
ip link show          # Linux
ifconfig              # macOS
```

Override the auto-detected interface:
```bash
SNIFF_INTERFACE=wlan0 python3 run.py
```

---

## Features

- **Live packet capture** — Scapy threaded sniffer with configurable BPF filter (`ip`, `tcp`, `udp`, etc.)
- **Real-time ML classification** — Random Forest model trained on 12,000 synthetic samples
- **Live dashboard** with:
  - Packets-per-second (PPS) line chart (30-second rolling window)
  - Threat distribution donut chart
  - Attack timeline stacked bar chart
  - Live scrolling packet stream with color-coded severity
  - Threat log with severity indicators
- **Multi-class detection**: Normal, DDoS, PortScan, UnauthorizedAccess
- **Alert flash** — screen-edge pulse on high/critical events
- **REST API** — `/api/stats` and `/api/log` JSON endpoints
- **WebSocket streaming** — Socket.IO for low-latency push to all clients

---

## Root Cause Analysis

Before this refactor, the project had several critical issues preventing local execution:

| # | Issue | Impact | Fix |
|---|-------|--------|-----|
| 1 | **Path calculation bug in `app/core/__init__.py`** — used 3 levels of `dirname()` instead of 2, resolving to `/home/knightofnull/` instead of the project root | Flask could not find templates | Fixed to 2-level `dirname()` |
| 2 | **`app/core/config.py` used wrong path `../../ml_core/`** — went one level too deep, pointing to `app/ml_core/` which does not exist | Model file not found | Fixed to `../ml_core/` from `app/` |
| 3 | **Stale root-level Python files** — `main.py`, `model.py`, `packet_sniffer.py`, `detection_service.py`, `events.py`, `feature_extractor.py` duplicated module functionality | Import confusion, broken paths | Deleted all stale files |
| 4 | **Docker files still present** — `Dockerfile`, `docker-compose.yml`, `.dockerignore` | Project not Docker-free as intended | Deleted all Docker artifacts |
| 5 | **`ml_core/__init__.py` was `init_model.py`** — package init file had executable code instead of being empty | Package import errors | Replaced with empty `__init__.py` |
| 6 | **Model trained with sklearn 1.4.2, runtime sklearn 1.8.0** — version mismatch caused `InconsistentVersionWarning` on every load | Unreliable predictions | Retrained model with current sklearn |
| 7 | **No CORS configuration** — Socket.IO worked but REST API routes lacked CORS headers | Browser blocking API calls | Added `flask-cors` and `CORS(app)` |
| 8 | **`eventlet` in requirements but `async_mode="threading"` used** — unused dependency causing confusion | Maintenance burden | Removed eventlet, use threading |
| 9 | **`encoder.pkl` referenced but never created** | Config would fail if encoder was used | Removed dead reference |
| 10 | **Sniffer crashed entire pipeline on permission error** — no retry logic | IDS would die on first sniff attempt | Added retry with error logging |
| 11 | **Frontend had no charts** — vanilla CSS list, no real-time visualization | Not useful as a dashboard | Complete rebuild with Chart.js |

---

## Architecture

```
app/
├── core/
│   ├── __init__.py          Flask app factory + SocketIO init + CORS
│   └── config.py            Centralized Config (paths, thresholds)
├── sniffer/
│   └── packet_sniffer.py    Scapy threaded packet capture
├── processor/
│   └── feature_extractor.py 5-feature vector extraction
├── ml/
│   └── model.py             IDSModel: load + predict
├── services/
│   └── detection_service.py Pipeline: sniffer → features → ML → emit
├── sockets/
│   └── events.py           Socket.IO connect/disconnect/request_stats
└── routes/
    └── main.py              GET /, GET /api/stats, GET /api/log

ml_core/
├── generate_data.py         Synthetic dataset generator (12,000 samples)
├── train.py                 Train + pickle Random Forest
└── model.pkl                Trained model (loaded at runtime)

templates/
└── index.html              SOC dashboard SPA with Chart.js
```

---

## Tech Stack

| Layer            | Technology                                     |
|------------------|------------------------------------------------|
| Language         | Python 3.11+                                   |
| Web Framework    | Flask 3.x + Flask-SocketIO 5.x                |
| CORS             | Flask-CORS                                     |
| Packet Capture   | Scapy 2.x                                      |
| ML               | scikit-learn (Random Forest)                   |
| Serialization    | threading (no eventlet required)               |
| Dashboard        | Vanilla HTML/CSS/JS + Chart.js 4.x            |
| Real-time        | Socket.IO client (polling + websocket)        |

---

## API Reference

### HTTP Routes

| Route           | Method | Description                          |
|-----------------|--------|--------------------------------------|
| `/`             | GET    | Dashboard SPA                        |
| `/api/stats`    | GET    | Current stats as JSON                |
| `/api/log`      | GET    | Recent attack log entries as JSON     |

### Socket.IO Events

| Event           | Direction      | Description                                  |
|-----------------|----------------|----------------------------------------------|
| `packet_event`  | Server → Client | One event per classified packet             |
| `stats_snapshot`| Server → Client | Full state on connect or `request_stats`    |
| `request_stats` | Client → Server | Client requests immediate snapshot           |

### Stats Payload (`/api/stats` and `stats_snapshot`)

```json
{
  "pps": 42,
  "total_packets": 12847,
  "threat_count": 234,
  "label_counts": { "Normal": 12613, "DDoS": 89, "PortScan": 112, "UnauthorizedAccess": 33 },
  "pps_history": [0, 0, ..., 42],
  "attack_log": [...]
}
```

### Packet Event Payload

```json
{
  "timestamp": "2026-04-08T23:45:12.345Z",
  "src_ip": "192.168.1.105",
  "dst_ip": "192.168.1.1",
  "src_port": 54321,
  "dst_port": 443,
  "label": "Normal",
  "confidence": 0.987,
  "severity": "none",
  "packet_length": 128,
  "protocol": 6,
  "pps": 42,
  "total_packets": 12847,
  "threat_count": 234
}
```

---

## ML Model

### Features

| Feature              | Type   | Description                              |
|----------------------|--------|------------------------------------------|
| `packet_length`      | int    | Total IP packet size in bytes            |
| `protocol_type`      | int    | 0=ICMP, 1=TCP, 2=UDP, 3=Other         |
| `src_port`          | int    | Source port (0 for non-TCP/UDP)         |
| `dst_port`          | int    | Destination port (0 for non-TCP/UDP)    |
| `inter_arrival_time`| float  | Seconds since the previous captured packet |

### Labels & Severity

| Label               | Severity | Color  | Description                         |
|---------------------|----------|--------|-------------------------------------|
| `Normal`            | none     | Purple | Legitimate traffic                  |
| `DDoS`              | critical | Red    | Denial-of-service attack            |
| `PortScan`          | medium   | Yellow | Reconnaissance scan                 |
| `UnauthorizedAccess`| high     | Orange | Unauthorized resource access attempt |

---

## Environment Variables

| Variable          | Default  | Description                              |
|-------------------|----------|------------------------------------------|
| `SNIFF_INTERFACE` | auto     | Network interface (e.g. `eth0`, `wlan0`) |
| `SNIFF_FILTER`    | `ip`     | BPF filter expression                   |
| `PORT`            | `5050`   | Flask server port                       |
| `DEBUG`           | `false`  | Flask debug mode                        |
| `SECRET_KEY`      | (default)| Flask secret key                        |

---

## Development

### Retrain the model

**Windows:**
```powershell
.\.venv\Scripts\Activate.ps1
python ml_core\generate_data.py    # Regenerate dataset
python ml_core\train.py             # Retrain (overwrites model.pkl)
```

**Linux / macOS:**
```bash
source .venv/bin/activate
python -m ml_core.generate_data    # Regenerate dataset
python -m ml_core.train            # Retrain (overwrites model.pkl)
```

### Run with a specific interface

```bash
SNIFF_INTERFACE=wlan0 python3 run.py
```

### Use a custom BPF filter

```bash
SNIFF_FILTER="tcp and port 80" python3 run.py
```

### Run in debug mode

```bash
DEBUG=true python3 run.py
```

---

## Troubleshooting

| Symptom                              | Cause                               | Fix                                                         |
|--------------------------------------|-------------------------------------|-------------------------------------------------------------|
| `ModuleNotFoundError` on Windows     | Using `python3` instead of `python`  | Use `python run.py` — `python3` is a broken Windows Store stub |
| `PermissionError: raw socket`        | Not running as root                 | `sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)` or `sudo python3 run.py` |
| Dashboard shows "OFFLINE"            | Socket.IO not connecting            | Check browser console; ensure server is running             |
| Model not found                      | Model not trained                   | Run `setup.ps1` (Windows) or `./setup.sh` (Linux/macOS)     |
| No packets captured (even as root)   | Wrong interface or Npcap not installed | Set `SNIFF_INTERFACE=wlan0` or install Npcap with WinPcap API mode |
| Charts not updating                  | Socket.IO transport issue           | Try refreshing; check browser WebSocket console              |
| `InconsistentVersionWarning`         | Model trained with older sklearn     | Retrain: `python -m ml_core.train`                          |
| Port already in use                  | Another process using port 5050     | `fuser -k 5050/tcp` (Linux) or `PORT=5051 python run.py`     |

---

## License

MIT License — see [LICENSE](LICENSE) for details.

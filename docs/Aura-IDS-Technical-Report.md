# UniNetGuard-IDS (Aura-IDS)

## Technical Documentation Report

---

**Project Name:** UniNetGuard-IDS (Aura-IDS)
**Author:** Obulesh
**Document Type:** Technical Specification & Architecture Report
**Version:** 1.0
**Classification:** Open-Source / Educational

---

## 1. Introduction

### 1.1 Overview

UniNetGuard-IDS, commercially branded as **Aura-IDS**, is a machine learning-based Network Intrusion Detection System (NIDS) designed to provide real-time threat monitoring, packet classification, and visual alerting for enterprise and research network environments. The system operates by intercepting live network traffic at the interface level, extracting behavioral and structural features from individual packets, and routing each packet through a trained Random Forest classifier that assigns one of four labels: Normal, DDoS, PortScan, or UnauthorizedAccess.

Aura-IDS is built as a modular, locally deployable application requiring no cloud infrastructure or containerization. It is designed to run on a standard Linux host with root privileges for raw socket access, and provides its analytical output through a real-time web dashboard backed by a Flask-SocketIO server. The system is intended for use by network administrators, security researchers, and organizations seeking a transparent, self-hosted intrusion detection capability without vendor lock-in.

### 1.2 Key Differentiators

Aura-IDS distinguishes itself from conventional signature-based IDS platforms through several architectural and operational characteristics:

- **Machine Learning Classification:** Unlike rule-based systems that rely on predefined threat signatures, Aura-IDS employs a Random Forest ensemble classifier trained on behavioral packet features. This enables the detection of novel and variant attack patterns that do not match known signatures.
- **Real-Time WebSocket Streaming:** The system streams classification events to a browser-based dashboard via Socket.IO with sub-second latency. No polling or page refreshes are required; the dashboard updates dynamically as packets are processed.
- **Local-Only Deployment:** Aura-IDS requires no Docker containers, cloud services, or external databases. All components — the packet sniffer, ML inference engine, Flask backend, and frontend — run on a single host.
- **Multi-Threat Classification:** The system simultaneously monitors for Distributed Denial of Service (DDoS) attacks, port scanning activity, unauthorized access attempts, and normal traffic, providing a unified threat landscape view.
- **Configurable Interface Selection:** The packet sniffer automatically resolves the most appropriate network interface, but allows explicit override via configuration for multi-homed or virtualized environments.

---

## 2. System Architecture

### 2.1 Architectural Layers

Aura-IDS follows a layered, pipeline-oriented architecture in which each component operates independently and communicates via well-defined interfaces. The system consists of four primary layers, each responsible for a distinct phase of the detection lifecycle.

| Layer | Component | Technology | Responsibility |
|---|---|---|---|
| **Capture** | Packet Sniffer | Scapy (Python) | Raw packet interception at the network interface using raw sockets |
| **Processing** | Feature Extractor | Python (stdlib) | Structuring raw packet data into a fixed-length feature vector |
| **Inference** | ML Classifier | scikit-learn (Random Forest) | Predicting threat class and confidence from feature vectors |
| **Presentation** | Flask + Socket.IO Backend | Flask / Flask-SocketIO | Serving web pages, exposing REST endpoints, and streaming events |
| **Presentation** | Browser Dashboard | HTML5 / Chart.js / Socket.IO Client | Real-time visualization of traffic and threat data |

The application entry point (`run.py`) orchestrates the initialization and lifecycle of all components. On first launch, if a trained model file is not present, the system automatically executes the data generation and training pipeline before starting the detection service.

### 2.2 Data Processing Pipeline

The end-to-end processing pipeline operates continuously from packet capture to dashboard display:

```
[Network Interface]
        │
        ▼
┌──────────────────┐
│  Packet Sniffer  │  ← Scapy sniff() on selected interface
│  (packet_sniffer)│    with BPF filter "ip"; runs in daemon thread
└────────┬─────────┘
         │ raw scapy packet
         ▼
┌──────────────────┐
│  Feature Extract │  ← Maps protocol, ports, length, inter-arrival
│  (feature_extractor)│ time into a 5-dimensional feature vector
└────────┬─────────┘
         │ feature dict
         ▼
┌──────────────────┐
│   ML Inference   │  ← Random Forest predict() + predict_proba()
│   (IDSModel)     │    on NumPy feature array; returns label + confidence
└────────┬─────────┘
         │ (label, confidence)
         ▼
┌──────────────────────────────────┐
│      Detection Service           │  ← Aggregates stats, bucketed PPS
│  (detection_service / pipeline)  │    history, label counts, attack log;
│                                  │    emits Socket.IO event to all clients
└────────┬────────────────────────┘
          │ Socket.IO emit("packet_event", payload)
          ▼
┌──────────────────┐
│  Browser Client │  ← Chart.js updates PPS line, threat donut,
│  (index.html)    │    timeline bar; packet rows and attack log
└──────────────────┘
```

The pipeline loop executes in a dedicated daemon thread (`DetectionPipelineThread`) with a non-blocking packet retrieval timeout of 100ms. This design ensures the sniffer thread is never blocked by slow inference or downstream consumers, maintaining consistent capture throughput.

---

## 3. Threat Detection Capabilities

### 3.1 Supported Attack Categories

Aura-IDS classifies network traffic into four categories. The classification is performed by a supervised Random Forest model trained on synthetically generated packet data that simulates realistic traffic distributions for each class.

| Threat Class | Description | Behavioral Indicators | Severity Level |
|---|---|---|---|
| **Normal** | Legitimate, expected network traffic | Standard packet sizes, typical inter-arrival times, common destination ports (HTTP, HTTPS, DNS) | None |
| **DDoS** | Distributed Denial of Service attack | Very high packet rate (sub-millisecond inter-arrival), predominantly UDP, small fixed packet sizes (~60–200 bytes), targeted at common service ports | Critical |
| **PortScan** | Network reconnaissance via port enumeration | TCP packets directed at a wide range of destination ports (1–1024), small packet sizes (40–80 bytes), moderate inter-arrival times | Medium |
| **UnauthorizedAccess** | Attempted access to restricted services | TCP packets targeting privileged or sensitive ports (22/SSH, 23/Telnet, 3389/RDP, 21/FTP, 3306/MySQL), moderate packet sizes and inter-arrival patterns | High |

The severity mapping drives both the visual presentation on the dashboard (background highlighting, border accent color, log entry coloring) and the incident response action logged by the detection service.

### 3.2 Detection Thresholds

Aura-IDS does not rely on hard-coded threshold triggers for detection; instead, it uses probabilistic classification via the Random Forest model. However, operational thresholds guide the system's aggregation and reporting behavior:

| Metric | Threshold / Behavior |
|---|---|
| **Minimum Confidence Threshold** | The system records all classification events regardless of confidence. Low-confidence predictions (< 0.5) are flagged with the raw confidence value displayed on the dashboard for analyst review. |
| **PPS (Packets Per Second) Bucketing** | Packets are bucketed into 1-second windows for the PPS timeline chart. The rolling 30-second window provides visual early warning of traffic spikes indicative of DDoS. |
| **Attack Log Capacity** | The in-memory attack log retains the 200 most recent non-Normal events. The incident log retains the 500 most recent incident response entries. |
| **Alert Flash Trigger** | A full-screen overlay flash is triggered on the dashboard for every classified threat event, with color intensity mapped to severity (critical → red, high → orange, medium → amber). |

---

## 4. Technology Stack

### 4.1 Packet Capture

| Component | Technology | Version | Purpose |
|---|---|---|---|
| Packet Sniffing Library | Scapy | ≥ 2.5.0 | Raw socket access, BPF filter support, cross-platform packet dissection |
| Interface Resolution | Scapy `get_if_list()`, `conf.iface` | — | Automatic selection of the primary network interface |
| Capture Mode | Non-store, non-blocking queue | — | Prevents memory accumulation during high-throughput capture |
| Permission Requirement | Root / `CAP_NET_RAW` capability | — | Required for raw socket access on Linux |

The sniffer supports a configurable BPF (Berkeley Packet Filter) expression (default: `ip`) to limit capture to IPv4 traffic. Interface selection is automatic: it prefers Scapy's configured default interface, falls back to the first non-loopback, non-virtual interface found, and ultimately falls back to a null interface that captures on all available interfaces.

### 4.2 Machine Learning

| Component | Technology | Version | Purpose |
|---|---|---|---|
| Classifier | scikit-learn RandomForestClassifier | ≥ 1.4.0 | Ensemble decision tree classification |
| Model Serialization | Python `pickle` | stdlib | Persisted model file (`model.pkl`) |
| Numerical Computing | NumPy | ≥ 1.26.0 | Feature vector construction and inference |
| Data Handling | Pandas | ≥ 2.2.0 | Dataset loading during training |
| Model Persistence | joblib | ≥ 1.4.0 | Optional fast model reloading |

**Model Configuration:**

- `n_estimators=100`: 100 individual decision trees in the ensemble
- `max_depth=12`: Maximum tree depth to prevent overfitting
- `min_samples_split=5`: Minimum samples required to split an internal node
- `class_weight="balanced"`: Automatic class weight balancing to handle imbalanced datasets
- `n_jobs=-1`: Parallel training using all available CPU cores

**Feature Set:**

| Feature | Type | Range / Encoding | Description |
|---|---|---|---|
| `packet_length` | Integer | 40–800 (bytes) | Total length of the captured IP packet |
| `protocol_type` | Categorical (encoded) | 0=ICMP, 1=TCP, 2=UDP, 3=Other | IP protocol number encoded as integer |
| `src_port` | Integer | 0–65535 | Source port number (0 for non-transport protocols) |
| `dst_port` | Integer | 0–65535 | Destination port number |
| `inter_arrival_time` | Float | 0.0001–0.5 (seconds) | Elapsed time since the previous packet |

### 4.3 Backend

| Component | Technology | Version | Purpose |
|---|---|---|---|
| Web Framework | Flask | ≥ 3.0.0 | HTTP routing, template rendering, app factory |
| Real-Time Communication | Flask-SocketIO | ≥ 5.3.0 | WebSocket server bridging Flask and Socket.IO |
| CORS Support | Flask-CORS | ≥ 4.0.0 | Cross-origin request handling |
| WSGI Server | Werkzeug (built into Flask) | — | Development WSGI server (production: gunicorn recommended) |
| Configuration | Python `os.environ` + dataclass-style `Config` | stdlib | Environment-variable-driven configuration |

The Flask application follows an app factory pattern (`create_app` in `app/__init__.py`) that registers blueprints, initializes the Socket.IO extension, and attaches the detection service as an application extension for access from socket event handlers.

**REST API Endpoints:**

| Endpoint | Method | Response |
|---|---|---|
| `/` | GET | Dashboard HTML page |
| `/incidents` | GET | Dedicated incidents HTML page |
| `/api/stats` | GET | JSON snapshot: PPS, total packets, threat count, label counts, PPS history, attack log |
| `/api/log` | GET | JSON array of the 200 most recent attack log entries |
| `/api/incidents` | GET | JSON array of the 500 most recent incident response records |

### 4.4 Frontend

| Component | Technology | Version | Purpose |
|---|---|---|---|
| Layout & Typography | Outfit (Google Fonts) | — | UI font family |
| Monospace / Data | JetBrains Mono (Google Fonts) | — | Packet data, timestamps, log entries |
| Charting | Chart.js | 4.4.3 | PPS line chart, threat distribution donut, attack timeline bar |
| Real-Time Client | Socket.IO | 4.7.5 | Browser-side WebSocket client with auto-reconnection |
| Template Engine | Jinja2 (Flask) | — | Server-side HTML rendering |

The dashboard renders three synchronized charts:

1. **PPS Line Chart:** A 30-second rolling window of packets-per-second rate displayed as a filled line chart with gradient fill. Updates on every packet event.
2. **Threat Distribution Donut:** A doughnut chart showing the proportional distribution of all four classification labels. Updates reactively on each packet classification.
3. **Attack Timeline Bar Chart:** A stacked bar chart showing threat events bucketed by the second over the last 30 seconds, stacked by threat type. Provides temporal attack pattern visualization.

### 4.5 Communication

| Protocol | Implementation | Transport |
|---|---|---|
| HTTP | Flask routing | TCP (port 5050 default) |
| WebSocket | Flask-SocketIO | TCP (upgraded from HTTP) |
| Socket.IO Fallback | Socket.IO client | HTTP long-polling (if WebSocket unavailable) |

Socket.IO is configured with two transports (websocket first, polling fallback) and exponential backoff reconnection (`reconnectionDelay: 1000ms` initial, `reconnectionDelayMax: 5000ms`). On connection, the server sends a `stats_snapshot` event containing the full current state so that newly connected clients see a fully populated dashboard immediately.

---

## 5. Configuration & Deployment

### 5.1 Environment Variables

Aura-IDS is configured exclusively through environment variables, allowing all settings to be overridden without modifying source code. This design supports containerized, scripted, and production deployments.

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | `uninetguard-aura-ids-secret` | Flask application secret key for session security |
| `DEBUG` | `false` | Enable Flask debug mode (auto-reloader disabled for production safety) |
| `HOST` | `0.0.0.0` | Network interface bind address for the Flask-SocketIO server |
| `PORT` | `5050` | TCP port for HTTP and WebSocket server |
| `MODEL_PATH` | `ml_core/model.pkl` | Filesystem path to the trained Random Forest model |
| `SNIFF_INTERFACE` | `null` (auto-detect) | Explicit network interface name for packet capture |
| `SNIFF_FILTER` | `ip` | BPF filter expression passed to Scapy's `sniff()` |

### 5.2 Local Deployment Steps

Aura-IDS is designed for direct local execution without Docker or any container runtime. The following steps are required to deploy on a Linux system:

**Step 1 — System Prerequisites:**

```bash
# Ensure Python 3.10+ is installed
python3 --version

# Install system-level packet capture dependencies (Debian/Ubuntu)
sudo apt-get update
sudo apt-get install -y python3-dev libcap2-bin
```

**Step 2 — Clone and Virtual Environment:**

```bash
cd /path/to/uni-net
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Step 3 — Permission Configuration:**

Raw socket access requires either root privileges or the `CAP_NET_RAW` capability:

```bash
# Option A: Run as root (not recommended for long-term deployment)
sudo python3 run.py

# Option B: Grant capabilities to the Python interpreter
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
python3 run.py
```

**Step 4 — First-Run Model Initialization:**

On first launch, if `ml_core/model.pkl` does not exist, `run.py` automatically executes the training pipeline:

```python
# generate_data.py → Creates 12,000 synthetic labeled samples in data/ids_dataset.csv
# train.py         → Trains Random Forest, splits 80/20, outputs model.pkl
```

**Step 5 — Access the Dashboard:**

After the server starts, the dashboard is available at:

```
http://localhost:5050          # Main dashboard
http://localhost:5050/incidents  # Dedicated incident log page
```

### 5.3 Interface and Filter Configuration

To capture on a specific interface:

```bash
SNIFF_INTERFACE=eth0 python3 run.py
```

To apply a protocol filter (e.g., TCP only):

```bash
SNIFF_FILTER="tcp" python3 run.py
```

To capture on all interfaces (not recommended for production):

```bash
SNIFF_INTERFACE="" python3 run.py
```

---

## 6. Customization & Extension

### 6.1 Retraining with Custom Data

The system ships with a synthetically generated dataset of 12,000 labeled samples. For production deployment, the model should be retrained on network-specific traffic data. To retrain:

1. Replace or augment `data/ids_dataset.csv` with labeled traffic captures from the target network. The CSV must contain the following columns: `packet_length`, `protocol_type`, `src_port`, `dst_port`, `inter_arrival_time`, `label`.
2. Run the training script:

```bash
python3 -m ml_core.train
```

The `class_weight="balanced"` setting in the Random Forest mitigates class imbalance during training, but for significantly skewed real-world datasets, additional techniques such as SMOTE oversampling or threshold tuning may improve detection rates for minority classes.

### 6.2 Adding New Threat Classes

To extend Aura-IDS with additional threat categories:

1. **Data:** Add new entries to `CLASS_CONFIG` in `ml_core/generate_data.py` with appropriate weight, packet length ranges, protocol distributions, and inter-arrival time parameters.
2. **Model:** Add the new class label to `CLASS_LABELS` in `app/ml/model.py`. Update `LABEL_MAP` in `generate_data.py` to assign the correct integer index.
3. **Severity:** Add an entry to `SEVERITY_MAP` in `app/services/detection_service.py` and `THREAT_SEVERITY` in `app/core/config.py`.
4. **Frontend:** Add the new label to `LABEL_ORDER` and `LABEL_IDS` arrays in `templates/index.html` and the `generate_data.py` CLASS_CONFIG. Add corresponding CSS classes for the badge and bar chart colors.
5. **Incident Response:** Add an entry to `RESPONSE_ACTIONS` in `app/services/detection_service.py` to define the automated response action for the new threat type.

### 6.3 Production Deployment Considerations

For production deployments, the following hardening steps are recommended:

- **WSGI Server:** Replace the development Werkzeug server with `gunicorn` or `uwsgi` for multi-worker process management and improved throughput.
- **HTTPS:** Place a reverse proxy (e.g., Nginx) in front of the Flask application with TLS termination to encrypt WebSocket traffic.
- **Persistence:** The in-memory attack and incident logs are lost on restart. For audit compliance, integrate a persistent log sink (e.g., file-based JSON log, PostgreSQL, or Elasticsearch).
- **Rate Limiting:** The Flask application does not currently implement rate limiting on REST endpoints. Consider adding Flask-Limiter for DoS protection on the API surface.
- **Network Segmentation:** Run Aura-IDS on a monitoring port (SPAN port) or tap to avoid placing the IDS itself in the traffic path.

---

## 7. Key Features & Capabilities

Aura-IDS provides a comprehensive set of features spanning the full intrusion detection lifecycle:

**Real-Time Packet Capture and Classification**
The system captures all IPv4 traffic on a designated interface and classifies each packet in real time using a Random Forest model. The pipeline processes packets in a dedicated thread, ensuring that capture operations are not disrupted by inference latency or WebSocket delivery delays.

**Five-Feature Behavioral Analysis**
Each packet is reduced to a five-dimensional feature vector encompassing packet size, protocol type, source and destination ports, and inter-arrival time. This compact representation captures the primary behavioral dimensions that differentiate normal traffic from attack patterns without requiring deep packet inspection or payload analysis.

**Multi-Threat Detection**
Aura-IDS simultaneously monitors for three distinct threat categories — DDoS, PortScan, and UnauthorizedAccess — alongside normal traffic classification. Each category is associated with a severity level that drives visual alerting on the dashboard.

**Real-Time Dashboard Visualization**
The browser-based dashboard provides live-updating visualizations including a packets-per-second trend line, a threat distribution donut chart, a stacked attack timeline, a scrolling packet stream, and a threat event log. All visualizations update on every classified packet event via WebSocket push.

**Confidence Scoring**
Every classification is accompanied by a probability estimate from the Random Forest's `predict_proba()` method. The dashboard displays this as a percentage, enabling security analysts to flag low-confidence predictions for manual review.

**Automated Incident Response Logging**
When a threat is detected, the system generates an incident response record that includes the timestamp, threat type, severity, source IP, source port, destination IP, destination port, the automated response action taken, and the classification confidence. This log serves as an audit trail for post-incident analysis.

**No External Dependencies at Runtime**
The entire system runs locally without Docker, without a separate database process, and without cloud connectivity. This makes Aura-IDS suitable for air-gapped environments, educational labs, and research deployments where transparency and simplicity are prioritized.

**Auto-Interface Detection**
The packet sniffer automatically selects an appropriate network interface on startup. It prefers the OS-configured default interface, falls back to the first physical (non-virtual, non-loopback) interface found, and only resorts to listening on all interfaces as a last option.

---

## 8. Conclusion

Aura-IDS (UniNetGuard-IDS) delivers a self-contained, machine learning-based network intrusion detection capability that bridges the gap between complex enterprise security platforms and lightweight open-source alternatives. Its pipeline architecture — spanning Scapy-based packet capture, structured feature extraction, Random Forest classification, and Socket.IO-driven real-time visualization — provides an end-to-end detection system that operates with minimal configuration and no external infrastructure dependencies.

The system is particularly well suited for educational and research contexts where the full detection lifecycle must be transparent and auditable, and for small-to-medium organizations seeking a cost-effective, locally hosted alternative to cloud-based security monitoring services. The modular design ensures that each component — the sniffer, the feature extractor, the ML model, the backend, and the frontend — can be independently studied, tested, replaced, or extended without affecting the rest of the system.

Future development directions include integration with persistent storage backends for long-term threat intelligence retention, support for IPv6 traffic capture, expansion of the feature set to include payload-based features for deeper attack fingerprinting, and the addition of automated response capabilities such as dynamic firewall rule injection via `iptables` or `nftables`.

---

## 9. References & Resources

| Resource | URL / Path |
|---|---|
| Scapy Documentation | https://scapy.readthedocs.io |
| scikit-learn RandomForestClassifier | https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html |
| Flask Documentation | https://flask.palletsprojects.com |
| Flask-SocketIO Documentation | https://flask-socketio.readthedocs.io |
| Chart.js Documentation | https://www.chartjs.org/docs/latest/ |
| Socket.IO Client Documentation | https://socket.io/docs/v4/client-api/ |
| Project Repository | `/home/knightofnull/projects/uni-net/` |
| Model Training Script | `ml_core/train.py` |
| Data Generation Script | `ml_core/generate_data.py` |
| Feature Extractor Module | `app/processor/feature_extractor.py` |
| ML Model Module | `app/ml/model.py` |
| Detection Service Module | `app/services/detection_service.py` |
| Packet Sniffer Module | `app/sniffer/packet_sniffer.py` |
| Application Entry Point | `run.py` |
| Requirements File | `requirements.txt` |
| Trained Model | `ml_core/model.pkl` |
| Training Dataset | `data/ids_dataset.csv` |

---

*Document generated for UniNetGuard-IDS (Aura-IDS) — Technical Specification v1.0*
*Author: Obulesh*

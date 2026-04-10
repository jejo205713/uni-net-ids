import time
import threading
import logging
import random
from collections import deque
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "Normal": "none",
    "DDoS": "critical",
    "PortScan": "medium",
    "UnauthorizedAccess": "high",
}

LABEL_ORDER = ["Normal", "DDoS", "PortScan", "UnauthorizedAccess"]

RESPONSE_ACTIONS = {
    "DDoS": "Traffic throttling applied - rate limit activated",
    "PortScan": "Source IP blocked - firewall rule added",
    "UnauthorizedAccess": "Connection terminated - alert generated",
}

# Simulation mode config
SIM_MODE_ENABLED = True  # Set to False to disable simulation
SIM_PACKET_INTERVAL = 0.2  # seconds between simulated packets
SIM_WARMUP_SECONDS = 5  # Seconds to wait before starting simulation
SIM_LABELS = ["Normal", "Normal", "Normal", "DDoS", "PortScan", "UnauthorizedAccess"]


def _simulate_features():
    """Generate a synthetic packet-like feature dict for simulation mode."""
    src_ip = f"{random.randint(10, 192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    dst_ip = f"{random.randint(10, 192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    proto = random.choice([1, 6, 17])
    proto_encoded = {1: 0, 6: 1, 17: 2}.get(proto, 3)
    label = random.choice(SIM_LABELS)

    packet_length = {
        "Normal": random.randint(200, 800),
        "DDoS": random.randint(60, 200),
        "PortScan": random.randint(40, 80),
        "UnauthorizedAccess": random.randint(100, 600),
    }[label]

    src_port = random.randint(1024, 65535)
    dst_port = random.choice([22, 80, 443, 3389, 3306, 8080]) if label != "Normal" else random.randint(1, 65535)

    return {
        "packet_length": packet_length,
        "protocol_type": proto_encoded,
        "src_port": src_port,
        "dst_port": dst_port,
        "inter_arrival_time": round(random.uniform(0.001, 0.5), 6),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "proto_raw": proto,
        "_simulated": True,
        "_label": label,
    }


class DetectionService:
    def __init__(self, sniffer, extractor, model, emit_fn):
        self._sniffer = sniffer
        self._extractor = extractor
        self._model = model
        self._emit = emit_fn

        self._running = False
        self._thread: threading.Thread | None = None

        # PPS tracking
        self._pps_timestamps: deque = deque(maxlen=1000)
        self._pps_history: deque = deque(maxlen=60)
        self._label_counts = {label: 0 for label in LABEL_ORDER}
        self._threat_count = 0
        self._total_packets = 0
        self._attack_log: deque = deque(maxlen=200)
        self._incident_log: deque = deque(maxlen=500)
        self._lock = threading.Lock()
        self._last_pps = 0

        # Pipeline health tracking
        self._packets_seen = 0  # Total packets processed by pipeline
        self._packets_with_features = 0
        self._packets_with_prediction = 0
        self._emits_attempted = 0
        self._emits_succeeded = 0
        self._simulation_active = False
        self._simulation_start_time = 0.0
        self._no_packet_warnings_logged = 0
        self._last_pipeline_log_time = 0.0

        # Start/stop (pause/resume) control — pipeline starts PAUSED
        self._paused = True  # True = stopped (pipeline not processing)
        self._pause_lock = threading.Lock()

    def start(self):
        """
        Start the sniffer and pipeline thread.
        The pipeline starts PAUSED — call resume() to begin processing.
        """
        if self._running:
            logger.warning("[DETECTION] Service already running")
            return
        self._running = True
        logger.info("[DETECTION] Starting sniffer...")
        self._sniffer.start()
        self._thread = threading.Thread(
            target=self._pipeline_loop,
            daemon=True,
            name="DetectionPipelineThread",
        )
        self._thread.start()
        logger.info("[DETECTION] Service started (pipeline PAUSED — awaiting resume())")

    def stop(self):
        """Stop both sniffer and pipeline."""
        logger.info("[DETECTION] Stopping service...")
        self._running = False
        with self._pause_lock:
            self._paused = True
        self._sniffer.stop()
        logger.info(
            "[DETECTION] Service stopped. Stats: seen=%d features=%d predictions=%d emits=%d/%d sim=%s",
            self._packets_seen, self._packets_with_features,
            self._packets_with_prediction, self._emits_succeeded,
            self._emits_attempted, self._simulation_active,
        )

    def pause(self):
        """Pause the pipeline (sniffer keeps running, queue drains without processing)."""
        with self._pause_lock:
            if not self._paused:
                self._paused = True
                sniffer_health = self._sniffer.get_health_status()
                logger.info(
                    "[DETECTION] Pipeline PAUSED  (captured=%d processed=%d)",
                    sniffer_health["packets_captured"], self._packets_seen,
                )
                self._emit("ids_status", {"running": False, "paused": True})
            else:
                logger.debug("[DETECTION] Already paused — no-op")

    def resume(self):
        """Resume the pipeline."""
        with self._pause_lock:
            if self._paused:
                self._paused = False
                sniffer_health = self._sniffer.get_health_status()
                logger.info(
                    "[DETECTION] Pipeline RESUMED  (captured=%d queued=%d processed=%d)",
                    sniffer_health["packets_captured"],
                    sniffer_health["packets_captured"] - self._packets_seen,
                    self._packets_seen,
                )
                self._emit("ids_status", {"running": True, "paused": False})
            else:
                logger.debug("[DETECTION] Already running — no-op")

    @property
    def is_paused(self):
        with self._pause_lock:
            return self._paused

    def stop(self):
        logger.info("[DETECTION] Stopping service...")
        self._running = False
        self._sniffer.stop()
        logger.info(
            "[DETECTION] Service stopped. Stats: seen=%d features=%d predictions=%d emits=%d/%d sim=%s",
            self._packets_seen, self._packets_with_features,
            self._packets_with_prediction, self._emits_succeeded,
            self._emits_attempted, self._simulation_active,
        )

    def _try_emit(self, event, data):
        """Try to emit, log failures."""
        self._emits_attempted += 1
        try:
            self._emit(event, data)
            self._emits_succeeded += 1
            return True
        except Exception as exc:
            logger.error("[DETECTION] emit('%s') failed: %s", event, exc)
            return False

    def _pipeline_loop(self):
        logger.info("[PIPELINE] === Pipeline loop started ===")
        last_bucket_sec = int(time.time())
        current_bucket_count = 0
        loop_iterations = 0
        no_packet_count = 0
        first_packet_time = None
        pipeline_log_interval = 10.0  # Log pipeline status every 10 seconds
        last_pipeline_log = time.time()
        no_packet_warning_threshold = 50  # Warn after 50 consecutive no-packet iterations

        while self._running:
            loop_iterations += 1

            # ── PAUSED: drain queue but skip processing ──
            with self._pause_lock:
                paused = self._paused
            if paused:
                # Drain queue without processing to prevent overflow
                try:
                    while True:
                        self._sniffer.get_packet(timeout=0.01)
                except Exception:
                    pass
                time.sleep(0.1)
                continue

            # ── STAGE 1: Get packet from sniffer ──
            pkt = self._sniffer.get_packet(timeout=0.1)

            if pkt is None:
                no_packet_count += 1
                now = time.time()

                # Update PPS history bucket timing
                bucket_sec = int(now)
                if bucket_sec != last_bucket_sec:
                    with self._lock:
                        self._pps_history.append(current_bucket_count)
                    current_bucket_count = 0
                    last_bucket_sec = bucket_sec

                # Periodic pipeline health log
                if now - last_pipeline_log >= pipeline_log_interval:
                    sniffer_health = self._sniffer.get_health_status()
                    logger.info(
                        "[PIPELINE] Status (iter=%d, no_pkt=%d): "
                        "sniffer_running=%s sniffer_captured=%d "
                        "pipeline_seen=%d pipeline_features=%d pipeline_pred=%d "
                        "emits_ok=%d/%d sim_active=%s "
                        "sniffer_mode=%s sniffer_errors=%d",
                        loop_iterations, no_packet_count,
                        sniffer_health["sniffer_thread_running"],
                        sniffer_health["packets_captured"],
                        self._packets_seen,
                        self._packets_with_features,
                        self._packets_with_prediction,
                        self._emits_succeeded,
                        self._emits_attempted,
                        self._simulation_active,
                        sniffer_health["capture_mode"],
                        sniffer_health["sniffer_errors"],
                    )
                    last_pipeline_log = now

                # Warn if sniffer has been running but no packets
                if no_packet_count >= no_packet_warning_threshold and no_packet_count % 100 == 0:
                    sniffer_health = self._sniffer.get_health_status()
                    logger.warning(
                        "[PIPELINE] WARNING: %d iterations with no packets! "
                        "Sniffer running: %s, captured: %d, errors: %d, mode: %s. "
                        "Sniffer interface: %s. "
                        "Is Npcap installed on Windows? Is the user running as admin? "
                        "Is the correct network interface selected?",
                        no_packet_count,
                        sniffer_health["sniffer_thread_running"],
                        sniffer_health["packets_captured"],
                        sniffer_health["sniffer_errors"],
                        sniffer_health["capture_mode"],
                        self._sniffer.resolved_interface,
                    )
                    self._no_packet_warnings_logged += 1

                # ── SIMULATION FALLBACK ──
                # If real sniffer isn't producing packets and simulation is enabled,
                # check if warmup period has passed and start simulating
                if (SIM_MODE_ENABLED
                        and not self._simulation_active
                        and loop_iterations > int(SIM_WARMUP_SECONDS / 0.1)):
                    logger.info(
                        "[SIMULATION] No real packets after %d iterations (%.1fs warmup). "
                        "Starting simulation mode to enable UI testing.",
                        loop_iterations, SIM_WARMUP_SECONDS
                    )
                    self._simulation_active = True
                    self._simulation_start_time = now

                if self._simulation_active:
                    # Simulate packets at regular intervals
                    time_since_sim_start = now - self._simulation_start_time
                    if time_since_sim_start >= SIM_PACKET_INTERVAL:
                        self._simulation_start_time = now
                        logger.debug("[SIMULATION] Generating simulated packet...")
                        features = _simulate_features()
                        label = features.pop("_label")
                        confidence = random.uniform(0.7, 0.99)
                        features["_simulated"] = True
                        self._process_packet(label, confidence, features, now, current_bucket_count, last_bucket_sec)

                continue

            # ── Real packet received ──
            no_packet_count = 0  # Reset counter
            if first_packet_time is None:
                first_packet_time = time.time()
                logger.info(
                    "[PIPELINE] First packet received! "
                    "Time to first packet: %.2fs  Loop iterations: %d",
                    first_packet_time - (self._sniffer.get_health_status().get("_start_time", first_packet_time) or 0),
                    loop_iterations,
                )

            self._packets_seen += 1
            if self._packets_seen <= 5:
                logger.info("[PIPELINE] Packet #%d received from sniffer queue", self._packets_seen)

            # ── STAGE 2: Feature extraction ──
            try:
                features = self._extractor(pkt)
            except Exception as exc:
                logger.warning("[PIPELINE] Feature extraction failed for packet #%d: %s", self._packets_seen, exc)
                continue

            if features is None:
                logger.debug("[PIPELINE] Packet #%d skipped — no IP layer or unsupported protocol", self._packets_seen)
                continue

            self._packets_with_features += 1
            if self._packets_with_features <= 5:
                logger.info(
                    "[PIPELINE] Features extracted for packet #%d: "
                    "len=%d proto=%d src=%s:%d dst=%s:%d",
                    self._packets_with_features,
                    features["packet_length"],
                    features["proto_raw"],
                    features["src_ip"], features["src_port"],
                    features["dst_ip"], features["dst_port"],
                )

            # ── STAGE 3: ML prediction ──
            try:
                label, confidence = self._model.predict(features)
            except Exception as exc:
                logger.warning("[PIPELINE] Prediction failed for packet #%d: %s", self._packets_with_features, exc)
                continue

            self._packets_with_prediction += 1
            if self._packets_with_prediction <= 5:
                logger.info(
                    "[PIPELINE] Prediction for packet #%d: label=%s confidence=%.3f",
                    self._packets_with_prediction, label, confidence,
                )

            # ── Process packet (stats + emit) ──
            now = time.time()
            self._process_packet(label, confidence, features, now, current_bucket_count, last_bucket_sec)

            # Update bucket count
            bucket_sec = int(now)
            current_bucket_count += 1
            if bucket_sec != last_bucket_sec:
                with self._lock:
                    self._pps_history.append(current_bucket_count)
                current_bucket_count = 0
                last_bucket_sec = bucket_sec

        logger.info(
            "[PIPELINE] === Pipeline loop exited. Total: seen=%d features=%d predictions=%d emits=%d/%d ===",
            self._packets_seen, self._packets_with_features,
            self._packets_with_prediction, self._emits_succeeded, self._emits_attempted,
        )

    def _process_packet(self, label, confidence, features, now, current_bucket_count, last_bucket_sec):
        """Process a packet: update stats and emit event."""
        severity = SEVERITY_MAP.get(label, "none")
        ts = datetime.now(timezone.utc).isoformat()
        is_simulated = features.pop("_simulated", False)

        with self._lock:
            self._total_packets += 1
            self._pps_timestamps.append(now)
            self._label_counts[label] = self._label_counts.get(label, 0) + 1

            if label != "Normal":
                self._threat_count += 1
                entry = {
                    "timestamp": ts,
                    "src_ip": features["src_ip"],
                    "dst_ip": features["dst_ip"],
                    "src_port": features["src_port"],
                    "dst_port": features["dst_port"],
                    "label": label,
                    "confidence": round(confidence, 3),
                    "severity": severity,
                    "packet_length": features["packet_length"],
                    "protocol": features.get("proto_raw", 0),
                    "simulated": is_simulated,
                }
                self._attack_log.appendleft(entry)

                incident = {
                    "timestamp": ts,
                    "type": label,
                    "severity": severity,
                    "src_ip": features["src_ip"],
                    "src_port": features["src_port"],
                    "dst_ip": features["dst_ip"],
                    "dst_port": features["dst_port"],
                    "action": RESPONSE_ACTIONS.get(label, "Alert generated"),
                    "confidence": round(confidence, 3),
                    "status": "completed",
                    "simulated": is_simulated,
                }
                self._incident_log.appendleft(incident)

        # Compute PPS
        cutoff = now - 1.0
        with self._lock:
            recent = [t for t in self._pps_timestamps if t >= cutoff]
            pps = len(recent)

        # Build and emit payload
        payload = {
            "timestamp": ts,
            "src_ip": features["src_ip"],
            "dst_ip": features["dst_ip"],
            "src_port": features["src_port"],
            "dst_port": features["dst_port"],
            "label": label,
            "confidence": round(confidence, 3),
            "severity": severity,
            "packet_length": features["packet_length"],
            "protocol": features.get("proto_raw", 0),
            "pps": pps,
            "total_packets": self._total_packets,
            "threat_count": self._threat_count,
            "simulated": is_simulated,
        }

        emitted = self._try_emit("packet_event", payload)
        if emitted and self._total_packets <= 5:
            logger.info("[PIPELINE] packet_event emitted (#%d) → frontend", self._total_packets)

        # Restore _simulated flag for potential reuse
        features["_simulated"] = is_simulated

    def get_stats(self) -> dict:
        now = time.time()
        with self._lock:
            cutoff = now - 1.0
            pps = len([t for t in self._pps_timestamps if t >= cutoff])
            return {
                "pps": pps,
                "total_packets": self._total_packets,
                "threat_count": self._threat_count,
                "label_counts": dict(self._label_counts),
                "pps_history": list(self._pps_history),
                "attack_log": list(self._attack_log),
            }

    def get_incident_log(self) -> list:
        with self._lock:
            return list(self._incident_log)

    def get_health(self) -> dict:
        """Return detailed pipeline health information."""
        sniffer_health = self._sniffer.get_health_status()
        with self._pause_lock:
            paused = self._paused
        return {
            "running": self._running and not paused,
            "paused": paused,
            "sniffer_health": sniffer_health,
            "simulation_active": self._simulation_active,
            "pipeline": {
                "packets_seen": self._packets_seen,
                "packets_with_features": self._packets_with_features,
                "packets_with_prediction": self._packets_with_prediction,
                "emits_attempted": self._emits_attempted,
                "emits_succeeded": self._emits_succeeded,
            },
            "sniffer_interface": self._sniffer.resolved_interface,
            "sniffer_running": self._sniffer.is_running,
        }

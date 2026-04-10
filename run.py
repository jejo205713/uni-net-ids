#!/usr/bin/env python3
"""
run.py — UniNetGuard-IDS (Aura) application entry point.
Handles one-time model training if ml_core/model.pkl is absent.
Run locally with: python3 run.py
"""

import sys
import os
import logging
import platform

# ml_core is a sibling of app/ at project root
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.core import create_app, socketio
from app.core.config import Config
from app.sniffer.packet_sniffer import PacketSniffer, get_health_status
from app.processor.feature_extractor import extract_features
from app.ml.model import IDSModel
from app.services.detection_service import DetectionService

logging.basicConfig(
    level=logging.DEBUG if Config.DEBUG else logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("run")


def _print_banner():
    os_name = platform.system()
    logger.info("=" * 60)
    logger.info("  UniNetGuard-IDS // Aura")
    logger.info("  Platform: %s", os_name)
    if os_name == "Windows":
        logger.info("  NOTE: Ensure Npcap is installed from https://npcap.com/")
        logger.info("  NOTE: Run as Administrator for raw socket access.")
    logger.info("  Interface: %s", Config.SNIFF_INTERFACE or "(auto-detect)")
    logger.info("  Filter: %s", Config.SNIFF_FILTER)
    logger.info("  Model: %s", Config.MODEL_PATH)
    logger.info("=" * 60)


def ensure_model():
    model_path = Config.MODEL_PATH
    if os.path.exists(model_path):
        logger.info("Model found at %s", model_path)
        return

    logger.warning("model.pkl not found — running one-time model init...")
    from ml_core.generate_data import main as gen_main
    from ml_core.train import main as train_main

    gen_main()
    train_main()
    logger.info("Model ready.")


def main():
    _print_banner()
    ensure_model()

    app = create_app(Config)

    model = IDSModel(Config.MODEL_PATH)
    if not model.ready:
        logger.error("Model failed to load — aborting")
        sys.exit(1)

    sniffer = PacketSniffer(
        interface=Config.SNIFF_INTERFACE,
        packet_filter=Config.SNIFF_FILTER,
        queue_size=Config.PACKET_QUEUE_SIZE,
    )

    def emit_fn(event, data):
        try:
            socketio.emit(event, data)
        except Exception as exc:
            logger.error("[RUN] socketio.emit('%s') failed: %s", event, exc)

    svc = DetectionService(
        sniffer=sniffer,
        extractor=extract_features,
        model=model,
        emit_fn=emit_fn,
    )

    app.extensions["detection_service"] = svc

    with app.app_context():
        svc.start()
        # Pipeline starts PAUSED — frontend must click Start to activate.
        # Emit the initial paused status to connected clients.
        import time
        time.sleep(0.5)
        health = svc.get_health()
        logger.info(
            "[RUN] DetectionService started. "
            "Sniffer running: %s  Interface: %s  Mode: %s  Pipeline: PAUSED (click Start)",
            health.get("sniffer_running", False),
            health.get("sniffer_interface", "unknown"),
            health.get("sniffer_health", {}).get("capture_mode", "unknown"),
        )
        # Broadcast initial paused status so all connected clients sync their button
        socketio.emit("ids_status", {"running": False, "paused": True})

    logger.info("Aura-IDS running at http://%s:%d", Config.HOST, Config.PORT)
    logger.info("Dashboard: http://%s:%d/", Config.HOST, Config.PORT)
    logger.info("Health check: http://%s:%d/api/health", Config.HOST, Config.PORT)
    logger.info("Logs endpoint: http://%s:%d/api/log", Config.HOST, Config.PORT)
    socketio.run(
        app,
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
        use_reloader=False,
        log_output=False,
        allow_unsafe_werkzeug=True,
    )


if __name__ == "__main__":
    main()

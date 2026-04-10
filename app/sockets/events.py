import logging
from flask import current_app
from flask_socketio import emit
from app.core import socketio

logger = logging.getLogger(__name__)


@socketio.on("connect")
def on_connect():
    logger.info("[SOCKET] Client connected")
    svc = current_app.extensions.get("detection_service")
    if svc:
        health = svc.get_health()
        logger.info(
            "[SOCKET] Sending stats_snapshot. Running: %s  Paused: %s  Sniffer: %s  Mode: %s",
            health.get("running", False),
            health.get("paused", True),
            health.get("sniffer_health", {}).get("capture_mode", "unknown"),
            health.get("sniffer_health", {}).get("capture_mode", "unknown"),
        )
        emit("stats_snapshot", svc.get_stats())
        # Also send current IDS status so frontend can sync its button state
        emit("ids_status", {
            "running": health.get("running", False),
            "paused": health.get("paused", True),
        })
    else:
        logger.warning("[SOCKET] No detection_service available on connect")


@socketio.on("disconnect")
def on_disconnect():
    logger.info("[SOCKET] Client disconnected")


@socketio.on("request_stats")
def on_request_stats():
    logger.debug("[SOCKET] Stats requested by client")
    svc = current_app.extensions.get("detection_service")
    if svc:
        emit("stats_snapshot", svc.get_stats())
    else:
        logger.warning("[SOCKET] No detection_service for stats request")


@socketio.on("start_ids")
def on_start_ids():
    """Resume the IDS pipeline."""
    svc = current_app.extensions.get("detection_service")
    if not svc:
        logger.warning("[SOCKET] No detection_service for start_ids")
        return

    if svc.is_paused:
        svc.resume()
        # resume() emits ids_status internally via self._emit (→ all clients)
        logger.info("[SOCKET] start_ids: pipeline resumed")
    else:
        logger.debug("[SOCKET] start_ids: already running — no-op")


@socketio.on("stop_ids")
def on_stop_ids():
    """Pause the IDS pipeline."""
    svc = current_app.extensions.get("detection_service")
    if not svc:
        logger.warning("[SOCKET] No detection_service for stop_ids")
        return

    if svc.is_paused:
        logger.debug("[SOCKET] stop_ids: already paused — no-op")
        return

    svc.pause()
    # pause() emits ids_status internally via self._emit (→ all clients)
    logger.info("[SOCKET] stop_ids: pipeline paused")

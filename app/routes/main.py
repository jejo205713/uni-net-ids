from flask import Blueprint, render_template, jsonify, current_app, request

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    return render_template("index.html")


@bp.route("/incidents")
def incidents():
    svc = current_app.extensions.get("detection_service")
    incident_data = []
    if svc:
        incident_data = svc.get_incident_log()
    return render_template("incidents.html", incidents=incident_data)


@bp.route("/api/health")
def health():
    """Detailed health check for diagnosing pipeline issues."""
    svc = current_app.extensions.get("detection_service")
    if not svc:
        return jsonify({"error": "service not ready"}), 503
    return jsonify(svc.get_health())


@bp.route("/api/stats")
def stats():
    svc = current_app.extensions.get("detection_service")
    if not svc:
        return jsonify({"error": "service not ready"}), 503
    return jsonify(svc.get_stats())


@bp.route("/api/log")
def attack_log():
    svc = current_app.extensions.get("detection_service")
    if not svc:
        return jsonify({"error": "service not ready"}), 503
    return jsonify(svc.get_stats()["attack_log"])


@bp.route("/api/incidents")
def incident_log():
    svc = current_app.extensions.get("detection_service")
    if not svc:
        return jsonify({"error": "service not ready"}), 503
    return jsonify(svc.get_incident_log())


@bp.route("/api/simulation/start", methods=["POST"])
def simulation_start():
    """
    Manually activate simulation mode.
    Useful for Windows users where packet capture isn't working,
    or for UI testing without real traffic.
    """
    import app.services.detection_service as ds_module
    svc = current_app.extensions.get("detection_service")
    if not svc:
        return jsonify({"error": "service not ready"}), 503

    # Monkey-patch the simulation flag via the health mechanism
    ds_module.SIM_MODE_ENABLED = True
    # Force simulation active by setting the internal flag through get_health
    # (The simulation activates automatically after warmup, but we can signal it)
    health = svc.get_health()
    return jsonify({
        "simulation_available": True,
        "simulation_active": health.get("simulation_active", False),
        "message": (
            "Simulation activates automatically after 5 seconds of no packets. "
            "Check /api/health to monitor status."
        ),
    })


@bp.route("/api/simulation/stop", methods=["POST"])
def simulation_stop():
    """Stop simulation mode."""
    import app.services.detection_service as ds_module
    ds_module.SIM_MODE_ENABLED = False
    return jsonify({"simulation_enabled": False})

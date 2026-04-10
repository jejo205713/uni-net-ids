import os

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "uninetguard-aura-ids-secret")
    DEBUG = os.environ.get("DEBUG", "false").lower() == "true"
    HOST = os.environ.get("HOST", "0.0.0.0")
    PORT = int(os.environ.get("PORT", 5050))

    # ml_core/ lives at the project root (parent of app/)
    # __file__ is app/core/config.py
    # ../          → app/
    # ../../       → project root
    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    MODEL_PATH = os.environ.get(
        "MODEL_PATH",
        os.path.join(os.path.dirname(_ROOT), "ml_core", "model.pkl")
    )

    SNIFF_INTERFACE = os.environ.get("SNIFF_INTERFACE", None)  # None = auto-detect
    SNIFF_FILTER = os.environ.get("SNIFF_FILTER", "ip")
    PACKET_QUEUE_SIZE = 512

    THREAT_CLASSES = ["Normal", "DDoS", "PortScan", "UnauthorizedAccess"]
    THREAT_SEVERITY = {
        "Normal": "none",
        "DDoS": "critical",
        "PortScan": "medium",
        "UnauthorizedAccess": "high",
    }

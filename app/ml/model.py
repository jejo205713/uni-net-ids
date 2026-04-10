import pickle
import logging
import numpy as np

logger = logging.getLogger(__name__)

FEATURE_COLUMNS = [
    "packet_length",
    "protocol_type",
    "src_port",
    "dst_port",
    "inter_arrival_time",
]

CLASS_LABELS = ["Normal", "DDoS", "PortScan", "UnauthorizedAccess"]


class IDSModel:
    def __init__(self, model_path: str):
        self._model = None
        self._model_path = model_path
        self._load()

    def _load(self):
        try:
            with open(self._model_path, "rb") as f:
                self._model = pickle.load(f)
            logger.info("[MODEL] Loaded from %s", self._model_path)

            # Verify model has expected methods
            if not hasattr(self._model, "predict"):
                raise AttributeError("Model missing predict() method")
            if not hasattr(self._model, "predict_proba"):
                logger.warning(
                    "[MODEL] Model missing predict_proba() — confidence scores may be inaccurate"
                )

            # Log model info
            model_type = type(self._model).__name__
            n_classes = len(getattr(self._model, "classes_", []))
            logger.info("[MODEL] Type: %s  Classes: %d  Labels: %s", model_type, n_classes, CLASS_LABELS)

        except FileNotFoundError:
            logger.error("[MODEL] File not found: %s — run ml_core/train.py first", self._model_path)
            raise
        except Exception as exc:
            logger.error("[MODEL] Failed to load model: %s", exc, exc_info=True)
            raise

    def predict(self, features: dict) -> tuple[str, float]:
        """
        Run inference on extracted features.
        Returns (label, confidence).
        """
        if self._model is None:
            raise RuntimeError("[MODEL] Model not loaded")

        # Validate all required features are present
        missing = [col for col in FEATURE_COLUMNS if col not in features]
        if missing:
            raise ValueError(f"[MODEL] Missing features: {missing}")

        # Build feature vector in correct order
        X = np.array([[features[col] for col in FEATURE_COLUMNS]], dtype=np.float64)

        # Sanity-check shapes
        logger.debug(
            "[MODEL] Input shape: %s  Values: %s",
            X.shape,
            X[0].tolist(),
        )

        # Predict
        pred_idx = self._model.predict(X)[0]
        logger.debug("[MODEL] Raw prediction index: %d", pred_idx)

        # Get confidence
        try:
            proba = self._model.predict_proba(X)[0]
            confidence = float(proba[pred_idx])
        except Exception as exc:
            logger.warning("[MODEL] predict_proba failed: %s — using default confidence 0.5", exc)
            confidence = 0.5

        # Map to label
        if isinstance(pred_idx, np.ndarray):
            pred_idx = int(pred_idx.item())

        if pred_idx < 0 or pred_idx >= len(CLASS_LABELS):
            logger.warning(
                "[MODEL] Prediction index %d out of range for CLASS_LABELS %s — clamping",
                pred_idx, CLASS_LABELS
            )
            pred_idx = max(0, min(pred_idx, len(CLASS_LABELS) - 1))

        label = CLASS_LABELS[pred_idx]

        logger.debug(
            "[MODEL] Result: label=%s confidence=%.3f  (index=%d)",
            label, confidence, pred_idx,
        )

        return label, confidence

    @property
    def ready(self) -> bool:
        return self._model is not None

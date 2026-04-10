#!/usr/bin/env python3
"""
init_model.py — Generates dataset + trains model inside the container.
Run automatically on first launch if model.pkl is absent.
"""

import sys
import os

# ml_core is a sibling of app/ at project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logging
from ml_core.generate_data import main as gen_main
from ml_core.train import main as train_main

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("init_model")


def main():
    logger.info("=== Step 1: Generating synthetic IDS dataset ===")
    try:
        gen_main()
    except Exception as exc:
        logger.error("Dataset generation failed: %s", exc)
        sys.exit(1)

    logger.info("=== Step 2: Training Random Forest model ===")
    try:
        train_main()
    except Exception as exc:
        logger.error("Model training failed: %s", exc)
        sys.exit(1)

    logger.info("=== Model ready ===")


if __name__ == "__main__":
    main()

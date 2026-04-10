"""
generate_data.py — Generates synthetic IDS training data.
"""

import os
import numpy as np
import pandas as pd

SEED = 42
N_SAMPLES = 12000
OUTPUT_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "ids_dataset.csv")

CLASS_CONFIG = {
    "Normal": {
        "weight": 0.50,
        "packet_length": (200, 800, 150),
        "protocol_type": [0, 1, 2],
        "protocol_probs": [0.1, 0.7, 0.2],
        "src_port": (1024, 65535),
        "dst_port_choices": [80, 443, 22, 8080, 53],
        "iat": (0.05, 0.5),
    },
    "DDoS": {
        "weight": 0.20,
        "packet_length": (60, 200, 20),
        "protocol_type": [2],
        "protocol_probs": [1.0],
        "src_port": (1024, 65535),
        "dst_port_choices": [80, 443],
        "iat": (0.0001, 0.005),
    },
    "PortScan": {
        "weight": 0.15,
        "packet_length": (40, 80, 10),
        "protocol_type": [1],
        "protocol_probs": [1.0],
        "src_port": (1024, 65535),
        "dst_port_choices": list(range(1, 1025)),
        "iat": (0.001, 0.05),
    },
    "UnauthorizedAccess": {
        "weight": 0.15,
        "packet_length": (100, 600, 100),
        "protocol_type": [1],
        "protocol_probs": [1.0],
        "src_port": (1024, 65535),
        "dst_port_choices": [22, 3389, 21, 23, 3306],
        "iat": (0.01, 0.3),
    },
}

LABEL_MAP = {name: idx for idx, name in enumerate(CLASS_CONFIG.keys())}


def generate_class_samples(name: str, cfg: dict, n: int, rng: np.random.Generator) -> pd.DataFrame:
    mean_len, max_len, std_len = cfg["packet_length"]
    packet_length = np.clip(rng.normal(mean_len, std_len, n), 40, max_len).astype(int)

    protocol_type = rng.choice(cfg["protocol_type"], size=n, p=cfg["protocol_probs"])

    src_port = rng.integers(cfg["src_port"][0], cfg["src_port"][1], n)
    dst_port = rng.choice(cfg["dst_port_choices"], size=n)

    iat_low, iat_high = cfg["iat"]
    inter_arrival_time = rng.uniform(iat_low, iat_high, n)

    label = np.full(n, LABEL_MAP[name], dtype=int)

    return pd.DataFrame({
        "packet_length": packet_length,
        "protocol_type": protocol_type,
        "src_port": src_port,
        "dst_port": dst_port,
        "inter_arrival_time": inter_arrival_time,
        "label": label,
    })


def main():
    rng = np.random.default_rng(SEED)
    frames = []

    for name, cfg in CLASS_CONFIG.items():
        n = int(N_SAMPLES * cfg["weight"])
        df = generate_class_samples(name, cfg, n, rng)
        frames.append(df)

    dataset = pd.concat(frames, ignore_index=True)
    dataset = dataset.sample(frac=1, random_state=SEED).reset_index(drop=True)

    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    dataset.to_csv(OUTPUT_PATH, index=False)


if __name__ == "__main__":
    main()

"""
train.py — Trains Random Forest classifier and saves model.pkl.
"""

import os
import pickle
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

DATASET_PATH = os.path.join(os.path.dirname(__file__), "../data/ids_dataset.csv")
MODEL_OUT = os.path.join(os.path.dirname(__file__), "model.pkl")

FEATURE_COLS = [
    "packet_length",
    "protocol_type",
    "src_port",
    "dst_port",
    "inter_arrival_time",
]

CLASS_NAMES = ["Normal", "DDoS", "PortScan", "UnauthorizedAccess"]


def main():
    if not os.path.exists(DATASET_PATH):
        print(f"Dataset not found: {DATASET_PATH}")
        sys.exit(1)

    df = pd.read_csv(DATASET_PATH)

    X = df[FEATURE_COLS].values
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=12,
        min_samples_split=5,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    os.makedirs(os.path.dirname(MODEL_OUT), exist_ok=True)
    with open(MODEL_OUT, "wb") as f:
        pickle.dump(clf, f)


if __name__ == "__main__":
    main()

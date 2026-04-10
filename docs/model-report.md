# Model Training Report — UniNetGuard-IDS

> MLflow-style documentation for the UniNetGuard-IDS network intrusion detection model.
> Covers training data, dataset statistics, model configuration, evaluation metrics,
> and feature importance. Auto-generated from training pipeline artifacts.

---

## 1. Experiment Overview

| Field | Value |
|---|---|
| **Project** | UniNetGuard-IDS (Aura-IDS) |
| **Model Type** | RandomForestClassifier (sklearn) |
| **Framework** | scikit-learn |
| **Training Date** | Auto-generated on first run |
| **Seed** | 42 |
| **Dataset Source** | Synthetic (`ml_core/generate_data.py`) |

---

## 2. Dataset

### 2.1 Source

| Field | Value |
|---|---|
| **File** | `data/ids_dataset.csv` |
| **Generator** | `ml_core/generate_data.py` |
| **Total Samples** | 12,000 |
| **Features** | 5 |
| **Target Classes** | 4 |
| **Split** | 80/20 train/test (stratified, random_state=42) |
| **Train Size** | 9,600 |
| **Test Size** | 2,400 |

### 2.2 Features

| Feature | Type | Description | Range |
|---|---|---|---|
| `packet_length` | float (int) | Network packet size in bytes | [40, 718] |
| `protocol_type` | int | Encoded protocol (0=ICMP, 1=TCP, 2=UDP) | {0, 1, 2} |
| `src_port` | int | Source port number | [1024, 65535] |
| `dst_port` | int | Destination port number | varies |
| `inter_arrival_time` | float | Time between consecutive packets (seconds) | [0.0001, 0.5] |

### 2.3 Class Distribution

| Label | Class | Samples | Percentage | Train | Test |
|---|---|---|---|---|---|
| 0 | Normal | 6,000 | 50.0% | 4,800 | 1,200 |
| 1 | DDoS | 2,400 | 20.0% | 1,920 | 480 |
| 2 | PortScan | 1,800 | 15.0% | 1,440 | 360 |
| 3 | UnauthorizedAccess | 1,800 | 15.0% | 1,440 | 360 |

### 2.4 Class-Level Data Generation Parameters

Each class uses distinct statistical distributions:

| Class | Packet Length (mean, max, std) | Protocol | IAT Range (s) | dst_port Choices |
|---|---|---|---|---|
| **Normal** | (200, 800, 150) | ICMP 10%, TCP 70%, UDP 20% | 0.05–0.5 | 80, 443, 22, 8080, 53 |
| **DDoS** | (60, 200, 20) | UDP only | 0.0001–0.005 | 80, 443 |
| **PortScan** | (40, 80, 10) | TCP only | 0.001–0.05 | 1–1024 |
| **UnauthorizedAccess** | (100, 600, 100) | TCP only | 0.01–0.3 | 22, 3389, 21, 23, 3306 |

### 2.5 Feature Statistics (Full Dataset)

| Feature | Mean | Std | Min | Max |
|---|---|---|---|---|
| `packet_length` | 141 | 121 | 40 | 718 |
| `protocol_type` | 1.25 | 0.53 | 0 | 2 |
| `src_port` | ~38,000 | — | 1024 | 65535 |
| `dst_port` | varies | — | 1 | 65535 |
| `inter_arrival_time` | 0.165s | 0.155s | 0.0001 | 0.5 |

---

## 3. Model Configuration

### 3.1 Hyperparameters

| Parameter | Value |
|---|---|
| **Model** | RandomForestClassifier |
| **n_estimators** | 100 |
| **max_depth** | 12 |
| **min_samples_split** | 5 |
| **class_weight** | balanced |
| **n_jobs** | -1 (all cores) |
| **random_state** | 42 |

### 3.2 Model Artifacts

| Field | Value |
|---|---|
| **Model File** | `ml_core/model.pkl` |
| **Format** | Python pickle |
| **n_classes** | 4 |
| **classes** | [0, 1, 2, 3] |
| **n_features_in_** | 5 |

---

## 4. Evaluation Metrics

### 4.1 Overall Performance

| Metric | Value |
|---|---|
| **Accuracy** | **97.38%** |
| **Macro Avg Precision** | 96% |
| **Macro Avg Recall** | 98% |
| **Macro Avg F1-Score** | 97% |
| **Weighted Avg Precision** | 98% |
| **Weighted Avg Recall** | 97% |
| **Weighted Avg F1-Score** | 97% |

### 4.2 Per-Class Metrics (Test Set, n=2,400)

| Class | Precision | Recall | F1-Score | Support |
|---|---|---|---|---|
| Normal | 1.00 | 0.95 | 0.97 | 1,200 |
| DDoS | 1.00 | 1.00 | 1.00 | 480 |
| PortScan | 1.00 | 1.00 | 1.00 | 360 |
| UnauthorizedAccess | 0.86 | 0.99 | 0.92 | 360 |

> **Note:** UnauthorizedAccess has lower precision (0.86) due to overlap with Normal traffic in packet_length distribution.

---

## 5. Feature Importance

Feature importance scores from the trained Random Forest (Gini importance):

| Rank | Feature | Importance |
|---|---|---|
| 1 | `inter_arrival_time` | 0.4421 |
| 2 | `dst_port` | 0.2294 |
| 3 | `protocol_type` | 0.1634 |
| 4 | `packet_length` | 0.1592 |
| 5 | `src_port` | 0.0059 |

> `inter_arrival_time` is by far the most discriminative feature — DDoS and PortScan attacks have distinctly different IAT patterns compared to Normal traffic.

---

## 6. Training Pipeline

### 6.1 Scripts

| Script | Purpose |
|---|---|
| `ml_core/generate_data.py` | Generates 12,000 synthetic network flow samples |
| `ml_core/train.py` | Trains Random Forest, evaluates, saves model.pkl |
| `ml_core/__init__.py` | Orchestrates data generation + training via `init_model()` |

### 6.2 Steps

1. `generate_data.py` creates `data/ids_dataset.csv` with configurable class distributions
2. `train.py` loads the dataset, performs stratified 80/20 split
3. Trains `RandomForestClassifier` with the configured hyperparameters
4. Evaluates on test set (accuracy, classification report)
5. Saves model to `ml_core/model.pkl` via pickle

### 6.3 Retraining

To regenerate the dataset and retrain the model:

```bash
python -m ml_core
```

Or individually:

```bash
python ml_core/generate_data.py
python ml_core/train.py
```

---

## 7. Limitations & Notes

- **Synthetic data only** — model was trained entirely on generated data, not real network captures. Real-world traffic will require retraining on actual IDS data.
- **No experiment tracking** — this project does not use MLflow, W&B, or TensorBoard. Metrics are computed at training time but not persisted to a tracking server.
- **Limited feature set** — only 5 features are used. Production IDS systems typically use deeper packet inspection (payload bytes), connection-level statistics, and flow-level aggregation.
- **Balanced class weights** help with the imbalanced class distribution but may reduce precision on the majority class (Normal).
- **UnauthorizedAccess confusion** — the 14% false positive rate (1 - precision) comes from overlap with Normal traffic patterns. Adding source/destination IP features would help distinguish this class.

---

## 8. Reproducibility

To reproduce this exact model:

```python
from ml_core import init_model
init_model()  # regenerates data + retrains
```

Or set the seed before running:

```python
import numpy as np
np.random.seed(42)
```

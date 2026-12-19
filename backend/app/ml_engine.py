import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .config import settings

FEATURE_NAMES: List[str] = [
    "failed_attempts_1h",
    "request_rate_per_min",
    "hour_of_day",
    "is_off_hours",
    "is_new_ip",
    "hash_mismatch",
    "signature_invalid",
    "is_post_quantum",
    "file_size_kb",
    "latency_ms",
]

CLASS_LABELS = {0: "Safe", 1: "Suspicious", 2: "High Risk"}

RF_PATH = Path(settings.ML_ARTIFACTS_DIR) / "random_forest.joblib"
IF_PATH = Path(settings.ML_ARTIFACTS_DIR) / "isolation_forest.joblib"
SCALER_PATH = Path(settings.ML_ARTIFACTS_DIR) / "scaler.joblib"
METRICS_PATH = Path(settings.ML_ARTIFACTS_DIR) / "ml_metrics.json"


def _generate_training_dataset(seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """Generates a balanced, realistic cybersecurity telemetry dataset covering:
    Class 0 (Safe): Valid signatures, normal hours/IPs, low failure counts
    Class 1 (Suspicious): Elevated velocity, new IP / off-hours, repeated failed logins
    Class 2 (High Risk): Document tampering (hash_mismatch), invalid signatures, severe brute force
    """
    rng = np.random.default_rng(seed)
    rows = []
    labels = []

    # 1600 Safe samples
    for _ in range(1600):
        hour = int(rng.integers(7, 21))
        is_pqc = int(rng.random() < 0.55)
        latency = float(rng.normal(28.0 if is_pqc else 2.2, 6.0 if is_pqc else 0.7))
        rows.append([
            int(rng.choice([0, 0, 0, 1])),
            float(np.clip(rng.normal(2.5, 1.2), 0.2, 7.0)),
            hour,
            0,
            int(rng.random() < 0.05),
            0,
            0,
            is_pqc,
            float(np.clip(rng.lognormal(4.8, 0.9), 5.0, 2500.0)),
            max(0.3, latency),
        ])
        labels.append(0)

    # 700 Suspicious samples
    for _ in range(700):
        off_hours = int(rng.random() < 0.65)
        hour = int(rng.choice([0, 1, 2, 3, 4, 22, 23])) if off_hours else int(rng.integers(6, 22))
        is_pqc = int(rng.random() < 0.35)
        latency = float(rng.normal(34.0 if is_pqc else 3.5, 8.0))
        rows.append([
            int(rng.integers(2, 6)),
            float(np.clip(rng.normal(14.0, 4.5), 6.0, 32.0)),
            hour,
            off_hours,
            int(rng.random() < 0.75),
            0,
            0,
            is_pqc,
            float(np.clip(rng.lognormal(5.2, 1.0), 10.0, 5000.0)),
            max(0.5, latency),
        ])
        labels.append(1)

    # 700 High Risk samples (tampering, signature forgery, or severe intrusion bursts)
    for i in range(700):
        attack_mode = i % 3
        is_pqc = int(rng.random() < 0.4)
        off_hours = int(rng.random() < 0.6)
        hour = int(rng.choice([0, 1, 2, 3, 23])) if off_hours else int(rng.integers(7, 22))
        if attack_mode == 0:
            # Tampered PDF: both hash mismatch and signature invalid
            hash_mis, sig_inv = 1, 1
            failed = int(rng.integers(0, 4))
            rate = float(np.clip(rng.normal(6.0, 3.0), 1.0, 20.0))
        elif attack_mode == 1:
            # Signature forgery / wrong key
            hash_mis, sig_inv = 0, 1
            failed = int(rng.integers(1, 5))
            rate = float(np.clip(rng.normal(8.0, 4.0), 1.0, 25.0))
        else:
            # Severe credential stuffing / automated DoS burst
            hash_mis, sig_inv = int(rng.random() < 0.3), int(rng.random() < 0.5)
            failed = int(rng.integers(6, 20))
            rate = float(np.clip(rng.normal(38.0, 10.0), 20.0, 80.0))

        rows.append([
            failed,
            rate,
            hour,
            off_hours,
            int(rng.random() < 0.8),
            hash_mis,
            sig_inv,
            is_pqc,
            float(np.clip(rng.lognormal(5.5, 1.1), 8.0, 8000.0)),
            max(0.5, float(rng.normal(32.0 if is_pqc else 4.0, 9.0))),
        ])
        labels.append(2)

    X = np.array(rows, dtype=np.float64)
    y = np.array(labels, dtype=np.int64)
    return X, y


class ThreatMLEngine:
    def __init__(self):
        self.rf_model: RandomForestClassifier | None = None
        self.if_model: IsolationForest | None = None
        self.scaler: StandardScaler | None = None
        self.metrics: Dict[str, Any] = {}
        self.load_or_train()

    def load_or_train(self) -> Dict[str, Any]:
        if RF_PATH.exists() and IF_PATH.exists() and SCALER_PATH.exists() and METRICS_PATH.exists():
            self.rf_model = joblib.load(RF_PATH)
            self.if_model = joblib.load(IF_PATH)
            self.scaler = joblib.load(SCALER_PATH)
            self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
            return self.metrics
        return self.train_and_save()

    def train_and_save(self, seed: int = 42) -> Dict[str, Any]:
        X, y = _generate_training_dataset(seed=seed)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=seed, stratify=y
        )

        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)

        rf = RandomForestClassifier(
            n_estimators=180,
            max_depth=12,
            min_samples_split=4,
            random_state=seed,
            class_weight="balanced",
            n_jobs=-1,
        )
        rf.fit(X_train, y_train)

        y_pred = rf.predict(X_test)
        acc = float(accuracy_score(y_test, y_pred))
        f1 = float(f1_score(y_test, y_pred, average="weighted"))
        prec = float(precision_score(y_test, y_pred, average="weighted"))
        rec = float(recall_score(y_test, y_pred, average="weighted"))
        cm = confusion_matrix(y_test, y_pred).tolist()

        # Fit Isolation Forest exclusively on normal (Safe) baseline samples
        X_safe_train = X_train_scaled[y_train == 0]
        iso = IsolationForest(
            n_estimators=160,
            contamination=0.05,
            random_state=seed,
            n_jobs=-1,
        )
        iso.fit(X_safe_train)

        # Evaluate Isolation Forest separation between Safe (0) and Attack (1 or 2)
        if_preds = iso.predict(X_test_scaled)  # 1 normal, -1 anomaly
        y_binary_test = (y_test > 0).astype(int)
        if_binary_pred = (if_preds == -1).astype(int)
        if_detection_rate = float(recall_score(y_binary_test, if_binary_pred))
        if_false_positive_rate = float(
            np.mean(if_binary_pred[y_binary_test == 0]) if np.any(y_binary_test == 0) else 0.0
        )

        importances = {
            name: round(float(val), 4)
            for name, val in zip(FEATURE_NAMES, rf.feature_importances_)
        }

        metrics = {
            "dataset_samples": int(len(X)),
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "random_forest": {
                "n_estimators": 180,
                "accuracy": round(acc, 4),
                "f1_weighted": round(f1, 4),
                "precision_weighted": round(prec, 4),
                "recall_weighted": round(rec, 4),
                "confusion_matrix": cm,
                "feature_importances": importances,
            },
            "isolation_forest": {
                "n_estimators": 160,
                "contamination": 0.05,
                "anomaly_recall": round(if_detection_rate, 4),
                "false_positive_rate": round(if_false_positive_rate, 4),
            },
        }

        joblib.dump(rf, RF_PATH)
        joblib.dump(iso, IF_PATH)
        joblib.dump(scaler, SCALER_PATH)
        METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

        self.rf_model = rf
        self.if_model = iso
        self.scaler = scaler
        self.metrics = metrics
        return metrics

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        vec = np.array(
            [[float(features.get(name, 0.0)) for name in FEATURE_NAMES]],
            dtype=np.float64,
        )
        probs = self.rf_model.predict_proba(vec)[0]
        pred_idx = int(np.argmax(probs))

        vec_scaled = self.scaler.transform(vec)
        raw_decision = float(self.if_model.decision_function(vec_scaled)[0])
        is_anomaly = bool(self.if_model.predict(vec_scaled)[0] == -1)

        # Logistic transformation: decision < 0 -> anomaly score > 0.5
        if_anomaly_score = float(1.0 / (1.0 + np.exp(10.0 * raw_decision)))
        if_anomaly_score = round(min(max(if_anomaly_score, 0.0), 1.0), 4)

        rf_threat_prob = round(float(probs[1] + probs[2]), 4)

        return {
            "rf_predicted_class": CLASS_LABELS[pred_idx],
            "rf_class_probabilities": {
                "Safe": round(float(probs[0]), 4),
                "Suspicious": round(float(probs[1]), 4),
                "High Risk": round(float(probs[2]), 4),
            },
            "rf_threat_probability": rf_threat_prob,
            "if_anomaly_score": if_anomaly_score,
            "if_raw_decision": round(raw_decision, 4),
            "if_is_anomaly": is_anomaly,
            "features_used": {name: float(features.get(name, 0.0)) for name in FEATURE_NAMES},
        }


ml_engine = ThreatMLEngine()

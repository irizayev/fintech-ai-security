"""
Table 5 (Isolation Forest vs One-Class SVM vs LOF — precision/recall/F1/FPR)
and Table 6 (serialized model size vs training-corpus size n).

Synthetic augmentation: gaussian noise sigma=12% (relative to each feature's
own value) added to real profiles' feature vectors, as described in Section
3.4.4 / 5.4. Applied at the feature-vector level (not raw HTTP logs) — the
chapter text describes this as noise on "profiles", and IsolationForest /
OCSVM / LOF only ever see the 6-d feature vectors, so this is the level at
which augmentation actually needs to happen for the models to train on it.
"""
from __future__ import annotations

import os
import tempfile
import time

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor

from detector.anomaly import MLAnomalyDetector
import experiments.traffic_profiles as tp

RANDOM_STATE = 42
rng = np.random.default_rng(RANDOM_STATE)


def build_real_legit_feature_vectors(det, n=12):
    kinds = (["mobile"] * 4 + ["web"] * 4 + ["api"] * 4)[:n]
    vecs = []
    for i, kind in enumerate(kinds):
        ip = f"legit-{i}"
        logs = tp.legit_profile(ip, kind, base_ts=1000.0 * i)
        vecs.append(det._features(logs, ip))
    return np.array(vecs)


def build_real_attack_feature_vectors(det):
    scenarios = [
        tp.bola_attack_profile("atk-bola", slow=False, base_ts=0),
        tp.brute_force_profile("atk-bf", attempts=9, base_ts=0),
        tp.bfla_attack_profile("atk-bfla", base_ts=0),
    ]
    ips = ["atk-bola", "atk-bf", "atk-bfla"]
    vecs = []
    for ip, logs in zip(ips, scenarios):
        vecs.append(det._features(logs, ip))
    return np.array(vecs)


def augment(base_vecs, n_target, sigma=0.12):
    out = list(base_vecs)
    i = 0
    while len(out) < n_target:
        src = base_vecs[i % len(base_vecs)]
        noise = rng.normal(0, sigma * np.maximum(np.abs(src), 1e-3))
        vec = np.clip(src + noise, 0, None)
        out.append(vec)
        i += 1
    return np.array(out[:n_target])


def precision_recall_f1_fpr(y_true, y_pred_anomaly):
    # y_true: 1 = attack, 0 = normal. y_pred_anomaly: True if model flagged anomaly.
    tp_ = int(((y_true == 1) & (y_pred_anomaly)).sum())
    fp_ = int(((y_true == 0) & (y_pred_anomaly)).sum())
    fn_ = int(((y_true == 1) & (~y_pred_anomaly)).sum())
    tn_ = int(((y_true == 0) & (~y_pred_anomaly)).sum())
    precision = tp_ / (tp_ + fp_) if (tp_ + fp_) else 0.0
    recall = tp_ / (tp_ + fn_) if (tp_ + fn_) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp_ / (fp_ + tn_) if (fp_ + tn_) else 0.0
    return precision, recall, f1, fpr


def table5():
    det = MLAnomalyDetector()
    real_legit = build_real_legit_feature_vectors(det, n=12)
    real_attack = build_real_attack_feature_vectors(det)

    X_train = augment(real_legit, 40, sigma=0.12)
    test_normal = augment(real_legit, 40, sigma=0.12)
    test_attack = augment(real_attack, 20, sigma=0.12)
    X_test = np.vstack([test_normal, test_attack])
    y_test = np.array([0] * 40 + [1] * 20)

    models = {
        "Isolation Forest": IsolationForest(n_estimators=100, contamination=0.15, random_state=RANDOM_STATE),
        "One-Class SVM": OneClassSVM(nu=0.15, kernel="rbf", gamma="scale"),
        "LOF": LocalOutlierFactor(n_neighbors=5, contamination=0.15, novelty=True),
    }

    print("[Table 5] Model comparison (n_train=40, n_test=60)")
    out = {}
    for name, model in models.items():
        model.fit(X_train)
        pred = model.predict(X_test)  # -1 = anomaly, 1 = normal
        anomaly_flag = pred == -1
        p, r, f1, fpr = precision_recall_f1_fpr(y_test, anomaly_flag)
        out[name] = {"precision": p, "recall": r, "f1": f1, "fpr": fpr}
        print(f"  {name:18s} P={p:.3f} R={r:.3f} F1={f1:.3f} FPR={fpr:.3f}")
    return out, X_train


def table6(X_train_40):
    det = MLAnomalyDetector()
    real_legit = build_real_legit_feature_vectors(det, n=12)

    ns = [40, 200, 1000, 5000]
    models_factory = {
        "Isolation Forest": lambda: IsolationForest(n_estimators=100, contamination=0.15, random_state=RANDOM_STATE),
        "One-Class SVM": lambda: OneClassSVM(nu=0.15, kernel="rbf", gamma="scale"),
        "LOF": lambda: LocalOutlierFactor(n_neighbors=5, contamination=0.15, novelty=True),
    }

    print("\n[Table 6] Serialized model size vs training-corpus size")
    out = {name: {} for name in models_factory}
    for n in ns:
        Xn = augment(real_legit, n, sigma=0.12)
        for name, factory in models_factory.items():
            model = factory()
            model.fit(Xn)
            with tempfile.NamedTemporaryFile(suffix=".pkl", delete=False) as f:
                joblib.dump(model, f.name)
                size_kb = os.path.getsize(f.name) / 1024
            os.unlink(f.name)
            out[name][n] = size_kb
            print(f"  {name:18s} n={n:5d}  {size_kb:9.1f} KB")

    print("\n  Growth (n=40 -> n=5000):")
    for name in models_factory:
        growth = out[name][5000] / out[name][40]
        print(f"  {name:18s} x{growth:.1f}")
        out[name]["growth"] = growth
    return out


if __name__ == "__main__":
    t5, xtrain = table5()
    t6 = table6(xtrain)
    import json
    with open("experiments/results_model_comparison.json", "w") as fh:
        json.dump({"table5": t5, "table6": t6}, fh, indent=2)

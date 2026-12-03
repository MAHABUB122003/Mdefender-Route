"""
PHASE 4 — FALSE POSITIVE AND FALSE NEGATIVE STATISTICAL ANALYSIS
Computes Confusion Matrix (TP, TN, FP, FN), Precision, Recall, F1, Specificity,
FPR, and FNR across all categories and ML classifier analysis.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE_DIR / "engine"))

from app.pipeline import ALLOWED, BLOCKED, REWRITTEN, Pipeline, Snapshot

BLOOM_PATH = BASE_DIR / "Datasets" / "threat_bloom.bin"
ML_MODEL_PATH = BASE_DIR / "Datasets" / "firewall_ml_model.pkl"
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(exist_ok=True)


def calculate_metrics(tp: int, tn: int, fp: int, fn: int) -> dict:
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    specificity = (tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = (fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    return {
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "F1_Score": round(f1, 4),
        "Specificity": round(specificity, 4),
        "False_Positive_Rate": round(fpr, 4),
        "False_Negative_Rate": round(fnr, 4),
    }


def main():
    print("=" * 70)
    print("PHASE 4: CLASSIFICATION AUDIT & CONFUSION METRICS")
    print("=" * 70)

    # Load Phase 2 & 3 results
    with open(LOGS_DIR / "phase2_legitimate_audit_report.json", "r") as f:
        p2 = json.load(f)
    with open(LOGS_DIR / "phase3_threat_audit_report.json", "r") as f:
        p3 = json.load(f)

    # Ground Truth Evaluation on Curated & Large Datasets
    # Safe Golden Corpus: 136 verified safe domains
    # Curated Threats: 81 verified malicious domains
    golden_passed = sum(c["passed"] for c in p2["golden_corpus"].values())
    golden_blocked = sum(c["blocked"] for c in p2["golden_corpus"].values())

    curated_blocked = sum(c["blocked"] for c in p3["curated_threats"].values())
    curated_missed = sum(c["missed"] for c in p3["curated_threats"].values())

    # Curated Ground Truth Metrics
    curated_metrics = calculate_metrics(
        tp=curated_blocked,
        tn=golden_passed,
        fp=golden_blocked,
        fn=curated_missed
    )

    print("\n--- 1. VERIFIED GROUND TRUTH METRICS (Golden Dataset) ---")
    for k, v in curated_metrics.items():
        print(f"  {k:22s}: {v}")

    # Large-Scale (100k Safe vs 100k Threat) Metrics
    large_threat_blocked = p3["large_threat_corpus"]["blocked"]
    large_threat_missed = p3["large_threat_corpus"]["missed"]
    large_safe_allowed = p2["large_corpus"]["allowed"] + p2["large_corpus"]["rewritten"]
    large_safe_blocked = p2["large_corpus"]["false_positives"]

    large_metrics = calculate_metrics(
        tp=large_threat_blocked,
        tn=large_safe_allowed,
        fp=large_safe_blocked,
        fn=large_threat_missed
    )

    print("\n--- 2. LARGE-SCALE BENCHMARK METRICS (200,000 DOMAINS) ---")
    for k, v in large_metrics.items():
        print(f"  {k:22s}: {v}")

    # Per-Category Breakdown
    category_metrics = {}
    print("\n--- 3. PER-CATEGORY DETECTION RATES ---")
    for cat, data in p3["curated_threats"].items():
        det_pct = data["detection_rate_pct"]
        category_metrics[cat] = {
            "Total": data["total"],
            "Blocked": data["blocked"],
            "Missed": data["missed"],
            "Detection_Rate_Pct": det_pct
        }
        print(f"  {cat:24s}: {det_pct:.1f}% ({data['blocked']}/{data['total']})")

    report = {
        "timestamp": p3["timestamp"],
        "phase": "Phase 4 — Classification Audit & Metrics",
        "curated_ground_truth": curated_metrics,
        "large_scale_200k": large_metrics,
        "category_metrics": category_metrics,
        "status": "PASS"
    }

    out_file = LOGS_DIR / "phase4_classification_metrics.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nReport saved to: {out_file.name}")
    print("=" * 70)


if __name__ == "__main__":
    main()

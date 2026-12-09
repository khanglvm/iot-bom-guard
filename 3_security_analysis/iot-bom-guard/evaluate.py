"""
IoTBOMGuard Stage 3/4 — Ground-Truth Benchmark & Baseline Comparison Runner.
Compares single-domain baselines (SBOM-only, CBOM-only, AI-BOM-only) against
Unified IoTBOMGuard (with Cross-BOM consistency invariants) across the 12-device
SafeIoT Track 2 benchmark, reporting Precision, Recall, F1, FPR, FNR, and runtime.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Set

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SAMPLES_DIR = REPO_ROOT / "1_analysis_object" / "iot-bom-guard" / "samples"
OUT_DIR = REPO_ROOT / "4_analysis_output" / "iot-bom-guard"

sys.path.insert(0, str(HERE))
from taxonomy import TAXONOMY
from verifier import verify_device, export_sarif, VerificationReport

ALL_RULES: Set[str] = set(TAXONOMY.keys())


def _score_subset(reports: List[VerificationReport], gt_map: Dict[str, Set[str]], allowed_domains: Set[str]) -> dict:
    tp = fp = fn = tn = 0
    per_rule: Dict[str, Dict[str, int]] = {r: {"tp": 0, "fp": 0, "fn": 0} for r in sorted(ALL_RULES)}

    for rep in reports:
        expected = gt_map[rep.artifact_id]
        predicted = {f.rule_id for f in rep.findings if f.domain in allowed_domains}
        for r in ALL_RULES:
            in_exp = r in expected
            in_pred = r in predicted
            if in_exp and in_pred:
                tp += 1
                per_rule[r]["tp"] += 1
            elif not in_exp and in_pred:
                fp += 1
                per_rule[r]["fp"] += 1
            elif in_exp and not in_pred:
                fn += 1
                per_rule[r]["fn"] += 1
            else:
                tn += 1

    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "per_rule": per_rule,
    }


def run_benchmark() -> dict:
    gt_list = json.loads((SAMPLES_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    gt_map: Dict[str, Set[str]] = {row["artifact_id"]: set(row["expected_rules"]) for row in gt_list}

    reports: List[VerificationReport] = []
    timings_ms: Dict[str, float] = {}

    t0_all = time.perf_counter()
    for row in gt_list:
        aid = row["artifact_id"]
        adir = SAMPLES_DIR / aid
        bpath = adir / row["bom_file"]
        t0 = time.perf_counter()
        rep = verify_device(adir, bpath, artifact_id=aid)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        timings_ms[aid] = round(dt_ms, 2)
        reports.append(rep)
    total_ms = (time.perf_counter() - t0_all) * 1000.0

    baselines = {
        "Baseline_SBOM_Only": _score_subset(reports, gt_map, {"SBOM"}),
        "Baseline_CBOM_Only": _score_subset(reports, gt_map, {"CBOM"}),
        "Baseline_AIBOM_Only": _score_subset(reports, gt_map, {"AI-BOM"}),
        "Baseline_Siloed_Union": _score_subset(reports, gt_map, {"SBOM", "CBOM", "AI-BOM"}),
        "IoTBOMGuard_Unified": _score_subset(reports, gt_map, {"SBOM", "CBOM", "AI-BOM", "CROSS-BOM"}),
    }

    # Verify zero false positives on clean controls
    clean_ids = [aid for aid, rules in gt_map.items() if len(rules) == 0]
    clean_fp = sum(len(r.findings) for r in reports if r.artifact_id in clean_ids)

    # Aggregate findings across all 12 devices
    total_findings = sum(len(r.findings) for r in reports)
    triage_totals = {"AUTOMATED": 0, "HYBRID_MANUAL": 0, "UNVERIFIABLE_STATIC": 0}
    domain_totals = {"SBOM": 0, "CBOM": 0, "AI-BOM": 0, "CROSS-BOM": 0}
    for r in reports:
        for k, v in r.triage_summary.items():
            triage_totals[k] = triage_totals.get(k, 0) + v
        for k in domain_totals:
            domain_totals[k] += r.counts.get(k, 0)

    summary = {
        "devices_evaluated": len(reports),
        "clean_controls": len(clean_ids),
        "clean_control_false_positives": clean_fp,
        "total_ground_truth_rule_instances": sum(len(v) for v in gt_map.values()),
        "total_findings_emitted": total_findings,
        "domain_totals": domain_totals,
        "triage_totals": triage_totals,
        "total_runtime_ms": round(total_ms, 2),
        "avg_runtime_ms_per_device": round(total_ms / max(1, len(reports)), 2),
        "per_device_runtime_ms": timings_ms,
        "baselines": {k: {m: v[m] for m in ("tp", "fp", "fn", "tn", "precision", "recall", "f1", "fpr", "fnr")} for k, v in baselines.items()},
        "unified_per_rule": baselines["IoTBOMGuard_Unified"]["per_rule"],
        "reports": [r.to_dict() for r in reports],
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "benchmark_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (OUT_DIR / "findings_sarif.json").write_text(json.dumps(export_sarif(reports), indent=2), encoding="utf-8")

    # Print crisp console table
    print("=" * 84)
    print("IoTBOMGuard — SafeIoT Track 2 Unified SBOM / CBOM / AI-BOM Benchmark Results")
    print("=" * 84)
    print(f"{'Method':<24} {'TP':>4} {'FP':>4} {'FN':>4} {'Prec':>7} {'Recall':>7} {'F1':>7} {'FPR':>7} {'FNR':>7}")
    print("-" * 84)
    for name, m in summary["baselines"].items():
        print(f"{name:<24} {m['tp']:>4} {m['fp']:>4} {m['fn']:>4} {m['precision']:>7.3f} {m['recall']:>7.3f} {m['f1']:>7.3f} {m['fpr']:>7.3f} {m['fnr']:>7.3f}")
    print("-" * 84)
    print(f"Devices: {summary['devices_evaluated']} ({summary['clean_controls']} clean controls, {clean_fp} clean FPs) | Total findings: {total_findings} | Runtime: {summary['total_runtime_ms']} ms ({summary['avg_runtime_ms_per_device']} ms/device)")
    print(f"Triage: AUTOMATED={triage_totals['AUTOMATED']} | HYBRID_MANUAL={triage_totals['HYBRID_MANUAL']} | Domains={domain_totals}")
    print("=" * 84)
    return summary


if __name__ == "__main__":
    run_benchmark()

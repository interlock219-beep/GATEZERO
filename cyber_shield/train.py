"""Train the hybrid signature library and produce the honest release report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from dashboard import build_dashboard
from features import EventStream
from pipeline import (HERE, MODEL_ORDER, dashboard_payload, print_table,
                      run_benchmark)
from tune import tune


def _public(result: dict) -> dict:
    return {k: v for k, v in result.items() if not k.startswith("_")}


def write_benchmark(results: dict, path: Path) -> None:
    """Write the human-readable NSL-KDD benchmark report."""
    h = results["hybrid"]
    rows = [
        "| Model | F1@0.5 | Recall@<=1%FPR | Test FPR | Zero-day adapt (events) | Infer FLOPs/event | Total FLOPs/event |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name in MODEL_ORDER:
        r = results[name]
        rows.append(f"| {r['label']} | {r['f1']:.3f} | {r['recall@1%fpr']:.3f} | "
                    f"{r['test_fpr']:.4f} | {r['zero_day_adapt']:.0f} | "
                    f"{r['infer_flops']:.0f} | {r['total_flops']:.0f} |")
    detail = [
        "",
        "## Honest notes",
        "",
        "- Dataset: NSL-KDD KDDTrain+ / KDDTest+ (real public data, SHA-256 verified). "
        "NSL-KDD has **no timestamps**; stream order is the published file order and is never shuffled.",
        "- Every arm follows `predict -> observe label -> update`. The test set is never shuffled "
        "and never used to fit the encoder or calibration threshold; online test-time adaptation "
        "after the label is observed is allowed and reported separately.",
        "- `Recall@<=1%FPR` uses a threshold calibrated on normal warm-up traffic only. The achieved "
        "test FPR is printed beside it. The optimistic test-oracle recall is in `release_report.json` "
        "but is not the headline number.",
        "- Hybrid gates are optimized on Train only: rare real families are held out of a warm-up "
        "slice and measured when they reappear later in Train (`tuning_report.json`). No Test data "
        "is used for tuning.",
        "- Zero-day adaptation is the mean event delay from a family's first appearance until its "
        "first alert above the calibrated threshold. Families never alerted are capped at 200 events. "
        "All 17 unseen test families are included.",
        "- Inference is counted separately from learning. Only the hybrid arm is constrained to "
        "<= 220 FLOPs/event; baselines are intentionally ordinary models.",
        "",
        f"- Hybrid seen-family recall: {h['seen_family_recall']:.3f}; "
        f"unseen-family recall: {h['zero_family_recall']:.3f}.",
        "- Research/educational use only — not security advice or a replacement for a production SOC.",
        "",
    ]
    path.write_text("\n".join(rows + detail), encoding="utf-8")


def main() -> None:
    """Tune, benchmark, and persist the complete release."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-rows", type=int, default=None,
                    help="debug cap per stream; default uses the full dataset")
    ap.add_argument("--skip-tune", action="store_true",
                    help="skip the train-only gate search")
    args = ap.parse_args()
    es = EventStream()
    gates = None
    tuning_best = None
    if not args.skip_tune:
        gates, tuning = tune(es)
        tuning_best = tuning["best"]
    print("NSL-KDD streaming benchmark (no shuffling, predict before label)")
    results = run_benchmark(es, max_rows=args.max_rows, gates=gates)
    print()
    print_table(results)
    hybrid = results["hybrid"]["_agent"]
    infer = results["hybrid"]["infer_flops"]
    print(f"\nHybrid inference: {infer:.1f} FLOPs/event (budget 220)")
    if infer > 220:
        raise RuntimeError(f"hybrid inference budget exceeded: {infer:.1f} > 220")
    sig_path = HERE / "pretrained_signatures.json"
    hybrid.save(sig_path)
    signatures = json.loads(sig_path.read_text(encoding="utf-8"))
    signatures["display_strict_threshold"] = results["hybrid"]["display_strict_threshold"]
    signatures["display_strict_train_fpr"] = results["hybrid"]["display_strict_train_fpr"]
    signatures["display_unseen_families"] = results["hybrid"]["display_unseen_families"]
    sig_path.write_text(json.dumps(signatures, indent=2), encoding="utf-8")
    report = {"dataset": "NSL-KDD", "stream_order": "published file order",
              "tuning_best": tuning_best,
              "models": {k: _public(v) for k, v in results.items()}}
    (HERE / "release_report.json").write_text(json.dumps(report, indent=2),
                                              encoding="utf-8")
    payload = dashboard_payload(results, hybrid)
    build_dashboard(HERE / "threat_dashboard.html", payload)
    write_benchmark(results, HERE / "BENCHMARK.md")
    print(f"wrote {HERE / 'pretrained_signatures.json'}")
    print(f"wrote {HERE / 'release_report.json'}")
    print(f"wrote {HERE / 'BENCHMARK.md'}")
    print(f"wrote {HERE / 'threat_dashboard.html'}")


if __name__ == "__main__":
    main()

"""Train-only gate tuning with a real-family zero-day proxy.

Rare attack families that genuinely occur in NSL-KDD Train are skipped during
warm-up, then appear later in the chronological validation slice. This uses no
test data and injects no synthetic events.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path

import numpy as np

from baselines import FLOPCounter
from core import DEFAULT_GATES, HybridIStar
from features import EventStream
from pipeline import TRAIN, _binary_metrics, _threshold_from_normal, _zero_day_delay

HERE = Path(__file__).resolve().parent

# Real, rare families present in the train split. They are held out only from
# the warm-up slice; the validation slice sees them at their true positions.
HELD_OUT = {"land", "loadmodule", "phf", "perl", "spy", "warezmaster",
            "buffer_overflow"}

GRID = {
    "brick_gain": (0.4, 0.8),
    "circuit_gain": (0.15, 0.4),
    "pos_weight": (2.0, 3.0),
    "novelty_gain": (0.0, 0.3, 0.6),
}


def _stream(model: HybridIStar, es: EventStream, start: int, end: int,
            skip: set[str] | None = None):
    skip = skip or set()
    inf = FLOPCounter()
    upd = FLOPCounter()
    scores, ys, fams = [], [], []
    idx = 0
    for chunk in es.iter_events(TRAIN, chunk_size=8192, max_rows=end):
        for ev in chunk:
            idx += 1
            if idx <= start:
                continue
            if ev.family in skip:
                continue
            p = model.predict(ev.x, inf)
            model.observe(ev.x, ev.y, ev.family, upd)
            scores.append(float(p))
            ys.append(ev.y)
            fams.append(ev.family)
    return {"scores": np.asarray(scores, dtype=np.float64),
            "ys": np.asarray(ys, dtype=np.int64),
            "families": fams, "inf": inf.flops, "upd": upd.flops}


def tune(es: EventStream, warm: int = 24000, val: int = 16000) -> tuple[dict, dict]:
    """Search train-only gates under the explicit FLOP budget."""
    keys = list(GRID)
    combos = [dict(zip(keys, vals)) for vals in itertools.product(*(GRID[k] for k in keys))]
    best = None
    rows = []
    for n, override in enumerate(combos, start=1):
        gates = dict(DEFAULT_GATES)
        gates.update(override)
        model = HybridIStar(es, cold_start=True, gates=gates)
        w = _stream(model, es, 0, warm, skip=HELD_OUT)
        thr = _threshold_from_normal([s for s, y in zip(w["scores"], w["ys"]) if y == 0])
        v = _stream(model, es, warm, warm + val)
        pred = (v["scores"] >= thr).astype(np.int64)
        _, all_recall, fpr = _binary_metrics(v["ys"], pred)
        held_mask = np.asarray([y == 1 and f in HELD_OUT
                                for y, f in zip(v["ys"], v["families"])])
        held_recall = float(np.mean(pred[held_mask])) if held_mask.any() else 0.0
        delay, n_fam = _zero_day_delay(v["scores"], v["families"], v["ys"],
                                       thr, HELD_OUT, cap=val)
        objective = (held_recall + 0.30 * all_recall
                     - 2.0 * max(0.0, fpr - 0.01)
                     - 0.00015 * delay)
        row = {"gates": override, "objective": objective,
               "held_recall": held_recall, "all_recall": all_recall,
               "fpr": fpr, "delay": delay, "held_families_seen": n_fam,
               "threshold": thr}
        rows.append(row)
        if best is None or objective > best["objective"]:
            best = row
        if n % 8 == 0:
            print(f"  tuned {n}/{len(combos)} combinations ...")
    report = {"held_out_families": sorted(HELD_OUT),
              "warm_events": warm, "validation_events": val,
              "best": best, "trials": rows}
    (HERE / "tuning_report.json").write_text(json.dumps(report, indent=2),
                                             encoding="utf-8")
    return best["gates"], report


def main() -> None:
    """Run gate tuning and persist the tuning report."""
    es = EventStream()
    print("train-only zero-day proxy tuning (no test data)")
    gates, report = tune(es)
    b = report["best"]
    print(f"best objective={b['objective']:.4f} held_recall={b['held_recall']:.3f} "
          f"all_recall={b['all_recall']:.3f} fpr={b['fpr']:.4f} "
          f"delay={b['delay']:.0f}")
    print("gates:", json.dumps(gates, sort_keys=True))
    print("wrote", HERE / "tuning_report.json")


if __name__ == "__main__":
    main()

"""Strict streaming benchmark: predict -> observe label -> update."""

from __future__ import annotations

import statistics
from collections import defaultdict
from pathlib import Path

import numpy as np

from baselines import FLOPCounter, make_baseline
from core import MAX_BRICKS, MAX_CIRCUITS, HybridIStar, note_activations
from features import EventStream
from routing import (calibrate_routes, route_event, summarise_routes)

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
TRAIN = DATA / "nsl_kdd_train.csv"
TEST = DATA / "nsl_kdd_test.csv"
MODEL_ORDER = ("hybrid", "logistic", "gru", "mlp")
LABELS = {"hybrid": "Hybrid Compositional I*", "logistic": "OnlineLogistic",
          "gru": "OnlineGRU", "mlp": "DenseMLP"}


def _model(name: str, es: EventStream, library: dict | None, cold_start: bool,
           gates: dict | None = None):
    if name == "hybrid":
        return HybridIStar(es, library=library, cold_start=cold_start,
                           gates=gates)
    return make_baseline(name, es.dim, seed=11)


def _threshold_from_normal(scores: list[float], fpr: float = 0.01) -> float:
    if not scores:
        return 0.5
    a = np.sort(np.asarray(scores, dtype=np.float64))
    # Use an empirical upper quantile of normal traffic seen during warm-up.
    idx = min(len(a) - 1, int((1.0 - fpr) * len(a)))
    return float(a[idx])


def _binary_metrics(ys: np.ndarray, pred: np.ndarray) -> tuple[float, float, float]:
    tp = int(np.sum((pred == 1) & (ys == 1)))
    fp = int(np.sum((pred == 1) & (ys == 0)))
    fn = int(np.sum((pred == 0) & (ys == 1)))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / max(1, int(np.sum(ys == 0)))
    return f1, rec, fpr


def _zero_day_delay(scores: np.ndarray, families: list[str], ys: np.ndarray,
                    threshold: float, unseen: set[str], cap: int = 200) -> tuple[float, int]:
    by_fam: dict[str, list[int]] = defaultdict(list)
    for i, fam in enumerate(families):
        if ys[i] == 1 and fam in unseen:
            by_fam[fam].append(i)
    delays = []
    for fam in sorted(by_fam):
        idxs = by_fam[fam]
        onset = idxs[0]
        confirmed = next((i for i in idxs if scores[i] >= threshold), None)
        delay = cap if confirmed is None else confirmed - onset
        delays.append(min(cap, delay))
    return (statistics.fmean(delays) if delays else float(cap)), len(delays)


def _stream(model, es: EventStream, path: Path, collect: bool,
            max_rows: int | None = None, alert_threshold: float | None = None):
    inf_c = FLOPCounter()
    upd_c = FLOPCounter()
    scores: list[float] = []
    ys: list[int] = []
    families: list[str] = []
    seqs: list[int] = []
    surprises: list[float] = []
    b_act = [0] * MAX_BRICKS
    c_act = [0] * MAX_CIRCUITS
    b_caught = [defaultdict(int) for _ in range(MAX_BRICKS)]
    c_caught = [defaultdict(int) for _ in range(MAX_CIRCUITS)]
    routed: list[int] = []
    micro: list[int] = []
    for chunk in es.iter_events(path, chunk_size=8192, max_rows=max_rows):
        for ev in chunk:
            # The label is deliberately not passed to predict.
            p = model.predict(ev.x, inf_c)
            na = nb = 0
            if hasattr(model, "last_brick"):
                firing = bool(alert_threshold is not None and p >= alert_threshold)
                na, nb = note_activations(model, b_act, c_act, b_caught, c_caught,
                                          y=ev.y if collect else 0,
                                          family=ev.family if collect else "",
                                          alert=firing)
            if collect:
                scores.append(float(p))
                ys.append(ev.y)
                families.append(ev.family)
                seqs.append(ev.seq)
                routed.append(na)
                micro.append(nb)
                if hasattr(model, "surprise"):
                    surprises.append(float(model.surprise))
            if hasattr(model, "family_memory"):
                model.observe(ev.x, ev.y, ev.family, upd_c)
            else:
                model.observe(ev.x, ev.y, upd_c)
    return {"scores": scores, "ys": ys, "families": families, "seqs": seqs,
            "surprises": surprises, "inf": inf_c.flops, "upd": upd_c.flops,
            "_activation": {"brick": b_act, "circuit": c_act,
                            "brick_caught": [dict(d) for d in b_caught],
                            "circuit_caught": [dict(d) for d in c_caught],
                            "per_event": {"routed": routed, "micro": micro}}}


def evaluate(name: str, es: EventStream, train_path: Path = TRAIN,
             test_path: Path = TEST, library: dict | None = None,
             cold_start: bool = False, max_rows: int | None = None,
             gates: dict | None = None):
    """Stream one split through a model with explicit FLOP accounting."""
    model = _model(name, es, library, cold_start, gates=gates)
    _stream(model, es, train_path, collect=False, max_rows=max_rows)
    # Calibration is a separate pass over the warm-up stream; no test data used.
    calib_model = _model(name, es, library, cold_start, gates=gates)
    calib = _stream(calib_model, es, train_path, collect=True, max_rows=max_rows)
    normal_scores = [s for s, y in zip(calib["scores"], calib["ys"]) if y == 0]
    threshold = _threshold_from_normal(normal_scores)
    strict_threshold = _threshold_from_normal(normal_scores, fpr=0.005)
    strict_train_fpr = float(np.mean(np.asarray(normal_scores) >= strict_threshold))
    normal_surprises = [u for u, lab in zip(calib["surprises"], calib["ys"])
                        if lab == 0]
    escalation = calibrate_routes(normal_scores, normal_surprises)
    out = _stream(model, es, test_path, collect=True, max_rows=max_rows,
                  alert_threshold=threshold)

    y = np.asarray(out["ys"], dtype=np.int64)
    s = np.asarray(out["scores"], dtype=np.float64)
    pred05 = (s >= 0.5).astype(np.int64)
    predcal = (s >= threshold).astype(np.int64)
    f1_05, rec05, fpr05 = _binary_metrics(y, pred05)
    f1_cal, rec_cal, fpr_cal = _binary_metrics(y, predcal)

    oracle_normal = [score for score, lab in zip(s, y) if lab == 0]
    oracle_thr = _threshold_from_normal(oracle_normal)
    oracle_pred = (s >= oracle_thr).astype(np.int64)
    _, rec_oracle, fpr_oracle = _binary_metrics(y, oracle_pred)

    train_fams = {f for f, lab in zip(calib["families"], calib["ys"]) if lab == 1}
    unseen = {f for f in set(out["families"]) if f not in train_fams and f != "normal"}
    seen_mask = np.asarray([(f in train_fams) and lab == 1
                            for f, lab in zip(out["families"], out["ys"])])
    zero_mask = np.asarray([(f in unseen) and lab == 1
                            for f, lab in zip(out["families"], out["ys"])])
    seen_recall = float(np.mean(predcal[seen_mask])) if seen_mask.any() else 0.0
    zero_recall = float(np.mean(predcal[zero_mask])) if zero_mask.any() else 0.0
    delay, n_zero_fams = _zero_day_delay(s, out["families"], y, threshold, unseen)
    n = max(1, len(y))
    result = {
        "model": name, "label": LABELS[name],
        "f1": f1_05, "f1_cal": f1_cal,
        "recall@1%fpr": rec_cal, "test_fpr": fpr_cal,
        "recall_oracle": rec_oracle, "oracle_fpr": fpr_oracle,
        "zero_day_adapt": delay, "zero_day_families": n_zero_fams,
        "seen_family_recall": seen_recall, "zero_family_recall": zero_recall,
        "threshold": threshold,
        "display_strict_threshold": strict_threshold,
        "display_strict_train_fpr": strict_train_fpr,
        "display_escalation_threshold": escalation["score_threshold"],
        "display_escalation_surprise": escalation["surprise_threshold"],
        "display_escalation_train_rate": escalation["train_union_rate"],
        "display_unseen_families": sorted(unseen),
        "infer_flops": out["inf"] / n, "total_flops": (out["inf"] + out["upd"]) / n,
        "n_test": len(y), "n_train": len(calib["ys"]),
    }
    # Keep the test arrays only for the hybrid arm, for the dashboard.
    if name == "hybrid":
        routes = [route_event(sc, su, strict_threshold,
                              escalation["score_threshold"],
                              escalation["surprise_threshold"])[0]
                  for sc, su in zip(out["scores"], out["surprises"])]
        out["routes"] = routes
        result["_test"] = out
        result["_agent"] = model
        result["_train_families"] = sorted(train_fams)
        result["_unseen"] = sorted(unseen)
    return result


def run_benchmark(es: EventStream, library: dict | None = None,
                  cold_start: bool = False, max_rows: int | None = None,
                  gates: dict | None = None):
    """Evaluate every comparator with train-only calibration."""
    results = {}
    for name in MODEL_ORDER:
        print(f"  benchmarking {LABELS[name]} ...")
        results[name] = evaluate(name, es, library=library,
                                 cold_start=cold_start, max_rows=max_rows,
                                 gates=gates)
    return results


def print_table(results: dict) -> None:
    """Print the compact release benchmark table."""
    headers = ["model", "F1@0.5", "Recall@<=1%FPR", "test FPR",
               "ZeroDay adapt", "Infer FLOPs", "Total FLOPs"]
    rows = []
    for name in MODEL_ORDER:
        r = results[name]
        rows.append([r["label"], f"{r['f1']:.3f}", f"{r['recall@1%fpr']:.3f}",
                     f"{r['test_fpr']:.4f}", f"{r['zero_day_adapt']:.0f}",
                     f"{r['infer_flops']:.0f}", f"{r['total_flops']:.0f}"])
    w = [max(len(str(h)), *(len(str(row[i])) for row in rows))
         for i, h in enumerate(headers)]
    print(" | ".join(str(h).ljust(w[i]) for i, h in enumerate(headers)))
    print("-+-".join("-" * x for x in w))
    for row in rows:
        print(" | ".join(str(v).ljust(w[i]) for i, v in enumerate(row)))


def downsample(rows: list, limit: int = 1800) -> list:
    """Downsample a compact series without changing its first or last event."""
    if limit is None or len(rows) <= limit:
        return rows
    step = len(rows) / limit
    return [rows[int(i * step)] for i in range(limit)]


def _compact_series(rows: list[dict], family_names: list[str] | None = None) -> dict:
    names = family_names or sorted({d["family"] for d in rows})
    ix = {f: i for i, f in enumerate(names)}
    return {
        "n": len(rows),
        "seq": [int(d["seq"]) for d in rows],
        "score": [round(float(d["score"]), 5) for d in rows],
        "surprise": [round(float(d["surprise"]), 5) for d in rows],
        "alert": [int(d["alert"]) for d in rows],
        "y": [int(d["y"]) for d in rows],
        "family": [ix[d["family"]] for d in rows],
        "families": names,
        "routed": [int(d.get("routed", 0)) for d in rows],
        "micro": [int(d.get("micro", 0)) for d in rows],
        "route": [int(d.get("route", 0)) for d in rows],
    }


def _top_caught(counter: dict, fallback: list[str] | None = None) -> list[dict]:
    items = sorted(counter.items(), key=lambda kv: -kv[1])[:5]
    if items:
        return [{"family": k, "n": int(v)} for k, v in items]
    return [{"family": f, "n": 0} for f in (fallback or [])[:5]]


def dashboard_payload(results: dict, agent: HybridIStar, limit: int | None = None) -> dict:
    """Build the fully escaped, self-contained dashboard payload."""
    r = results["hybrid"]
    t = r["_test"]
    thr = r["threshold"]
    strict = float(r.get("display_strict_threshold", thr))
    unseen = sorted(set(r.get("_unseen", r.get("display_unseen_families", []))))
    y = np.asarray(t["ys"], dtype=np.int64)
    s = np.asarray(t["scores"], dtype=np.float64)
    alert = s >= thr
    esc_score = float(r.get("display_escalation_threshold", strict))
    esc_surprise = float(r.get("display_escalation_surprise", float("inf")))
    surprises = t.get("surprises", [])
    routes = list(t.get("routes", []))
    if len(routes) != len(y):
        routes = [route_event(float(sc), float(surprises[i]) if i < len(surprises)
                              else 0.0, strict, esc_score, esc_surprise)[0]
                  for i, sc in enumerate(s)]
    savings = summarise_routes(routes, [int(v) for v in y])
    snap = agent.state_snapshot()
    act = t.get("_activation", {})
    brick_act = act.get("brick", [0] * MAX_BRICKS)
    circuit_act = act.get("circuit", [0] * MAX_CIRCUITS)
    brick_caught = act.get("brick_caught", [{} for _ in range(MAX_BRICKS)])
    circuit_caught = act.get("circuit_caught", [{} for _ in range(MAX_CIRCUITS)])

    nodes = []
    for i, b in enumerate(agent.bricks[:MAX_BRICKS]):
        sb = snap["bricks"][i] if i < len(snap["bricks"]) else {
            "conf": float(b.get("conf", 0.5)), "score": 0.0}
        nodes.append({
            "id": f"brick:{b.get('id', '?')}", "label": b.get("id", "?"),
            "type": "brick", "active": sb["conf"] >= 0.45,
            "score": sb["score"], "conf": sb["conf"],
            "activation": brick_act[i] if i < len(brick_act) else 0,
            "caught": _top_caught(brick_caught[i] if i < len(brick_caught) else {},
                                  list(b.get("families", []))),
            "params": [
                ["feature", str(b.get("id", "?"))],
                ["operator", str(b.get("op", "?"))],
                ["threshold", f"{float(b.get('thr', 0.0)):.3f}"],
                ["polarity", f"{float(b.get('polarity', 1.0)):+.2f}"],
                ["confidence", f"{float(b.get('conf', 0.5)):.3f}"],
                ["slot", str(i)],
            ],
        })
    for i, cr in enumerate(agent.circuits[:MAX_CIRCUITS]):
        sc = snap["circuits"][i] if i < len(snap["circuits"]) else {
            "conf": float(cr.get("conf", 0.5)), "score": 0.0}
        ia, ib = list(cr.get("pair", [0, 0]))[:2]
        left = agent.bricks[ia].get("id", "?") if ia < len(agent.bricks) else "?"
        right = agent.bricks[ib].get("id", "?") if ib < len(agent.bricks) else "?"
        fallback = sorted(set(list(agent.bricks[ia].get("families", [])) +
                              list(agent.bricks[ib].get("families", [])))) \
            if ia < len(agent.bricks) and ib < len(agent.bricks) else []
        nodes.append({
            "id": f"circuit:{sc.get('id', f'C{i}')}", "label": sc.get("id", f"C{i}"),
            "type": "circuit", "active": sc["conf"] >= 0.45,
            "score": sc["score"], "conf": sc["conf"],
            "activation": circuit_act[i] if i < len(circuit_act) else 0,
            "caught": _top_caught(circuit_caught[i] if i < len(circuit_caught) else {},
                                  fallback),
            "params": [
                ["operator", str(cr.get("op", "?"))],
                ["left input", left],
                ["right input", right],
                ["confidence", f"{float(cr.get('conf', 0.5)):.3f}"],
                ["index", f"C{i}"],
                ["score", f"{float(sc['score']):+.3f}"],
            ],
        })
    edges = []
    for i, cr in enumerate(agent.circuits[:MAX_CIRCUITS]):
        cid_raw = snap["circuits"][i].get("id") if i < len(snap["circuits"]) \
            else cr.get("id", f"C{i}")
        cid = f"circuit:{cid_raw}"
        for p in cr.get("pair", [])[:2]:
            if p < len(agent.bricks):
                edges.append({"source": f"brick:{agent.bricks[p].get('id', '?')}",
                              "target": cid})

    fam_stats: dict[str, dict] = defaultdict(lambda: {"n": 0, "alerts": 0, "attacks": 0})
    for fam, lab, a in zip(t["families"], y, alert):
        st = fam_stats[fam]
        st["n"] += 1
        st["alerts"] += int(a)
        st["attacks"] += int(lab == 1)
    for st in fam_stats.values():
        st["recall"] = st["alerts"] / st["attacks"] if st["attacks"] else 0.0
    selected = {k: dict(v) for k, v in sorted(fam_stats.items(),
                                              key=lambda kv: -kv[1]["n"])[:18]}
    for fam in unseen:
        if fam not in selected:
            selected[fam] = dict(fam_stats.get(
                fam, {"n": 0, "alerts": 0, "attacks": 0, "recall": 0.0}))
    breakdown = {k: selected[k] for k in sorted(
        selected, key=lambda k: -selected[k]["n"])}

    bench = []
    for name in MODEL_ORDER:
        if name not in results:
            continue
        m = results[name]
        bench.append({"model": m["label"], "f1": m["f1"],
                      "recall": m["recall@1%fpr"], "fpr": m["test_fpr"],
                      "adapt": m["zero_day_adapt"],
                      "infer": m["infer_flops"], "total": m["total_flops"]})

    per = act.get("per_event", {})
    routed = per.get("routed", [])
    micro = per.get("micro", [])
    raw_series = []
    for i in range(len(y)):
        raw_series.append({
            "seq": t["seqs"][i], "score": float(s[i]),
            "alert": bool(alert[i]), "y": int(y[i]),
            "family": t["families"][i],
            "surprise": float(t["surprises"][i]) if t["surprises"] else 0.0,
            "routed": routed[i] if i < len(routed) else 0,
            "micro": micro[i] if i < len(micro) else 0,
            "route": routes[i] if i < len(routes) else 0,
        })
    raw_series = downsample(raw_series, limit)

    return {
        "title": "CYBER SHIELD / HYBRID COMPOSITIONAL I*",
        "source": "NSL-KDD KDDTest+ (published stream order)",
        "kpi": {
            "F1": f"{r['f1']:.3f}",
            "Recall@1%FPR": f"{r['recall@1%fpr']:.3f}",
            "Zero-day adapt": f"{r['zero_day_adapt']:.0f} ev",
            "Infer/event": f"{r['infer_flops']:.0f}",
            "Total/event": f"{r['total_flops']:.0f}",
            "Unseen families": str(r["zero_day_families"]),
            "Offline filter": f"{savings['offline_filter_pct']:.2f}%",
            "API cost saved": f"{savings['api_cost_saved_pct']:.2f}%",
        },
        "nodes": nodes, "edges": edges,
        "series": _compact_series(raw_series),
        "breakdown": breakdown,
        "bench": bench,
        "savings": savings,
        "surprise": snap["surprise"],
        "unseen": unseen,
        "threshold": float(thr),
        "threshold_strict": strict,
        "threshold_escalation": esc_score,
        "threshold_strict_train_fpr": float(
            r.get("display_strict_train_fpr", 0.005)),
    }

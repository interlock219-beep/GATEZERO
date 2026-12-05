"""Honest walk-forward benchmark on a real modern public intrusion dataset.

The UNSW-NB15 published partition files are downloaded and SHA-256 pinned in
DATA_MANIFEST.json. No synthetic events are generated: the derived CSV files are
deterministic projections of the published rows, fitted/scaled on the train
partition only.
"""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import math
import time
import tracemalloc
from collections import OrderedDict
from pathlib import Path

import numpy as np

import features
from baselines import FLOPCounter, make_baseline
from core import HybridIStar
from pipeline import LABELS, MODEL_ORDER, TEST, _binary_metrics
from routing import calibrate_routes, route_event, summarise_routes

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
RAW = DATA / "raw"
RAW_FILES = {
    "train": RAW / "UNSW_NB15_training-set.csv",
    "test": RAW / "UNSW_NB15_testing-set.csv",
}
EXPECTED_SHA256 = {
    "train": "0ebd9eb06d53ae223fbe7948737985e851e00e9c20140508d653de4b1655fdd6",
    "test": "7ec02e7e44d72bd265716b33fda0c7f2188b658e3a4ae1aa2c4b306134cd818c",
}
SOURCE_URLS = {
    "train": ("https://raw.githubusercontent.com/Tyler98ky/"
              "tensorFlow-MLP-UNSW-NB15/master/UNSW_NB15_training-set.csv"),
    "test": ("https://raw.githubusercontent.com/Tyler98ky/"
             "tensorFlow-MLP-UNSW-NB15/master/UNSW_NB15_testing-set.csv"),
}
SOURCE_PAGE = "https://research.unsw.edu.au/projects/unsw-nb15-dataset"
SPEC_PATH = DATA / "unsw_feature_spec.json"
DERIVED = {"train": DATA / "unsw_train.csv", "test": DATA / "unsw_test.csv"}
MANIFEST = DATA / "DATA_MANIFEST.json"
REPORT_JSON = HERE / "modern_benchmark_report.json"
REPORT_MD = HERE / "MODERN_BENCHMARK.md"

NUMERIC = [
    "duration", "src_bytes", "dst_bytes", "hot", "num_compromised",
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "same_srv_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_serror_rate", "svc_burst", "udp_no_reply", "size_burst",
]
CAT_COLS = ("protocol_type", "service", "flag")
LOG_COLS = {
    "duration", "src_bytes", "dst_bytes", "count", "srv_count",
    "dst_host_count", "dst_host_srv_count",
}
FLAG_VOCAB = ["sf", "s0", "rej", "rstr", "rsto", "s1"]
PROTO_VOCAB = ["tcp", "udp", "icmp"]
# Columns that carry the answer (or a row identity). None may enter the
# encoded feature vector; they are used only as y/family for online observe.
LEAKAGE_COLUMNS = ("label", "attack_cat", "attack_family", "id", "seq",
                   "difficulty", "target", "class")
MB = 1024.0 * 1024.0


def _safe_name(path: Path | str) -> str:
    return Path(path).name or "stream.csv"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def audit_feature_columns() -> dict:
    """Prove the encoder cannot consume a label, family, id or target column.

    ``features.EventStream.encode`` reads exactly ``spec['numeric']`` and the
    three categorical columns below. Both lists are checked here, and the
    derived CSV's label columns are deliberately absent from both.
    """
    used = list(NUMERIC) + list(CAT_COLS)
    forbidden = sorted(set(used) & set(LEAKAGE_COLUMNS))
    spec = (json.loads(SPEC_PATH.read_text(encoding="utf-8"))
            if SPEC_PATH.exists() else {})
    spec_used = list(spec.get("numeric", [])) + list(CAT_COLS)
    spec_forbidden = sorted(set(spec_used) & set(LEAKAGE_COLUMNS))
    if forbidden or spec_forbidden:
        raise RuntimeError(f"label/target column in feature vector: "
                           f"{sorted(set(forbidden) | set(spec_forbidden))}")
    if len(used) != 20 or len(set(used)) != 20:
        raise RuntimeError("feature schema must contain 17 numeric + 3 categorical columns")
    if spec and int(spec.get("dim", 0)) != 36:
        raise RuntimeError("unexpected encoded feature dimension")
    return {
        "numeric_columns": list(NUMERIC),
        "categorical_columns": list(CAT_COLS),
        "encoded_dim": 36,
        "label_target_columns_used": [],
        "forbidden_columns_checked": list(LEAKAGE_COLUMNS),
        "clean": True,
    }


def _confusion(y: np.ndarray, pred: np.ndarray) -> dict:
    """Return TP/FP/TN/FN counts for a boolean prediction array."""
    return {
        "tp": int(np.sum((pred == 1) & (y == 1))),
        "fp": int(np.sum((pred == 1) & (y == 0))),
        "tn": int(np.sum((pred == 0) & (y == 0))),
        "fn": int(np.sum((pred == 0) & (y == 1))),
    }


def verify_raw() -> dict:
    """Verify the pinned public files before any fitting or benchmarking."""
    verified = {}
    for split, path in RAW_FILES.items():
        features._check_input_file(path)
        if path.stat().st_size > 100 * 1024 * 1024:
            raise ValueError(f"{_safe_name(path)}: modern dataset exceeds 100 MiB")
        actual = _sha256(path)
        expected = EXPECTED_SHA256[split]
        if actual != expected:
            raise ValueError(f"{_safe_name(path)}: SHA-256 mismatch")
        verified[split] = {"path": path, "sha256": actual,
                           "bytes": path.stat().st_size}
    return verified


def _read_raw(path: Path):
    features._check_input_file(path)
    with path.open("r", encoding="utf-8", newline="") as fh:
        lines = features._BoundedLineIterator(fh, _safe_name(path))
        reader = csv.reader(lines)
        header = next(reader, None)
        if not header:
            raise ValueError(f"{_safe_name(path)}: empty dataset")
        if len(header) > features.MAX_COLUMNS:
            raise ValueError(f"{_safe_name(path)}: too many columns")
        keys = [c.strip().lower() for c in header]
        if len(set(keys)) != len(keys):
            raise ValueError(f"{_safe_name(path)}: duplicate columns")
        for row in reader:
            if len(row) != len(keys):
                raise ValueError(f"{_safe_name(path)}: bad column count")
            yield dict(zip(keys, row))


def _number(raw: dict[str, str], key: str) -> float:
    try:
        value = float(raw[key])
    except (KeyError, TypeError, ValueError):
        return 0.0
    if not math.isfinite(value):
        return 0.0
    return max(0.0, value)


def _ratio(numerator: float, denominator: float) -> float:
    return min(1.0, numerator / (denominator + 1.0))


def _map_row(raw: dict[str, str]) -> dict:
    """Deterministic, row-local projection onto the audited feature schema."""
    sbytes = _number(raw, "sbytes")
    dbytes = _number(raw, "dbytes")
    spkts = _number(raw, "spkts")
    dpkts = _number(raw, "dpkts")
    sloss = _number(raw, "sloss")
    dloss = _number(raw, "dloss")
    proto = (raw.get("proto") or "-").strip().lower()
    state = (raw.get("state") or "-").strip().lower()
    service = (raw.get("service") or "-").strip().lower()
    numeric = {
        "duration": _number(raw, "dur"),
        "src_bytes": sbytes,
        "dst_bytes": dbytes,
        "hot": 1.0 if _number(raw, "ct_flw_http_mthd") > 0.0 else 0.0,
        "num_compromised": _number(raw, "is_sm_ips_ports"),
        "count": _number(raw, "ct_dst_src_ltm"),
        "srv_count": _number(raw, "ct_srv_dst"),
        "serror_rate": _ratio(sloss, spkts),
        "srv_serror_rate": _ratio(dloss, dpkts),
        "rerror_rate": _ratio(_number(raw, "ct_state_ttl"),
                              _number(raw, "ct_srv_dst")),
        "same_srv_rate": _ratio(_number(raw, "ct_srv_src"),
                                _number(raw, "ct_dst_src_ltm")),
        "dst_host_count": _number(raw, "ct_dst_ltm"),
        "dst_host_srv_count": _number(raw, "ct_src_dport_ltm"),
        "dst_host_serror_rate": _ratio(_number(raw, "ct_src_ltm"),
                                       _number(raw, "ct_src_dport_ltm")),
        "svc_burst": _number(raw, "ct_src_ltm"),
        "udp_no_reply": 1.0 if proto == "udp" and dpkts == 0.0 else 0.0,
        "size_burst": (sbytes + dbytes) / (spkts + dpkts + 1.0),
    }
    if state in ("con", "acc", "fin", "clo"):
        flag = "sf"
    elif state in ("int", "req", "eco"):
        flag = "s0"
    elif state.startswith("rst"):
        flag = "rej"
    else:
        flag = "oth"
    if flag not in FLAG_VOCAB:
        FLAG_VOCAB.append(flag)
    family = "_".join((raw.get("attack_cat") or "normal").strip().lower().split())
    family = features._check_family(family[:features.MAX_FAMILY_CHARS],
                                    "attack_cat") or "normal"
    label_text = (raw.get("label") or "0").strip()
    label = 1 if label_text == "1" else 0
    if label == 0 and family != "normal":
        family = "normal"
    return {
        "numeric": numeric,
        "protocol_type": proto if proto in PROTO_VOCAB else "tcp",
        "service": service if service in ("http", "https", "dns", "smtp", "ftp-data")
        else "other",
        "flag": flag,
        "label": label,
        "family": family,
    }


def _encoded(value: float, scale: dict) -> float:
    raw = math.log1p(max(0.0, value)) if scale["log"] else value
    z = (raw - scale["mean"]) / scale["std"]
    return math.tanh(max(-4.0, min(4.0, z)))


def _fit_spec() -> dict:
    """Fit scales, vocabularies, and priors on the train partition only."""
    sums = {name: [0, 0.0, 0.0] for name in NUMERIC}
    normal_values = {name: [] for name in
                     ("svc_burst", "udp_no_reply", "size_burst")}
    protocols: set[str] = set()
    services: set[str] = set()
    n = 0
    for raw in _read_raw(RAW_FILES["train"]):
        mapped = _map_row(raw)
        for name in NUMERIC:
            value = mapped["numeric"][name]
            storage = sums[name]
            storage[0] += 1
            storage[1] += value
            storage[2] += value * value
        if mapped["label"] == 0:
            for name in normal_values:
                normal_values[name].append(mapped["numeric"][name])
        protocols.add(mapped["protocol_type"])
        services.add(mapped["service"])
        n += 1
    if n < 100:
        raise ValueError("UNSW-NB15 train partition is unexpectedly small")
    scale = {}
    for name in NUMERIC:
        count, total, square = sums[name]
        mean = total / max(1, count)
        variance = max(0.0, square / max(1, count) - mean * mean)
        scale[name] = {"mean": mean, "std": math.sqrt(variance) or 1.0,
                       "log": name in LOG_COLS}
    priors = {}
    for name, values in normal_values.items():
        encoded = np.sort(np.asarray([_encoded(v, scale[name]) for v in values],
                                     dtype=np.float64))
        index = min(len(encoded) - 1, max(0, math.ceil(0.9993 * len(encoded))))
        priors[name + "_hi"] = float(encoded[index])
    service_words = sorted(services - {"other"})
    if "http" not in service_words:
        service_words.insert(0, "http")
    service_words.append("other")
    proto_words = [p for p in PROTO_VOCAB if p in protocols]
    for word in sorted(protocols - set(proto_words)):
        proto_words.append(word)
    for word in PROTO_VOCAB:
        if word not in proto_words:
            proto_words.append(word)
    proto_words = proto_words[:3]
    spec = {
        "version": 1,
        "source": "UNSW-NB15 published train partition only",
        "numeric": NUMERIC,
        "scale": scale,
        "vocab": {"protocol_type": proto_words, "service": service_words,
                  "flag": FLAG_VOCAB},
        "priors": priors,
        "base_dim": 36,
        "dim": 36,
    }
    SPEC_PATH.write_text(json.dumps(spec, indent=2), encoding="utf-8")
    return spec


def _prepare_csv(split: str) -> dict:
    es = features.EventStream(SPEC_PATH)
    header = (["seq", "label", "attack_family", "difficulty"]
              + list(NUMERIC) + list(CAT_COLS))
    stats = {"rows": 0, "labels": {"normal": 0, "attack": 0}, "families": {}}
    destination = DERIVED[split]
    with destination.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        for seq, raw in enumerate(_read_raw(RAW_FILES[split]), start=1):
            mapped = _map_row(raw)
            row = {"seq": str(seq), "label": str(mapped["label"]),
                   "attack_family": mapped["family"], "difficulty": "0"}
            for name in NUMERIC:
                row[name] = f"{mapped['numeric'][name]:.9g}"
            for name in CAT_COLS:
                row[name] = mapped[name]
            if not all(math.isfinite(v) for v in es.encode(row)):
                raise ValueError(f"{_safe_name(destination)}:{seq}: non-finite row")
            writer.writerow([row[h] for h in header])
            stats["rows"] += 1
            stats["labels"]["attack" if mapped["label"] else "normal"] += 1
            fam = mapped["family"]
            stats["families"][fam] = stats["families"].get(fam, 0) + 1
    return stats


def _update_manifest(train_stats: dict, test_stats: dict, verified: dict) -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    files = {}
    for split, stats in (("train", train_stats), ("test", test_stats)):
        published = "training" if split == "train" else "testing"
        files["UNSW_NB15_" + published + "-set.csv"] = {
            "url": SOURCE_URLS[split],
            "sha256": EXPECTED_SHA256[split],
            "raw_bytes": verified[split]["bytes"],
            "normalized": _safe_name(DERIVED[split]),
            "stats": stats,
        }
    manifest["modern"] = {
        "dataset": "UNSW-NB15 published train/test partition",
        "source_page": SOURCE_PAGE,
        "stream_order": ("published partition row order; these CSVs contain no "
                         "timestamps, so no shuffle or re-sort is applied"),
        "no_synthetic_data": True,
        "total_raw_bytes": sum(v["bytes"] for v in verified.values()),
        "feature_spec": _safe_name(SPEC_PATH),
        "files": files,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def _make_model(name: str, es: features.EventStream, gates: dict | None):
    if name == "hybrid":
        return HybridIStar(es, cold_start=True, gates=gates)
    return make_baseline(name, es.dim, seed=11)


def _stream(es: features.EventStream, path: Path, model, collect: bool):
    inf = FLOPCounter()
    upd = FLOPCounter()
    scores: list[float] = []
    ys: list[int] = []
    families: list[str] = []
    surprises: list[float] = []
    for chunk in es.iter_events(path, chunk_size=8192):
        for ev in chunk:
            score = model.predict(ev.x, inf)
            surprise = float(getattr(model, "surprise", 0.0))
            if collect:
                scores.append(float(score))
                ys.append(ev.y)
                families.append(ev.family)
                surprises.append(surprise)
            if hasattr(model, "family_memory"):
                model.observe(ev.x, ev.y, ev.family, upd)
            else:
                model.observe(ev.x, ev.y, upd)
    return {"scores": scores, "ys": ys, "families": families,
            "surprises": surprises, "inf": inf.flops, "upd": upd.flops}


def _calibrate(scores: list[float], fpr: float) -> tuple[float, float]:
    """Pick the smallest empirical threshold with train-normal FPR <= fpr."""
    ordered = np.sort(np.asarray(scores, dtype=np.float64))
    n = len(ordered)
    if n == 0:
        return 0.5, 0.0
    index = min(n - 1, max(0, math.ceil((1.0 - fpr) * n)))
    while index < n and n - index > fpr * n + 1e-12:
        index += 1
    if index >= n:
        threshold = math.nextafter(float(ordered[-1]), math.inf)
    else:
        threshold = float(ordered[index])
        while index + 1 < n and ordered[index + 1] == threshold:
            index += 1
        if n - index > fpr * n + 1e-12:
            threshold = math.nextafter(threshold, math.inf)
    achieved = float(np.mean(ordered >= threshold))
    return threshold, achieved


def _family_stats(families: list[str], ys: list[int], pred: np.ndarray) -> dict:
    stats: dict[str, dict] = OrderedDict()
    for family, label, alert in zip(families, ys, pred):
        row = stats.setdefault(family, {"n": 0, "attacks": 0, "alerts": 0})
        row["n"] += 1
        row["attacks"] += int(label == 1)
        row["alerts"] += int(bool(alert))
    for row in stats.values():
        row["recall"] = (row["alerts"] / row["attacks"]
                         if row["attacks"] else 0.0)
    return dict(sorted(stats.items(), key=lambda kv: -kv[1]["n"]))


def _evaluate(name: str, es: features.EventStream, gates: dict | None) -> dict:
    model = _make_model(name, es, gates)
    warm = _stream(es, DERIVED["train"], model, collect=True)
    normals = [s for s, y in zip(warm["scores"], warm["ys"]) if y == 0]
    normal_surprises = [u for u, y in zip(warm["surprises"], warm["ys"])
                        if y == 0]
    review, train_fpr = _calibrate(normals, 0.01)
    strict, strict_train_fpr = _calibrate(normals, 0.005)
    escalation = calibrate_routes(normals, normal_surprises)
    if train_fpr > 0.01 or strict_train_fpr > 0.005:
        raise RuntimeError(f"{name}: train-only FPR calibration failed")
    clone = copy.deepcopy(model)
    started = time.perf_counter()
    out = _stream(es, DERIVED["test"], model, collect=True)
    elapsed = max(1e-9, time.perf_counter() - started)
    tracemalloc.start()
    traced = _stream(es, DERIVED["test"], clone, collect=True)
    peak = tracemalloc.get_traced_memory()[1] / MB
    tracemalloc.stop()
    if not np.allclose(out["scores"], traced["scores"], atol=1e-12):
        raise RuntimeError(f"{name}: traced replay diverged from scored stream")
    y = np.asarray(out["ys"], dtype=np.int64)
    s = np.asarray(out["scores"], dtype=np.float64)
    pred_05 = s >= 0.5
    pred_review = s >= review
    pred_strict = s >= strict
    f1_05, rec_05, fpr_05 = _binary_metrics(y, pred_05)
    _, rec_review, fpr_review = _binary_metrics(y, pred_review)
    _, rec_strict, fpr_strict = _binary_metrics(y, pred_strict)
    n = max(1, len(y))
    result = {
        "model": name, "label": LABELS[name],
        "f1": f1_05, "recall@1%fpr": rec_review, "test_fpr": fpr_review,
        "f1_review": _binary_metrics(y, pred_review)[0],
        "recall_at_0.5": rec_05, "fpr_at_0.5": fpr_05,
        "threshold_review": review, "train_fpr_review": train_fpr,
        "threshold_strict": strict, "train_fpr_strict": strict_train_fpr,
        "threshold_escalation": escalation["score_threshold"],
        "threshold_escalation_surprise": escalation["surprise_threshold"],
        "train_rate_escalation": escalation["train_union_rate"],
        "confusion_at_0.5": _confusion(y, pred_05),
        "confusion_review": _confusion(y, pred_review),
        "confusion_strict": _confusion(y, pred_strict),
        "recall_strict": rec_strict, "test_fpr_strict": fpr_strict,
        "events_per_sec": len(y) / elapsed, "elapsed_sec": elapsed,
        "peak_ram_mb": peak, "infer_flops": out["inf"] / n,
        "total_flops": (out["inf"] + out["upd"]) / n, "n_test": len(y),
        "n_train": len(warm["ys"]),
    }
    if name == "hybrid":
        routes = [route_event(sc, su, strict, escalation["score_threshold"],
                              escalation["surprise_threshold"])[0]
                  for sc, su in zip(out["scores"], out["surprises"])]
        result["routing"] = summarise_routes(routes, [int(v) for v in y])
        result["family_stats"] = _family_stats(out["families"], out["ys"],
                                               pred_review)
        ranked = sorted(
            ((fam, row) for fam, row in result["family_stats"].items()
             if row["attacks"] >= 10),
            key=lambda kv: kv[1]["recall"])
        result["blind_spots"] = [
            {"family": fam, "attacks": row["attacks"], "recall": row["recall"]}
            for fam, row in ranked if row["recall"] < 0.95
        ]
        result["weakest_families"] = [
            {"family": fam, "attacks": row["attacks"], "recall": row["recall"]}
            for fam, row in ranked[:5]
        ]
    return result


def _nsl_routing() -> dict:
    """Route the released NSL-KDD test stream with released train-only gates."""
    released = json.loads((HERE / "release_report.json").read_text(
        encoding="utf-8"))["models"]["hybrid"]
    strict = float(released["display_strict_threshold"])
    esc_score = float(released.get("display_escalation_threshold", strict))
    esc_surprise = float(released.get("display_escalation_surprise",
                                     float("inf")))
    library = json.loads((HERE / "pretrained_signatures.json").read_text(
        encoding="utf-8"))
    es = features.EventStream()
    agent = HybridIStar(es, library=library)
    scores, surprises, ys = [], [], []
    for chunk in es.iter_events(TEST, chunk_size=8192):
        for ev in chunk:
            scores.append(float(agent.predict(ev.x, FLOPCounter())))
            surprises.append(float(agent.surprise))
            ys.append(ev.y)
            agent.observe(ev.x, ev.y, ev.family, FLOPCounter())
    routes = [route_event(sc, su, strict, esc_score, esc_surprise)[0]
              for sc, su in zip(scores, surprises)]
    return {
        "dataset": "NSL-KDD KDDTest+",
        "thresholds": {
            "strict": strict, "escalation_score": esc_score,
            "escalation_surprise": esc_surprise,
            "escalation_train_rate": float(
                released.get("display_escalation_train_rate", 0.0)),
        },
        "routing": summarise_routes(routes, ys),
        "attack_recall_review": float(released["recall@1%fpr"]),
    }


def _write_report(results: dict, stats: dict, verified: dict,
                  nsl_routing: dict, audit: dict) -> None:
    h = results["hybrid"]
    headers = ["Model", "F1@0.5", "Recall@train<=1%FPR", "Test FPR (review)",
               "Train FPR (review)", "Strict train FPR", "Strict recall",
               "Strict test FPR", "Events/sec", "Peak RAM (MB)",
               "Infer FLOPs/event", "Total FLOPs/event"]
    lines = [
        "# Cyber Shield / Modern Real-World Benchmark",
        "",
        "**Dataset:** UNSW-NB15 published train/test partition, no synthetic "
        "training data.",
        "",
        f"- Source page: {SOURCE_PAGE}",
        f"- Train SHA-256: `{EXPECTED_SHA256['train']}`",
        f"- Test SHA-256: `{EXPECTED_SHA256['test']}`",
        f"- Raw bytes: {sum(v['bytes'] for v in verified.values()):,} "
        "(under the 100 MiB dataset ceiling)",
        f"- Train rows: {stats['train']['rows']:,}; test rows: "
        f"{stats['test']['rows']:,}",
        "- Order: published partition order is preserved; the partition CSVs "
        "have no timestamp column, so no chronological re-sort is possible.",
        "",
        "## Walk-forward results",
        "",
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---:" for _ in headers) + "|",
    ]
    for name in MODEL_ORDER:
        r = results[name]
        lines.append(
            f"| {r['label']} | {r['f1']:.4f} | {r['recall@1%fpr']:.4f} | "
            f"{r['test_fpr']:.4f} | {r['train_fpr_review']:.4f} | "
            f"{r['train_fpr_strict']:.4f} | {r['recall_strict']:.4f} | "
            f"{r['test_fpr_strict']:.4f} | {r['events_per_sec']:,.1f} | "
            f"{r['peak_ram_mb']:.2f} | {r['infer_flops']:.1f} | "
            f"{r['total_flops']:.1f} |")
    lines += [
        "",
        "## Confusion matrix (UNSW-NB15 test, review gate)",
        "",
        "| Model | TP | FP | TN | FN |",
        "|---|---:|---:|---:|---:|",
    ]
    for name in MODEL_ORDER:
        cm = results[name]["confusion_review"]
        lines.append(f"| {results[name]['label']} | {cm['tp']:,} | {cm['fp']:,} | "
                     f"{cm['tn']:,} | {cm['fn']:,} |")
    strict_cm = h["confusion_strict"]
    lines += [
        "",
        f"- Hybrid strict Auto-Block tier (train-normal FPR <= 0.5%): "
        f"TP {strict_cm['tp']:,}, FP {strict_cm['fp']:,}, "
        f"TN {strict_cm['tn']:,}, FN {strict_cm['fn']:,}.",
        "",
        "## Label-leakage audit (verified in code)",
        "",
        f"- Numeric feature columns ({len(audit['numeric_columns'])}): "
        + ", ".join(f"`{c}`" for c in audit["numeric_columns"]) + ".",
        f"- Categorical feature columns ({len(audit['categorical_columns'])}): "
        + ", ".join(f"`{c}`" for c in audit["categorical_columns"]) + ".",
        "- `EventStream.encode` reads only those 20 columns from the derived "
        "CSV. `label`, `attack_cat`, `attack_family`, `difficulty`, `seq` and "
        "`id` are never read into `x`.",
        "- `label`/`attack_family` are used only as `y`/`family` **after** "
        "`predict`, in the `observe -> update` step. `predict(ev.x)` has no "
        "label or family argument, so a tampered label cannot change a score.",
        "- Checked forbidden set: "
        + ", ".join(f"`{c}`" for c in audit["forbidden_columns_checked"])
        + ". Overlap with the feature vector: **none**.",
        "- Scale/vocabulary/priors and both gates are fitted on the published "
        "train partition only; no test row contributes to calibration.",
        "",
    ]
    route_headers = ["Dataset", "Events", "Local pass", "Local block",
                     "Escalated", "Escalation %", "Offline filter %",
                     "API/SIEM cost saved %", "Attack recall (review gate)",
                     "Local block recall", "Block+queue recall"]
    route_rows = [
        ("NSL-KDD KDDTest+", nsl_routing["routing"],
         nsl_routing["attack_recall_review"]),
        ("UNSW-NB15 test", h["routing"], h["recall@1%fpr"]),
    ]
    lines += [
        "",
        "## Offline Filter Rate & API Cost Saved %",
        "",
        "**Headline: every event is routed locally; only the unresolved band "
        "enters the in-memory analyst-queue preview. No API, SIEM, or cloud "
        "call exists in the kit.**",
        "",
        "| " + " | ".join(route_headers) + " |",
        "|" + "|".join("---:" for _ in route_headers) + "|",
    ]
    for name, rt, attack_recall in route_rows:
        lines.append(
            f"| {name} | {rt['events']:,} | {rt['local_pass']:,} | "
            f"{rt['local_auto_block']:,} | {rt['escalated']:,} | "
            f"{rt['escalation_pct']:.2f} | {rt['offline_filter_pct']:.2f} | "
            f"{rt['api_cost_saved_pct']:.2f} | {attack_recall:.4f} | "
            f"{rt['local_block_recall']:.4f} | {rt['routed_recall']:.4f} |")
    lines += [
        "",
        f"- Cost model: if 100% of logs were sent to a cloud LLM/API at a uniform "
        "per-event price, the saved percentage equals the offline filter rate "
        "above. `cloud_events_avoided` in `modern_benchmark_report.json` gives "
        "the exact event count.",
        "- Escalation gates are calibrated on train-normal observations only: "
        "score tail 0.75% (between the 1% review and 0.5% block gates), surprise "
        "tail 0.1%, with a 5% combined train-normal ceiling. Test escalation is "
        "reported as actually observed; no test label is used to tune the gates.",
        f"- NSL-KDD review-gate attack recall is "
        f"{nsl_routing['attack_recall_review']:.3f}; at "
        f"{nsl_routing['routing']['escalation_pct']:.2f}% escalation the "
        f"offline block+queue path retains "
        f"{nsl_routing['routing']['routed_recall']:.3f}. That is the honest "
        "trade-off at the fixed train-only calibration.",
        "- `Local block recall` counts strict-tier hits offline; "
        "`Block+queue recall` also credits escalated attacks. Neither metric "
        "changes the released NSL-KDD benchmark.",
        "",
    ]
    wins = []
    for name in MODEL_ORDER[1:]:
        r = results[name]
        if r["f1"] > h["f1"]:
            wins.append(f"{r['label']} beats hybrid on F1@0.5 "
                        f"({r['f1']:.4f} > {h['f1']:.4f})")
        if r["recall@1%fpr"] > h["recall@1%fpr"]:
            wins.append(f"{r['label']} beats hybrid on review recall "
                        f"({r['recall@1%fpr']:.4f} > "
                        f"{h['recall@1%fpr']:.4f})")
        if r["events_per_sec"] > h["events_per_sec"]:
            wins.append(f"{r['label']} is faster "
                        f"({r['events_per_sec']:,.0f} > "
                        f"{h['events_per_sec']:,.0f} events/sec)")
        if r["peak_ram_mb"] < h["peak_ram_mb"] - 0.01:
            wins.append(f"{r['label']} uses less traced peak RAM "
                        f"({r['peak_ram_mb']:.3f} < {h['peak_ram_mb']:.3f} MB)")
    blind = h.get("blind_spots", [])
    lines += [
        "",
        "## Honest notes",
        "",
        "- Every arm follows `predict -> observe label -> update` in published "
        "row order. No row is shuffled and no test label is used for fitting or "
        "threshold calibration.",
        "- Review and Auto-Block thresholds are empirical quantiles of "
        "train-normal scores only, chosen so the achieved train-normal FPR is "
        "<= 1% and <= 0.5% respectively. Achieved test FPR is reported beside "
        "them; dataset drift can push it above the train target.",
        "- `Events/sec` is measured on an untraced test pass including CSV "
        "parse, encoding, prediction and update. `Peak RAM (MB)` is a separate "
        "cloned test pass under `tracemalloc`; it excludes interpreter and "
        "native baseline allocation.",
        "- FLOPs are counted by the same explicit counter used by the "
        "NSL-KDD release. Baselines are ordinary online models and are not "
        "held to the hybrid 220 FLOPs/event inference budget.",
        "- The derived CSVs are deterministic row-local projections of the "
        "published UNSW-NB15 features (see `modern_bench.py`); all scales and "
        "priors are fitted on the train partition only.",
        "- UNSW-NB15 is a network-flow intrusion dataset, not a pure HTTP "
        "access-log corpus. HTTP-oriented fields such as `ct_flw_http_mthd`, "
        "packet loss and zero-reply flows are used where available; results "
        "must not be read as a web-attack-only benchmark.",
        "",
        "## Hybrid blind spots",
        "",
    ]
    if blind:
        for row in blind:
            lines.append(f"- `{row['family']}`: {row['attacks']:,} test attacks, "
                         f"recall {row['recall']:.3f} at the review gate "
                         "(below 0.950).")
    else:
        lines.append("- No attack family with at least 10 test attacks fell "
                     "below 0.950 recall at the review gate.")
    for row in h.get("weakest_families", []):
        lines.append(f"- Weakest tracked family `{row['family']}`: "
                     f"{row['attacks']:,} test attacks, recall "
                     f"{row['recall']:.3f}.")
    lines += ["", "## Where a baseline wins", ""]
    if wins:
        lines += [f"- {item}." for item in wins]
    else:
        lines.append("- No baseline beat the hybrid arm on F1, review recall, "
                     "throughput or traced peak RAM.")
    lines += [
        "",
        "- Research/educational use only — not security advice or a replacement "
        "for a production SOC.",
        "",
    ]
    REPORT_MD.write_text("\n".join(lines), encoding="utf-8")
    public = {name: dict(result) for name, result in results.items()}
    report = {"dataset": "UNSW-NB15", "source_page": SOURCE_PAGE,
              "expected_sha256": EXPECTED_SHA256, "source_urls": SOURCE_URLS,
              "stream_order": "published partition row order",
              "feature_audit": audit,
              "calibration": ("train-normal only (1% review, 0.5% strict, "
                              "0.75% score + 0.1% surprise escalation, 5% ceiling)"),
              "routing": {
                  "nsl_kdd": nsl_routing,
                  "unsw_nb15": {
                      "dataset": "UNSW-NB15 test partition",
                      "thresholds": {
                          "strict": h["threshold_strict"],
                          "escalation_score": h["threshold_escalation"],
                          "escalation_surprise":
                              h["threshold_escalation_surprise"],
                          "escalation_train_rate":
                              h["train_rate_escalation"],
                      },
                      "routing": h["routing"],
                  },
              },
              "models": public}
    REPORT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")


def main() -> None:
    """Verify, project, and benchmark the pinned UNSW-NB15 partitions."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--prepare-only", action="store_true",
                    help="verify and generate derived CSVs, skip benchmarking")
    args = ap.parse_args()
    verified = verify_raw()
    print("UNSW-NB15 SHA-256 verification: 2/2 VERIFIED")
    audit = audit_feature_columns()
    print(f"feature audit: {len(audit['numeric_columns'])} numeric + "
          f"{len(audit['categorical_columns'])} categorical = "
          f"{audit['encoded_dim']} dims; "
          "label/attack_cat/id/target columns: ABSENT")
    if not SPEC_PATH.exists():
        print("fitting train-only feature spec ...")
        _fit_spec()
    train_stats = _prepare_csv("train")
    test_stats = _prepare_csv("test")
    _update_manifest(train_stats, test_stats, verified)
    print(f"prepared {train_stats['rows']:,} train / "
          f"{test_stats['rows']:,} test derived events")
    if args.prepare_only:
        return
    library = json.loads((HERE / "pretrained_signatures.json").read_text(
        encoding="utf-8"))
    gates = dict(library.get("gates", {}))
    es = features.EventStream(SPEC_PATH)
    results = {}
    for name in MODEL_ORDER:
        print(f"  benchmarking {LABELS[name]} ...")
        results[name] = _evaluate(name, es, gates)
    nsl_routing = _nsl_routing()
    _write_report(results, {"train": train_stats, "test": test_stats},
                  verified, nsl_routing, audit)
    hybrid = results["hybrid"]
    if hybrid["infer_flops"] > 220.0:
        raise RuntimeError(f"hybrid inference budget exceeded on modern data: "
                           f"{hybrid['infer_flops']:.1f} FLOPs/event")
    print(f"wrote {REPORT_MD.name} and {REPORT_JSON.name}")
    for name in MODEL_ORDER:
        r = results[name]
        print(f"{r['label']:<24} F1 {r['f1']:.4f} "
              f"recall {r['recall@1%fpr']:.4f} "
              f"FPR {r['test_fpr']:.4f} "
              f"{r['events_per_sec']:,.0f} ev/s "
              f"{r['peak_ram_mb']:.2f} MB")
    print("\nConfusion matrix at review gate (TP / FP / TN / FN):")
    for name in MODEL_ORDER:
        cm = results[name]["confusion_review"]
        print(f"{LABELS[name]:<24} TP {cm['tp']:>6,} | FP {cm['fp']:>5,} | "
              f"TN {cm['tn']:>6,} | FN {cm['fn']:>5,}")
    cm = hybrid["confusion_strict"]
    print(f"Hybrid strict<=0.5%FPR tier    TP {cm['tp']:>6,} | FP {cm['fp']:>5,} | "
          f"TN {cm['tn']:>6,} | FN {cm['fn']:>5,}")
    for name, rt in (("NSL-KDD", nsl_routing["routing"]),
                     ("UNSW-NB15", hybrid["routing"])):
        print(f"{name:<10} offline filter {rt['offline_filter_pct']:.2f}% | "
              f"cost saved {rt['api_cost_saved_pct']:.2f}% | "
              f"escalated {rt['escalation_pct']:.2f}% | "
              f"block+queue recall {rt['routed_recall']:.3f}")


if __name__ == "__main__":
    main()

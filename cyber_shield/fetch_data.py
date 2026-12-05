"""Reproducible NSL-KDD download, verification, and normalization.

Source: https://github.com/defcom17/NSL_KDD (public GitHub mirror of the
University of New Brunswick NSL-KDD dataset). No synthetic rows are created.

NSL-KDD does not provide wall-clock timestamps. The published file order is the
stream order used by this kit; it is never shuffled. The standard train/test
split keeps genuinely unseen attack families in the test stream.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
RAW = DATA / "raw"

SOURCES = {
    "KDDTrain.txt": {
        "url": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt",
        "sha256": "1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95",
        "out": "nsl_kdd_train.csv",
    },
    "KDDTest.txt": {
        "url": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt",
        "sha256": "fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84",
        "out": "nsl_kdd_test.csv",
    },
}

BASE_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]
# General causal features. All are derived from the current row plus the
# immediately preceding stream rows; no label or attack name is ever read.
DERIVED_COLUMNS = ["svc_burst", "udp_no_reply", "size_burst"]
COLUMNS = BASE_COLUMNS + DERIVED_COLUMNS
CAT_COLS = {"protocol_type": 3, "service": 9, "flag": 7}
NUM_BASE = [
    "duration", "src_bytes", "dst_bytes", "hot", "num_compromised", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "same_srv_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_serror_rate",
]
NUM_COLS = NUM_BASE + DERIVED_COLUMNS
LOG_COLS = {"duration", "src_bytes", "dst_bytes", "count", "srv_count",
            "dst_host_count", "dst_host_srv_count"}
RATE_COLS = {"serror_rate", "srv_serror_rate", "rerror_rate", "same_srv_rate",
             "dst_host_serror_rate"}

_I_PROTO = BASE_COLUMNS.index("protocol_type")
_I_SVC = BASE_COLUMNS.index("service")
_I_SRC = BASE_COLUMNS.index("src_bytes")
_I_DST = BASE_COLUMNS.index("dst_bytes")
_I_SAME = BASE_COLUMNS.index("same_srv_rate")
_I_FAMILY = 41

MAX_BURST = 16


def _derived(row: list[str], state: dict) -> tuple[float, float, float]:
    """Causal history/shape features: service burst, no-reply UDP, size burst.

    Only the current row and the immediately preceding rows are used. Burst
    counters are capped so a long flood cannot grow state without bound.
    """
    proto = row[_I_PROTO].strip().lower()
    svc = row[_I_SVC].strip().lower()
    key = (proto, svc)
    if key == state["key"]:
        state["burst"] = min(MAX_BURST, state["burst"] + 1)
    else:
        state["key"] = key
        state["burst"] = 1
    src = max(0.0, float(row[_I_SRC]))
    dst = max(0.0, float(row[_I_DST]))
    same = min(1.0, max(0.0, float(row[_I_SAME])))
    size_key = (svc, round(src))
    if size_key == state["size_key"]:
        state["size_burst"] = min(MAX_BURST, state["size_burst"] + 1)
    else:
        state["size_key"] = size_key
        state["size_burst"] = 1
    # Concentrated UDP request with no reverse payload: a general protocol-shape
    # asymmetry, not an attack-family string.
    udp_no_reply = same if (proto == "udp" and dst == 0.0 and src < 512.0) else 0.0
    return float(state["burst"]), udp_no_reply, float(state["size_burst"])


def _quantile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    a = sorted(values)
    return a[min(len(a) - 1, int(q * (len(a) - 1)))]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _transform(name: str, value: float) -> float:
    if not math.isfinite(value):
        raise ValueError(f"non-finite value for {name}")
    if name in RATE_COLS:
        value = min(1.0, max(0.0, value))
    return math.log1p(max(0.0, value)) if name in LOG_COLS else value


def _download(name: str, meta: dict) -> Path:
    RAW.mkdir(parents=True, exist_ok=True)
    path = RAW / name
    if not path.exists() or _sha256(path) != meta["sha256"]:
        print(f"downloading {name} ...")
        urllib.request.urlretrieve(meta["url"], path)
    digest = _sha256(path)
    if digest != meta["sha256"]:
        raise ValueError(f"SHA-256 mismatch for {name}: {digest}")
    size = path.stat().st_size
    if size > 40_000_000:
        raise ValueError(f"unexpectedly large source file: {name} {size}")
    print(f"verified {name}: {size:,} bytes sha256={digest[:16]}...")
    return path


def _read_raw(path: Path):
    with path.open("r", encoding="utf-8", newline="") as fh:
        for i, row in enumerate(csv.reader(fh), start=1):
            if len(row) != 43:
                raise ValueError(f"{path}:{i}: expected 43 columns, got {len(row)}")
            yield i, row


def _write_normalized(src: Path, dst: Path) -> dict:
    counts: Counter[str] = Counter()
    labels: Counter[str] = Counter()
    n = 0
    state = {"key": None, "burst": 0, "size_key": None, "size_burst": 0}
    header = ["seq"] + COLUMNS + ["label", "attack_family", "difficulty"]
    with dst.open("w", encoding="utf-8", newline="") as out:
        w = csv.writer(out)
        w.writerow(header)
        for i, row in _read_raw(src):
            family = row[_I_FAMILY].strip().lower()
            counts[family] += 1
            labels["attack" if family != "normal" else "normal"] += 1
            w.writerow([i] + row[:len(BASE_COLUMNS)]
                       + list(_derived(row, state))
                       + [int(family != "normal"), family,
                          int(float(row[42]))])
            n += 1
    return {"rows": n, "families": dict(counts.most_common()),
            "labels": dict(labels)}


def _fit_spec(train_raw: Path) -> dict:
    cat_counts = {c: Counter() for c in CAT_COLS}
    sums = {c: 0.0 for c in NUM_COLS}
    sq = {c: 0.0 for c in NUM_COLS}
    means = {c: 0.0 for c in NUM_COLS}
    n = 0
    state = {"key": None, "burst": 0, "size_key": None, "size_burst": 0}
    normal_derived: dict[str, list[float]] = {c: [] for c in DERIVED_COLUMNS}
    for _, row in _read_raw(train_raw):
        n += 1
        for c in CAT_COLS:
            cat_counts[c][row[COLUMNS.index(c)].strip().lower()] += 1
        for j, c in enumerate(NUM_BASE, start=4):
            v = _transform(c, float(row[j]))
            delta = v - means[c]
            means[c] += delta / n
            sums[c] += delta * (v - means[c])
        derived = _derived(row, state)
        for c, v in zip(DERIVED_COLUMNS, derived):
            v = _transform(c, v)
            delta = v - means[c]
            means[c] += delta / n
            sums[c] += delta * (v - means[c])
        if row[_I_FAMILY].strip().lower() == "normal":
            for c, v in zip(DERIVED_COLUMNS, derived):
                normal_derived[c].append(v)
    for c in NUM_COLS:
        sq[c] = sums[c]
    vocab = {}
    for c, limit in CAT_COLS.items():
        ranked = sorted(cat_counts[c].items(), key=lambda kv: (-kv[1], kv[0]))
        vocab[c] = [k for k, _ in ranked[:limit - 1]]
    scale = {}
    for c in NUM_COLS:
        var = sq[c] / max(1, n - 1)
        sd = math.sqrt(var) if math.isfinite(var) and var > 1e-12 else 1.0
        scale[c] = {"mean": means[c], "std": sd, "log": c in LOG_COLS}
    def encoded(raw: float, meta: dict) -> float:
        """Return a short printable basename for error messages."""
        if meta["log"]:
            raw = math.log1p(max(0.0, raw))
        return math.tanh(max(-4.0, min(4.0, (raw - meta["mean"]) / meta["std"])))

    # General brick priors: empirical train-normal quantiles, mapped onto the
    # same encoded scale the agent sees. No test row or test label is involved.
    priors = {
        "svc_burst_hi": encoded(_quantile(normal_derived["svc_burst"], 0.99),
                                scale["svc_burst"]),
        "udp_no_reply_hi": encoded(_quantile(normal_derived["udp_no_reply"], 0.99),
                                   scale["udp_no_reply"]),
        "size_burst_hi": encoded(_quantile(normal_derived["size_burst"], 0.99),
                                 scale["size_burst"]),
    }
    base_dim = len(NUM_BASE) + sum(len(v) + 1 for v in vocab.values())
    return {"version": 1, "source": "NSL-KDD train split only",
            "numeric": NUM_COLS, "scale": scale, "vocab": vocab,
            "priors": priors, "base_dim": base_dim,
            "dim": len(NUM_COLS) + sum(len(v) + 1 for v in vocab.values())}


def main() -> None:
    """Download and verify the public datasets with pinned SHA-256 digests."""
    DATA.mkdir(parents=True, exist_ok=True)
    RAW.mkdir(parents=True, exist_ok=True)
    stats = {}
    for name, meta in SOURCES.items():
        src = _download(name, meta)
        dst = DATA / meta["out"]
        stats[meta["out"]] = _write_normalized(src, dst)
        print(f"wrote {dst.name}: {stats[meta['out']]['rows']:,} rows")
    spec = _fit_spec(RAW / "KDDTrain.txt")
    (DATA / "feature_spec.json").write_text(json.dumps(spec, indent=2),
                                            encoding="utf-8")
    train_fams = set(stats["nsl_kdd_train.csv"]["families"]) - {"normal"}
    test_fams = set(stats["nsl_kdd_test.csv"]["families"]) - {"normal"}
    unseen = sorted(test_fams - train_fams)
    manifest = {
        "dataset": "NSL-KDD (KDDTrain+ / KDDTest+)",
        "source_page": "https://www.unb.ca/cic/datasets/nsl.html",
        "source_repo": "https://github.com/defcom17/NSL_KDD",
        "stream_order": "published file order; NSL-KDD has no timestamps; never shuffled",
        "no_synthetic_data": True,
        "total_bytes": sum(p.stat().st_size for p in DATA.rglob("*") if p.is_file()),
        "files": {
            name: {
                "url": meta["url"], "sha256": meta["sha256"],
                "raw_bytes": (RAW / name).stat().st_size,
                "normalized": meta["out"],
                "stats": stats[meta["out"]],
            }
            for name, meta in SOURCES.items()
        },
        "feature_spec": "feature_spec.json (fit on train split only)",
        "unseen_test_families": unseen,
    }
    (DATA / "DATA_MANIFEST.json").write_text(json.dumps(manifest, indent=2),
                                             encoding="utf-8")
    total = manifest["total_bytes"]
    if total >= 100_000_000:
        raise ValueError(f"dataset too large: {total:,} bytes")
    print(f"manifest: {manifest['total_bytes']:,} bytes total, "
          f"{len(unseen)} unseen test attack families")


if __name__ == "__main__":
    main()

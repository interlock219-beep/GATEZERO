"""Buyer CLI: stream a labeled CSV or web log and render an offline dashboard."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import time
import tracemalloc
from collections import defaultdict
from pathlib import Path

from baselines import FLOPCounter
from core import MAX_BRICKS, MAX_CIRCUITS, HybridIStar, note_activations
from dashboard import build_dashboard
import features
from features import EventStream, _safe_output, _safe_output_dir
from pipeline import MODEL_ORDER, dashboard_payload, print_table
from routing import AUTO_BLOCK, ESCALATE, ROUTE_NAMES, summarise_routes
from weblog_adapter import (SCANNER_MARKERS, SQLI_MARKERS, TRAVERSAL_MARKERS,
                            WebEvent, WebLogAdapter, detect_format,
                            looks_like_web_log)

HERE = Path(__file__).resolve().parent
LIBRARY = HERE / "pretrained_signatures.json"
REPORT = HERE / "release_report.json"
MB = 1024.0 * 1024.0
MAX_THREAT_PREVIEWS = 5
UPGRADE_URL = "https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/"
UPGRADE_LABEL = ("Get GateZero Pro ($49) for Unlimited Scans, "
                 "Full Signatures & Block Rules")
LITE_NOTICE = ("Lite Edition: scanned {scanned:,} of {total:,} lines \u2014 "
               "Upgrade to GateZero Pro for unlimited scans up to 128 MiB")
PREVENTION = {
    "SQLi Probe": "Block source at edge; enable parameterized-query WAF rule and audit the URI.",
    "Path Traversal": "Block source at edge; deny dot-dot/encoded traversal paths at the proxy.",
    "Scanner Burst": "Rate-limit and block source; require auth on probe paths.",
    "5xx Server-Error Flood": "Block source at edge; inspect upstream health and add circuit breaking.",
    "4xx Probe / Scan": "Rate-limit source; require auth and tighten 404/405 handling.",
    "High-Surprise Anomaly": "Hold in analyst queue; compare against the warm-up profile before blocking.",
    "Crystallized Signature": "Apply the locally learned signature; no cloud lookup needed.",
    "Uncertain Score Band": "Keep in analyst queue; escalate only the unresolved band.",
    "Model Score Anomaly": "Keep in analyst queue; review the score and surprise evidence.",
}


def _safe_name(path: Path) -> str:
    """Return a printable basename only; never emit a local absolute path."""
    name = "".join(ch for ch in path.name if ch.isprintable()).strip()
    return name[:180] or "stream.csv"


def _count_stream_rows(path: Path, web_source: bool) -> int:
    """Count all bounded data rows without retaining them in memory."""
    limit = features.MAX_COUNT_ROWS
    if web_source:
        adapter = WebLogAdapter()
        fmt = detect_format(path)
        n = 0
        for _ in adapter._iter_records(path, fmt):
            n += 1
            if n >= limit:
                break
        return n
    es = EventStream()
    es._header_map(path)
    n = 0
    with path.open("r", encoding="utf-8", newline="") as fh:
        rows = csv.reader(features._BoundedLineIterator(fh, _safe_name(path)))
        next(rows, None)
        for _ in rows:
            n += 1
            if n >= limit:
                break
    return n


def _display_text(value: object, limit: int = 180) -> str:
    """Keep display metadata printable, bounded, and free of local paths."""
    text = "".join(ch for ch in str(value or "") if ch.isprintable())
    return text[:limit]


def _safe_ip(value: object) -> str:
    """Return a canonical IP literal or an empty string for anything else."""
    try:
        return str(ipaddress.ip_address(_display_text(value, 45)))
    except ValueError:
        return ""


def _attack_pattern(event: object, reason: str) -> str:
    """Describe one flagged event without changing the model's decision."""
    uri = _display_text(getattr(event, "uri", ""))
    method = _display_text(getattr(event, "method", ""))
    text = (uri + " " + method).lower()
    status = int(getattr(event, "status", 0) or 0)
    if any(marker.lower() in text for marker in SQLI_MARKERS):
        return "SQLi Probe"
    if any(marker.lower() in text for marker in TRAVERSAL_MARKERS):
        return "Path Traversal"
    if any(marker.lower() in text for marker in SCANNER_MARKERS):
        return "Scanner Burst"
    if status >= 500:
        return "5xx Server-Error Flood"
    if status >= 400:
        return "4xx Probe / Scan"
    if reason == "high_surprise":
        return "High-Surprise Anomaly"
    if reason == "strict_tier":
        return "Crystallized Signature"
    if reason == "uncertain_score_band":
        return "Uncertain Score Band"
    return _display_text(getattr(event, "family", ""), 40) or "Model Score Anomaly"


def _prevention_action(pattern: str, route: str) -> str:
    """Map a display pattern to a human-reviewed mitigation statement."""
    base = PREVENTION.get(pattern, PREVENTION["Model Score Anomaly"])
    if route == "ESCALATE":
        return base + " Held for analyst review; no rule is auto-deployed."
    return base + " Review before use; no rule is auto-deployed."


def _top_threats(groups: dict[tuple, dict]) -> list[dict]:
    """Return only the bounded, presentation-only top threat previews."""
    ordered = sorted(groups.values(),
                     key=lambda item: (item["route"] != "LOCAL_AUTO_BLOCK",
                                       -item["n"], item["pattern"]))
    for item in ordered:
        item["action"] = _prevention_action(item["pattern"], item["route"])
    return ordered[:MAX_THREAT_PREVIEWS]


def _load_report() -> dict | None:
    if not REPORT.exists():
        return None
    data = json.loads(REPORT.read_text(encoding="utf-8"))
    return data.get("models")


def main(argv: list[str] | None = None) -> None:
    """Validate one stream, score it causally, and render the dashboard."""
    ap = argparse.ArgumentParser(
        description="Offline-first cyber anomaly CLI (stdlib + NumPy only).")
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--csv", help="normalized NSL-KDD-style CSV or HTTP CSV")
    source.add_argument("--log", help="Nginx/Apache/Combined/JSONL web log")
    ap.add_argument("--cold-start", action="store_true",
                    help="ignore the pretrained starter signature library")
    ap.add_argument("--max-rows", type=int, default=None,
                    help="lower the hard 5,000-event Lite cap (1..5,000)")
    ap.add_argument("--out", default=None,
                    help="sandbox output directory inside cyber_shield/")
    ap.add_argument("--dashboard", default=None,
                    help="offline HTML dashboard path inside the sandbox")
    ap.add_argument("--summary", default=None,
                    help="run summary JSON path inside the sandbox")
    args = ap.parse_args(argv)
    started = time.perf_counter()
    tracemalloc.start()

    out_root = _safe_output_dir(args.out)
    dashboard_path = _safe_output(
        args.dashboard or out_root / "threat_dashboard.html", "dashboard")
    summary_path = _safe_output(
        args.summary or out_root / "run_summary.json", "summary")

    csv_path = Path(args.log if args.log is not None else args.csv)
    if not csv_path.exists():
        raise ValueError(f"input stream not found: {_safe_name(csv_path)}")
    source_name = _safe_name(csv_path)
    web_source = args.log is not None or looks_like_web_log(csv_path)
    total_rows = _count_stream_rows(csv_path, web_source)
    scan_limit = features._bounded_limit(args.max_rows)
    truncated = total_rows > scan_limit
    lite_notice = LITE_NOTICE.format(scanned=min(total_rows, scan_limit),
                                    total=total_rows) if truncated else ""

    if web_source:
        adapter = WebLogAdapter()
        es = adapter.es
        info = adapter.validate(csv_path, max_rows=scan_limit)
        stream = adapter.iter_events(csv_path, max_rows=scan_limit)
    else:
        es = EventStream()
        info = es.validate(csv_path, max_rows=scan_limit)
        stream = es.iter_events(csv_path, max_rows=scan_limit)
    print(f"validated {source_name}: {info['rows']:,} events, dim={info['dim']}, "
          f"format={info.get('format', 'nsl_csv')}, "
          f"order seq {info['first_seq']}..{info['last_seq']}")
    if lite_notice:
        print(lite_notice)

    library = None
    if not args.cold_start and LIBRARY.exists():
        library = json.loads(LIBRARY.read_text(encoding="utf-8"))
    agent = HybridIStar(es, library=library, cold_start=args.cold_start)
    inf_c = FLOPCounter()
    upd_c = FLOPCounter()
    scores, ys, fams, seqs, surprises = [], [], [], [], []
    b_act = [0] * MAX_BRICKS
    c_act = [0] * MAX_CIRCUITS
    b_caught = [defaultdict(int) for _ in range(MAX_BRICKS)]
    c_caught = [defaultdict(int) for _ in range(MAX_CIRCUITS)]
    routed, micro = [], []

    report = _load_report()
    released = report.get("hybrid") if report else None
    thr_view = float(released["threshold"]) if released else 0.5
    strict_view = float(released.get("display_strict_threshold", thr_view)) \
        if released else thr_view
    esc_score = float(released.get("display_escalation_threshold", thr_view)) \
        if released else thr_view
    esc_surprise = float(released.get("display_escalation_surprise",
                                      float("inf"))) if released else float("inf")
    route_codes: list[int] = []
    threat_groups: dict[tuple, dict] = {}
    events = 0
    alert_count = 0
    for chunk in stream:
        for ev in chunk:
            p = agent.predict(ev.x, inf_c)
            surprise = float(agent.surprise)
            code, reason = agent.decide_route(p, surprise, strict_view,
                                              esc_score, esc_surprise)
            na, nb = note_activations(agent, b_act, c_act, b_caught, c_caught,
                                      y=ev.y, family=ev.family,
                                      alert=bool(p >= thr_view))
            agent.observe(ev.x, ev.y, ev.family, upd_c)
            scores.append(float(p))
            ys.append(ev.y)
            fams.append(ev.family)
            seqs.append(ev.seq)
            surprises.append(surprise)
            routed.append(na)
            micro.append(nb)
            route_codes.append(code)
            events += 1
            alert_count += int(p >= thr_view)
            if code in (AUTO_BLOCK, ESCALATE):
                ip = _safe_ip(getattr(ev, "ip", "")) if isinstance(ev, WebEvent) else ""
                pattern = _attack_pattern(ev, reason)
                uri = _display_text(getattr(ev, "uri", ""), 120)
                key = (pattern, ip, uri, ROUTE_NAMES[code], reason)
                entry = threat_groups.get(key)
                if entry is None:
                    entry = {"pattern": pattern, "reason": reason, "ip": ip,
                             "uri": uri, "route": ROUTE_NAMES[code], "n": 0,
                             "sample_seq": ev.seq}
                    threat_groups[key] = entry
                entry["n"] += 1

    threats = _top_threats(threat_groups)
    n = max(1, events)
    savings = summarise_routes(route_codes, ys)
    summary = {"csv": source_name, "events": events,
               "format": info.get("format", "nsl_csv"),
               "web_log": bool(web_source),
               "labeled_rows": int(info.get("labeled_rows", events)),
               "infer_flops_per_event": inf_c.flops / n,
               "total_flops_per_event": (inf_c.flops + upd_c.flops) / n,
               "cold_start": bool(args.cold_start),
               "alerts_05": alert_count,
               "attacks_observed": int(sum(ys)),
               "routing": savings,
               "edition": "GateZero Lite (Free Edition)",
               "scanned_rows": events,
               "total_rows": total_rows,
               "truncated": bool(truncated),
               "upgrade_url": UPGRADE_URL,
               "lite_notice": lite_notice}
    print(f"inference {summary['infer_flops_per_event']:.1f} FLOPs/event | "
          f"total {summary['total_flops_per_event']:.1f} FLOPs/event")
    print(f"offline filter {savings['offline_filter_pct']:.2f}% | "
          f"API/SIEM cost saved {savings['api_cost_saved_pct']:.2f}% | "
          f"escalated {savings['escalation_pct']:.2f}%")
    print(f"BEFORE: {events:,} raw events -> API/cloud calls | "
          f"AFTER: {savings['escalated']:,} analyst-queue previews | "
          f"avoided: {savings['cloud_events_avoided']:,} calls "
          f"({savings['api_cost_saved_pct']:.2f}%)")
    print(f"threat previews: {len(threats)} (top {MAX_THREAT_PREVIEWS} kept in memory)")

    if report:
        print("\nStored benchmark (full train/test release):")
        print_table(report)
    else:
        print("\n(no release_report.json found; run train.py for the benchmark)")

    strict_fpr = float(released.get("display_strict_train_fpr", 0.005)) \
        if released else 0.005
    display_unseen = released.get("display_unseen_families", []) if released else []
    activation = {"brick": b_act, "circuit": c_act,
                  "brick_caught": [dict(d) for d in b_caught],
                  "circuit_caught": [dict(d) for d in c_caught],
                  "per_event": {"routed": routed, "micro": micro}}
    tmp = {"hybrid": {"label": "Hybrid Compositional I*",
                      "_test": {"scores": scores, "ys": ys, "families": fams,
                               "seqs": seqs, "surprises": surprises,
                               "routes": route_codes,
                               "_activation": activation},
                      "threshold": thr_view,
                      "display_strict_threshold": strict_view,
                      "display_escalation_threshold": esc_score,
                      "display_escalation_surprise": esc_surprise,
                      "display_strict_train_fpr": strict_fpr,
                      "zero_day_adapt": released["zero_day_adapt"] if released else 0,
                      "zero_day_families": released["zero_day_families"] if released else 0,
                      "f1": released["f1"] if released else 0.0,
                      "recall@1%fpr": released["recall@1%fpr"] if released else 0.0,
                      "test_fpr": released["test_fpr"] if released else 0.0,
                      "infer_flops": summary["infer_flops_per_event"],
                      "total_flops": summary["total_flops_per_event"],
                      "display_unseen_families": display_unseen}}
    bench = []
    if report:
        for name in MODEL_ORDER:
            m = report[name]
            bench.append({"model": m["label"], "f1": m["f1"],
                          "recall": m["recall@1%fpr"], "fpr": m["test_fpr"],
                          "adapt": m["zero_day_adapt"],
                          "infer": m["infer_flops"], "total": m["total_flops"]})

    payload = dashboard_payload(tmp, agent)
    payload["bench"] = bench
    payload["savings"] = savings
    payload["title"] = "Cyber Shield — GateZero Lite (Free Edition)"
    payload["filename"] = source_name
    payload["threats"] = threats
    payload["edition"] = summary["edition"]
    payload["upgrade_url"] = UPGRADE_URL
    payload["upgrade_label"] = UPGRADE_LABEL
    if lite_notice:
        payload["notice"] = lite_notice
    payload["kpi"]["Offline filter"] = f"{savings['offline_filter_pct']:.2f}%"
    payload["kpi"]["API cost saved"] = f"{savings['api_cost_saved_pct']:.2f}%"
    if web_source:
        payload["source"] = (f"live web stream: {source_name} "
                             f"({info.get('format', 'web')})")
        if int(info.get("labeled_rows", 0)) == 0:
            payload["breakdown"] = {}
            payload["unseen"] = []
            payload["kpi"]["Live alerts"] = str(sum(1 for p in scores
                                                    if p >= thr_view))
    else:
        payload["source"] = f"live stream: {source_name}"
    build_dashboard(dashboard_path, payload)
    print(f"wrote {_safe_name(dashboard_path)}")

    elapsed = max(1e-9, time.perf_counter() - started)
    peak_mb = tracemalloc.get_traced_memory()[1] / MB
    tracemalloc.stop()
    summary["runtime_sec"] = elapsed
    summary["peak_ram_mb"] = peak_mb
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"runtime {elapsed:.3f} sec | peak RAM {peak_mb:.2f} MB "
          "(tracemalloc Python heap)")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, csv.Error, UnicodeDecodeError) as exc:
        raise SystemExit(f"error: {exc}") from None

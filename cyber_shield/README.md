# GateZero Lite (Free Edition) — Cyber Shield Hybrid Compositional I*

**GateZero Lite (Free Edition):** scans the first 5,000 lines of any .log / .jsonl / .csv file. CSV exports and block-rule generation are not included. Upgrade to GateZero Pro ($49) for unlimited scans, full signatures, and block rules: https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/

**Lite limits at a glance:** the app keeps the visual proof (Active Signature Graph, Anomaly Timeline, Offline Filter %, and top-five Threat Summary rows) plus the run summary. The Pro CSV exports, firewall/CDN rule synthesis, and full signature pack are physically absent from this edition. The UI shows the upgrade link: **Get GateZero Pro ($49) for Unlimited Scans, Full Signatures & Block Rules**.
Real-time cyber-intrusion / anomaly detector built from the compositional I*
idea. `separation/` and `quant_pro_kit/` are untouched.

## Dataset

- **NSL-KDD** (`KDDTrain+` / `KDDTest+`) from the public
  [`defcom17/NSL_KDD`](https://github.com/defcom17/NSL_KDD) mirror.
- **UNSW-NB15** published train/test partition for the modern real-world
  benchmark. Exact source URLs and SHA-256 digests are in
  `data/DATA_MANIFEST.json`; the raw download is 47,416,143 bytes (<100 MB).
- Raw files and normalized CSVs are in `data/` with SHA-256 checks in
  `data/DATA_MANIFEST.json`.
- No synthetic rows. Encoder scale/vocabulary is fit on the **train split only**.
- NSL-KDD has no wall-clock timestamps, so the published file order is the
  stream order. It is never shuffled. This is documented in the manifest and
  report rather than disguised as timestamped traffic.

## Streaming contract

Every event follows:

```
predict(event.features)  ->  observe(event.label)  ->  update
```

The current label never enters `predict`. Test-time online adaptation is
allowed, but the encoder and alarm threshold are fit on warm-up data only.

## Quick Launch App

Quick Launch App: `python cyber_shield/app.py`

This is the 1-click offline launcher. It uses only the Python standard library,
binds strictly to `127.0.0.1` on a safe local port (0 = OS-picked ephemeral by
default), and opens a frosted-glass drag-and-drop/file-picker window. Drop a
`.log`, `.jsonl`, or `.csv` file and the app enforces the same 128 MiB / 16 KiB /
basename-only / symlink-safe intake limits as the CLI, then scans at most the
first 5,000 events and displays a clear truncation notice. The generated
workspace opens directly with the graph, timeline, offline-filter KPI, and
top-five threat preview rows. No CSV export or block-rule output is written;
the Pro upgrade link is the only export-adjacent control.

```bash
python cyber_shield/app.py                 # opens browser automatically
python cyber_shield/app.py --port 8765     # optional fixed local port
python cyber_shield/app.py --no-browser    # print URL only
```

No API, SIEM, cloud, CDN, telemetry, or other outbound call exists in the
launcher path. Press Ctrl+C to stop it.

### One-click launchers

- Windows: double-click `Launch_GateZero.bat` in the repository root. It finds
  Python 3, installs NumPy for the current user if needed, and starts the app.
- macOS/Linux: run `./launch_gatezero.sh` (or `bash launch_gatezero.sh`).
- Full walkthrough: `cyber_shield/USER_GUIDE.md`.

## Run

```bash
python cyber_shield\fetch_data.py          # reproducible verified download
python cyber_shield\tune.py                # optional train-only gate search
python cyber_shield\train.py               # tune + full benchmark + dashboard
python cyber_shield\modern_bench.py        # UNSW-NB15 walk-forward benchmark
python cyber_shield\test_kit.py            # 35 unit tests (1 symlink test skipped on Windows)
python cyber_shield\security_scan.py       # AST security scan
python cyber_shield\run.py --csv cyber_shield\data\nsl_kdd_test.csv
python cyber_shield\run.py --log cyber_shield\access.log
```

`run.py` auto-detects `.log`, `.txt`, `.jsonl`, and HTTP `.csv` streams from
either `--log` or `--csv`. Web logs produce the visual dashboard and bounded
threat previews; unlabeled logs are never reported as ground truth.

`run.py` writes only `run_summary.json` and `threat_dashboard.html`. The Lite
loader hard-caps every stream at 5,000 events; `--max-rows` may lower that cap
but cannot raise it. No `alerts.csv`, `escalate.csv`, or `block_rules.txt` file
is written, and no Nginx, UFW, iptables/ip6tables, or Cloudflare rule text is
generated. Use `--cold-start` to ignore the starter signature library. Use
`--out sandbox_dir` to keep generated files inside a package-local sandbox;
directory escapes, symlinked paths, special device names, and overwriting `.py`
sources are rejected.

## Real web logs

`weblog_adapter.py` parses Nginx/Apache Combined logs, JSONL/Cloudflare HTTP
logs, and generic HTTP CSVs row-by-row. It derives causal per-IP burst rate,
4xx/5xx error streak, traversal/scanner/SQLi flags, payload bytes and
inter-arrival delta from the current and earlier rows only. Parsing uses
deterministic scanners and substring checks — no regular expressions — so the
ReDoS surface is zero. The same 128 MiB / 16 KiB / 256-column / symlink limits
apply.

Wake/Sleep consolidation can crystallise a repeatedly alerting unseen pattern
into an offline Auto-Block rule (`HybridIStar(..., auto_block=True)`). A repeat
of that exact causal pattern takes a low-FLOP fast path. This tier is opt-in and
does not alter the released NSL-KDD scores.

## Offline-first routing / API cost savings

Every event is classified by `HybridIStar.decide_route()` in `core.py` (using
the train-only gates in `routing.py`) from pre-label information only:

1. `LOCAL_PASS` — low surprise; stays on-device.
2. `LOCAL_AUTO_BLOCK` — crystallized rule or <=0.5% train-FPR strict tier;
   stays on-device.
3. `ESCALATE` — the narrow unresolved band, kept in the in-memory analyst
   queue preview. No queue file is written in Lite.

The kit makes **no API, SIEM, or cloud call**. Cost saving is reported as the
offline filter rate (`pass + auto-block` divided by all events), because that is
the exact share of events that never leave the machine. Gates are calibrated on
train-normal scores/surprise only (0.75% score tail, 0.1% surprise tail, 5%
combined ceiling); no test label tunes the queue. `run_summary.json`, the
dashboard's **Offline Filter Rate & API Cost Saved %** card, and
`MODERN_BENCHMARK.md` report measured NSL-KDD and UNSW-NB15 rates, escalation,
and retained attack recall.

## Hardening

- CSV and web-log intake is bounded: 128 MiB file size, 16 KiB line length,
  256 columns, and a hard 5,000-event scan cap enforced inside the streaming
  loaders. Symlinked inputs are rejected.
- Generated dashboards and result pages embed a strict offline
  Content-Security-Policy: `default-src 'none'` with only inline script/style
  allowed; network, frame, object, image, font, and form sources are disabled.
  The launcher uses the same policy except that `form-action 'self'` permits its
  one local POST.
- Online learning has poisoning rate-limits for weights, bias, surprise boost,
  normal statistics, and family memory. Bounds are wider than every observed
  train/test update, so released benchmark scores are unchanged.
- `security_scan.py` performs an AST scan for dynamic imports, shell calls,
  unsafe deserialization, and ReDoS-prone regexes.
- `SHA256SUMS.txt` covers every deliverable file. Verify with a SHA-256 tool of
  your choice from inside this directory.

## FLOPs

`FLOPCounter` charges MACs as 2 FLOPs and state/elementwise updates as adds.
The hybrid agent keeps at most **8 active bricks + 4 circuits** and is asserted
under **220 FLOPs/event** during training. Baselines are counted separately.

Three general causal features are derived in stream order from packet columns
only: capped consecutive same-service burst, concentrated no-reply UDP, and
consecutive same-service/same-payload-size burst. Scales and brick priors are
fit on KDDTrain+ normal traffic only; no test label or attack name is used.
The new columns feed novelty/bricks, not the released linear weights.

## Outputs

- `BENCHMARK.md` — honest NSL-KDD test-stream table and caveats.
- `MODERN_BENCHMARK.md` — UNSW-NB15 walk-forward table, offline filter / API
  cost savings, blind spots, and cases where a baseline beats I*.
- `modern_benchmark_report.json` — exact modern metrics, routing rates, and
  calibration gates.
- `release_report.json` — full metrics including oracle-threshold diagnostics.
- `run_summary.json` — per-run routing counts, cost-saved percentage, FLOPs,
  runtime, and traced peak RAM.
- `threat_dashboard.html` — the unified frosted-glass workspace: four KPI cards,
  radial signature graph, 300-event timeline, top-five threat/action previews,
  and collapsible benchmark/architecture evidence.
- `pretrained_signatures.json` — the Lite starter subset (4 bricks, 2 circuits,
  8 family memories); the full trained signature pack ships with GateZero Pro.

## Dependencies

- Python 3.10+
- NumPy only (`requirements.txt`). Every other import is from the Python standard library.
- `threat_dashboard.html` is fully self-contained: no CDN, `fetch()`, or external styles/scripts.

## Disclaimer

This kit is a research and educational prototype. It is **not** security advice,
not a production SOC control, and not a guarantee of detection. NSL-KDD is a
historical benchmark with known limitations; stream order is the published file
order because the dataset has no wall-clock timestamps. Do not use this code as
the sole basis for blocking real traffic or for any safety-critical decision.

## License

MIT License. Copyright (c) 2026 Cyber Shield contributors.

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

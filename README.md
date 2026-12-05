# GateZero Lite

**GateZero Lite is the free, offline, 5,000-event preview of GateZero's local intrusion-detection engine.**

It is a single-machine research/educational tool. It is **not** a production SOC,
not a guarantee of detection, and not a replacement for a managed security stack.

Lite keeps the visual proof: the Active Signature Graph, Anomaly Timeline,
Offline Filter %, run summary, and a five-row in-memory Threat Summary preview.
CSV exports, firewall/CDN block-rule synthesis, and the full trained signature
pack are **physically absent** from this edition.

## What is in the free edition

- **Hard 5,000-event cap** enforced inside `cyber_shield/features.py` and
  `cyber_shield/weblog_adapter.py`. `--max-rows` may lower the cap but cannot
  raise it.
- **Starter signature subset:** 4 bricks, 2 circuits, 8 family memories.
- Accepts `.log`, `.jsonl`, `.csv`, and the bundled NSL-KDD CSV format, up to
  128 MiB per file, 16 KiB per line, and 256 columns.
- **No retained data.** Scans run locally and results stay in memory. Uploaded
  files are not written to disk, and there is no telemetry.
- **No export artifacts.** No `alerts.csv`, `escalate.csv`, or `block_rules.txt`
  writers, routes, or UI controls exist in Lite.
- **No block rules.** Lite does not generate Nginx, UFW, iptables, or Cloudflare
  rules.
- **No labels required.** For unlabeled logs it reports local decisions and
  previews; it does not invent attack recall.

### Free vs. Pro

| Capability | GateZero Lite (free) | GateZero Pro ($49) |
|---|---|---|
| Events per scan | First 5,000 | Unlimited |
| Signature pack | Starter subset (4 / 2 / 8) | Full trained pack (8 / 4 / 40; 22,544 / 82,332 trained) |
| Dashboard and top-five preview | Included | Included |
| CSV exports | Not included | Included |
| Firewall / CDN block rules | Not included | Included |

## Quickstart

### Windows: one click

1. Install **Python 3.10+** from <https://www.python.org/downloads/> and tick
   **Add Python to PATH**.
2. Double-click **`Launch_GateZero.bat`**.
3. The launcher finds Python, installs NumPy for the current user if needed, and
   opens the local dashboard in your browser.

### macOS / Linux

```bash
chmod +x launch_gatezero.sh
./launch_gatezero.sh
```

If the desktop blocks `chmod`, run:

```bash
bash launch_gatezero.sh
```

### Manual launch

```bash
python cyber_shield/app.py                 # opens the browser automatically
python cyber_shield/app.py --port 8765     # optional fixed local port
python cyber_shield/app.py --no-browser    # print the URL only
```

The server binds to localhost. Nothing is sent to a remote service.

### CLI examples

```bash
python cyber_shield/run.py --log cyber_shield/data/sample_mixed_nginx.log
python cyber_shield/run.py --csv cyber_shield/data/nsl_kdd_test.csv
python cyber_shield/run.py --jsonl path/to/events.jsonl
```

When a file is longer than 5,000 events, the UI and CLI show a truncation
notice such as:

```text
Lite Edition: scanned 5,000 of 10,000 lines
```

## Honest benchmarks

These are the **full Pro-trained release** measurements. They are not a promise
of Lite live accuracy: Lite ships a starter signature subset and caps every scan
at the first 5,000 events, so local results will differ.

| Dataset | Model | F1@0.5 | Recall @ train-calibrated <=1% FPR | Test FPR |
|---|---|---:|---:|---:|
| NSL-KDD `KDDTest+` (22,544 events) | Hybrid Compositional I* | 0.937 | 0.835 | 3.17% |
| UNSW-NB15 test (82,332 events) | Hybrid Compositional I* | 0.9973 | 0.9966 | 0.31% |

How to read this table:

- Evaluation streams follow `predict -> observe label -> update`. Test sets are
  never shuffled, and thresholds are calibrated on normal warm-up traffic only.
- The advertised recall is at a train-calibrated 1% FPR point. The achieved test
  FPR is shown beside it.
- **Baselines beat the hybrid on some metrics.** On UNSW-NB15, OnlineLogistic
  reaches 0.9991 F1 and DenseMLP reaches 0.9993 F1, versus 0.9973 for the
  hybrid. The hybrid is a compact, auditable compositional model, not a
  leaderboard winner.
- NSL-KDD is an old benchmark. UNSW-NB15 is a network-flow dataset, not a pure
  HTTP access-log corpus. Neither is a production SOC benchmark.
- The synthetic `sample_mixed_nginx.log` fixture is unlabeled on purpose. A Lite
  smoke run validates plumbing and the 5,000-line cap; **no attack recall is
  claimed from that fixture**.
- Research/educational use only. Do not treat Lite output as security advice or
  as an autonomous enforcement system.

Full methodology and caveats: [`cyber_shield/BENCHMARK.md`](cyber_shield/BENCHMARK.md)
and [`cyber_shield/MODERN_BENCHMARK.md`](cyber_shield/MODERN_BENCHMARK.md).

## Upgrade to GateZero Pro

**Get GateZero Pro ($49) for Unlimited Scans, Full Signatures & Block Rules**

<https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/>

Pro adds unlimited scans, the full trained signature pack, CSV exports, and
Nginx / UFW / iptables / Cloudflare block-rule generation.

## Verify the download

`cyber_shield/SHA256SUMS.txt` contains the checksums for the shipped Lite payload.
From the repository root:

```bash
python cyber_shield/test_kit.py       # 35 tests: 34 pass, 1 skipped on Windows
python cyber_shield/security_scan.py  # AST security scan: 0 findings expected
```

The release zip is distributed through GitHub Releases, not committed to this
repository.

## Repository layout

```text
Launch_GateZero.bat       Windows one-click launcher
launch_gatezero.sh        macOS/Linux launcher
cyber_shield/             Lite engine, dashboard, tests, bundled data, docs
  app.py                  localhost dashboard server
  run.py                  CLI scanner
  dashboard.py            visual dashboard and upgrade CTA
  features.py             hard 5,000-event tabular loader cap
  weblog_adapter.py       hard 5,000-event log/web-log loader cap
  pretrained_signatures.json
  data/                   bundled public benchmark data and synthetic fixture
  BENCHMARK.md            NSL-KDD results and caveats
  MODERN_BENCHMARK.md     UNSW-NB15 results and caveats
  USER_GUIDE.md           operator walkthrough and troubleshooting
  SHA256SUMS.txt          checksum manifest
```

## Data and privacy

- Bundled data comes from public research datasets plus one clearly marked
  synthetic Nginx fixture. Sources and SHA-256 values are documented in
  `cyber_shield/data/DATA_MANIFEST.json` and the benchmark docs.
- The app only binds to a local port. There is no cloud upload, account, or
  telemetry path.
- Upload size and parse limits are enforced before scanning.

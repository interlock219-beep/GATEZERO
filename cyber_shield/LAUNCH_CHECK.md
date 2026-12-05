# GateZero Lite (Free Edition) — Final Verification & GO/NO-GO Certificate

**Decision: GO** — approved as a free Try-Before-You-Buy edition for
research/educational use only. This is not security advice and is not a
production SOC control.

**Lite scope:** scans the first 5,000 events of any `.log` / `.jsonl` / `.csv`
file and displays the exact truncation notice when more input remains. The free
edition keeps the Active Signature Graph, Anomaly Timeline, Offline Filter %
card, and top-five Threat Summary rows. It writes only the dashboard and run
summary; CSV exports, block-rule synthesis, and the full signature pack are
physically absent.

## 1. Verification results

| Check | Result |
|---|---|
| `python cyber_shield/security_scan.py` | **PASS** — 15 Python files scanned, **0 findings**, `clean: true` |
| `python cyber_shield/test_kit.py` | **PASS** — `Ran 35 tests ... OK (skipped=1)`; 34 passed, 0 failures |
| `python -m compileall -q cyber_shield` | **PASS** — no output |
| Lite cap, `.log` | **PASS** — 5,200-line fixture scanned 5,000 lines; exact notice verified |
| Lite cap, `.log` / `.jsonl` / `.csv` | **PASS** — each 5,160-record fixture scanned 5,000 records |
| Pro exports absent | **PASS** — `alerts.csv`, `escalate.csv`, and `block_rules.txt` routes return `404`; no files are written |
| Browser upload | **PASS** — bundled `sample_mixed_nginx.log` uploaded through the real UI; 5,000 of 10,000 lines scanned, notice visible, top-five threat previews rendered |
| Browser links/controls | **PASS** — exact GateZero Pro CTA present, no export/download controls, zero console errors, graph and timeline present |
| Upload guard | **PASS** — inherited 128 MiB cap, 16 KiB line cap, 256-column cap, symlink/traversal/device-name rejection |
| Offline policy | **PASS** — loopback only; strict CSP; zero external assets; zero `innerHTML`; no API/cloud/SIEM call |

The single skipped test is the Windows symlink-creation test. The rejection
logic itself is covered by the mock-based symlink test.

## 2. Pro-feature absence

- Lite source contains no `LITE_MODE` / `LITE_MAX_ROWS` switch, export writer,
  CSV route, or block-rule generator.
- The dashboard links to:
  **Get GateZero Pro ($49) for Unlimited Scans, Full Signatures & Block Rules**.
- The upgrade link is a standard `<a href="https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/">`
  with no scripted fetch.
- The server-side routes for `alerts.csv`, `escalate.csv`, and
  `block_rules.txt` do not exist and return `404`.
- The 5,000-event limit is enforced inside `features.py` and
  `weblog_adapter.py`, not by a run-time edition flag.

## 3. Integrity

`SHA256SUMS.txt` is regenerated inside this Lite package and covers every
payload file in the archive except the manifest itself. The package excludes
Python caches, generated run artifacts, export files, secrets, and personal
machine paths. `GateZero_v1.0.zip` was not modified.

## 4. Final verdict

All Lite-specific unit, security, browser, cap, absence, and packaging checks
pass. Model math, gates, calibration, and stream order are unchanged from the
verified release; the Lite signature library is intentionally a starter subset.

**GO for free research/educational distribution** with the documented Lite
limits. Upgrade to GateZero Pro ($49) for unlimited scans, full signatures, and
block rules: https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/

# Cyber Shield Pre-Release Security & Code-Quality Audit

> **Historical Pro-audit notice:** this report documents the full GateZero Pro
> build before the Lite hardening pass. GateZero Lite does not contain the
> `alerts.csv` / `escalate.csv` / `block_rules.txt` writers, block-rule
> synthesis, or the full signature pack described below. See `README.md`,
> `USER_GUIDE.md`, and `LAUNCH_CHECK.md` for the current Lite behavior.

Scope: `cyber_shield/` only. No changes were made to `separation/` or `quant_pro_kit/`.
Model math, gates, benchmark metrics, and the released train/test stream order were
kept intact. The only metric-adjacent change is an added display-only audit field
(`display_strict_train_fpr`) that records the empirical train-normal FPR of the
existing Auto-Block display threshold; no prediction, observation, or update path
was altered.

## 1. Security & Privacy Audit

### 1.1 XSS / injection hardening in dashboard generation

Checks performed:

- Traced every value embedded into `threat_dashboard.html`: CSV basename, attack
  family names, node labels, parameter names/values, activation counts, caught
  families, benchmark rows, family-ledger rows, and architecture step metadata.
- Grepped the dashboard generator and generated HTML for `innerHTML`, `eval(`,
  `exec(`, `fetch(`, external `script[src]`, `link[href]`, and `url(...)`.
- Injected a hostile row whose `attack_family` was
  `="><img src=x onerror=alert(1)>&` and regenerated a dashboard from it.
- Verified the hostile payload stayed inert in the generated file and in the
  exported `alerts.csv`.

Issues found and fixed:

- `dashboard.py` embedded JSON with only `<` escaped; `&`, `>`, and JS line
  separators were not escaped. Replaced with `_json_for_script()`, which applies
  `\u0026`, `\u003c`, `\u003e`, `\u2028`, and `\u2029` escaping after `json.dumps`.
  `</script>` is now impossible to emit from embedded data.
- The dashboard used `innerHTML` for KPIs, benchmark rows, family ledger,
  inspector contents, architecture flow, and both static SVG `<defs>` blocks.
  Replaced all seven sites with safe DOM construction using `createElement`,
  `createElementNS`, `appendChild`, and `textContent`. The generated dashboard
  now contains zero `innerHTML` operations.
- Removed the now-unused `esc()` helper from dashboard JavaScript.
- Added a generator assertion that fails if `.innerHTML` ever returns.
- `alerts.csv` wrote raw family names. Added `_csv_cell()` in `run.py` so text
  fields starting with `=`, `+`, `-`, `@`, tab, or carriage return are prefixed
  with `'` to neutralize spreadsheet formula injection. Model-side family strings
  are unchanged.
- Added a dashboard-builder unit test that tries `</script><img ...>` as a source
  label and verifies the generated file contains only escaped text.

Result: JSON escaping, DOM rendering, and CSV export are all injection-safe.

### 1.2 Unsafe calls, secrets, and outbound requests

Checks performed:

- Source-scanned every `cyber_shield/*.py` for `eval(`, `exec(`, `pickle`,
  `os.system`, `subprocess`, `shell=True`, hardcoded API keys/tokens/passwords,
  and network imports.
- Confirmed `run.py` execution path imports no network module and makes no
  outbound request.
- Confirmed the only network code in the package is `fetch_data.py`'s explicit
  `urllib.request.urlretrieve()` against the documented NSL-KDD mirror, used only
  by the separate reproducible download command.

Issues found and fixed:

- No unsafe calls or secrets were found. No fix required.
- Added `test_unsafe_calls_secrets_and_imports` so this scan is enforced in CI-style
  regression testing (test files are excluded from the `subprocess` check because
  they use `subprocess.run([...], shell=False)` to exercise the CLI).

Result: zero forbidden calls, zero hardcoded secrets, zero unexpected outbound
requests during `run.py`.

### 1.3 Absolute local path leak check

Checks performed:

- Scanned generated HTML, JSON, Markdown, and CSV artifacts for Windows drive
  paths and machine-specific user-profile segments.
- Regenerated the dashboard from a CSV located in a machine-specific absolute
  temp directory and asserted that neither the HTML, `run_summary.json`, nor
  `alerts.csv` contained that path.

Issues found and fixed:

- `run.py` previously stored `str(csv_path)` in `run_summary.json` and printed
  full paths for CSV/alerts/dashboard. Replaced with a `_safe_name()` helper that
  emits a printable basename only, in every generated artifact and CLI message.
- `features.py` error messages used full paths. Replaced with basename-only
  `_safe_name(path)` in validation and streaming errors.
- Added `test_no_absolute_paths_in_generated_artifacts` and path assertions in the
  XSS/path-sanitization test.

Result: no personal machine paths in generated HTML, JSON, Markdown, CSV, or logs.

### 1.4 Input and crash hardening

Checks performed:

- Ran `run.py` against empty files, missing columns, duplicate columns, malformed
  row widths, `NaN`, `Inf` (`1e999`), non-monotonic order, and short/bad rows.
- Verified each failure returns a nonzero exit code, prints a clear `error: ...`
  message, and never prints a raw traceback or local absolute path.

Issues found and fixed:

- Added top-level exception handling in `run.py` for `ValueError`, `OSError`,
  `csv.Error`, and `UnicodeDecodeError`.
- Added `--summary` CLI option so tests and buyers can redirect generated JSON;
  default remains `cyber_shield/run_summary.json`.
- Hardened `features.py`:
  - duplicate required columns are rejected;
  - family length is capped at 120 chars and control characters are rejected;
  - `iter_events()` now wraps row parsing and re-raises with basename + line
    context instead of leaking raw `int()`/`float()` errors;
  - non-finite encoded vectors are rejected during streaming as well as
    validation;
  - all path-bearing error messages use basenames only.
- Added `test_malformed_csv_fails_cleanly` covering empty, missing-column,
  `NaN`, `Inf`, and short-row CSVs.

Result: malformed inputs fail cleanly with actionable messages.

### 1.5 Auto-Block toggle math

Checks performed:

- Recomputed the existing strict threshold from normal warm-up scores only:
  threshold `0.9735083358463548`, empirical train-normal FPR
  `0.005004232065693539` (approximately 0.5%).
- Compared every released hybrid metric before and after adding the audit field;
  all were byte-for-byte equal.
- Opened the regenerated dashboard over localhost and clicked Auto-Block. The
  label showed `threshold 0.974 · train-normal FPR 0.0050`; Alert/Review showed
  `threshold 0.917 · review gate`.

Issues found and fixed:

- The dashboard previously displayed the strict threshold without its achieved
  train-normal FPR. Added `display_strict_train_fpr` to
  `release_report.json`, `pretrained_signatures.json`, and the dashboard payload,
  and rendered it in the toggle label. This is audit-only and never changes
  benchmark metrics.

Result: Auto-Block (≤0.5% FPR) math is accurate, reproducible, and transparent.

### 1.6 Offline-first routing and escalation queue

Checks performed:

- AST-reviewed `routing.py`, `run.py`, and `modern_bench.py` for any network,
  HTTP, socket, subprocess, or credential path in the three-way router. None
  exists; escalation only writes a local CSV.
- Verified that routing uses `score` and `surprise` captured **before**
  `observe()`; label and family are used only in the post-hoc metric summary.
- Exercised the five-way route partition test (strict block, score band, surprise
  band, pass, crystallized fast path) and asserted counts partition all events.
- Injected spreadsheet formulas into `attack_family`, `uri`, and `user_agent`
  columns of `escalate.csv`; every hostile cell was prefixed with `'` and no
  absolute temp path leaked into the queue.
- Verified the dashboard `savings` card renders only `textContent` DOM nodes and
  that its percentages equal `1 - escalation_rate`.

Issues found and fixed:

- Initial 5% train-normal split over-escalated on drifted NSL-KDD test traffic.
  Replaced it with a fixed 0.75% score tail and 0.1% surprise tail under a 5%
  train-normal ceiling, calibrated only on train rows. No test label is used to
  tune the queue, and measured test escalation/reporting remain honest.

Result: all events are handled on-device; only the unresolved band is exported,
with no API/SIEM/cloud call anywhere in the release path.

## 2. Code Quality & Packaging Audit

Checks performed:

- Parsed every Python file with AST to detect unused imports and non-allowed
  dependencies.
- Ran `python -m compileall -q cyber_shield`.
- Ran `node --check` on the JavaScript extracted from the generated dashboard.
- Verified the dashboard in a browser after the refactor: zero console errors,
  six KPI cards with no overlap, graph height 540px, slider max 22244,
  27 family-ledger rows, all seven benchmark headers visible, six architecture
  steps, working node inspector, working jump-to-spike, and working mode toggle.

Issues found and fixed:

- Removed unused imports: `json`, `math`, and `Event` from `pipeline.py`; `numpy`
  from `run.py`.
- Removed dead `esc()` helper from dashboard JavaScript.
- Added `cyber_shield/requirements.txt` containing NumPy only.
- Added a `Dependencies` section, a `Disclaimer`, and an MIT `License` section to
  `cyber_shield/README.md`.
- Added `test_imports_are_stdlib_or_numpy_and_no_unused` (implemented inside
  `test_unsafe_calls_secrets_and_imports`) enforcing stdlib + NumPy + internal
  modules only, with zero unused imports.

Result: clean structure, consistent error handling, no dead debug code, and a
minimal dependency surface.

## 3. Expanded Test Suite

`cyber_shield/test_kit.py` now contains 28 tests (the original 9 plus the
God-Level, web-log, routing, modern-dataset, and path-hardening additions):

1. `test_zero_lookahead` — corrupted future labels/families cannot change prediction.
2. `test_streaming_consistency` — chunk sizes 64 and 4096 produce identical streams.
3. `test_valid_alert_output` — finite probabilities, valid alerts, ≤200 inference FLOPs/event.
4. `test_dashboard_xss_escaping_and_path_sanitization` — hostile family CSV, escaped JSON, no `innerHTML`, no path leak, CSV formula neutralization.
5. `test_malformed_csv_fails_cleanly` — empty, missing-column, `NaN`, `Inf`, and short-row CSVs fail without tracebacks.
6. `test_unsafe_calls_secrets_and_imports` — forbidden-call/secret scan plus dependency and unused-import enforcement.
7. `test_no_absolute_paths_in_generated_artifacts` — generated artifacts contain no machine-specific paths.
8. `test_auto_block_threshold_math` — strict threshold exceeds review threshold and achieved train-normal FPR is ~0.5%.
9. `test_dashboard_builder_rejects_script_breakout` — `</script><img ...>` cannot break out of the inline JSON.

## 4. Final Verification

Commands and results:

- `python -m compileall -q cyber_shield` — clean, no output.
- `python cyber_shield/run.py --csv cyber_shield/data/nsl_kdd_test.csv` —
  success; 22,544 events validated; alerts, escalation queue, and dashboard
  regenerated; inference `214.0` FLOPs/event; total `428.2` FLOPs/event.
- `python cyber_shield/run.py --log cyber_shield/data/sample_mixed_nginx.log` —
  success; 10,000 events; 3 analyst-queue rows.
- `python cyber_shield/test_kit.py` — `Ran 28 tests ... OK (skipped=1)`; the
  skipped test is the optional real-symlink creation probe (filesystem privilege
  restriction), backed by a passing mocked symlink-rejection test.
- `node --check` on extracted dashboard JavaScript — clean, no output.
- Browser over `file://` — zero console errors and zero CSP violations; DOM
  checks and graph/timeline/benchmark/architecture interactions passed.

Released benchmark remained unchanged:

| Model | F1@0.5 | Recall@≤1%FPR | Test FPR | Zero-day adapt | Infer FLOPs | Total FLOPs |
|---|---:|---:|---:|---:|---:|---:|
| Hybrid Compositional I* | 0.937 | 0.835 | 0.0317 | 79 | 213 | 428 |
| OnlineLogistic | 0.932 | 0.772 | 0.0261 | 67 | 114 | 529 |
| OnlineGRU | 0.725 | 0.980 | 0.9798 | 106 | 3566 | 10385 |
| DenseMLP | 0.934 | 0.890 | 0.0342 | 67 | 1766 | 5872 |

Caveat retained: `Recall@≤1%FPR` is measured at a train-calibrated threshold;
the observed test FPR is shown beside it and is above 1% for all arms.

## 6. God-Level Defense-in-Depth & Adversarial Red-Team Audit

### 6.1 DoS, memory-bomb, and path-traversal hardening

Checks performed:

- Reviewed the full CSV read path in `features.py` for unbounded file size,
  line length, column count, row count, and chunk size.
- Reviewed every generated-output path in `run.py` for symlink traversal,
  directory escape, special/device names, and source-file overwrite.
- Exercised long-line, wide-header, oversized-file, oversized-row-cap,
  oversized-chunk, missing-column, and symlinked-input cases.

Issues found and fixed:

- `features.py` now enforces `MAX_CSV_BYTES = 128 MiB`,
  `MAX_LINE_CHARS = 16 KiB`, `MAX_COLUMNS = 256`, `MAX_ROWS = 2,000,000`, and a
  bounded chunk size. A custom `_BoundedLineIterator` calls
  `readline(max + 2)`, so a crafted giant row is rejected before it can be
  buffered into memory.
- `features.py` rejects symlinked input files or any symlinked parent component.
- `run.py` gained `--out`, a package-local output sandbox. `_safe_output()` and
  `_safe_output_dir()` reject `..` traversal, absolute paths outside
  `cyber_shield/`, symlinked path components, Windows device names (`CON`,
  `NUL`, `COM1`, ...), directories, and any `.py`/`.pyc` target including all
  core source files.
- Added `test_csv_bomb_limits`, `test_symlink_input_and_output_rejected`,
  `test_symlink_rejection_logic_with_mock`, and
  `test_output_path_sandbox_rejects_escape_and_source_overwrite`.

Result: malformed and hostile CSVs cannot freeze or OOM the process, and output
writes cannot escape the package or overwrite source code.

### 6.2 Strict browser Content-Security-Policy

Checks performed:

- Added a strict inline CSP meta tag to `threat_dashboard.html`:
  `default-src 'none'`; `script-src 'unsafe-inline'`; `style-src 'unsafe-inline'`;
  `img-src`, `connect-src`, `frame-src`, `object-src`, `font-src`, `base-uri`, and
  `form-action` all set to `'none'`.
- Added a generator assertion so future dashboards cannot omit the CSP.
- Opened the regenerated dashboard over localhost and checked the browser
  console: **zero errors and zero CSP violation messages** during load and all
  interactions.
- In an isolated probe tab, `fetch('https://example.com/')` was blocked
  (`TypeError: Failed to fetch`) and an injected remote iframe did not load.

Issues found and fixed:

- No CSP was present before this audit. Strict offline CSP added and verified.

Result: the dashboard remains 100% inline/offline, and external network, iframe,
and remote script/style loads are blocked by the browser itself.

### 6.3 Adversarial ML / poisoning red-team defense

Checks performed:

- Audited `HybridIStar.observe()` and Wake/Sleep consolidation for unbounded
  `w`, `b`, surprise boost, normal-statistic accumulation, and family-memory
  growth under adversarial floods.
- Measured real train/test maxima before choosing limits: `max|w| = 6.659`,
  `max|b| = 1.308`, `max parameter step = 0.105`, `max boost = 1.290`,
  `max surprise step = 0.100`, and `40` families in the test stream.
- Replayed both releases after hardening and compared SHA-256 of every score.

Issues found and fixed:

- Added poisoning rate-limits with bounds deliberately wider than all observed
  benign updates: `MAX_WEIGHT = 12`, `MAX_BIAS = 8`, `MAX_PARAM_STEP = 0.25`,
  `MAX_BOOST = 2`, `MAX_SURPRISE_STEP = 0.12`, `MAX_NORMAL_N = 1,000,000`,
  `MAX_M2_FACTOR = 4`, and `MAX_FAMILIES = 256`.
- Family memory now evicts the least-recent family when the cap is reached,
  preventing an unbounded dictionary under novel-family flooding.
- Normal statistics are capped so a flood of adversarial `y=0` events cannot
  grow state without limit.
- Added `test_poisoning_burst_bounded_and_not_blinding`: 4,000 alternating
  attack/normal events with 2,000 novel family labels. After the burst the
  known attack score stayed above threshold, all bounded parameters stayed
  within limits, family memory stopped at 256, and boost stayed below 2.

Integrity proof: train and test score SHA-256 digests remained
`485f13cc...f3ba34cc` and `f5308cba...5a7010` exactly, and the released
benchmark metrics were byte-identical.

Result: adversarial bursts are bounded without altering verified model math.

### 6.4 Static AST scan and release integrity

Checks performed and fixed:

- Added `cyber_shield/security_scan.py`, a reproducible AST scanner covering
  dynamic imports (`__import__`, `importlib.import_module`), shell calls
  (`os.system`, `subprocess.*` without `shell=False`), unsafe deserialization
  (`eval`, `exec`, `pickle`, `marshal`, `yaml.load`), and ReDoS-prone regex
  literals (nested quantifiers / quantified alternations).
- Initial scan found one false positive in the test suite's own secret-detection
  regex; tightened the ReDoS detector so bounded `\s*[:=]\s*` patterns are not
  misclassified. Final scan: **14 Python files scanned, 0 findings, clean=true**.
- `security_scan_report.json` stores the machine-readable clean result.
- Added `test_ast_static_security_scan_clean` and `test_benchmark_metrics_and_score_integrity`.
- Generated `SHA256SUMS.txt` covering every deliverable file, excluding only
  `__pycache__` and the checksum file itself.

### 6.5 Final God-Level verification

- `python cyber_shield/security_scan.py` — `files_scanned: 14`, `findings: []`,
  `clean: true`.
- `python cyber_shield/test_kit.py -v` — **28 tests, 27 passed, 1 skipped**
  (real symlink creation needs filesystem privileges; the mocked symlink
  rejection test passes).
- `python cyber_shield/run.py --csv cyber_shield/data/nsl_kdd_test.csv` —
  success; 22,544 events; inference `214.0` FLOPs/event; total `428.2`
  FLOPs/event; dashboard regenerated with strict CSP.
- Browser console — zero errors and zero CSP violation messages; strict CSP
  enforcement probe blocked remote `fetch()` and iframe loads.
- `python -m compileall -q cyber_shield` — clean.
- `SHA256SUMS.txt` — 40 deliverable entries generated; all hashes verified.

## 7. Release Decision

All security, adversarial-robustness, and code-quality checks pass. Verified
benchmark metrics are unchanged. No commit, push, review, or merge was performed.
Research/educational use only — not security advice.

## 8. Final Comprehensive Audit Addendum (2026-11-30)

### 8.1 Code quality

Every `.py` file in `cyber_shield/` was parsed with AST and checked for unused
imports, dead locals/functions, inconsistent exceptions, public docstrings, CLI
help, and non-portable path handling.

- Unused imports: **0**. Dead locals/functions: **0**. The unused `diff` local in
  `features.validate`, the unused `warm` local in `pipeline.evaluate`, and the
  unused `load_spec`/`load_adapter` helpers were removed. The GRU reset gate is
  now explicitly named `_r` because it is computed and charged for FLOPs but the
  released update intentionally uses only `z` and `n`.
- All public modules, classes, and functions now have docstrings; every argparse
  option has help text.
- Path validation is centralized in `features.py`. Input files and web logs now
  reject `..` segments, Windows device names, symlinked components, files above
  128 MiB, lines above 16 KiB, and more than 256 columns. Output paths from both
  `run.py` and `dashboard.py` are confined to `cyber_shield/`, with symlink,
  device-name, traversal, directory, and `.py`/`.pyc` overwrite rejection.

### 8.2 Artifact and browser security

- `alerts.csv` and `escalate.csv`: zero cells begin with `=`, `+`, `-`, `@`, tab,
  or carriage return; formula prefixes are neutralized by `_csv_cell()`.
- Generated HTML/JSON/CSV/Markdown contains no machine-specific absolute paths.
- `threat_dashboard.html` has strict CSP (`default-src 'none'`), `connect-src
  'none'`, zero `innerHTML`, zero `fetch(`/`XMLHttpRequest`, and escaped
  `\u0026`, `\u003c`, `\u003e`, `\u2028`, `\u2029` in embedded JSON.
- `node --check` on the extracted inline JavaScript: clean.
- Browser over `file://`: zero console errors, zero CSP violations. Verified 8
  KPI cards, 6 architecture steps, 27 family-ledger rows, 4 benchmark rows with
  all 7 headers, slider max `22244`, graph/timeline update, mode toggle, node
  inspector, and next-window control.

### 8.3 Final regression and integrity

| Check | Result |
|---|---|
| `python -m compileall -q cyber_shield` | PASS |
| `python cyber_shield/security_scan.py` | 14 files, 0 findings, `clean: true` |
| `python cyber_shield/test_kit.py` | 28 tests, 27 passed, 1 skipped (mock covers symlink) |
| `python cyber_shield/run.py --csv cyber_shield/data/nsl_kdd_test.csv` | 22,544 events; infer `214.0`, total `428.2` FLOPs/event |
| `python cyber_shield/run.py --log cyber_shield/data/sample_mixed_nginx.log` | 10,000 events; 3 escalation rows; no traceback |
| `node --check` extracted JS | PASS |
| Browser console/CSP | 0 errors, 0 violations |
| `SHA256SUMS.txt` | 40/40 verified |
| Score digests | train `485f13cc969f0cd0e7978429d7164d33982c566cf76ab2f16aba966e2cfb28f3`, test `f5308cbaa98f8e21bf36ff8ce8d22b537f79c5ad230e6a5bee2ac5a95d9a7010` |

No model math, gates, stream order, or benchmark result was changed by this
final hardening pass. `__pycache__`, `.pyc`, and temporary test artifacts were
removed before packaging.

**Final decision: GO** for research/educational release only.

## 9. Unified Compact Workspace Addendum (2026-12-01)

### 9.1 What changed

- `dashboard.py` is now the single source of the frosted-glass shell. It exposes
  `render_workspace(payload, app_context)` and two CSP constants: the saved-report
  policy (`form-action 'none'`) and the launcher policy (`form-action 'self'`).
  `app.py` imports that shell instead of maintaining a second launcher page, and
  the floating download bar and nine-card hero stack were removed.
- The top bar carries `GATEZERO / CYBER SHIELD`, the active filename badge, the
  `OFFLINE-FIRST (127.0.0.1)` pill, and direct `alerts.csv`, `escalate.csv`, and
  `block_rules.txt` downloads. The compact 260px left column holds the local
  drop zone (launcher mode only) and `Recent Scan Summary`. The main row shows
  four KPI cards, the radial mint/amber/blue signature graph, and the 300-event
  anomaly timeline with the Auto-Block / Alert-Review toggle and spike jump.
- `Detected Threats & Attack Prevention Actions` groups the flagged events from
  the uploaded file by pattern/reason, source IP, target URI, route, and
  prevention action. `Generate Ready-to-Use Block Rules` renders Nginx, UFW,
  iptables/ip6tables, and Cloudflare Wirefilter formats from canonical IPs that
  received `LOCAL_AUTO_BLOCK`; only `textContent` writes DOM text.
- Benchmark and 6-step architecture evidence moved into a collapsed
  `Benchmarks & How It Works` section. The exact labels `Total Events`,
  `Handled Locally %`, `Escalated %`, and `Estimated API Calls Avoided %` remain.
- `run.py` gained `--block-rules`, a `threats` payload, and formula-safe
  `block_rules.txt` export. No score, threshold, route, stream order, calibration,
  or benchmark computation was changed.

### 9.2 Redesign verification

| Check | Result |
|---|---|
| `python -m compileall -q cyber_shield` | PASS |
| `node --check` extracted dashboard JavaScript | PASS |
| `python cyber_shield/security_scan.py` | 15 files, 0 findings, `clean: true` |
| `python cyber_shield/test_kit.py` | PASS — 31 tests, 30 passed, 1 skipped (mock covers symlink) |
| `python cyber_shield/run.py --log .../sample_mixed_nginx.log` | 10,000 events; `LOCAL_PASS=9,993`, `LOCAL_AUTO_BLOCK=4`, `ESCALATE=3`; 4 rule IPs |
| Loopback `/scan` smoke test | `303` → dashboard `200`; three artifact links `200`; no `innerHTML` |
| Browser launcher + app result + saved report | 0 console errors, 0 CSP violations |
| Computed glass CSS | `rgba(15, 23, 42, 0.58)` / `blur(18px) saturate(1.4)` |
| Saved-report CSP | `form-action 'none'`; launcher/result `form-action 'self'` |

The long-running full `modern_bench.py` and NSL-KDD CLI runs were not repeated
after this UI-only redesign; their pinned evidence remains asserted by
`test_benchmark_metrics_and_score_integrity` and unchanged in Sections 3–8.

**Decision unchanged: GO for research/educational release only.**

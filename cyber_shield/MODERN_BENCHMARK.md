# Cyber Shield / Modern Real-World Benchmark

**Dataset:** UNSW-NB15 published train/test partition, no synthetic training data.

> **Lite note:** The walk-forward tables below describe the full Pro-trained
> 22,544 / 82,332 signature pack. GateZero Lite ships a 4-brick / 2-circuit
> starter subset and caps every live scan at 5,000 events; the smoke run at the
> end shows the Lite behavior.

- Source page: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- Train SHA-256: `0ebd9eb06d53ae223fbe7948737985e851e00e9c20140508d653de4b1655fdd6`
- Test SHA-256: `7ec02e7e44d72bd265716b33fda0c7f2188b658e3a4ae1aa2c4b306134cd818c`
- Raw bytes: 47,416,143 (under the 100 MiB dataset ceiling)
- Train rows: 175,341; test rows: 82,332
- Order: published partition order is preserved; the partition CSVs have no timestamp column, so no chronological re-sort is possible.

## Walk-forward results

| Model | F1@0.5 | Recall@train<=1%FPR | Test FPR (review) | Train FPR (review) | Strict train FPR | Strict recall | Strict test FPR | Events/sec | Peak RAM (MB) | Infer FLOPs/event | Total FLOPs/event |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Hybrid Compositional I* | 0.9973 | 0.9966 | 0.0031 | 0.0100 | 0.0050 | 0.9930 | 0.0024 | 5,117.7 | 18.65 | 210.5 | 422.6 |
| OnlineLogistic | 0.9991 | 0.9987 | 0.0009 | 0.0100 | 0.0050 | 0.9983 | 0.0008 | 5,771.2 | 16.95 | 111.0 | 515.0 |
| OnlineGRU | 0.9559 | 0.8876 | 0.0333 | 0.0100 | 0.0050 | 0.8469 | 0.0285 | 4,990.3 | 16.96 | 3494.0 | 10169.0 |
| DenseMLP | 0.9993 | 0.9995 | 0.0009 | 0.0100 | 0.0050 | 0.9988 | 0.0007 | 3,140.8 | 16.95 | 1734.0 | 5776.0 |

## Confusion matrix (UNSW-NB15 test, review gate)

| Model | TP | FP | TN | FN |
|---|---:|---:|---:|---:|
| Hybrid Compositional I* | 45,178 | 114 | 36,886 | 154 |
| OnlineLogistic | 45,275 | 35 | 36,965 | 57 |
| OnlineGRU | 40,238 | 1,231 | 35,769 | 5,094 |
| DenseMLP | 45,311 | 35 | 36,965 | 21 |

- Hybrid strict Auto-Block tier (train-normal FPR <= 0.5%): TP 45,014, FP 88, TN 36,912, FN 318.

## Label-leakage audit (verified in code)

- Numeric feature columns (17): `duration`, `src_bytes`, `dst_bytes`, `hot`, `num_compromised`, `count`, `srv_count`, `serror_rate`, `srv_serror_rate`, `rerror_rate`, `same_srv_rate`, `dst_host_count`, `dst_host_srv_count`, `dst_host_serror_rate`, `svc_burst`, `udp_no_reply`, `size_burst`.
- Categorical feature columns (3): `protocol_type`, `service`, `flag`.
- `EventStream.encode` reads only those 20 columns from the derived CSV. `label`, `attack_cat`, `attack_family`, `difficulty`, `seq` and `id` are never read into `x`.
- `label`/`attack_family` are used only as `y`/`family` **after** `predict`, in the `observe -> update` step. `predict(ev.x)` has no label or family argument, so a tampered label cannot change a score.
- Checked forbidden set: `label`, `attack_cat`, `attack_family`, `id`, `seq`, `difficulty`, `target`, `class`. Overlap with the feature vector: **none**.
- Scale/vocabulary/priors and both gates are fitted on the published train partition only; no test row contributes to calibration.


## Offline Filter Rate & API Cost Saved %

**Headline: every event is routed locally; only the unresolved band enters the in-memory analyst-queue preview. No API, SIEM, or cloud call exists in the kit.**

| Dataset | Events | Local pass | Local block | Escalated | Escalation % | Offline filter % | API/SIEM cost saved % | Attack recall (review gate) | Local block recall | Block+queue recall |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NSL-KDD KDDTest+ | 22,544 | 11,791 | 9,663 | 1,090 | 4.83 | 95.17 | 95.17 | 0.8347 | 0.7381 | 0.8098 |
| UNSW-NB15 test | 82,332 | 37,026 | 45,102 | 204 | 0.25 | 99.75 | 99.75 | 0.9966 | 0.9930 | 0.9958 |

- Cost model: if 100% of logs were sent to a cloud LLM/API at a uniform per-event price, the saved percentage equals the offline filter rate above. `cloud_events_avoided` in `modern_benchmark_report.json` gives the exact event count.
- Escalation gates are calibrated on train-normal observations only: score tail 0.75% (between the 1% review and 0.5% block gates), surprise tail 0.1%, with a 5% combined train-normal ceiling. Test escalation is reported as actually observed; no test label is used to tune the gates.
- NSL-KDD review-gate attack recall is 0.835; at 4.83% escalation the offline block+queue path retains 0.810. That is the honest trade-off at the fixed train-only calibration.
- `Local block recall` counts strict-tier hits offline; `Block+queue recall` also credits escalated attacks. Neither metric changes the released NSL-KDD benchmark.


## Honest notes

- Every arm follows `predict -> observe label -> update` in published row order. No row is shuffled and no test label is used for fitting or threshold calibration.
- Review and Auto-Block thresholds are empirical quantiles of train-normal scores only, chosen so the achieved train-normal FPR is <= 1% and <= 0.5% respectively. Achieved test FPR is reported beside them; dataset drift can push it above the train target.
- `Events/sec` is measured on an untraced test pass including CSV parse, encoding, prediction and update. `Peak RAM (MB)` is a separate cloned test pass under `tracemalloc`; it excludes interpreter and native baseline allocation.
- FLOPs are counted by the same explicit counter used by the NSL-KDD release. Baselines are ordinary online models and are not held to the hybrid 220 FLOPs/event inference budget.
- The derived CSVs are deterministic row-local projections of the published UNSW-NB15 features (see `modern_bench.py`); all scales and priors are fitted on the train partition only.
- UNSW-NB15 is a network-flow intrusion dataset, not a pure HTTP access-log corpus. HTTP-oriented fields such as `ct_flw_http_mthd`, packet loss and zero-reply flows are used where available; results must not be read as a web-attack-only benchmark.

## Hybrid blind spots

- No attack family with at least 10 test attacks fell below 0.950 recall at the review gate.
- Weakest tracked family `fuzzers`: 6,062 test attacks, recall 0.985.
- Weakest tracked family `reconnaissance`: 3,496 test attacks, recall 0.993.
- Weakest tracked family `exploits`: 11,132 test attacks, recall 0.997.
- Weakest tracked family `backdoor`: 583 test attacks, recall 0.998.
- Weakest tracked family `analysis`: 677 test attacks, recall 0.999.

## Where a baseline wins

- OnlineLogistic beats hybrid on F1@0.5 (0.9991 > 0.9973).
- OnlineLogistic beats hybrid on review recall (0.9987 > 0.9966).
- OnlineLogistic is faster (5,771 > 5,118 events/sec).
- OnlineLogistic uses less traced peak RAM (16.949 < 18.646 MB).
- OnlineGRU uses less traced peak RAM (16.958 < 18.646 MB).
- DenseMLP beats hybrid on F1@0.5 (0.9993 > 0.9973).
- DenseMLP beats hybrid on review recall (0.9995 > 0.9966).
- DenseMLP uses less traced peak RAM (16.949 < 18.646 MB).

- Research/educational use only — not security advice or a replacement for a production SOC.

## Synthetic Nginx fixture smoke run (not a labeled benchmark)

`data/sample_mixed_nginx.log` is a **synthetic test fixture**, not ground truth.
Every one of its 10,000 Nginx Combined lines carries the marker
`SYNTHETIC-TEST-FIXTURE-DO-NOT-USE-IN-PRODUCTION` in the user-agent field and
uses TEST-NET addresses. It mixes normal traffic, scanner/path-probe bursts,
SQLi-style query bursts and 4xx bursts. The log is unlabeled, so no attack
recall is claimed from this run; attack recall above comes only from the labeled
UNSW-NB15 and NSL-KDD streams.

Command: `python cyber_shield/run.py --log cyber_shield/data/sample_mixed_nginx.log` (Lite cap: first 5,000 events)

| Metric | Exact value |
|---|---:|
| Raw fixture lines | `10,000` |
| Validated Lite events | `5,000` |
| Truncation notice | `Lite Edition: scanned 5,000 of 10,000 lines` |
| `LOCAL_PASS` | `4,992` |
| `LOCAL_AUTO_BLOCK` | `5` |
| `ESCALATE` | `3` |
| Handled locally / API calls avoided | `4,997` (`99.94%`) |
| Escalated to analyst queue | `0.06%` |
| Alerts at 0.5 gate | `8` |
| Runtime (Lite CLI, `time.perf_counter`) | `69.09` s |
| Peak RAM (`tracemalloc` Python heap) | `8.59` MB |
| Inference / total FLOPs per event | `200.0` / `409.0` |

No API, cloud, SIEM, or network call is made by this command. Lite writes no
CSV export and exposes no analyst-queue file; the three escalated rows remain in
the bounded dashboard payload only.

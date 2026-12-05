| Model | F1@0.5 | Recall@<=1%FPR | Test FPR | Zero-day adapt (events) | Infer FLOPs/event | Total FLOPs/event |
|---|---:|---:|---:|---:|---:|---:|
| Hybrid Compositional I* | 0.937 | 0.835 | 0.0317 | 79 | 213 | 428 |
| OnlineLogistic | 0.932 | 0.772 | 0.0261 | 67 | 114 | 529 |
| OnlineGRU | 0.725 | 0.980 | 0.9798 | 106 | 3566 | 10385 |
| DenseMLP | 0.934 | 0.890 | 0.0342 | 67 | 1766 | 5872 |

## Honest notes

- Dataset: NSL-KDD KDDTrain+ / KDDTest+ (real public data, SHA-256 verified). NSL-KDD has **no timestamps**; stream order is the published file order and is never shuffled.
- Every arm follows `predict -> observe label -> update`. The test set is never shuffled and never used to fit the encoder or calibration threshold; online test-time adaptation after the label is observed is allowed and reported separately.
- `Recall@<=1%FPR` uses a threshold calibrated on normal warm-up traffic only. The achieved test FPR is printed beside it. The optimistic test-oracle recall is in `release_report.json` but is not the headline number.
- Hybrid gates are optimized on Train only: rare real families are held out of a warm-up slice and measured when they reappear later in Train (`tuning_report.json`). No Test data is used for tuning.
- Zero-day adaptation is the mean event delay from a family's first appearance until its first alert above the calibrated threshold. Families never alerted are capped at 200 events. All 17 unseen test families are included.
- Inference is counted separately from learning. Only the hybrid arm is constrained to <= 220 FLOPs/event; baselines are intentionally ordinary models.

- Hybrid seen-family recall: 0.868; unseen-family recall: 0.753.
- Research/educational use only — not security advice or a replacement for a production SOC.

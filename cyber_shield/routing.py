"""Offline-first three-way routing with explicit, train-only calibration.

Every event is handled locally: PASS, AUTO-BLOCK, or ESCALATE. Escalation stays
in memory for the bounded analyst-queue preview; this module never writes files
and never performs network, API, or cloud calls.
"""

from __future__ import annotations

import math

import numpy as np

PASS = 0
AUTO_BLOCK = 1
ESCALATE = 2
ROUTE_NAMES = {PASS: "LOCAL_PASS", AUTO_BLOCK: "LOCAL_AUTO_BLOCK",
               ESCALATE: "ESCALATE"}
ESCALATION_TARGET = 0.05
# Escalation is the narrow gap between the 1% review gate and the 0.5%
# auto-block gate: a 0.75% score tail plus an independent 0.1% surprise tail.
ESCALATION_SCORE_FPR = 0.0075
ESCALATION_SURPRISE_FPR = 0.001


def _upper_quantile(values: list[float], target: float) -> float:
    """Smallest value whose inclusive upper-tail rate is <= target."""
    ordered = np.sort(np.asarray(values, dtype=np.float64))
    n = len(ordered)
    if n == 0:
        return 0.5
    index = min(n - 1, max(0, math.ceil((1.0 - target) * n)))
    threshold = float(ordered[index])
    while index + 1 < n and ordered[index + 1] == threshold:
        index += 1
    if n - index > target * n + 1e-12:
        threshold = math.nextafter(threshold, math.inf)
    return threshold


def calibrate_routes(normal_scores: list[float], normal_surprises: list[float],
                     target: float = ESCALATION_TARGET) -> dict:
    """Calibrate the escalation band using only train-normal observations.

    ``target`` is the ceiling for the combined escalation rate. The score tail
    sits halfway between the published 1% review gate and 0.5% block gate;
    surprise is a much rarer independent tail for unresolved edge cases.
    """
    if not 0.0 <= target <= 1.0:
        raise ValueError("escalation target must be between 0 and 1")
    scores = np.asarray(normal_scores, dtype=np.float64)
    surprises = np.asarray(normal_surprises, dtype=np.float64)
    if len(scores) == 0:
        return {"score_threshold": 0.5, "surprise_threshold": math.inf,
                "train_union_rate": 0.0, "target": target,
                "score_fpr_target": ESCALATION_SCORE_FPR,
                "surprise_fpr_target": ESCALATION_SURPRISE_FPR}
    if len(surprises) != len(scores):
        surprises = np.zeros_like(scores)
    for scale in (1.0, 0.75, 0.5, 0.25, 0.0):
        score_threshold = _upper_quantile(normal_scores,
                                          ESCALATION_SCORE_FPR * scale)
        surprise_threshold = _upper_quantile(
            [float(v) for v in surprises], ESCALATION_SURPRISE_FPR * scale)
        union = float(np.mean((scores >= score_threshold)
                              | (surprises >= surprise_threshold)))
        if union <= target + 1e-12:
            break
    return {"score_threshold": score_threshold,
            "surprise_threshold": surprise_threshold,
            "train_union_rate": union, "target": target,
            "score_fpr_target": ESCALATION_SCORE_FPR,
            "surprise_fpr_target": ESCALATION_SURPRISE_FPR}


def route_event(score: float, surprise: float, strict_threshold: float,
                escalation_score: float, escalation_surprise: float,
                crystallized: bool = False) -> tuple[int, str]:
    """Return (route code, safe reason) from pre-label information only."""
    if crystallized or score >= strict_threshold:
        return AUTO_BLOCK, "strict_tier"
    if score >= escalation_score:
        return ESCALATE, "uncertain_score_band"
    if surprise >= escalation_surprise:
        return ESCALATE, "high_surprise"
    return PASS, "offline_normal"


def summarise_routes(routes: list[int], ys: list[int]) -> dict:
    """Compute honest offline-filter and detection retention statistics."""
    n = max(1, len(routes))
    counts = {ROUTE_NAMES[code]: 0 for code in ROUTE_NAMES}
    attacked = {ROUTE_NAMES[code]: 0 for code in ROUTE_NAMES}
    for code, label in zip(routes, ys):
        name = ROUTE_NAMES.get(int(code), "LOCAL_PASS")
        counts[name] += 1
        attacked[name] += int(label == 1)
    attacks = max(1, sum(ys))
    offline = counts["LOCAL_PASS"] + counts["LOCAL_AUTO_BLOCK"]
    escalated = counts["ESCALATE"]
    return {
        "events": len(routes),
        "local_pass": counts["LOCAL_PASS"],
        "local_auto_block": counts["LOCAL_AUTO_BLOCK"],
        "escalated": escalated,
        "offline_events": offline,
        "escalation_rate": escalated / n,
        "escalation_pct": 100.0 * escalated / n,
        "offline_filter_rate": offline / n,
        "offline_filter_pct": 100.0 * offline / n,
        "api_cost_saved_pct": 100.0 * offline / n,
        "cloud_events_avoided": offline,
        "attacks": int(sum(ys)),
        "local_block_recall": attacked["LOCAL_AUTO_BLOCK"] / attacks,
        "routed_recall": (attacked["LOCAL_AUTO_BLOCK"]
                          + attacked["ESCALATE"]) / attacks,
        "escalated_attack_precision": (attacked["ESCALATE"] / escalated
                                       if escalated else 0.0),
    }

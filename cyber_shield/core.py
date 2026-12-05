"""Hybrid Compositional I* streaming anomaly detector.

The agent keeps a small active library of attack-signature bricks and composed
threat circuits. It predicts before seeing the current label, then consolidates
bricks/circuits from the observed error. Inference is explicitly capped at
8 bricks + 4 circuits and stays under 220 FLOPs/event.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

from baselines import FLOPCounter, _sigmoid
from features import EventStream
from routing import route_event

MAX_BRICKS = 8
MAX_CIRCUITS = 4
# Poisoning rate-limits. Bounds are deliberately wider than every observed
# train/test update, so released benchmark scores are bit-identical.
MAX_WEIGHT = 12.0
MAX_BIAS = 8.0
MAX_PARAM_STEP = 0.25
MAX_BOOST = 2.0
MAX_SURPRISE_STEP = 0.12
MAX_FAMILIES = 256
MAX_NORMAL_N = 1_000_000
MAX_M2_FACTOR = 4.0
MAX_AUTO_BLOCK = 8
AUTO_BLOCK_MIN_OBS = 3
AUTO_BLOCK_MIN_ALERTS = 2
AUTO_BLOCK_TOL = 0.02


def _clamp(v: float | np.ndarray, lo: float, hi: float):
    """Clamp scalars and numpy arrays without narrowing array state."""
    if isinstance(v, np.ndarray):
        return np.clip(v, lo, hi)
    return max(lo, min(hi, float(v)))


DEFAULT_GATES = {
    "brick_gain": 0.65,
    "circuit_gain": 0.35,
    "surprise_gain": 0.30,
    "learn_rate": 0.035,
    "pos_weight": 3.0,
    "conf_up": 0.010,
    "conf_down": 0.006,
    "decay": 0.0008,
    "spawn_surprise": 0.45,
    "novelty_gain": 0.30,
    "rebuild_every": 32,
    "rewire_every": 64,
    "alarm": 0.5,
}


def _templates(es: EventStream) -> list[dict]:
    ix = es.index
    cs = es.cat_start
    priors = getattr(es, "spec", {}).get("priors", {})
    return [
        {"id": "src_bytes_hi", "feat": ix["src_bytes"], "op": "gt", "thr": 0.20},
        {"id": "dst_bytes_hi", "feat": ix["dst_bytes"], "op": "gt", "thr": 0.00},
        {"id": "hot_hi", "feat": ix["hot"], "op": "gt", "thr": 0.05},
        {"id": "compromised_hi", "feat": ix["num_compromised"], "op": "gt", "thr": 0.02},
        {"id": "count_hi", "feat": ix["count"], "op": "gt", "thr": 0.30},
        {"id": "srv_count_hi", "feat": ix["srv_count"], "op": "gt", "thr": 0.20},
        {"id": "serror_hi", "feat": ix["serror_rate"], "op": "gt", "thr": 0.35},
        {"id": "srv_serror_hi", "feat": ix["srv_serror_rate"], "op": "gt", "thr": 0.20},
        {"id": "rerror_hi", "feat": ix["rerror_rate"], "op": "gt", "thr": 0.20},
        {"id": "same_srv_lo", "feat": ix["same_srv_rate"], "op": "lt", "thr": 0.20},
        {"id": "host_count_hi", "feat": ix["dst_host_count"], "op": "gt", "thr": 0.30},
        {"id": "host_srv_count_hi", "feat": ix["dst_host_srv_count"], "op": "gt", "thr": 0.25},
        {"id": "host_serror_hi", "feat": ix["dst_host_serror_rate"], "op": "gt", "thr": 0.20},
        {"id": "proto_udp", "feat": cs["protocol_type"] + 1, "op": "eq", "thr": 0.5},
        {"id": "proto_icmp", "feat": cs["protocol_type"] + 2, "op": "eq", "thr": 0.5},
        {"id": "flag_s0", "feat": cs["flag"], "op": "eq", "thr": 0.5},
        {"id": "flag_rej", "feat": cs["flag"] + 2, "op": "eq", "thr": 0.5},
        {"id": "service_other", "feat": cs["service"] + len(es.vocab["service"]), "op": "eq", "thr": 0.5},
        # General causal history/packet-shape bricks. Thresholds are train-only
        # normal quantiles mapped to the encoded scale (see feature_spec.json).
        {"id": "svc_burst_hi", "feat": ix["svc_burst"], "op": "gt",
         "thr": float(priors.get("svc_burst_hi", 0.9))},
        {"id": "udp_no_reply_hi", "feat": ix["udp_no_reply"], "op": "gt",
         "thr": float(priors.get("udp_no_reply_hi", 0.9))},
        {"id": "size_burst_hi", "feat": ix["size_burst"], "op": "gt",
         "thr": float(priors.get("size_burst_hi", 0.9))},
    ]


def brick_value(brick: dict, x: np.ndarray, c: FLOPCounter | None = None) -> float:
    """Evaluate one sparse signature brick on an encoded event."""
    v = float(x[int(brick["feat"])])
    op = brick.get("op", "gt")
    thr = float(brick.get("thr", 0.0))
    if op == "eq":
        if c is not None:
            c.add(1)
        return max(0.0, min(1.0, v))
    if op == "lt":
        if c is not None:
            c.add(3)
        return max(0.0, min(1.0, (thr - v) * 2.5))
    if c is not None:
        c.add(3)
    return max(0.0, min(1.0, (v - thr) * 2.5))


def note_activations(agent: "HybridIStar", brick_counts: list[int],
                     circuit_counts: list[int],
                     brick_caught: list[dict] | None = None,
                     circuit_caught: list[dict] | None = None,
                     y: int = 0, family: str = "", alert: bool = False) -> tuple[int, int]:
    """Presentation-only counters; never read by predict/observe."""
    brick_active = 0
    circuit_active = 0
    for i, v in enumerate(getattr(agent, "last_brick", [])[:MAX_BRICKS]):
        if v > 0.15:
            brick_active += 1
            brick_counts[i] += 1
            if alert and y and family and brick_caught is not None:
                brick_caught[i][family] = brick_caught[i].get(family, 0) + 1
    for i, v in enumerate(getattr(agent, "last_circuit", [])[:MAX_CIRCUITS]):
        if abs(v) > 0.15:
            circuit_active += 1
            circuit_counts[i] += 1
            if alert and y and family and circuit_caught is not None:
                circuit_caught[i][family] = circuit_caught[i].get(family, 0) + 1
    return brick_active, circuit_active


def circuit_value(a: float, b: float, op: str, c: FLOPCounter | None = None) -> float:
    """Evaluate one composed two-brick circuit."""
    if op == "or":
        if c is not None:
            c.add(2)
        return max(a, b)
    if op == "xor":
        if c is not None:
            c.add(4)
        return math.copysign(min(abs(a), abs(b)), -a * b if a * b else 1.0)
    if c is not None:
        c.add(4)
    return math.copysign(min(abs(a), abs(b)), a * b if a * b else 1.0)


class HybridIStar:
    """Online compositional detector with auditable brick/circuit state."""

    name = "Hybrid Compositional I*"

    def __init__(self, es: EventStream, library: dict | None = None,
                 cold_start: bool = False, gates: dict | None = None,
                 auto_block: bool = False):
        self.es = es
        self.d = es.dim
        self.templates = _templates(es)
        self.auto_block_enabled = bool(auto_block)
        self.auto_blocks: list[dict] = []
        self.last_auto_block = False
        self.g = dict(DEFAULT_GATES)
        self.w = np.zeros(self.d, dtype=np.float64)
        self.b = 0.0
        self.bricks: list[dict] = []
        self.circuits: list[dict] = []
        self.family_memory: dict[str, dict] = {}
        self.surprise = 0.0
        self.attack_ema = 0.0
        self.since_attack = 0
        ix = es.index
        self.base_dim = int(es.spec.get("base_dim", es.dim))
        self.novel_idx = np.asarray([ix["src_bytes"], ix["dst_bytes"],
                                     ix["count"], ix["serror_rate"],
                                     ix["dst_host_serror_rate"], ix["hot"],
                                     ix["svc_burst"], ix["udp_no_reply"],
                                     ix["size_burst"]], dtype=np.int64)
        self.normal_center = np.zeros(len(self.novel_idx), dtype=np.float64)
        self.normal_m2 = np.zeros(len(self.novel_idx), dtype=np.float64)
        self.normal_n = 0
        self.t = 0
        self.last_z = 0.0
        self.last_brick = [0.0] * MAX_BRICKS
        self.last_circuit = [0.0] * MAX_CIRCUITS
        self.last_x: np.ndarray | None = None
        if library:
            self._load(library)
        # Added causal features feed novelty/bricks only; keep the released
        # linear baseline weights untouched so stealth patterns are not
        # suppressed by train-fit weights on the new columns.
        if self.base_dim < self.d:
            self.w[self.base_dim:] = 0.0
        if gates:
            self.g.update(gates)
        if cold_start or not self.bricks:
            self._cold_start()
        self._rebuild_active()
        self._rewire()

    def _cold_start(self) -> None:
        self.bricks = [dict(t, polarity=1.0, conf=0.55, last_seen=0,
                            families=[])
                       for t in self.templates[:6]]

    def _load(self, lib: dict) -> None:
        self.g.update(lib.get("gates", {}))
        w = np.asarray(lib.get("w", []), dtype=np.float64)
        if w.size == self.d:
            self.w = w
        self.b = float(lib.get("b", 0.0))
        self.bricks = [dict(b) for b in lib.get("bricks", [])]
        self.circuits = [dict(c) for c in lib.get("circuits", [])]
        self.family_memory = {k: dict(v) for k, v in lib.get("family_memory", {}).items()}
        self.surprise = float(lib.get("surprise", 0.0))
        self.attack_ema = float(lib.get("attack_ema", 0.0))
        center = np.asarray(lib.get("normal_center", []), dtype=np.float64)
        m2 = np.asarray(lib.get("normal_m2", []), dtype=np.float64)
        if center.size == len(self.novel_idx):
            self.normal_center = center
        if m2.size == len(self.novel_idx):
            self.normal_m2 = m2
        self.normal_n = int(lib.get("normal_n", 0))
        if self.auto_block_enabled:
            self.auto_blocks = [dict(r) for r in lib.get("auto_blocks", [])]

    def to_dict(self) -> dict:
        """Return a JSON-safe snapshot of the consolidated agent state."""
        return {"version": 1, "gates": self.g, "w": self.w.tolist(), "b": self.b,
                "bricks": self.bricks, "circuits": self.circuits,
                "family_memory": self.family_memory, "surprise": self.surprise,
                "attack_ema": self.attack_ema,
                "normal_center": self.normal_center.tolist(),
                "normal_m2": self.normal_m2.tolist(),
                "normal_n": self.normal_n,
                "auto_blocks": [dict(r) for r in self.auto_blocks]}

    def save(self, path: Path | str) -> None:
        """Persist the consolidated state to a UTF-8 JSON file."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @property
    def active(self) -> list[dict]:
        """Build the bounded active brick/circuit library."""
        return self.bricks[:MAX_BRICKS]

    def _rebuild_active(self) -> None:
        self.bricks.sort(key=lambda b: (b.get("conf", 0.5)
                                        + 0.02 / (1.0 + self.t - int(b.get("last_seen", 0)))),
                         reverse=True)
        self.bricks = self.bricks[:MAX_BRICKS]
        for i, b in enumerate(self.bricks):
            b["slot"] = i

    def _rewire(self) -> None:
        active = self.active
        if len(active) < 2:
            self.circuits = []
            return
        ranked = sorted(range(len(active)), key=lambda i: -active[i].get("conf", 0.5))
        pairs = []
        for a_i, i in enumerate(ranked):
            for j in ranked[a_i + 1:]:
                pairs.append((i, j))
        ops = ("and", "or", "xor", "and")
        self.circuits = [{"pair": [i, j], "op": ops[k % len(ops)],
                          "conf": max(0.35, (active[i].get("conf", 0.5)
                                             + active[j].get("conf", 0.5)) / 2.0)}
                         for k, (i, j) in enumerate(pairs[:MAX_CIRCUITS])]

    def _auto_block_score(self, x: np.ndarray, c: FLOPCounter) -> float | None:
        """Offline fast path for crystallised, previously unseen patterns."""
        self.last_auto_block = False
        if not self.auto_block_enabled or not self.auto_blocks:
            return None
        best = 0.0
        found = False
        for rule in self.auto_blocks:
            signature = np.asarray(rule.get("signature", []), dtype=np.float64)
            if signature.shape != x.shape:
                continue
            distance = float(np.max(np.abs(x - signature)))
            c.add(2 * len(x) + 2)
            if distance <= float(rule.get("tol", AUTO_BLOCK_TOL)):
                found = True
                best = max(best, float(rule.get("conf", 0.995)))
        if found:
            self.last_auto_block = True
            return min(1.0, max(0.995, best))
        return None

    def sleep_consolidate(self, family: str) -> bool:
        """Promote a repeatedly observed, alerting family into Auto-Block."""
        if not self.auto_block_enabled or self.last_x is None:
            return False
        mem = self.family_memory.get(family)
        if (mem is None
                or int(mem.get("n", 0)) < AUTO_BLOCK_MIN_OBS
                or int(mem.get("alerts", 0)) < AUTO_BLOCK_MIN_ALERTS):
            return False
        if any(r.get("family") == family for r in self.auto_blocks):
            return False
        rule = {"family": family, "rule": f"circuit:{family}",
                "signature": self.last_x.copy(), "tol": AUTO_BLOCK_TOL,
                "conf": 0.995, "t": self.t}
        if len(self.auto_blocks) >= MAX_AUTO_BLOCK:
            self.auto_blocks.pop(0)
        self.auto_blocks.append(rule)
        return True

    def _spawn(self, x: np.ndarray, y: int, family: str) -> None:
        scored = []
        for t in self.templates:
            key = (t["id"], t["op"], round(float(t["thr"]), 4))
            if any((b.get("id"), b.get("op"), round(float(b.get("thr", 0)), 4)) == key
                   for b in self.bricks):
                continue
            scored.append((brick_value(t, x), t))
        if not scored:
            # Refresh the least useful active brick instead of growing further.
            if self.bricks:
                weakest = min(self.bricks, key=lambda b: b.get("conf", 0.5))
                weakest["conf"] = 0.6
                weakest["polarity"] = 1.0 if y else -1.0
                weakest["last_seen"] = self.t
            return
        _, t = max(scored, key=lambda kv: kv[0])
        nb = dict(t, polarity=1.0 if y else -1.0, conf=0.60,
                  last_seen=self.t, families=[family])
        self.bricks.append(nb)
        self._rebuild_active()
        self._rewire()

    def predict(self, x: np.ndarray, c: FLOPCounter) -> float:
        """Score one event before its label is observed."""
        blocked = self._auto_block_score(x, c)
        if blocked is not None:
            return blocked
        z = float(x @ self.w) + self.b
        c.mac(self.d)
        c.add(self.d + 1)
        raw_bvals: list[float] = []
        bvals = []
        for b in self.active:
            v = brick_value(b, x, c) * float(b.get("polarity", 1.0))
            raw_bvals.append(v)
            bvals.append(v * float(b.get("conf", 0.5)))
        c.add(max(0, len(bvals) - 1))
        bmix = sum(bvals) / max(1.0, sum(abs(float(b.get("conf", 0.5)))
                                         for b in self.active))
        c.add(3)
        cvals = []
        for cr in self.circuits:
            ia, ib = cr.get("pair", [0, 0])[:2]
            if ia < len(bvals) and ib < len(bvals):
                cvals.append(circuit_value(bvals[ia], bvals[ib], cr.get("op", "and"), c)
                             * float(cr.get("conf", 0.5)))
        c.add(max(0, len(cvals) - 1))
        cmix = sum(cvals) / max(1.0, len(cvals))
        c.add(3)
        boost = self.g["surprise_gain"] * self.surprise
        c.add(2)
        vals = x[self.novel_idx]
        dev = np.abs(vals - self.normal_center)
        sd = np.sqrt(np.maximum(self.normal_m2 / max(1, self.normal_n - 1), 1e-4))
        novelty = float(np.mean(dev / (sd + 0.1)))
        self.last_novelty = novelty
        c.add(4 * len(vals) + 3)
        boost += self.g["novelty_gain"] * max(0.0, novelty - 0.6)
        boost = _clamp(boost, 0.0, MAX_BOOST)
        c.add(3)
        z2 = z + self.g["brick_gain"] * bmix + self.g["circuit_gain"] * cmix + boost
        c.add(4)
        self.last_z = z2
        self.last_brick = raw_bvals + [0.0] * (MAX_BRICKS - len(self.active))
        self.last_circuit = cvals + [0.0] * (MAX_CIRCUITS - len(cvals))
        return _sigmoid(z2, c)

    def observe(self, x: np.ndarray, y: int, family: str,
                c: FLOPCounter) -> None:
        """Consolidate the observed label with poisoning-safe bounds."""
        p = _sigmoid(self.last_z, c)
        wt = self.g["pos_weight"] if y else 1.0
        g = wt * (p - float(y))
        lr = self.g["learn_rate"]
        for j in range(self.d):
            step = _clamp(-lr * g * x[j], -MAX_PARAM_STEP, MAX_PARAM_STEP)
            self.w[j] = _clamp(self.w[j] + step, -MAX_WEIGHT, MAX_WEIGHT)
        if self.base_dim < self.d:
            self.w[self.base_dim:] = 0.0
        self.b = _clamp(self.b - _clamp(lr * g, -MAX_PARAM_STEP, MAX_PARAM_STEP),
                        -MAX_BIAS, MAX_BIAS)
        c.add(3 * self.d + 2)
        miss = 1.0 if (p >= 0.5) != bool(y) else 0.0
        target_surprise = 0.90 * self.surprise + 0.10 * miss
        jump = target_surprise - self.surprise
        self.surprise = (self.surprise + _clamp(jump, -MAX_SURPRISE_STEP,
                                               MAX_SURPRISE_STEP)
                         if abs(jump) > MAX_SURPRISE_STEP else target_surprise)
        self.attack_ema = 0.98 * self.attack_ema + 0.02 * float(y)
        self.since_attack = 0 if y else self.since_attack + 1
        c.add(9)
        if not y and self.normal_n < MAX_NORMAL_N:
            self.normal_n += 1
            vals = x[self.novel_idx]
            delta = vals - self.normal_center
            self.normal_center = _clamp(self.normal_center + delta / self.normal_n,
                                        -1.0, 1.0)
            self.normal_m2 = _clamp(
                self.normal_m2 + delta * (vals - self.normal_center),
                0.0, MAX_M2_FACTOR * self.normal_n)
            c.add(5 * len(vals) + 2)

        bvals = [brick_value(b, x) * float(b.get("polarity", 1.0))
                 for b in self.active]
        for b, v in zip(self.active, bvals):
            conf = float(b.get("conf", 0.5))
            if y and v > 0.15:
                conf += self.g["conf_up"]
            elif y and v <= 0.05:
                conf -= self.g["conf_down"]
            elif not y and v > 0.35:
                conf -= self.g["conf_down"]
            conf = max(0.25, min(1.0, conf - self.g["decay"]))
            b["conf"] = conf
            b["last_seen"] = self.t
            if y and v > 0.15 and family not in b.get("families", []):
                b.setdefault("families", []).append(family)
        c.add(8 * len(self.active))

        if family not in self.family_memory and len(self.family_memory) >= MAX_FAMILIES:
            oldest = min(self.family_memory.items(),
                         key=lambda kv: int(kv[1].get("last", 0)))[0]
            del self.family_memory[oldest]
        mem = self.family_memory.setdefault(family, {"n": 0, "alerts": 0, "last": 0})
        mem["n"] = int(mem.get("n", 0)) + 1
        mem["alerts"] = int(mem.get("alerts", 0)) + int(p >= self.g["alarm"])
        mem["last"] = self.t
        c.add(6)

        self.last_x = x.copy()
        self.t += 1
        if self.auto_block_enabled:
            self.sleep_consolidate(family)
        if (self.surprise > self.g["spawn_surprise"]
                or (y and mem["n"] <= 2)):
            self._spawn(x, y, family)
        if self.t % int(self.g["rebuild_every"]) == 0:
            self._rebuild_active()
        if self.t % int(self.g["rewire_every"]) == 0:
            self._rewire()

    def decide_route(self, score: float, surprise: float,
                     strict_threshold: float, escalation_score: float,
                     escalation_surprise: float) -> tuple[int, str]:
        """Classify one pre-label event into the offline-first three-way route.

        Local pass / local auto-block need no external service; only the
        unresolved escalation band is ever written to the analyst queue. The
        crystallised fast-path flag comes from this agent's own predict state,
        never from the event's label or family.
        """
        return route_event(score, surprise, strict_threshold,
                           escalation_score, escalation_surprise,
                           crystallized=bool(self.last_auto_block))

    def state_snapshot(self) -> dict:
        """Return a presentation-only view of active state."""
        return {
            "bricks": [{"id": b.get("id", "?"), "conf": float(b.get("conf", 0.5)),
                        "score": float(self.last_brick[i]),
                        "polarity": float(b.get("polarity", 1.0))}
                       for i, b in enumerate(self.active)],
            "circuits": [{"id": f"C{i}:{cr.get('op')}", "conf": float(cr.get("conf", 0.5)),
                          "score": float(self.last_circuit[i]),
                          "pair": list(cr.get("pair", [0, 0]))}
                         for i, cr in enumerate(self.circuits)],
            "surprise": self.surprise,
            "novelty": float(getattr(self, "last_novelty", 0.0)),
            "auto_block": [r.get("rule", r.get("family", "?")) for r in self.auto_blocks],
        }

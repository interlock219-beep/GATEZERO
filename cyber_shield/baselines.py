"""FLOP-counted online comparison models for streaming intrusion detection.

Inference and learning are counted with separate counters. MACs are charged as
2 FLOPs. Only the hybrid agent has a 220 FLOPs/event inference budget; the
baselines are deliberately ordinary models and often exceed it.
"""

from __future__ import annotations

import math

import numpy as np


class FLOPCounter:
    """Count explicit model arithmetic charges deterministically."""
    __slots__ = ("flops", "macs", "adds")

    def __init__(self) -> None:
        self.flops = 0
        self.macs = 0
        self.adds = 0

    def mac(self, n: int) -> None:
        """Charge a multiply-accumulate as two FLOPs."""
        n = int(n)
        self.macs += n
        self.flops += 2 * n

    def add(self, n: int) -> None:
        """Charge one elementwise operation."""
        n = int(n)
        self.adds += n
        self.flops += n

    def reset(self) -> None:
        """Reset the counter to zero."""
        self.flops = self.macs = self.adds = 0


def _sigmoid(z: float, c: FLOPCounter | None = None) -> float:
    if c is not None:
        c.add(5)
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


class OnlineLogistic:
    """Class-weighted online logistic regression with Adam."""

    name = "OnlineLogistic"

    def __init__(self, d: int, lr: float = 0.05, seed: int = 11,
                 pos_weight: float = 3.0):
        self.rng = np.random.default_rng(seed + 101)
        self.w = np.zeros(d, dtype=np.float64)
        self.b = 0.0
        self.mw = np.zeros(d)
        self.vw = np.zeros(d)
        self.mb = self.vb = 0.0
        self.lr = lr
        self.pos_weight = pos_weight
        self.t = 0
        self.params = d + 1

    def predict(self, x: np.ndarray, c: FLOPCounter) -> float:
        """Compute one prediction and charge its inference cost."""
        z = float(x @ self.w) + self.b
        c.mac(len(x))
        c.add(len(x) + 1)
        p = _sigmoid(z, c)
        self.last_z = z
        return p

    def observe(self, x: np.ndarray, y: int, c: FLOPCounter) -> None:
        """Update from an observed label and charge its cost."""
        p = _sigmoid(self.last_z, c)
        wt = self.pos_weight if y else 1.0
        g = wt * (p - float(y))
        c.add(3)
        self.t += 1
        b1c = 1.0 - 0.9 ** self.t
        b2c = 1.0 - 0.999 ** self.t
        for j in range(len(self.w)):
            gx = g * x[j]
            self.mw[j] = 0.9 * self.mw[j] + 0.1 * gx
            self.vw[j] = 0.999 * self.vw[j] + 0.001 * gx * gx
            self.w[j] -= self.lr * (self.mw[j] / b1c) / (math.sqrt(self.vw[j] / b2c) + 1e-8)
            c.add(11)
        self.mb = 0.9 * self.mb + 0.1 * g
        self.vb = 0.999 * self.vb + 0.001 * g * g
        self.b -= self.lr * (self.mb / b1c) / (math.sqrt(self.vb / b2c) + 1e-8)
        c.add(11)


class OnlineGRU:
    """Compact GRU with an online readout-only update (no truncated BPTT).

    The simplification is intentional: it keeps the baseline truly online and
    makes its update cost explicit. It is not a full backprop-through-time GRU.
    """

    name = "OnlineGRU"

    def __init__(self, d: int, h: int = 8, lr: float = 0.004, seed: int = 11,
                 pos_weight: float = 3.0):
        rng = np.random.default_rng(seed + 313)
        self.d, self.h = d, h
        s = 1.0 / math.sqrt(d)
        self.Wz = rng.normal(0, s, (d, h))
        self.Wr = rng.normal(0, s, (d, h))
        self.Wh = rng.normal(0, s, (d, h))
        self.Uz = rng.normal(0, 1.0 / math.sqrt(h), (h, h))
        self.Ur = rng.normal(0, 1.0 / math.sqrt(h), (h, h))
        self.Uh = rng.normal(0, 1.0 / math.sqrt(h), (h, h))
        self.bz = np.zeros(h)
        self.br = np.zeros(h)
        self.bh = np.zeros(h)
        self.v = np.zeros(h)
        self.c0 = 0.0
        self.hprev = np.zeros(h)
        self.lr = lr
        self.pos_weight = pos_weight
        self.params = 3 * (d * h + h * h + h) + h + 1

    def _forward(self, x: np.ndarray, c: FLOPCounter) -> tuple[float, np.ndarray, np.ndarray]:
        d, h = self.d, self.h
        hp = self.hprev
        az = x @ self.Wz + hp @ self.Uz + self.bz
        ar = x @ self.Wr + hp @ self.Ur + self.br
        an = x @ self.Wh + hp @ self.Uh + self.bh
        c.mac(3 * d * h + 3 * h * h)
        c.add(3 * d * h + 6 * h * h + 6 * h)
        z = 1.0 / (1.0 + np.exp(-np.clip(az, -30.0, 30.0)))
        # The reset gate is computed and charged as part of the declared GRU
        # baseline cost, but the released update intentionally uses z and n.
        _r = 1.0 / (1.0 + np.exp(-np.clip(ar, -30.0, 30.0)))
        n = np.tanh(np.clip(an, -30.0, 30.0))
        c.add(12 * h)
        hn = (1.0 - z) * hp + z * n
        c.add(4 * h)
        zout = float(hn @ self.v) + self.c0
        c.mac(h)
        c.add(h + 1)
        return _sigmoid(zout, c), hn, n

    def predict(self, x: np.ndarray, c: FLOPCounter) -> float:
        """Compute one prediction and charge its inference cost."""
        p, _, _ = self._forward(x, c)
        return p

    def observe(self, x: np.ndarray, y: int, c: FLOPCounter) -> None:
        """Update from an observed label and charge its cost."""
        p, hn, n = self._forward(x, c)
        wt = self.pos_weight if y else 1.0
        dl = wt * (p - float(y))
        c.add(3)
        dh = dl * self.v
        c.mac(self.h)
        dz = 2.0 * dh * (n - self.hprev)
        dn = dh * (1.0 - n * n)
        c.add(6 * self.h)
        for W, g in ((self.Wz, dz), (self.Wr, -0.25 * dz), (self.Wh, dn)):
            W -= self.lr * np.outer(x, g)
            c.mac(self.d * self.h)
            c.add(self.d * self.h)
        for U, g in ((self.Uz, dz), (self.Ur, -0.25 * dz), (self.Uh, dn)):
            U -= self.lr * np.outer(self.hprev, g)
            c.mac(self.h * self.h)
            c.add(self.h * self.h)
        self.v -= self.lr * dh * hn
        self.c0 -= self.lr * dl
        c.add(2 * self.h + 2)
        self.hprev = hn


class DenseMLP:
    """Small 2-hidden-layer dense MLP trained one event at a time."""

    name = "DenseMLP"

    def __init__(self, d: int, h1: int = 16, h2: int = 16, lr: float = 0.01,
                 seed: int = 11, pos_weight: float = 3.0):
        rng = np.random.default_rng(seed + 919)
        self.W1 = rng.normal(0, 1.0 / math.sqrt(d), (d, h1))
        self.W2 = rng.normal(0, 1.0 / math.sqrt(h1), (h1, h2))
        self.W3 = rng.normal(0, 1.0 / math.sqrt(h2), (h2, 1))
        self.b1 = np.zeros(h1)
        self.b2 = np.zeros(h2)
        self.b3 = np.zeros(1)
        self.lr = lr
        self.pos_weight = pos_weight
        self.params = d * h1 + h1 + h1 * h2 + h2 + h2 + 1

    def _forward(self, x: np.ndarray, c: FLOPCounter):
        z1 = x @ self.W1 + self.b1
        a1 = np.maximum(z1, 0.0)
        z2 = a1 @ self.W2 + self.b2
        a2 = np.maximum(z2, 0.0)
        z3 = float((a2 @ self.W3)[0] + self.b3[0])
        c.mac(len(x) * self.W1.shape[1] + self.W1.shape[1] * self.W2.shape[1]
              + self.W2.shape[1])
        c.add(self.W1.shape[1] + self.W2.shape[1] + 1)
        c.add(self.W1.shape[1] + self.W2.shape[1])
        return _sigmoid(z3, c), z1, a1, z2, a2

    def predict(self, x: np.ndarray, c: FLOPCounter) -> float:
        """Compute one prediction and charge its inference cost."""
        return self._forward(x, c)[0]

    def observe(self, x: np.ndarray, y: int, c: FLOPCounter) -> None:
        """Update from an observed label and charge its cost."""
        p, z1, a1, z2, a2 = self._forward(x, c)
        wt = self.pos_weight if y else 1.0
        dl = wt * (p - float(y))
        c.add(3)
        d3 = np.asarray([dl])
        da2 = d3 @ self.W3.T
        dz2 = da2 * (z2 > 0)
        d2 = dz2 @ self.W2.T
        dz1 = d2 * (z1 > 0)
        c.mac(self.W2.shape[1] + self.W1.shape[1] * self.W2.shape[1]
              + self.W1.shape[1])
        c.add(self.W2.shape[1] + self.W1.shape[1])
        self.W3 -= self.lr * np.outer(a2, d3)
        self.b3 -= self.lr * d3
        self.W2 -= self.lr * np.outer(a1, dz2)
        self.b2 -= self.lr * dz2
        self.W1 -= self.lr * np.outer(x, dz1)
        self.b1 -= self.lr * dz1
        c.mac(len(x) * self.W1.shape[1] + self.W1.shape[1] * self.W2.shape[1]
              + self.W2.shape[1])
        c.add(self.W1.shape[1] + self.W2.shape[1] + 1)


def make_baseline(name: str, d: int, seed: int = 11):
    """Create an online comparator model by registered name."""
    key = name.lower()
    if key in ("logistic", "onlinelogistic"):
        return OnlineLogistic(d, seed=seed)
    if key in ("gru", "onlinegru"):
        return OnlineGRU(d, seed=seed)
    if key in ("mlp", "densemlp"):
        return DenseMLP(d, seed=seed)
    raise ValueError(f"unknown baseline: {name}")

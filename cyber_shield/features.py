"""Streaming NSL-KDD validation and causal event encoding.

The encoder is fit on the train split only (data/feature_spec.json). Every
event is encoded independently from its own row, so prediction at event i never
sees event i's label and never sees a later row. The loader is row-by-row;
no full-file load occurs.
"""

from __future__ import annotations

import csv
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import numpy as np

HERE = Path(__file__).resolve().parent
DEFAULT_SPEC = HERE / "data" / "feature_spec.json"
CAT_COLS = ("protocol_type", "service", "flag")
LABEL_COLS = {"label", "attack_family", "difficulty"}
MAX_FAMILY_CHARS = 120
MAX_CSV_BYTES = 128 * 1024 * 1024
MAX_LINE_CHARS = 16_384
MAX_COLUMNS = 256
# GateZero Lite hard cap. The loaders enforce this directly; there is no
# edition flag or caller-supplied override that can raise it.
MAX_ROWS = 5_000
MAX_CHUNK = 8_192
MAX_COUNT_ROWS = 2_000_000
MAX_OUTPUT_PATH_CHARS = 512
DEVICE_NAMES = {"NUL", "CON", "PRN", "AUX",
                *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10))}
CORE_SOURCES = {p.resolve() for p in HERE.glob("*.py")}


def _safe_name(path: Path | str) -> str:
    """Basename only, so error text never leaks a personal absolute path."""
    return Path(path).name or "stream.csv"


def _assert_no_symlinks(path: Path) -> None:
    """Reject symlinks anywhere in the path, including broken links."""
    for part in (path.absolute(), *path.absolute().parents):
        if part.is_symlink():
            raise ValueError(f"{_safe_name(path)}: symlink components are not allowed")


def _reject_unsafe_components(path: Path, where: str) -> None:
    """Reject traversal segments and reserved device names portably."""
    if ".." in path.parts:
        raise ValueError(f"{where}: directory traversal is not allowed")
    if any(part.split(".")[0].upper() in DEVICE_NAMES for part in path.parts):
        raise ValueError(f"{where}: special device paths are not allowed")


def _check_input_file(path: Path) -> None:
    """Apply the shared size/symlink/traversal/device limits to input paths."""
    _assert_no_symlinks(path)
    _reject_unsafe_components(path, _safe_name(path))
    if not path.is_file():
        raise ValueError(f"{_safe_name(path)}: not a regular file")
    size = path.stat().st_size
    if size > MAX_CSV_BYTES:
        raise ValueError(f"{_safe_name(path)}: file too large ({size:,} bytes)")


def _check_output_file(value: Path | str, label: str,
                       root: Path = HERE) -> Path:
    """Return a resolved output path confined to root, or fail cleanly."""
    raw = Path(str(value))
    text = str(raw)
    if not text.strip() or len(text) > MAX_OUTPUT_PATH_CHARS:
        raise ValueError(f"{label}: invalid output path length")
    _reject_unsafe_components(raw, label)
    _assert_no_symlinks(raw)
    resolved = raw.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise ValueError(f"{label}: output must stay inside {root.name}/") from None
    if resolved.suffix.lower() in {".py", ".pyc"} or resolved in CORE_SOURCES:
        raise ValueError(f"{label}: cannot overwrite Python source files")
    if resolved.is_dir():
        raise ValueError(f"{label}: output path is a directory")
    return resolved


def _safe_output_dir(value: Path | str | None, root: Path = HERE) -> Path:
    """Validate and create a package-local output directory."""
    if value is None:
        return root
    resolved = _check_output_file(value, "out", root)
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def _safe_output(value: Path | str, label: str, root: Path = HERE) -> Path:
    """Validate an output file path and create its parent directory."""
    resolved = _check_output_file(value, label, root)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def _bounded_limit(max_rows: int | None) -> int:
    if max_rows is None:
        return MAX_ROWS
    if isinstance(max_rows, bool) or not isinstance(max_rows, int):
        raise ValueError("max-rows must be a positive integer")
    if not 1 <= max_rows <= MAX_ROWS:
        raise ValueError(f"max-rows must be between 1 and {MAX_ROWS:,}")
    return max_rows


class _BoundedLineIterator:
    """Yield whole lines while refusing to buffer a memory-bomb row."""

    def __init__(self, fh, where: str):
        self.fh = fh
        self.where = where
        self.max = MAX_LINE_CHARS

    def __iter__(self) -> "_BoundedLineIterator":
        return self

    def __next__(self) -> str:
        line = self.fh.readline(self.max + 2)
        if not line:
            raise StopIteration
        if len(line.rstrip("\r\n")) > self.max:
            raise ValueError(f"{self.where}: line exceeds {self.max:,} characters")
        return line


def _check_family(family: str, where: str) -> str:
    if not family or len(family) > MAX_FAMILY_CHARS:
        raise ValueError(f"{where}: invalid attack_family length")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in family):
        raise ValueError(f"{where}: control character in attack_family")
    return family


@dataclass(frozen=True)
class Event:
    """One encoded event with causal label metadata."""
    seq: int
    x: np.ndarray
    y: int
    family: str
    difficulty: int


class EventStream:
    """Bounded streaming encoder fitted on train data only."""
    def __init__(self, spec_path: Path | str = DEFAULT_SPEC):
        self.spec = json.loads(Path(spec_path).read_text(encoding="utf-8"))
        self.numeric = list(self.spec["numeric"])
        self.scale = self.spec["scale"]
        self.vocab = {c: list(v) for c, v in self.spec["vocab"].items()}
        self.index: dict[str, int] = {}
        pos = 0
        for c in self.numeric:
            self.index[c] = pos
            pos += 1
        self.cat_start = {}
        for c in CAT_COLS:
            self.cat_start[c] = pos
            pos += len(self.vocab[c]) + 1
        self.dim = pos

    def encode(self, row: dict[str, str]) -> np.ndarray:
        """Encode one row without reading labels or later rows."""
        x = np.zeros(self.dim, dtype=np.float64)
        for c in self.numeric:
            raw = float(row[c])
            if not math.isfinite(raw):
                raise ValueError(f"non-finite numeric {c}")
            if self.scale[c]["log"]:
                raw = math.log1p(max(0.0, raw))
            z = (raw - self.scale[c]["mean"]) / self.scale[c]["std"]
            x[self.index[c]] = math.tanh(max(-4.0, min(4.0, z)))
        for c in CAT_COLS:
            key = str(row[c]).strip().lower()
            words = self.vocab[c]
            j = words.index(key) if key in words else len(words)
            x[self.cat_start[c] + j] = 1.0
        return x

    def _header_map(self, path: Path) -> tuple[list[str], dict[str, int]]:
        _check_input_file(path)
        with path.open("r", encoding="utf-8", newline="") as fh:
            lines = _BoundedLineIterator(fh, f"{_safe_name(path)}:header")
            header = next(csv.reader(lines), None)
        if not header:
            raise ValueError(f"{_safe_name(path)}: empty file")
        if len(header) > MAX_COLUMNS:
            raise ValueError(f"{_safe_name(path)}: too many columns ({len(header)})")
        h = [c.strip().lower() for c in header]
        need = set(self.numeric) | set(CAT_COLS) | LABEL_COLS | {"seq"}
        missing = sorted(need - set(h))
        if missing:
            raise ValueError(f"{_safe_name(path)}: missing columns {missing}")
        duplicates = sorted({c for c in h if h.count(c) > 1})
        if duplicates:
            raise ValueError(f"{_safe_name(path)}: duplicate columns {duplicates}")
        return h, {c: i for i, c in enumerate(h)}

    def validate(self, path: Path | str, max_rows: int | None = None) -> dict:
        """Validate a bounded stream and collect ordering/label statistics."""
        path = Path(path)
        limit = _bounded_limit(max_rows)
        header, idx = self._header_map(path)
        last_seq = -1
        n = 0
        labels = {"normal": 0, "attack": 0}
        families: dict[str, int] = {}
        with path.open("r", encoding="utf-8", newline="") as fh:
            lines = _BoundedLineIterator(fh, _safe_name(path))
            r = csv.reader(lines)
            next(r)
            for line, row in enumerate(r, start=2):
                where = f"{_safe_name(path)}:{line}"
                if len(row) > MAX_COLUMNS or len(row) != len(header):
                    raise ValueError(f"{where}: {len(row)} columns, expected {len(header)}")
                try:
                    seq = int(row[idx["seq"]])
                    y = int(row[idx["label"]])
                    int(row[idx["difficulty"]])  # validate, but never score on it
                    fam = _check_family(row[idx["attack_family"]].strip().lower(), where)
                    x = self.encode({k: row[i] for k, i in idx.items()})
                except (ValueError, TypeError, IndexError) as e:
                    raise ValueError(f"{where}: bad row: {e}") from e
                if seq <= last_seq:
                    raise ValueError(f"{where}: non-monotonic seq {seq} <= {last_seq}")
                if y not in (0, 1) or len(x) != self.dim:
                    raise ValueError(f"{where}: invalid label/encoding")
                if not all(math.isfinite(v) for v in x):
                    raise ValueError(f"{where}: non-finite encoded event")
                last_seq = seq
                labels["attack" if y else "normal"] += 1
                families[fam] = families.get(fam, 0) + 1
                n += 1
                if n >= limit:
                    break
        if n < 100:
            raise ValueError(f"{_safe_name(path)}: fewer than 100 valid events")
        return {"path": _safe_name(path), "rows": n, "labels": labels,
                "families": families, "first_seq": 1, "last_seq": last_seq,
                "dim": self.dim}

    def iter_events(self, path: Path | str, chunk_size: int = 8192,
                    max_rows: int | None = None) -> Iterator[list[Event]]:
        """Yield bounded chunks of causally encoded events."""
        path = Path(path)
        limit = _bounded_limit(max_rows)
        if (isinstance(chunk_size, bool) or not isinstance(chunk_size, int)
                or not 1 <= chunk_size <= MAX_CHUNK):
            raise ValueError(f"chunk-size must be between 1 and {MAX_CHUNK:,}")
        header, idx = self._header_map(path)
        chunk: list[Event] = []
        last_seq = -1
        n = 0
        with path.open("r", encoding="utf-8", newline="") as fh:
            lines = _BoundedLineIterator(fh, _safe_name(path))
            r = csv.reader(lines)
            next(r)
            for line, row in enumerate(r, start=2):
                where = f"{_safe_name(path)}:{line}"
                if len(row) > MAX_COLUMNS or len(row) != len(header):
                    raise ValueError(f"{where}: bad column count")
                try:
                    seq = int(row[idx["seq"]])
                    y = int(row[idx["label"]])
                    fam = _check_family(row[idx["attack_family"]].strip().lower(), where)
                    diff = int(row[idx["difficulty"]])
                    x = self.encode({k: row[i] for k, i in idx.items()})
                except (ValueError, TypeError, IndexError) as e:
                    raise ValueError(f"{where}: bad row: {e}") from e
                if seq <= last_seq or y not in (0, 1):
                    raise ValueError(f"{where}: invalid stream order/label")
                if not all(math.isfinite(v) for v in x):
                    raise ValueError(f"{where}: non-finite encoded event")
                chunk.append(Event(seq, x, y, fam, diff))
                last_seq = seq
                n += 1
                if len(chunk) >= chunk_size:
                    yield chunk
                    chunk = []
                if n >= limit:
                    break
        if chunk:
            yield chunk

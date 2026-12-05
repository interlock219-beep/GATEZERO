"""Causal, bounded adapter for real Nginx/Apache/JSONL/HTTP-CSV traffic.

Parsing is done with deterministic scanners and substring checks only: there
are no regular expressions in this module, so no ReDoS surface is introduced.
Every rolling value is computed from the current row and earlier rows only; a
row is never revised after its score is produced.
"""

from __future__ import annotations

import csv
import json
import math
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import numpy as np

import features

HERE = Path(__file__).resolve().parent
MAX_FILE_BYTES = features.MAX_CSV_BYTES
MAX_LINE_CHARS = features.MAX_LINE_CHARS
MAX_COLUMNS = features.MAX_COLUMNS
MAX_ROWS = features.MAX_ROWS
MAX_CHUNK = features.MAX_CHUNK
MAX_TEXT = 4096
MAX_TRACKED_IPS = 4096
MAX_HISTORY = 64
WINDOW_SECONDS = 60.0

TRAVERSAL_MARKERS = ("../", "..\\", "%2e%2e", "..%2f", "%2f..")
SCANNER_MARKERS = ("wp-login.php", "phpmyadmin", "/.git/", "/admin/",
                   "/etc/passwd", "/cgi-bin/", "phpinfo.php", "xmlrpc.php",
                   "/.env", "/actuator", "cmd.exe", "shell?")
SQLI_MARKERS = ("union select", "' or ", " or 1=1", "sleep(", "benchmark(",
                "information_schema", "-- ", "%27", "0x3a3a")

FIELD_KEYS = {
    "timestamp": ("timestamp", "datetime", "time", "ts", "date",
                  "edgeStartTimestamp"),
    "ip": ("client_ip", "ip", "remote_addr", "clientip", "remoteip",
           "ClientIP", "source_ip", "src_ip"),
    "request": ("request", "request_line", "ClientRequestURI", "uri"),
    "uri": ("uri", "path", "url", "request_uri", "ClientRequestURI",
            "ClientRequestPath"),
    "query": ("query", "query_string", "args", "ClientRequestQuery"),
    "method": ("method", "request_method", "ClientRequestMethod"),
    "protocol": ("protocol", "request_protocol", "http_version",
                 "ClientRequestProtocol"),
    "status": ("status", "status_code", "response_status", "EdgeResponseStatus",
               "OriginResponseStatus", "code"),
    "request_bytes": ("request_bytes", "request_length", "body_bytes_sent",
                      "ClientRequestBytes", "bytes_in"),
    "response_bytes": ("response_bytes", "bytes", "body_bytes_sent",
                       "EdgeResponseBytes", "BytesSent", "bytes_out"),
    "size": ("size", "bytes", "body_bytes_sent", "EdgeResponseBytes",
             "BytesSent", "bytes_out"),
    "user_agent": ("user_agent", "useragent", "http_user_agent",
                   "ClientRequestUserAgent", "ua"),
    "referer": ("referer", "referrer", "http_referer"),
    "label": ("label", "class", "observed_label"),
    "family": ("attack_family", "family", "attack_cat", "category"),
}


@dataclass(frozen=True)
class WebEvent:
    """Event compatible with the hybrid agent, plus safe display metadata."""

    seq: int
    x: np.ndarray
    y: int
    family: str
    difficulty: int
    ip: str
    method: str
    uri: str
    status: int
    labeled: bool


class _IPState:
    __slots__ = ("times", "statuses", "paths", "path_counts", "status_counts",
                 "total", "error_streak", "five_streak", "size_ema", "last_ts")

    def __init__(self) -> None:
        self.times: deque[float] = deque()
        self.statuses: deque[int] = deque()
        self.paths: deque[str] = deque()
        self.path_counts: dict[str, int] = {}
        self.status_counts: dict[int, int] = {}
        self.total = 0
        self.error_streak = 0
        self.five_streak = 0
        self.size_ema = 0.0
        self.last_ts: float | None = None


def _safe_name(path: Path | str) -> str:
    return features._safe_name(path)


def _norm_key(key: object) -> str:
    return "".join(ch for ch in str(key).lower() if ch.isalnum())


def _as_text(value: object, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        text = json.dumps(value, separators=(",", ":"), sort_keys=True)
    else:
        text = str(value)
    text = "".join(ch for ch in text if ch.isprintable() or ch == "\t")
    return text[:limit]


def _int_or(value: object, default: int = 0) -> int:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return int(max(-1.0, min(1_000_000.0, number)))


def _float_or(value: object, default: float = 0.0) -> float:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return max(0.0, min(1e12, number))


def _pick(normalised: dict[str, object], key: str) -> object:
    for variant in FIELD_KEYS[key]:
        if _norm_key(variant) in normalised:
            return normalised[_norm_key(variant)]
    return None


def _parse_time(value: object) -> float | None:
    text = _as_text(value, 96).strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return float(parsed.timestamp())
    except (OverflowError, OSError):
        return None


def _take_token(line: str, pos: int) -> tuple[str, int]:
    length = len(line)
    while pos < length and line[pos].isspace():
        pos += 1
    start = pos
    while pos < length and not line[pos].isspace():
        pos += 1
    return line[start:pos], pos


def _take_quoted(line: str, pos: int) -> tuple[str, int]:
    length = len(line)
    while pos < length and line[pos].isspace():
        pos += 1
    if pos >= length or line[pos] != '"':
        raise ValueError("bad combined log: expected quoted field")
    pos += 1
    chars: list[str] = []
    while pos < length:
        ch = line[pos]
        if ch == "\\" and pos + 1 < length:
            chars.append(line[pos + 1])
            pos += 2
            continue
        if ch == '"':
            return "".join(chars)[:MAX_TEXT], pos + 1
        chars.append(ch)
        pos += 1
    raise ValueError("bad combined log: unterminated quoted field")


def _parse_combined(line: str) -> dict[str, object]:
    ip, pos = _take_token(line, 0)
    _ident, pos = _take_token(line, pos)
    _user, pos = _take_token(line, pos)
    while pos < len(line) and line[pos].isspace():
        pos += 1
    if pos >= len(line) or line[pos] != "[":
        raise ValueError("bad combined log: missing timestamp")
    end = line.find("]", pos + 1)
    if end <= pos:
        raise ValueError("bad combined log: unterminated timestamp")
    timestamp = line[pos + 1:end]
    pos = end + 1
    request, pos = _take_quoted(line, pos)
    status, pos = _take_token(line, pos)
    size, pos = _take_token(line, pos)
    referer, pos = _take_quoted(line, pos)
    agent, pos = _take_quoted(line, pos)
    parts = request.split(" ", 2)
    method = parts[0] if parts else "-"
    uri = parts[1] if len(parts) > 1 else "-"
    protocol = parts[2] if len(parts) > 2 else "HTTP/1.1"
    path, _, query = uri.partition("?")
    return {
        "timestamp": timestamp,
        "ip": ip,
        "method": method,
        "uri": path,
        "query": query,
        "protocol": protocol,
        "status": status,
        "request_bytes": "0",
        "response_bytes": size,
        "user_agent": agent,
        "referer": referer,
    }


def _normalise(raw: dict[str, object]) -> dict[str, object]:
    if len(raw) > MAX_COLUMNS:
        raise ValueError(f"row has {len(raw)} columns, maximum {MAX_COLUMNS}")
    return {_norm_key(k): v for k, v in raw.items() if isinstance(k, str)}


def _record_from_json(line: str) -> dict[str, object]:
    raw = json.loads(line)
    if not isinstance(raw, dict):
        raise ValueError("JSONL row must be an object")
    norm = _normalise(raw)
    request = _as_text(_pick(norm, "request"))
    uri = _as_text(_pick(norm, "uri"))
    method = _as_text(_pick(norm, "method"))
    protocol = _as_text(_pick(norm, "protocol"))
    if request and " " in request:
        parts = request.split(" ", 2)
        method = method or parts[0]
        uri = uri or (parts[1] if len(parts) > 1 else "-")
        protocol = protocol or (parts[2] if len(parts) > 2 else "HTTP/1.1")
    path, _, inline_query = uri.partition("?")
    query = _as_text(_pick(norm, "query")) or inline_query
    status = _pick(norm, "status")
    if status is None:
        status = _pick(norm, "response_status")
    return {
        "timestamp": _pick(norm, "timestamp"),
        "ip": _as_text(_pick(norm, "ip")),
        "method": method or "-",
        "uri": path or "-",
        "query": query,
        "protocol": protocol or "HTTP/1.1",
        "status": status,
        "request_bytes": _pick(norm, "request_bytes"),
        "response_bytes": (_pick(norm, "response_bytes")
                           if _pick(norm, "response_bytes") is not None
                           else _pick(norm, "request_bytes")),
        "user_agent": _as_text(_pick(norm, "user_agent")),
        "referer": _as_text(_pick(norm, "referer")),
        "label": _pick(norm, "label"),
        "family": _pick(norm, "family"),
    }


def looks_like_web_log(path: Path | str) -> bool:
    """Return True for log suffixes or CSVs carrying HTTP request columns."""
    candidate = Path(path)
    features._check_input_file(candidate)
    suffix = candidate.suffix.lower()
    if suffix in (".log", ".txt", ".jsonl"):
        return True
    if suffix != ".csv":
        return False
    with candidate.open("r", encoding="utf-8", newline="") as fh:
        header = next(csv.reader(features._BoundedLineIterator(
            fh, f"{_safe_name(candidate)}:header")), None)
    if not header:
        return False
    keys = {_norm_key(c) for c in header}
    wanted = {_norm_key(v) for key in ("status", "uri", "request", "ip")
              for v in FIELD_KEYS[key]}
    return bool(wanted.intersection(keys))


def detect_format(path: Path | str) -> str:
    """Detect a supported format without reading more than one bounded line."""
    candidate = Path(path)
    features._check_input_file(candidate)
    suffix = candidate.suffix.lower()
    if suffix == ".jsonl":
        return "jsonl"
    if suffix == ".csv":
        return "csv"
    with candidate.open("r", encoding="utf-8", newline="") as fh:
        first = next(features._BoundedLineIterator(
            fh, f"{_safe_name(candidate)}:header"), "")
    stripped = first.lstrip()
    if stripped.startswith("{"):
        return "jsonl"
    if "[" in stripped and '"' in stripped:
        return "combined"
    if "," in stripped:
        return "csv"
    raise ValueError(f"{_safe_name(candidate)}: unsupported web log format")


def _anomaly_flags(uri: str, query: str, agent: str) -> tuple[int, int, int]:
    text = (uri + " " + query + " " + agent).lower()[:MAX_TEXT * 3]
    traversal = int(any(marker in text for marker in TRAVERSAL_MARKERS))
    scanner = int(any(marker in text for marker in SCANNER_MARKERS))
    sqli = int(any(marker in text for marker in SQLI_MARKERS))
    return traversal, scanner, sqli


def _flag_for_status(status: int) -> str:
    if 500 <= status <= 599:
        return "s0"
    if status in (408, 499):
        return "rstr"
    if 400 <= status <= 499:
        return "rej"
    if 300 <= status <= 399:
        return "s1"
    return "sf"


def _explicit_label(record: dict[str, object]) -> tuple[int, str, bool]:
    raw_label = record.get("label")
    raw_family = record.get("family")
    if raw_label is None and raw_family is None:
        return 0, "unlabeled", False
    label_text = _as_text(raw_label, 120).strip().lower()
    family_text = _as_text(raw_family, MAX_TEXT).strip().lower()
    if label_text in ("0", "normal", "benign"):
        y = 0
    elif label_text in ("1", "attack", "anomaly", "malicious"):
        y = 1
    else:
        y = 0 if not family_text or family_text == "normal" else 1
    if not family_text:
        family_text = "normal" if y == 0 else "attack"
    family = "_".join(family_text.split())[:features.MAX_FAMILY_CHARS]
    return y, features._check_family(family, "attack_family"), True


class WebLogAdapter:
    """Convert real web logs into bounded, causal model events."""

    def __init__(self, spec_path: Path | str | None = None):
        self.es = (features.EventStream() if spec_path is None
                   else features.EventStream(spec_path))
        self.format = "unknown"
        self._states: OrderedDict[str, _IPState] = OrderedDict()

    def _reset(self) -> None:
        self._states.clear()

    def _state(self, ip: str) -> _IPState:
        text = _as_text(ip, 256) or "unknown"
        state = self._states.get(text)
        if state is None:
            if len(self._states) >= MAX_TRACKED_IPS:
                self._states.popitem(last=False)
            state = _IPState()
            self._states[text] = state
        else:
            self._states.move_to_end(text)
        return state

    def _iter_records(self, path: Path, fmt: str) -> Iterator[dict[str, object]]:
        with path.open("r", encoding="utf-8", newline="") as fh:
            lines = features._BoundedLineIterator(fh, _safe_name(path))
            if fmt == "csv":
                reader = csv.reader(lines)
                header = next(reader, None)
                if not header:
                    raise ValueError(f"{_safe_name(path)}: empty CSV")
                if len(header) > MAX_COLUMNS:
                    raise ValueError(f"{_safe_name(path)}: too many columns")
                keys = [_norm_key(c) for c in header]
                if len(set(keys)) != len(keys):
                    raise ValueError(f"{_safe_name(path)}: duplicate CSV columns")
                needed = {"status", "uri"}
                if not needed.intersection(keys):
                    raise ValueError(f"{_safe_name(path)}: missing HTTP columns")
                for line, row in enumerate(reader, start=2):
                    where = f"{_safe_name(path)}:{line}"
                    if len(row) != len(header):
                        raise ValueError(f"{where}: bad column count")
                    yield {key: value for key, value in zip(keys, row)}
                return
            for line, text in enumerate(lines, start=1):
                where = f"{_safe_name(path)}:{line}"
                stripped = text.strip()
                if not stripped:
                    continue
                try:
                    if fmt == "jsonl":
                        raw = json.loads(stripped)
                        if not isinstance(raw, dict):
                            raise ValueError("JSONL row must be an object")
                        yield _record_from_json(stripped)
                    else:
                        yield _parse_combined(stripped.rstrip("\r\n"))
                except (ValueError, TypeError) as exc:
                    raise ValueError(f"{where}: bad row: {exc}") from exc

    def _encode(self, record: dict[str, object], seq: int) -> WebEvent:
        norm = _normalise(record)
        timestamp = _parse_time(_pick(norm, "timestamp"))
        ip = _as_text(_pick(norm, "ip"), 256) or "unknown"
        uri = _as_text(_pick(norm, "uri"), MAX_TEXT) or "-"
        query = _as_text(_pick(norm, "query"), MAX_TEXT)
        method = _as_text(_pick(norm, "method"), 64) or "-"
        protocol = _as_text(_pick(norm, "protocol"), 64)
        agent = _as_text(_pick(norm, "user_agent"), MAX_TEXT)
        status = _int_or(_pick(norm, "status"), 0)
        request_bytes = _float_or(_pick(norm, "request_bytes"))
        response_bytes = _float_or(_pick(norm, "response_bytes"))
        if request_bytes == 0.0 and response_bytes == 0.0:
            request_bytes = _float_or(_pick(norm, "size"))
        traversal, scanner, sqli = _anomaly_flags(uri, query, agent)
        now = timestamp if timestamp is not None else float(seq)
        state = self._state(ip)
        delta = 1.0
        if state.last_ts is not None and timestamp is not None:
            delta = max(0.0, min(86400.0, timestamp - state.last_ts))
        while state.times and now - state.times[0] > WINDOW_SECONDS:
            state.times.popleft()
            stale = state.statuses.popleft()
            state.status_counts[stale] -= 1
            if state.status_counts[stale] <= 0:
                del state.status_counts[stale]
        state.times.append(now)
        state.statuses.append(status)
        burst = len(state.times)
        total = state.total + 1
        err4 = sum(1 for value in state.statuses if 400 <= value < 500)
        err5 = sum(1 for value in state.statuses if 500 <= value < 600)
        rate4 = err4 / max(1, burst)
        rate5 = err5 / max(1, burst)
        error_streak = state.error_streak + 1 if status >= 400 else 0
        five_streak = state.five_streak + 1 if status >= 500 else 0
        size_burst = request_bytes / (state.size_ema + 1.0)
        path, _, _ = uri.partition("?")
        if len(state.paths) >= MAX_HISTORY:
            old = state.paths.popleft()
            state.path_counts[old] -= 1
            if state.path_counts[old] <= 0:
                del state.path_counts[old]
        state.paths.append(path)
        state.path_counts[path] = state.path_counts.get(path, 0) + 1
        state.status_counts[status] = state.status_counts.get(status, 0) + 1
        same_rate = state.path_counts.get(path, 0) / max(1, state.total)
        no_reply = int(status == 0 or (status >= 500 and response_bytes == 0.0))
        service = "http" if "http" in protocol.lower() or status else "other"
        proto = "udp" if "3" in protocol else "tcp"
        y, family, labeled = _explicit_label(record)
        row = {
            "seq": str(seq),
            "label": str(y),
            "attack_family": family,
            "difficulty": "0",
            "duration": f"{delta:.6f}",
            "src_bytes": f"{request_bytes:.6f}",
            "dst_bytes": f"{response_bytes:.6f}",
            "hot": str(traversal or sqli),
            "num_compromised": f"{min(1.0, error_streak / 10.0):.6f}",
            "count": str(burst),
            "srv_count": str(total),
            "serror_rate": f"{rate4:.6f}",
            "srv_serror_rate": f"{rate5:.6f}",
            "rerror_rate": str(scanner),
            "same_srv_rate": f"{min(1.0, same_rate):.6f}",
            "dst_host_count": str(len(state.paths)),
            "dst_host_srv_count": str(len(state.status_counts)),
            "dst_host_serror_rate": f"{rate5:.6f}",
            "svc_burst": str(burst),
            "udp_no_reply": str(no_reply),
            "size_burst": f"{min(1000.0, size_burst):.6f}",
            "protocol_type": proto,
            "service": service,
            "flag": _flag_for_status(status),
        }
        x = self.es.encode(row)
        state.total = total
        state.error_streak = error_streak
        state.five_streak = five_streak
        state.size_ema = 0.9 * state.size_ema + 0.1 * min(1e9, request_bytes)
        state.last_ts = now
        return WebEvent(seq, x, y, family, 0, ip, method, path, status, labeled)

    def validate(self, path: Path | str, max_rows: int | None = None) -> dict:
        """Validate a bounded web log and report causal stream statistics."""
        candidate = Path(path)
        limit = features._bounded_limit(max_rows)
        fmt = detect_format(candidate)
        self.format = fmt
        self._reset()
        last_seq = 0
        count = 0
        labels = {"normal": 0, "attack": 0}
        families: dict[str, int] = {}
        labeled_count = 0
        for chunk in self.iter_events(candidate, max_rows=limit):
            for ev in chunk:
                if ev.seq <= last_seq:
                    raise ValueError(f"{_safe_name(candidate)}: non-monotonic seq")
                if not all(math.isfinite(v) for v in ev.x):
                    raise ValueError(f"{_safe_name(candidate)}: non-finite event")
                last_seq = ev.seq
                count += 1
                labeled_count += int(ev.labeled)
                labels["attack" if ev.y else "normal"] += 1
                families[ev.family] = families.get(ev.family, 0) + 1
        if count < 100:
            raise ValueError(f"{_safe_name(candidate)}: fewer than 100 valid events")
        return {"path": _safe_name(candidate), "format": fmt, "rows": count,
                "labels": labels, "families": families, "dim": self.es.dim,
                "first_seq": 1, "last_seq": last_seq, "labeled_rows": labeled_count}

    def iter_events(self, path: Path | str, chunk_size: int = 8192,
                    max_rows: int | None = None) -> Iterator[list[WebEvent]]:
        """Yield bounded chunks of encoded web events in file order."""
        candidate = Path(path)
        limit = features._bounded_limit(max_rows)
        if (isinstance(chunk_size, bool) or not isinstance(chunk_size, int)
                or not 1 <= chunk_size <= MAX_CHUNK):
            raise ValueError(f"chunk-size must be between 1 and {MAX_CHUNK:,}")
        fmt = detect_format(candidate)
        self.format = fmt
        self._reset()
        chunk: list[WebEvent] = []
        for seq, record in enumerate(self._iter_records(candidate, fmt), start=1):
            chunk.append(self._encode(record, seq))
            if len(chunk) >= chunk_size:
                yield chunk
                chunk = []
            if seq >= limit:
                break
        if chunk:
            yield chunk

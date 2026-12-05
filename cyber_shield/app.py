"""One-click, loopback-only launcher for the offline Cyber Shield workspace.

The app binds strictly to 127.0.0.1, accepts one local log/JSONL/CSV upload,
enforces the same intake limits as the CLI, runs the existing offline model,
and then returns the generated frosted-glass workspace. No cloud, SIEM, API,
or outbound network call is made by the runtime path.
"""

from __future__ import annotations

import argparse
import atexit
import contextlib
import csv
import io
import json
import secrets
import shutil
import sys
import tempfile
import threading
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import dashboard
import features
import run as scan_cli

HERE = Path(__file__).resolve().parent
MAX_UPLOAD_BYTES = features.MAX_CSV_BYTES
MAX_MULTIPART_BYTES = MAX_UPLOAD_BYTES + 2 * 1024 * 1024
MB = 1024.0 * 1024.0
ALLOWED_SUFFIXES = {".log", ".jsonl", ".csv"}
UPGRADE_URL = "https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/"
RUN_ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
CSP_FORM = dashboard.CSP_APP
CSP_STRICT = dashboard.CSP_OFFLINE
STRICT_META = ('<meta http-equiv="Content-Security-Policy" content="'
               + CSP_STRICT + '">')
APP_META = ('<meta http-equiv="Content-Security-Policy" content="'
            + CSP_FORM + '">')


class UploadRejected(ValueError):
    """A safe, user-facing rejection with an explicit HTTP status."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Run:
    """One completed scan and its in-memory dashboard summary."""

    run_id: str
    directory: Path
    summary: dict


@dataclass(frozen=True)
class ParsedUpload:
    """A bounded, spooled file part extracted from the local multipart form."""

    filename: str
    stream: object


_RUNS: dict[str, Run] = {}
_RUNS_LOCK = threading.Lock()
_SCAN_LOCK = threading.Lock()


def _safe_text(value: object, limit: int = 300) -> str:
    """Keep error text printable and free of local absolute paths."""
    text = "".join(ch for ch in str(value) if ch.isprintable())
    text = text.replace(str(HERE), "cyber_shield/")
    return text[:limit]


def _validate_port(port: int) -> int:
    """Accept an ephemeral port or an unprivileged local port only."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("port must be an integer")
    if port != 0 and not 1024 <= port <= 65535:
        raise ValueError("port must be 0 or between 1024 and 65535")
    return port


def _safe_upload_name(name: object) -> str:
    """Accept only one safe basename with a supported stream suffix."""
    raw = str(name)
    if not raw or len(raw) > 180 or raw != raw.strip():
        raise UploadRejected(400, "invalid upload filename")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise UploadRejected(400, "invalid upload filename")
    if "/" in raw or "\\" in raw or ":" in raw:
        raise UploadRejected(400, "upload filename must be a basename")
    if raw in {".", ".."} or Path(raw).name != raw:
        raise UploadRejected(400, "upload filename must be a basename")
    suffix = Path(raw).suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise UploadRejected(400, "upload must be .log, .jsonl, or .csv")
    if raw.endswith("."):
        raise UploadRejected(400, "invalid upload filename")
    stem = raw.split(".", 1)[0].strip().upper()
    if stem in features.DEVICE_NAMES:
        raise UploadRejected(400, "special device filenames are not allowed")
    return raw


def _validate_content_length(length: int) -> int:
    """Reject missing, negative, empty, or oversized request bodies."""
    if isinstance(length, bool) or not isinstance(length, int):
        raise UploadRejected(400, "invalid Content-Length")
    if length <= 0:
        raise UploadRejected(400, "empty upload")
    if length > MAX_MULTIPART_BYTES:
        raise UploadRejected(413, "upload exceeds the 128 MiB limit")
    return length


def _assert_regular_upload(path: Path, limit: int | None = None) -> None:
    """Apply the shared symlink, traversal, device, and size limits."""
    limit = MAX_UPLOAD_BYTES if limit is None else limit
    try:
        features._assert_no_symlinks(path)
        features._reject_unsafe_components(path, features._safe_name(path))
    except ValueError as exc:
        raise UploadRejected(400, _safe_text(exc)) from None
    if path.is_symlink() or not path.is_file():
        raise UploadRejected(400, "upload is not a regular file")
    size = path.stat().st_size
    if size > limit:
        raise UploadRejected(413, "upload exceeds the 128 MiB limit")


def _check_line_lengths(path: Path) -> None:
    """Reject a memory-bomb line before the model reads the upload."""
    try:
        with path.open("r", encoding="utf-8", newline="") as fh:
            while True:
                line = fh.readline(features.MAX_LINE_CHARS + 2)
                if not line:
                    break
                if len(line.rstrip("\r\n")) > features.MAX_LINE_CHARS:
                    raise UploadRejected(
                        400,
                        f"line exceeds {features.MAX_LINE_CHARS:,} characters")
    except UnicodeDecodeError:
        raise UploadRejected(400, "uploaded file is not valid UTF-8") from None


def _stream_flag(path: Path) -> str:
    return "--log" if path.suffix.lower() in {".log", ".jsonl"} else "--csv"


def _new_run_id() -> str:
    with _RUNS_LOCK:
        while True:
            candidate = secrets.token_urlsafe(18)
            if candidate not in _RUNS:
                return candidate


def _store_run(run: Run) -> None:
    with _RUNS_LOCK:
        _RUNS[run.run_id] = run


def _get_run(run_id: str) -> Run | None:
    with _RUNS_LOCK:
        return _RUNS.get(run_id)


def _valid_run_id(run_id: str) -> bool:
    return 16 <= len(run_id) <= 64 and all(ch in RUN_ID_CHARS for ch in run_id)


def _cleanup_runs() -> None:
    with _RUNS_LOCK:
        runs = list(_RUNS.values())
        _RUNS.clear()
    for run in runs:
        shutil.rmtree(run.directory, ignore_errors=True)


atexit.register(_cleanup_runs)


def _read_summary(run_dir: Path) -> dict:
    path = run_dir / "run_summary.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UploadRejected(500, _safe_text(exc)) from None
    if not isinstance(data, dict):
        raise UploadRejected(500, "scan summary is malformed")
    return data


def _run_scan(upload_path: Path, run_dir: Path) -> dict:
    out_dir = run_dir / "out"
    flags = [_stream_flag(upload_path), str(upload_path), "--out", str(out_dir)]
    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink):
            scan_cli.main(flags)
    except UploadRejected:
        raise
    except (ValueError, OSError, UnicodeDecodeError, csv.Error) as exc:
        raise UploadRejected(400, _safe_text(exc)) from None
    return _read_summary(out_dir)


def _copy_upload(stream: object, destination: Path) -> None:
    try:
        stream.seek(0)
    except (AttributeError, OSError):
        pass
    total = 0
    try:
        with destination.open("xb") as out:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise UploadRejected(413, "upload exceeds the 128 MiB limit")
                out.write(chunk)
    except UploadRejected:
        destination.unlink(missing_ok=True)
        raise
    except OSError as exc:
        destination.unlink(missing_ok=True)
        raise UploadRejected(400, _safe_text(exc)) from None


def _scan_uploaded(upload: ParsedUpload) -> Run:
    safe_name = _safe_upload_name(upload.filename)
    run_dir = Path(tempfile.mkdtemp(prefix=".app_run_", dir=HERE))
    input_dir = run_dir / "input"
    try:
        input_dir.mkdir()
        upload_path = input_dir / safe_name
        _copy_upload(upload.stream, upload_path)
        _check_line_lengths(upload_path)
        _assert_regular_upload(upload_path)
        with _SCAN_LOCK:
            summary = _run_scan(upload_path, run_dir)
        run = Run(_new_run_id(), run_dir, summary)
        _store_run(run)
        return run
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(input_dir, ignore_errors=True)


class _BoundedReader:
    """Read at most the announced Content-Length from the local connection."""

    def __init__(self, source: object, remaining: int):
        self.source = source
        self.remaining = remaining

    def read(self, size: int = -1) -> bytes:
        if self.remaining <= 0:
            return b""
        if size < 0 or size > self.remaining:
            size = self.remaining
        data = self.source.read(size)
        self.remaining -= len(data)
        return data

    def readline(self, limit: int) -> bytes:
        if self.remaining <= 0:
            return b""
        amount = min(limit, self.remaining)
        data = self.source.readline(amount)
        self.remaining -= len(data)
        return data


def _boundary_from_content_type(content_type: str) -> bytes:
    if not content_type.lower().startswith("multipart/form-data;"):
        raise UploadRejected(415, "multipart form upload required")
    boundary = ""
    for item in content_type.split(";")[1:]:
        key, sep, value = item.strip().partition("=")
        if sep and key.strip().lower() == "boundary":
            boundary = value.strip().strip('"')
            break
    if not boundary or len(boundary) > 200:
        raise UploadRejected(400, "multipart boundary is missing")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in boundary):
        raise UploadRejected(400, "multipart boundary is invalid")
    return boundary.encode("ascii")


def _form_param(header: str, key: str) -> str:
    marker = key.lower() + "="
    lowered = header.lower()
    start = lowered.find(marker)
    if start < 0:
        return ""
    value = header[start + len(marker):].lstrip()
    if not value.startswith('"'):
        return value.split(";", 1)[0].strip()
    chars: list[str] = []
    escaped = False
    for ch in value[1:]:
        if escaped:
            chars.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            break
        else:
            chars.append(ch)
    return "".join(chars)


def _read_form_line(reader: _BoundedReader, limit: int) -> bytes:
    line = reader.readline(limit + 1)
    if len(line) > limit:
        raise UploadRejected(400, "multipart header is too large")
    return line


def _parse_multipart(reader: _BoundedReader, content_type: str) -> ParsedUpload:
    boundary = _boundary_from_content_type(content_type)
    first = _read_form_line(reader, 4096).rstrip(b"\r\n")
    if first != b"--" + boundary:
        raise UploadRejected(400, "multipart start boundary is missing")
    headers: dict[str, str] = {}
    header_bytes = 0
    while True:
        line = _read_form_line(reader, 8192)
        header_bytes += len(line)
        if header_bytes > 16384:
            raise UploadRejected(400, "multipart headers are too large")
        if not line:
            raise UploadRejected(400, "multipart headers are incomplete")
        if line in (b"\r\n", b"\n"):
            break
        key, sep, value = line.decode("latin-1").partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    disposition = headers.get("content-disposition", "")
    if not disposition.lower().startswith("form-data"):
        raise UploadRejected(400, "multipart file part is missing")
    if _form_param(disposition, "name") != "file":
        raise UploadRejected(400, "upload field name must be 'file'")
    filename = _form_param(disposition, "filename")
    if not filename:
        raise UploadRejected(400, "choose a .log, .jsonl, or .csv file")

    delimiter = b"\r\n--" + boundary
    keep = len(delimiter) - 1
    stream = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b")
    tail = b""
    found = False
    try:
        while True:
            chunk = reader.read(65536)
            if not chunk:
                break
            data = tail + chunk
            index = data.find(delimiter)
            if index < 0:
                if len(data) > keep:
                    stream.write(data[:-keep])
                    tail = data[-keep:]
                else:
                    tail = data
                continue
            suffix_start = index + len(delimiter)
            suffix = data[suffix_start:suffix_start + 2]
            while len(suffix) < 2:
                more = reader.read(2 - len(suffix))
                if not more:
                    break
                suffix += more
                data += more
            if suffix in (b"--", b"\r\n"):
                stream.write(data[:index])
                found = True
                while reader.read(65536):
                    pass
                break
            if len(data) > keep:
                cut = max(index, len(data) - keep)
                stream.write(data[:cut])
                tail = data[cut:]
            else:
                tail = data
        if not found:
            raise UploadRejected(400, "multipart closing boundary is missing")
        stream.seek(0)
        return ParsedUpload(filename, stream)
    except Exception:
        stream.close()
        raise


def _empty_payload(title: str, notice: str = "") -> dict:
    """The workspace skeleton shown before a scan or after a safe rejection."""
    return {
        "title": title,
        "notice": notice,
        "source": "no file scanned yet",
        "filename": "",
        "kpi": {}, "savings": {}, "nodes": [], "edges": [],
        "series": {"n": 0, "families": []}, "bench": [], "breakdown": {},
        "unseen": [], "threats": [],
        "edition": "GateZero Lite (Free Edition)",
        "upgrade_url": UPGRADE_URL,
    }


def _app_context(run: Run | None = None) -> dict:
    """Local-only links and limits injected into the shared workspace shell."""
    context = {"app": True, "maxBytes": MAX_UPLOAD_BYTES, "filename": "",
               "upgrade_url": UPGRADE_URL,
               "edition": "GateZero Lite (Free Edition)"}
    if run is not None:
        context["filename"] = str(run.summary.get("csv", "upload"))
    return context


def _launcher_document(notice: str = "") -> str:
    """Render the same workspace as a fresh, locally interactive page."""
    return dashboard.render_workspace(
        _empty_payload("Cyber Shield — GateZero Lite (Free Edition)", notice),
        _app_context())


def _app_document(run: Run) -> str:
    """Adapt a generated CLI report into the live, locally linked workspace."""
    try:
        document = (run.directory / "out" / "threat_dashboard.html").read_text(
            encoding="utf-8")
    except OSError:
        raise UploadRejected(404, "generated dashboard is missing") from None
    if STRICT_META in document:
        document = document.replace(STRICT_META, APP_META, 1)
    needle = "const C=null;"
    if needle not in document:
        raise UploadRejected(500, "workspace context could not be attached")
    return document.replace(
        needle,
        "const C=" + dashboard._json_for_script(_app_context(run)) + ";",
        1)


def _error_page(status: int, message: str) -> str:
    return _launcher_document(f"{status}: {message}")


class Handler(BaseHTTPRequestHandler):
    """Loopback HTTP handler with fixed routes and no filesystem path input."""

    server_version = "CyberShieldLocal/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        return

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip()
        port = self.server.server_port
        return host in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        port = self.server.server_port
        if origin in {f"http://127.0.0.1:{port}",
                      f"http://localhost:{port}"}:
            return True
        # Privacy-hardened browsers and automation can serialize a
        # same-origin form POST as Origin: null.  Keep the loopback-only
        # guarantee and require Chromium's same-origin fetch metadata.
        return (origin == "null"
                and self.headers.get("Sec-Fetch-Site") == "same-origin")

    def _send(self, status: int, body: bytes, content_type: str,
              csp: str | None = None,
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if csp is not None:
            self.send_header("Content-Security-Policy", csp)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_html(self, status: int, body: str, csp: str) -> None:
        self._send(status, body.encode("utf-8"),
                   "text/html; charset=utf-8", csp)

    def _redirect(self, location: str) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _not_found(self) -> None:
        self._send_html(404, _error_page(404, "page not found"), CSP_FORM)

    def _reject(self, status: int, message: str) -> None:
        self._send_html(status, _error_page(status, message), CSP_FORM)

    def _serve_file(self, path: Path, content_type: str,
                    attachment: str | None = None) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self._not_found()
            return
        headers = {"Content-Disposition": f'attachment; filename="{attachment}"'}
        if attachment is None:
            headers = {}
        self._send(200, body, content_type, None, headers)

    def _serve_run(self, path: str) -> None:
        parts = path.strip("/").split("/")
        if len(parts) not in (2, 3) or parts[0] != "run":
            self._not_found()
            return
        run_id = parts[1]
        if not _valid_run_id(run_id):
            self._not_found()
            return
        run = _get_run(run_id)
        if run is None:
            self._not_found()
            return
        if len(parts) == 2:
            self._send_html(200, _app_document(run), CSP_FORM)
            return
        leaf = parts[2]
        out_dir = run.directory / "out"
        if leaf == "dashboard":
            try:
                document = _app_document(run)
            except UploadRejected as exc:
                self._reject(exc.status, _safe_text(exc))
                return
            self._send_html(200, document, CSP_FORM)
        elif leaf == "summary.json":
            self._serve_file(out_dir / "run_summary.json",
                             "application/json; charset=utf-8")
        else:
            self._not_found()

    def do_GET(self) -> None:
        if not self._host_ok():
            self._reject(403, "this app only accepts 127.0.0.1 callers")
            return
        path = self.path.split("?", 1)[0]
        try:
            if path == "/":
                self._send_html(200, _launcher_document(), CSP_FORM)
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
            elif path.startswith("/run/"):
                self._serve_run(path)
            else:
                self._not_found()
        except (BrokenPipeError, ConnectionResetError):
            return
        except UploadRejected as exc:
            self._reject(exc.status, _safe_text(exc))
        except Exception as exc:  # defensive: never leak a traceback
            print(f"app error: {type(exc).__name__}", file=sys.stderr)
            self._reject(500, "internal error")

    def do_POST(self) -> None:
        if not self._host_ok() or not self._origin_ok():
            self._reject(403, "this app only accepts same-origin 127.0.0.1 callers")
            return
        path = self.path.split("?", 1)[0]
        if path != "/scan":
            self._not_found()
            return
        try:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                raise UploadRejected(411, "Content-Length is required")
            try:
                length = int(raw_length.strip())
            except (TypeError, ValueError):
                raise UploadRejected(400, "invalid Content-Length") from None
            _validate_content_length(length)
            content_type = self.headers.get("Content-Type", "")
            upload = _parse_multipart(_BoundedReader(self.rfile, length),
                                      content_type)
            try:
                run = _scan_uploaded(upload)
            finally:
                upload.stream.close()
            self._redirect(f"/run/{run.run_id}/dashboard")
        except UploadRejected as exc:
            self._reject(exc.status, _safe_text(exc))
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # defensive: never leak a traceback
            print(f"app error: {type(exc).__name__}", file=sys.stderr)
            self._reject(500, "internal error")


def _make_server(port: int = 0) -> ThreadingHTTPServer:
    """Create a loopback-only server without starting its request loop."""
    _validate_port(port)
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


def _port_value(value: str) -> int:
    try:
        port = int(value)
        return _validate_port(port)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def main(argv: list[str] | None = None) -> None:
    """Start the local launcher and open its loopback URL in the browser."""
    parser = argparse.ArgumentParser(
        description="One-click loopback-only Cyber Shield app launcher.")
    parser.add_argument("--port", type=_port_value, default=0,
                        help="local port (0 chooses a safe ephemeral port)")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not auto-open the default browser")
    args = parser.parse_args(argv)
    try:
        server = _make_server(args.port)
    except OSError as exc:
        print(f"error: could not bind 127.0.0.1: {_safe_text(exc)}",
              file=sys.stderr)
        raise SystemExit(1) from None
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"Cyber Shield offline launcher: {url}", flush=True)
    print("Press Ctrl+C to stop. No cloud/API calls are made.", flush=True)
    if not args.no_browser:
        try:
            webbrowser.open(url, new=2)
        except Exception as exc:  # browser launch is optional
            print(f"browser launch skipped: {type(exc).__name__}",
                  file=sys.stderr)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

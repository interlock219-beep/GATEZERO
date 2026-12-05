"""Security, quality, and streaming unit tests for the cyber shield kit."""

from __future__ import annotations

import ast
import copy
import csv
import http.client
import itertools
import json
import math
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import app as launcher  # noqa: E402
import features  # noqa: E402
import modern_bench  # noqa: E402
import run as buyer_cli  # noqa: E402
import security_scan  # noqa: E402
import weblog_adapter  # noqa: E402
from baselines import FLOPCounter, make_baseline  # noqa: E402
from core import (MAX_BIAS, MAX_BOOST, MAX_FAMILIES, MAX_WEIGHT,  # noqa: E402
                  HybridIStar)
from dashboard import build_dashboard  # noqa: E402
from features import Event, EventStream  # noqa: E402
from pipeline import MODEL_ORDER, TEST, TRAIN  # noqa: E402
from routing import ESCALATE, ROUTE_NAMES, route_event, summarise_routes  # noqa: E402
from weblog_adapter import WebLogAdapter  # noqa: E402

ABS_PATH = re.compile(r"(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/]|Users[\\/])")
SECRET = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|bearer)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]")
FORBIDDEN_CALLS = ("eval(", "exec(", "pickle", "os.system", "subprocess", "shell=True")
NETWORK_MODULES = ("urllib", "requests", "socket", "http.client")
ALLOWED_IMPORTS = {
    "__future__", "app", "argparse", "ast", "atexit", "base64", "baselines",
    "collections", "contextlib", "core", "copy", "csv", "dashboard",
    "dataclasses", "datetime", "features", "hashlib", "html", "http", "io",
    "ipaddress", "itertools", "json", "math", "modern_bench", "pathlib", "pipeline", "re",
    "routing", "run", "secrets", "security_scan", "shutil", "statistics",
    "subprocess", "sys", "tempfile", "threading", "time", "tracemalloc",
    "tuning", "typing", "unittest", "urllib", "numpy", "tune", "webbrowser",
    "weblog_adapter",
}


class TestKit(unittest.TestCase):
    """Security, privacy, leakage, routing, and regression tests."""

    @classmethod
    def setUpClass(cls):
        """Verify setupclass."""
        cls.es = EventStream()

    def _events(self, n: int):
        """Verify  events."""
        out = []
        for chunk in self.es.iter_events(TEST, chunk_size=64, max_rows=n):
            out.extend(chunk)
        return out

    def _cli(self, csv_path: Path, tmp: Path, max_rows: int | None = None,
             extra: list[str] | None = None, flag: str = "--csv"):
        # run.py sandboxes generated files inside the kit directory. Stage there
        # and copy the artifacts back into the caller's temporary directory.
        """Verify  cli."""
        sandbox = HERE / "_unit_out"
        if sandbox.exists():
            for child in sandbox.iterdir():
                child.unlink()
            sandbox.rmdir()
        cmd = [sys.executable, str(HERE / "run.py"), flag, str(csv_path),
               "--out", str(sandbox)]
        if max_rows is not None:
            cmd += ["--max-rows", str(max_rows)]
        if extra:
            cmd += extra
        result = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True,
                                timeout=180, shell=False)
        for name in ("threat_dashboard.html", "run_summary.json"):
            staged = sandbox / name
            if staged.is_file():
                (tmp / name).write_bytes(staged.read_bytes())
        if sandbox.exists():
            for child in sandbox.iterdir():
                child.unlink()
            sandbox.rmdir()
        return result

    def _header_rows(self, n: int):
        """Verify  header rows."""
        with TEST.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.reader(fh)
            header = next(reader)
            rows = list(itertools.islice(reader, n))
        return header, rows

    def test_zero_lookahead(self):
        """Verify zero lookahead."""
        events = self._events(80)
        self.assertGreaterEqual(len(events), 80)
        a = HybridIStar(self.es, cold_start=True)
        b = copy.deepcopy(a)
        pa, pb = [], []
        c = FLOPCounter()
        for i in range(40):
            ev = events[i]
            # Same features, deliberately corrupted label/family. If predict
            # peeked at either, the two predictions would diverge.
            tampered = Event(ev.seq, ev.x.copy(), 1 - ev.y, "TAMPERED",
                             ev.difficulty)
            pa.append(a.predict(ev.x, c))
            pb.append(b.predict(tampered.x, c))
            a.observe(ev.x, ev.y, ev.family, FLOPCounter())
            b.observe(ev.x, ev.y, ev.family, FLOPCounter())
        self.assertTrue(np.allclose(pa, pb))
        self.assertTrue(all(np.isfinite(pa)))

    def test_streaming_consistency(self):
        """Verify streaming consistency."""
        for path in (TRAIN, TEST):
            info = self.es.validate(path, max_rows=5000)
            for size in (64, 4096):
                n = sum(len(chunk) for chunk in
                        self.es.iter_events(path, chunk_size=size, max_rows=5000))
                self.assertEqual(n, info["rows"])
                self.assertEqual(info["dim"], self.es.dim)

    def test_valid_alert_output(self):
        """Verify valid alert output."""
        agent = HybridIStar(self.es, cold_start=True)
        scores, alerts = [], []
        inf_c = FLOPCounter()
        for chunk in self.es.iter_events(TEST, max_rows=400):
            for ev in chunk:
                p = agent.predict(ev.x, inf_c)
                agent.observe(ev.x, ev.y, ev.family, FLOPCounter())
                scores.append(p)
                alerts.append(int(p >= 0.5))
        self.assertEqual(len(scores), 400)
        self.assertTrue(all(np.isfinite(s) and 0.0 <= s <= 1.0 for s in scores))
        self.assertTrue(all(a in (0, 1) for a in alerts))
        self.assertLessEqual(inf_c.flops / len(scores), 220.0)
        for name in ("logistic", "gru", "mlp"):
            m = make_baseline(name, self.es.dim, seed=3)
            p = m.predict(self._events(1)[0].x, FLOPCounter())
            self.assertTrue(0.0 <= p <= 1.0)

    def test_dashboard_xss_escaping_and_path_sanitization(self):
        """Verify dashboard xss escaping and path sanitization."""
        payload = '=\"><img src=x onerror=alert(1)>&'
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            header, rows = self._header_rows(100)
            fam_ix = header.index("attack_family")
            rows[0][fam_ix] = payload
            csv_path = tmp / "xss payload & stream.csv"
            with csv_path.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.writer(fh)
                writer.writerow(header)
                writer.writerows(rows)
            result = self._cli(csv_path, tmp, max_rows=100)
            self.assertEqual(result.returncode, 0, result.stderr)
            html = (tmp / "threat_dashboard.html").read_text(encoding="utf-8")
            summary = (tmp / "run_summary.json").read_text(encoding="utf-8")
            self.assertNotIn(payload, html)
            self.assertNotIn("<img", html)
            self.assertNotIn(".innerHTML", html)
            self.assertIn("\\u003cimg src=x onerror=alert(1)\\u003e", html)
            self.assertIn("\\u0026", html)
            escaped_name = (csv_path.name.replace("&", "\\u0026")
                            .replace("<", "\\u003c").replace(">", "\\u003e"))
            self.assertIn(escaped_name, html)
            self.assertNotIn(str(csv_path), html)
            self.assertNotIn(str(csv_path), summary)
            self.assertIsNone(ABS_PATH.search(html))
            for name in ("alerts.csv", "escalate.csv", "block_rules.txt"):
                self.assertFalse((tmp / name).exists(), name)

    def test_malformed_csv_fails_cleanly(self):
        """Verify malformed csv fails cleanly."""
        header, rows = self._header_rows(2)
        src_ix = header.index("src_bytes")
        cases = {}
        cases["empty.csv"] = []
        cases["missing.csv"] = [[c for c in header if c != "attack_family"], rows[0]]
        bad = [list(r) for r in rows[:2]]
        bad[0][src_ix] = "nan"
        cases["nan.csv"] = [header, bad[0]]
        infinite = [list(r) for r in rows[:2]]
        infinite[0][src_ix] = "1e999"
        cases["inf.csv"] = [header, infinite[0]]
        short = list(rows[0])[:-1]
        cases["short.csv"] = [header, short]
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for name, content in cases.items():
                path = tmp / name
                with path.open("w", encoding="utf-8", newline="") as fh:
                    csv.writer(fh).writerows(content)
                result = self._cli(path, tmp)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertTrue(result.stderr.strip().startswith("error:"),
                                f"{name}: {result.stderr}")
                self.assertNotIn("Traceback", result.stderr, name)
                self.assertNotIn(str(path), result.stderr, name)

    def test_unsafe_calls_secrets_and_imports(self):
        """Verify unsafe calls secrets and imports."""
        for path in sorted(HERE.glob("*.py")):
            source = path.read_text(encoding="utf-8")
            if path.name not in {"test_kit.py", "security_scan.py"}:
                for token in FORBIDDEN_CALLS:
                    self.assertNotIn(token, source, f"{path.name}: {token}")
                for module in NETWORK_MODULES:
                    if path.name != "fetch_data.py":
                        self.assertNotIn(module, source, f"{path.name}: {module}")
            self.assertIsNone(SECRET.search(source), f"{path.name}: possible secret")

            tree = ast.parse(source)
            imported = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported[alias.asname or alias.name.split(".")[0]] = alias.name
                elif isinstance(node, ast.ImportFrom):
                    if node.module == "__future__":
                        continue
                    for alias in node.names:
                        imported[alias.asname or alias.name] = node.module or ""
            used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            for name, module in imported.items():
                self.assertIn(module.split(".")[0], ALLOWED_IMPORTS,
                              f"{path.name}: dependency {module}")
                self.assertIn(name, used, f"{path.name}: unused import {name}")

    def test_no_absolute_paths_in_generated_artifacts(self):
        """Verify no absolute paths in generated artifacts."""
        artifacts = ("threat_dashboard.html", "release_report.json", "BENCHMARK.md",
                     "MODERN_BENCHMARK.md", "modern_benchmark_report.json",
                     "run_summary.json", "tuning_report.json", "AUDIT_REPORT.md",
                     "README.md", "SHA256SUMS.txt", "security_scan_report.json")
        for name in artifacts:
            path = HERE / name
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(ABS_PATH.search(text), f"{name}: local path leak")

    def test_auto_block_threshold_math(self):
        """Verify auto block threshold math."""
        report = json.loads((HERE / "release_report.json").read_text(encoding="utf-8"))
        hybrid = report["models"]["hybrid"]
        review = float(hybrid["threshold"])
        strict = float(hybrid["display_strict_threshold"])
        strict_fpr = float(hybrid["display_strict_train_fpr"])
        self.assertGreater(strict, review)
        self.assertLess(abs(strict_fpr - 0.005), 0.001)
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            path = Path(td) / "dash.html"
            build_dashboard(path, {"title": "test", "threshold_strict": strict})
            html = path.read_text(encoding="utf-8")
        self.assertIn("train-normal FPR", html)
        self.assertIn(f'"threshold_strict":{strict}', html)

    def test_dashboard_builder_rejects_script_breakout(self):
        """Verify dashboard builder rejects script breakout."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            path = Path(td) / "dash.html"
            build_dashboard(path, {"source": '</script><img src=x onerror=alert(1)>',
                                   "kpi": {}, "nodes": [], "edges": [],
                                   "series": {"n": 0, "families": []}})
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("</script><img", text)
            self.assertNotIn("<img", text)
            self.assertIn("\\u003c/script\\u003e", text)

    def test_csv_bomb_limits(self):
        """Verify csv bomb limits."""
        header, rows = self._header_rows(1)
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            long_row = list(rows[0])
            src_ix = header.index("src_bytes")
            long_row[src_ix] = "9" * (features.MAX_LINE_CHARS + 1)
            long_path = tmp / "long.csv"
            with long_path.open("w", encoding="utf-8", newline="") as fh:
                csv.writer(fh).writerows([header, long_row])
            with self.assertRaisesRegex(ValueError, "line exceeds"):
                self.es.validate(long_path, max_rows=100)

            wide_header = header + [f"junk_{i}" for i in range(features.MAX_COLUMNS)]
            wide_path = tmp / "wide.csv"
            with wide_path.open("w", encoding="utf-8", newline="") as fh:
                csv.writer(fh).writerows([wide_header, rows[0]])
            with self.assertRaisesRegex(ValueError, "too many columns"):
                self.es.validate(wide_path, max_rows=100)

        with mock.patch.object(features, "MAX_CSV_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "file too large"):
                self.es.validate(TEST, max_rows=100)
        with self.assertRaisesRegex(ValueError, "max-rows"):
            self.es.validate(TEST, max_rows=features.MAX_ROWS + 1)
        with self.assertRaisesRegex(ValueError, "chunk-size"):
            list(self.es.iter_events(TEST, chunk_size=features.MAX_CHUNK + 1,
                                     max_rows=100))

    def test_symlink_input_and_output_rejected(self):
        """Verify symlink input and output rejected."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            csv_link = tmp / "input.csv"
            try:
                csv_link.symlink_to(TEST)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not available on this filesystem")
            with self.assertRaisesRegex(ValueError, "symlink"):
                self.es.validate(csv_link, max_rows=100)

            target = tmp / "target"
            target.mkdir()
            out_link = tmp / "out"
            try:
                out_link.symlink_to(target, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are not available")
            result = self._cli(TEST, tmp, max_rows=100,
                               extra=["--out", str(out_link)])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("symlink", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_input_traversal_and_device_names_rejected(self):
        """Verify input traversal and device names rejected."""
        traversal = HERE / ".." / "cyber_shield" / "data" / "nsl_kdd_test.csv"
        with self.assertRaisesRegex(ValueError, "traversal"):
            self.es.validate(traversal, max_rows=100)
        with self.assertRaisesRegex(ValueError, "device"):
            self.es.validate(Path("CON"), max_rows=100)

    def test_dashboard_builder_sandbox_confined(self):
        """Verify dashboard builder sandbox confined."""
        with self.assertRaisesRegex(ValueError, "traversal"):
            build_dashboard(HERE / ".." / "escape.html", {"source": "x"})
        with self.assertRaisesRegex(ValueError, "inside"):
            build_dashboard(Path.home() / "escape.html", {"source": "x"})
        with self.assertRaisesRegex(ValueError, "Python source"):
            build_dashboard(HERE / "core.py", {"source": "x"})

    def test_symlink_rejection_logic_with_mock(self):
        # Works even on filesystems where creating symlinks needs privileges.
        """Verify symlink rejection logic with mock."""
        with mock.patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaisesRegex(ValueError, "symlink"):
                self.es.validate(TEST, max_rows=100)
        with mock.patch.object(Path, "is_symlink", return_value=True):
            with self.assertRaisesRegex(ValueError, "symlink"):
                buyer_cli._safe_output_dir(HERE / "mock_link")

    def test_output_path_sandbox_rejects_escape_and_source_overwrite(self):
        """Verify output path sandbox rejects escape and source overwrite."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            cases = (
                ["--out", "../escape"],
                ["--out", "core.py"],
                ["--out", "CON"],
                ["--dashboard", "core.py"],
                ["--summary", "core.py"],
            )
            for extra in cases:
                result = self._cli(TEST, tmp, max_rows=100, extra=extra)
                self.assertNotEqual(result.returncode, 0, str(extra))
                self.assertTrue(result.stderr.strip().startswith("error:"),
                                f"{extra}: {result.stderr}")
                self.assertNotIn("Traceback", result.stderr)

    def test_csp_meta_is_strict_and_offline(self):
        """Verify csp meta is strict and offline."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            path = Path(td) / "dash.html"
            build_dashboard(path, {"title": "test"})
            html = path.read_text(encoding="utf-8")
        match = re.search(r'<meta http-equiv="Content-Security-Policy" '
                          r'content="([^"]+)">', html)
        self.assertIsNotNone(match)
        policy = match.group(1)
        for directive in ("default-src 'none'", "script-src 'unsafe-inline'",
                          "style-src 'unsafe-inline'", "img-src 'none'",
                          "connect-src 'none'", "frame-src 'none'",
                          "object-src 'none'", "base-uri 'none'"):
            self.assertIn(directive, policy)
        self.assertNotIn("<script src=", html)
        self.assertNotIn("<link ", html)
        self.assertNotIn("fetch(", html)

    def test_poisoning_burst_bounded_and_not_blinding(self):
        """Verify poisoning burst bounded and not blinding."""
        events = self._events(400)
        warm_agent = HybridIStar(self.es, cold_start=True)
        warm_c = FLOPCounter()
        for ev in events[:100]:
            warm_agent.predict(ev.x, warm_c)
            warm_agent.observe(ev.x, ev.y, ev.family, warm_c)
        attack = next(ev for ev in events if ev.y == 1)
        baseline = warm_agent.predict(attack.x, FLOPCounter())

        agent = HybridIStar(self.es, cold_start=True)
        c = FLOPCounter()
        for ev in events[:100]:
            agent.predict(ev.x, c)
            agent.observe(ev.x, ev.y, ev.family, c)
        rng = np.random.default_rng(7)
        for i in range(4000):
            x = np.clip(rng.normal(0.0, 4.0, size=self.es.dim), -1.0, 1.0)
            y = 1 if i % 2 else 0
            family = f"poison_{i}" if y else "poison_normal"
            agent.predict(x, c)
            agent.observe(x, y, family, c)

        after = agent.predict(attack.x, FLOPCounter())
        boost = (agent.g["surprise_gain"] * agent.surprise
                 + agent.g["novelty_gain"] * max(0.0, agent.last_novelty - 0.6))
        self.assertTrue(np.isfinite(after))
        self.assertGreaterEqual(after, 0.5)
        self.assertGreaterEqual(after, baseline - 0.35)
        self.assertLessEqual(float(np.max(np.abs(agent.w))), MAX_WEIGHT)
        self.assertLessEqual(abs(agent.b), MAX_BIAS)
        self.assertLessEqual(len(agent.family_memory), MAX_FAMILIES)
        self.assertLessEqual(agent.surprise, 1.0)
        self.assertLessEqual(boost, MAX_BOOST)

    def test_ast_static_security_scan_clean(self):
        """Verify ast static security scan clean."""
        result = security_scan.scan()
        self.assertEqual(result["files_scanned"], len(list(HERE.glob("*.py"))))
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["clean"])

    def test_benchmark_metrics_and_score_integrity(self):
        """Verify benchmark metrics and score integrity."""
        import hashlib
        report = json.loads((HERE / "release_report.json").read_text(encoding="utf-8"))
        hybrid = report["models"]["hybrid"]
        expected = {"f1": 0.9366715758468337, "recall@1%fpr": 0.8347229798176576,
                    "test_fpr": 0.03171661002986304,
                    "zero_day_adapt": 78.76470588235294,
                    "infer_flops": 213.2760823278921,
                    "total_flops": 427.52169091554293}
        for key, value in expected.items():
            self.assertAlmostEqual(float(hybrid[key]), value, places=9)
        digests = {}
        for name, path, library in (("train", TRAIN, None),
                                    ("test", TEST,
                                     json.loads((HERE / "pretrained_signatures.json")
                                                .read_text(encoding="utf-8")))):
            model = HybridIStar(self.es, library=library, cold_start=library is None)
            counter = FLOPCounter()
            scores = []
            for chunk in self.es.iter_events(path, chunk_size=8192):
                for ev in chunk:
                    scores.append(model.predict(ev.x, counter))
                    model.observe(ev.x, ev.y, ev.family, counter)
            digests[name] = hashlib.sha256(
                np.asarray(scores, dtype="<f8").tobytes()).hexdigest()
        self.assertEqual(digests["train"],
                         "70d23313f29eb21d6c58abf62eaa2da2678efcbd9210f81a80af4b9757969019")
        self.assertEqual(digests["test"],
                         "06beaa6bd5ea05f473846a500cd99e47c1305c2554540c93fb0a18c6606d8d46")


    def _web_fixtures(self, tmp: Path) -> dict[str, Path]:
        """Verify  web fixtures."""
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        combined: list[str] = []
        jsonl: list[str] = []
        tabular: list[list[str]] = [
            ["timestamp", "ip", "method", "uri", "query", "status",
             "request_bytes", "response_bytes", "user_agent"]]
        for i in range(120):
            stamp = base + timedelta(seconds=i + (100 if i >= 70 else 0))
            formatted = stamp.strftime("%d/%b/%Y:%H:%M:%S %z")
            uri = "/../../etc/passwd" if i == 60 else "/index.html"
            query = "id=1%27+or+1=1" if i == 60 else "page=1"
            agent = "sqlmap/1.0" if i == 60 else "curl/8.0"
            status = 500 if i in (61, 62) else (404 if i == 63 else 200)
            # A zero-byte 5xx response is realistic and exercises the adapter's
            # fallback to request_bytes without raising a KeyError.
            response_bytes = 0 if i == 61 else 250 + i
            ip = f"10.0.0.{1 + (i % 3)}"
            combined.append(
                f'{ip} - - [{formatted}] "GET {uri}?{query} HTTP/1.1" '
                f'{status} {response_bytes} "-" "{agent}"')
            jsonl.append(json.dumps({
                "Timestamp": stamp.isoformat(), "ClientIP": ip,
                "ClientRequestURI": uri, "ClientRequestQuery": query,
                "ClientRequestMethod": "GET", "ClientRequestProtocol": "HTTP/1.1",
                "EdgeResponseStatus": status, "ClientRequestBytes": 100 + i,
                "EdgeResponseBytes": response_bytes,
                "ClientRequestUserAgent": agent,
            }, separators=(",", ":")))
            tabular.append([stamp.isoformat(), ip, "GET", uri, query,
                            str(status), str(100 + i), str(response_bytes), agent])
        paths = {}
        for name, suffix, content in (("access.log", ".log", "\n".join(combined)),
                                      ("events.jsonl", ".jsonl", "\n".join(jsonl))):
            path = tmp / name
            path.write_text(content + "\n", encoding="utf-8")
            paths[suffix] = path
        csv_path = tmp / "http.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows(tabular)
        paths[".csv"] = csv_path
        return paths

    def test_weblog_formats_and_causal_features(self):
        """Verify weblog formats and causal features."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            paths = self._web_fixtures(tmp)
            adapter = WebLogAdapter()
            info = adapter.validate(paths[".log"], max_rows=200)
            self.assertEqual(info["format"], "combined")
            self.assertEqual(info["rows"], 120)
            self.assertEqual(info["labeled_rows"], 0)
            events = [ev for chunk in adapter.iter_events(paths[".log"])
                      for ev in chunk]
            ix = adapter.es.index
            self.assertGreater(events[60].x[ix["hot"]], events[59].x[ix["hot"]])
            self.assertGreater(events[62].x[ix["num_compromised"]],
                               events[59].x[ix["num_compromised"]])
            self.assertGreater(events[5].x[ix["svc_burst"]],
                               events[0].x[ix["svc_burst"]])
            self.assertGreater(events[70].x[ix["duration"]],
                               events[69].x[ix["duration"]])
            for suffix in (".log", ".jsonl", ".csv"):
                result = self._cli(paths[suffix], tmp, flag="--log")
                self.assertEqual(result.returncode, 0, result.stderr)
                summary = json.loads((tmp / "run_summary.json").read_text(
                    encoding="utf-8"))
                self.assertEqual(summary["events"], 120)
                self.assertTrue(summary["web_log"])
                for name in ("alerts.csv", "escalate.csv", "block_rules.txt"):
                    self.assertFalse((tmp / name).exists(), name)
                html = (tmp / "threat_dashboard.html").read_text(encoding="utf-8")
                self.assertIn("live web stream", html)
                self.assertNotIn("download_data", html)
                self.assertIsNone(ABS_PATH.search(html))

    def test_weblog_security_limits_and_no_redos(self):
        """Verify weblog security limits and no redos."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            paths = self._web_fixtures(tmp)
            adapter = WebLogAdapter()
            long_path = tmp / "long.log"
            long_path.write_text("x" * (features.MAX_LINE_CHARS + 1) + "\n",
                                 encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "line exceeds"):
                adapter.validate(long_path, max_rows=100)
            wide = tmp / "wide.csv"
            with wide.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.writer(fh)
                writer.writerow([f"col_{i}" for i in range(features.MAX_COLUMNS + 1)])
                writer.writerow(["1"] * (features.MAX_COLUMNS + 1))
            with self.assertRaisesRegex(ValueError, "too many columns"):
                adapter.validate(wide, max_rows=100)
            with mock.patch.object(features, "MAX_CSV_BYTES", 1):
                with self.assertRaisesRegex(ValueError, "file too large"):
                    adapter.validate(paths[".log"], max_rows=100)
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaisesRegex(ValueError, "symlink"):
                    adapter.validate(paths[".log"], max_rows=100)
        source = (HERE / "weblog_adapter.py").read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertFalse(security_scan._has_redos(node.value),
                                 f"ReDoS-prone literal: {node.value[:40]}")

    def test_repeat_attack_instant_block(self):
        """Verify repeat attack instant block."""
        ix = self.es.index
        cats = self.es.cat_start
        pattern = np.zeros(self.es.dim, dtype=np.float64)
        pattern[ix["src_bytes"]] = 0.9
        pattern[ix["count"]] = 0.9
        pattern[ix["serror_rate"]] = 0.9
        pattern[cats["flag"] + 2] = 1.0
        agent = HybridIStar(self.es, cold_start=True, auto_block=True)
        for _ in range(4):
            agent.predict(pattern, FLOPCounter())
            agent.observe(pattern, 1, "unseen_repeat_probe", FLOPCounter())
        self.assertGreaterEqual(
            agent.family_memory["unseen_repeat_probe"]["alerts"], 2)
        agent.sleep_consolidate("unseen_repeat_probe")
        self.assertTrue(agent.auto_blocks)
        blocked_cost = FLOPCounter()
        blocked = agent.predict(pattern, blocked_cost)
        self.assertGreaterEqual(blocked, 0.99)
        self.assertLessEqual(blocked_cost.flops, 120.0)
        ordinary_agent = HybridIStar(self.es, cold_start=True)
        ordinary_cost = FLOPCounter()
        ordinary = ordinary_agent.predict(pattern, ordinary_cost)
        self.assertLess(ordinary, 0.99)
        self.assertGreater(ordinary_cost.flops, 120.0)

    def test_modern_dataset_pins_and_train_only_gates(self):
        """Verify modern dataset pins and train only gates."""
        manifest = json.loads((HERE / "data" / "DATA_MANIFEST.json").read_text(
            encoding="utf-8"))
        modern = manifest["modern"]
        self.assertTrue(modern["no_synthetic_data"])
        for split, expected in modern_bench.EXPECTED_SHA256.items():
            path = modern_bench.RAW_FILES[split]
            self.assertEqual(modern_bench._sha256(path), expected)
            published = "training" if split == "train" else "testing"
            entry = modern["files"]["UNSW_NB15_" + published + "-set.csv"]
            self.assertEqual(entry["sha256"], expected)
        report = json.loads(modern_bench.REPORT_JSON.read_text(encoding="utf-8"))
        for name in MODEL_ORDER:
            row = report["models"][name]
            self.assertLessEqual(row["train_fpr_review"], 0.01)
            self.assertLessEqual(row["train_fpr_strict"], 0.005)
            self.assertTrue(math.isfinite(row["events_per_sec"]))
            self.assertTrue(math.isfinite(row["peak_ram_mb"]))
        text = modern_bench.REPORT_MD.read_text(encoding="utf-8")
        self.assertIn("UNSW-NB15", text)
        self.assertIn("## Hybrid blind spots", text)
        self.assertIn("## Where a baseline wins", text)

    def test_three_way_routing_partition(self):
        # (score, surprise, strict, escalation_score, escalation_surprise,
        #  crystallized) -> expected route
        """Verify three way routing partition."""
        cases = (
            ((0.99, 0.01, 0.97, 0.70, 0.10, False), "LOCAL_AUTO_BLOCK", "strict_tier"),
            ((0.90, 0.01, 0.97, 0.70, 0.10, False), "ESCALATE", "uncertain_score_band"),
            ((0.10, 0.50, 0.97, 0.70, 0.10, False), "ESCALATE", "high_surprise"),
            ((0.10, 0.01, 0.97, 0.70, 0.10, False), "LOCAL_PASS", "offline_normal"),
            ((0.10, 0.01, 0.97, 0.70, 0.10, True), "LOCAL_AUTO_BLOCK", "strict_tier"),
        )
        codes = []
        for args, name, reason in cases:
            code, got_reason = route_event(*args)
            self.assertEqual(ROUTE_NAMES[code], name)
            self.assertEqual(got_reason, reason)
            codes.append(code)
        stats = summarise_routes(codes, [0, 1, 1, 0, 1])
        self.assertEqual(stats["local_pass"] + stats["local_auto_block"]
                         + stats["escalated"], len(codes))
        self.assertEqual(stats["events"], len(codes))
        self.assertAlmostEqual(stats["offline_filter_pct"]
                               + stats["escalation_pct"], 100.0)
        self.assertEqual(stats["escalated"], sum(c == ESCALATE for c in codes))

    def test_cli_three_way_counts_sum_to_total(self):
        """Verify cli three way counts sum to total."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            paths = self._web_fixtures(tmp)
            result = self._cli(paths[".log"], tmp, flag="--log")
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((tmp / "run_summary.json").read_text(
                encoding="utf-8"))
            rt = summary["routing"]
            self.assertEqual(rt["events"], summary["events"])
            self.assertEqual(rt["local_pass"] + rt["local_auto_block"]
                             + rt["escalated"], summary["events"])
            self.assertAlmostEqual(rt["offline_filter_rate"]
                                   + rt["escalation_rate"], 1.0, places=12)
            self.assertAlmostEqual(rt["api_cost_saved_pct"],
                                   rt["offline_filter_pct"], places=12)
            for name in ("alerts.csv", "escalate.csv", "block_rules.txt"):
                self.assertFalse((tmp / name).exists(), name)
            html = (tmp / "threat_dashboard.html").read_text(encoding="utf-8")
            for label in ("Total Events", "Handled Locally %",
                          "Escalated %", "Estimated API Calls Avoided %",
                          "Get GateZero Pro ($49) for Unlimited Scans",
                          "Jump to Next Spike",
                          "Drop .log / .jsonl / .csv to Scan"):
                self.assertIn(label, html)
            self.assertNotIn('"download_data"', html)
            self.assertNotIn('"block_rules"', html)
            self.assertNotIn('"downloads"', html)
            self.assertNotIn("createObjectURL", html)
            self.assertNotIn("artifactBlob", html)

    def test_core_decide_route_matches_router(self):
        """Verify core decide route matches router."""
        agent = HybridIStar(self.es, cold_start=True)
        args = (0.90, 0.01, 0.97, 0.70, 0.10)
        self.assertEqual(agent.decide_route(*args), route_event(*args))
        self.assertEqual(ROUTE_NAMES[agent.decide_route(*args)[0]], "ESCALATE")
        agent.last_auto_block = True
        self.assertEqual(ROUTE_NAMES[agent.decide_route(*args)[0]],
                         "LOCAL_AUTO_BLOCK")

    def test_nginx_fixture_is_labeled_test_data(self):
        """Verify nginx fixture is labeled test data."""
        lines = (HERE / "data" / "sample_mixed_nginx.log").read_text(
            encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 10000)
        marker = "SYNTHETIC-TEST-FIXTURE-DO-NOT-USE-IN-PRODUCTION"
        self.assertTrue(all(marker in line for line in lines))
        joined = "\n".join(lines).lower()
        for token in ("sqlmap", "nmap", "%27", " 404 "):
            self.assertIn(token, joined)

    def test_lite_pro_exports_are_physically_absent(self):
        """Verify Lite has no Pro export writers, flags, or rule formats."""
        for name in ("write_escalate", "write_block_rules", "LITE_MODE",
                     "LITE_MAX_ROWS"):
            self.assertFalse(hasattr(buyer_cli, name), name)
        for name in ("run.py", "app.py", "dashboard.py", "features.py",
                     "weblog_adapter.py"):
            source = (HERE / name).read_text(encoding="utf-8")
            for token in ("LITE_MODE", "LITE_MAX_ROWS", "write_escalate",
                          "write_block_rules", "alerts.csv", "escalate.csv",
                          "block_rules.txt", "block_rule_formats",
                          "download_data"):
                self.assertNotIn(token, source, f"{name}: {token}")
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            result = self._cli(TEST, tmp, max_rows=100)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ("alerts.csv", "escalate.csv", "block_rules.txt"):
                self.assertFalse((tmp / name).exists(), name)
            for flag in ("--alerts", "--escalate", "--block-rules"):
                rejected = self._cli(TEST, tmp, max_rows=1,
                                     extra=[flag, str(tmp / "x.csv")])
                self.assertNotEqual(rejected.returncode, 0, flag)
                self.assertIn("unrecognized arguments", rejected.stderr)
        self.assertEqual(buyer_cli._safe_name(Path(td) / "queue.csv"), "queue.csv")

    def test_app_loopback_binding_and_oversized_upload(self):
        """Verify app binds loopback only and rejects oversized requests."""
        server = launcher._make_server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            self.assertEqual(host, "127.0.0.1")
            self.assertTrue(1024 <= port <= 65535)

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request("GET", "/")
                response = conn.getresponse()
                body = response.read()
            finally:
                conn.close()
            self.assertEqual(response.status, 200)
            self.assertIn(b"Drop .log / .jsonl / .csv file here", body)
            self.assertIn(b"GATEZERO / CYBER SHIELD", body)
            self.assertIn(b"Auto-Blocked Threats", body)
            self.assertIn(b"LITE FREE EDITION", body)
            self.assertIn(b"Get GateZero Pro ($49) for Unlimited Scans", body)
            self.assertNotIn(b"alerts.csv", body)
            self.assertNotIn(b"escalate.csv", body)
            self.assertNotIn(b"block_rules.txt", body)
            self.assertIn(b"default-src 'none'", body)

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.putrequest("GET", "/", skip_host=True)
                conn.putheader("Host", "evil.example")
                conn.endheaders()
                response = conn.getresponse()
                response.read()
            finally:
                conn.close()
            self.assertEqual(response.status, 403)

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.putrequest("POST", "/scan")
                conn.putheader("Origin", "null")
                conn.putheader("Sec-Fetch-Site", "same-origin")
                conn.putheader("Content-Type", "multipart/form-data; boundary=x")
                conn.putheader("Content-Length", "1")
                conn.endheaders()
                conn.send(b"x")
                response = conn.getresponse()
                response.read()
            finally:
                conn.close()
            self.assertNotEqual(response.status, 403)

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.putrequest("POST", "/scan")
                conn.putheader("Origin", "null")
                conn.putheader("Sec-Fetch-Site", "cross-site")
                conn.putheader("Content-Type", "multipart/form-data; boundary=x")
                conn.putheader("Content-Length", "0")
                conn.endheaders()
                response = conn.getresponse()
                response.read()
            finally:
                conn.close()
            self.assertEqual(response.status, 403)

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.putrequest("POST", "/scan")
                conn.putheader("Content-Type", "multipart/form-data; boundary=x")
                conn.putheader("Content-Length",
                               str(launcher.MAX_MULTIPART_BYTES + 1))
                conn.endheaders()
                response = conn.getresponse()
                response.read()
            finally:
                conn.close()
            self.assertEqual(response.status, 413)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_app_upload_limits_and_basename_safety(self):
        """Verify app size, suffix, basename, and line limits."""
        with self.assertRaises(launcher.UploadRejected) as ctx:
            launcher._validate_content_length(launcher.MAX_MULTIPART_BYTES + 1)
        self.assertEqual(ctx.exception.status, 413)
        for length in (0, -1):
            with self.assertRaises(launcher.UploadRejected) as ctx:
                launcher._validate_content_length(length)
            self.assertEqual(ctx.exception.status, 400)
        for name in ("", "../escape.log", "..\\escape.log", "C:\\escape.log",
                     "CON.log", "evil.txt", "no_suffix"):
            with self.assertRaises(launcher.UploadRejected):
                launcher._safe_upload_name(name)
        self.assertEqual(launcher._safe_upload_name("access.log"), "access.log")
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            path = Path(td) / "big.log"
            path.write_bytes(b"x" * 5)
            with mock.patch.object(launcher, "MAX_UPLOAD_BYTES", 4):
                with self.assertRaises(launcher.UploadRejected) as ctx:
                    launcher._assert_regular_upload(path)
            self.assertEqual(ctx.exception.status, 413)
            long_path = Path(td) / "long.log"
            long_path.write_text("x" * (features.MAX_LINE_CHARS + 1) + "\n",
                                 encoding="utf-8")
            with self.assertRaisesRegex(launcher.UploadRejected,
                                        "line exceeds"):
                launcher._check_line_lengths(long_path)

    def test_app_symlink_and_route_path_safety(self):
        """Verify app rejects symlinks and hostile run-route identifiers."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            path = Path(td) / "upload.log"
            path.write_text("line\n", encoding="utf-8")
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaisesRegex(ValueError, "symlink"):
                    launcher._assert_regular_upload(path)
        for bad in ("../dashboard", "run/../dashboard", "a" * 15, "a" * 65,
                    "a" * 16 + "/", "a" * 16 + " ", "a" * 16 + "."):
            self.assertFalse(launcher._valid_run_id(bad))
        self.assertTrue(launcher._valid_run_id("a" * 16))


    def test_lite_five_thousand_line_cap_and_notice(self):
        """Verify the Lite scan cap and exact truncation notice."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            data = (HERE / "data" / "sample_mixed_nginx.log")
            lines = data.read_text(encoding="utf-8").splitlines()[:5200]
            source = tmp / "lite_truncated.log"
            source.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = self._cli(source, tmp, flag="--log")
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((tmp / "run_summary.json").read_text(
                encoding="utf-8"))
            self.assertEqual(summary["events"], 5000)
            self.assertEqual(summary["total_rows"], 5200)
            self.assertTrue(summary["truncated"])
            self.assertEqual(
                summary["lite_notice"],
                "Lite Edition: scanned 5,000 of 5,200 lines \u2014 "
                "Upgrade to GateZero Pro for unlimited scans up to 128 MiB")
            html = (tmp / "threat_dashboard.html").read_text(encoding="utf-8")
            self.assertIn("Lite Edition: scanned 5,000 of 5,200 lines", html)
            self.assertIn("Upgrade to GateZero Pro", html)

    def test_lite_cap_applies_to_log_jsonl_and_csv(self):
        """Verify the 5,000-event cap on every supported Lite upload format."""
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            paths = self._web_fixtures(tmp)
            for suffix in (".log", ".jsonl", ".csv"):
                source = tmp / ("many" + suffix)
                lines = [ln for ln in paths[suffix].read_text(
                    encoding="utf-8").splitlines() if ln]
                if suffix == ".csv":
                    header, body = lines[0], lines[1:]
                else:
                    header, body = None, lines
                rows = body * 43  # 5,160 records
                text = "\n".join(([header] if header else []) + rows) + "\n"
                source.write_text(text, encoding="utf-8")
                result = self._cli(source, tmp, flag="--log")
                self.assertEqual(result.returncode, 0, result.stderr)
                summary = json.loads((tmp / "run_summary.json").read_text(
                    encoding="utf-8"))
                self.assertEqual(summary["events"], 5000, suffix)
                self.assertEqual(summary["total_rows"], 5160, suffix)
                self.assertTrue(summary["truncated"], suffix)
                self.assertIn("scanned 5,000 of 5,160 lines", summary["lite_notice"])

    def test_lite_starter_signatures_and_hard_loader_cap(self):
        """Verify the starter signature subset and the loader-level 5k cap."""
        library = json.loads((HERE / "pretrained_signatures.json").read_text(
            encoding="utf-8"))
        self.assertEqual(len(library["bricks"]), 4)
        self.assertEqual(len(library["circuits"]), 2)
        self.assertEqual(len(library["family_memory"]), 8)
        self.assertEqual(features.MAX_ROWS, 5000)
        self.assertEqual(weblog_adapter.MAX_ROWS, 5000)
        csv_info = EventStream().validate(TEST)
        self.assertEqual(csv_info["rows"], 5000)
        web_info = WebLogAdapter().validate(
            HERE / "data" / "sample_mixed_nginx.log")
        self.assertEqual(web_info["rows"], 5000)

    def test_lite_pro_export_routes_are_absent(self):
        """Verify Pro export routes do not exist in the Lite server."""
        self.assertEqual(buyer_cli.UPGRADE_URL,
                         "https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/")
        with tempfile.TemporaryDirectory(dir=HERE) as td:
            tmp = Path(td)
            source = tmp / "lite_lock.log"
            source.write_text(
                (HERE / "data" / "sample_mixed_nginx.log").read_text(
                    encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
            # Use the real sample through the app route by scanning a small
            # well-formed file copied from the fixture.
            source.write_text("\n".join(
                (HERE / "data" / "sample_mixed_nginx.log").read_text(
                    encoding="utf-8").splitlines()[:120]) + "\n",
                encoding="utf-8")
            server = launcher._make_server(0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                boundary = "----liteupload"
                body = (
                    f"--{boundary}\r\n"
                    'Content-Disposition: form-data; name="file"; '
                    'filename="lite_lock.log"\r\n'
                    "Content-Type: text/plain\r\n\r\n"
                    + source.read_text(encoding="utf-8")
                    + f"\r\n--{boundary}--\r\n").encode("utf-8")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                try:
                    conn.request("POST", "/scan", body=body, headers={
                        "Content-Type":
                        f"multipart/form-data; boundary={boundary}",
                        "Content-Length": str(len(body))})
                    response = conn.getresponse()
                    location = response.getheader("Location") or ""
                    response.read()
                finally:
                    conn.close()
                self.assertEqual(response.status, 303)
                prefix = location.rsplit("/", 1)[0]
                for leaf in ("alerts.csv", "escalate.csv", "block_rules.txt"):
                    conn = http.client.HTTPConnection(
                        "127.0.0.1", port, timeout=10)
                    try:
                        conn.request("GET", prefix + "/" + leaf)
                        missing = conn.getresponse()
                        missing.read()
                    finally:
                        conn.close()
                    self.assertEqual(missing.status, 404, leaf)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn.request("GET", prefix + "/summary.json")
                    summary_page = conn.getresponse()
                    summary_body = summary_page.read()
                finally:
                    conn.close()
                self.assertEqual(summary_page.status, 200)
                summary = json.loads(summary_body)
                self.assertEqual(summary["upgrade_url"],
                                 "https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn.request("GET", prefix + "/dashboard")
                    page = conn.getresponse()
                    body = page.read()
                finally:
                    conn.close()
                self.assertEqual(page.status, 200)
                self.assertIn(b"https://whop.com/gate-zero-d83f/gate-zero-security-log-filter/", body)
                self.assertIn(
                    b"Get GateZero Pro ($49) for Unlimited Scans", body)
                for token in (b"alerts.csv", b"escalate.csv",
                              b"block_rules.txt", b"download_data",
                              b"artifactBlob", b"createObjectURL"):
                    self.assertNotIn(token, body, token)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()

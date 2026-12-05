"""Reproducible AST security scan for the cyber_shield release.

Checks for dynamic imports, shell execution, unsafe deserialization, and
ReDoS-prone regex literals. Uses only the Python standard library.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPORT = HERE / "security_scan_report.json"

DYNAMIC_IMPORTS = {"__import__", "importlib.import_module", "importlib.__import__",
                   "builtins.__import__"}
UNSAFE_DESERIALIZATION = {"eval", "exec", "pickle.load", "pickle.loads",
                          "marshal.load", "marshal.loads", "yaml.load"}
SHELL_CALLS = {"os.system", "os.popen", "subprocess.call", "subprocess.check_call",
               "subprocess.check_output", "subprocess.run", "subprocess.Popen"}
REGEX_CALLS = {"re.compile", "re.match", "re.search", "re.sub", "re.subn",
               "re.findall", "re.finditer", "re.split", "re.fullmatch"}
UNSAFE_MODULES = {"pickle", "marshal", "commands"}
REDOS_SIGNALS = (
    re.compile(r"\([^()]*[+*][^()]*\)[+*{]"),
    re.compile(r"\([^()]*\|[^()]*\)[+*{]"),
    re.compile(r"\.\*\.\*|\.\+\.\+"),
    re.compile(r"\\[sSdDwW][+*][ \\[sSdDwW]*\\[sSdDwW][+*]"),
)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _has_redos(pattern: str) -> bool:
    return any(rx.search(pattern) for rx in REDOS_SIGNALS)


def scan(root: Path = HERE) -> dict:
    """Return a structured finding report for every .py file under root."""
    findings: list[dict] = []
    files = sorted(Path(root).glob("*.py"))
    for path in files:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            findings.append({"file": path.name, "kind": "unparsable", "line": 0,
                             "detail": str(exc)})
            continue
        line_map = {id(n): getattr(n, "lineno", 0) for n in ast.walk(tree)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in UNSAFE_MODULES:
                        findings.append({"file": path.name, "kind": "unsafe_import",
                                         "line": line_map[id(node)], "detail": alias.name})
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.split(".")[0] in UNSAFE_MODULES or (
                        module == "importlib" and any(
                            a.name in {"import_module", "__import__"} for a in node.names)):
                    findings.append({"file": path.name, "kind": "unsafe_import",
                                     "line": line_map[id(node)], "detail": module})
            elif isinstance(node, ast.Call):
                name = _call_name(node.func)
                line = line_map[id(node)]
                if name in DYNAMIC_IMPORTS:
                    findings.append({"file": path.name, "kind": "dynamic_import",
                                     "line": line, "detail": name})
                if name in UNSAFE_DESERIALIZATION:
                    findings.append({"file": path.name, "kind": "unsafe_deserialization",
                                     "line": line, "detail": name})
                if name in SHELL_CALLS:
                    shell = next((kw.value for kw in node.keywords if kw.arg == "shell"), None)
                    unsafe = isinstance(shell, ast.Constant) and shell.value is True
                    unsafe = unsafe or (shell is None and name.startswith("subprocess."))
                    if unsafe:
                        findings.append({"file": path.name, "kind": "shell_call",
                                         "line": line, "detail": name})
                if name in REGEX_CALLS:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if _has_redos(arg.value):
                                findings.append({"file": path.name, "kind": "redos",
                                                 "line": line, "detail": "nested quantifier"})
    return {"files_scanned": len(files), "findings": findings, "clean": not findings}


def main() -> None:
    """Run the AST scan, write its JSON report, and fail on findings."""
    result = scan()
    REPORT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    if not result["clean"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

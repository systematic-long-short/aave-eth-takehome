"""AST-based scanner for candidate ``model_submission.py`` files."""

from __future__ import annotations

import ast
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable


THIRD_PARTY_ALLOWED = frozenset({
    "aavebench",
    "numpy",
    "pandas",
    "polars",
    "scipy",
    "statsmodels",
    "sklearn",
    "lightgbm",
    "xgboost",
    "torch",
    "ta",
})

STDLIB_ALLOWED = frozenset({
    "__future__",
    "abc",
    "array",
    "bisect",
    "calendar",
    "cmath",
    "collections",
    "copy",
    "dataclasses",
    "datetime",
    "decimal",
    "enum",
    "fractions",
    "functools",
    "heapq",
    "itertools",
    "math",
    "operator",
    "random",
    "re",
    "statistics",
    "string",
    "time",
    "typing",
})

ALLOWED_MODULES = STDLIB_ALLOWED | THIRD_PARTY_ALLOWED
BLOCKED_MODULES = frozenset({
    "builtins",
    "ctypes",
    "dill",
    "cloudpickle",
    "fcntl",
    "glob",
    "importlib",
    "inspect",
    "marshal",
    "multiprocessing",
    "os",
    "pathlib",
    "pickle",
    "pty",
    "requests",
    "resource",
    "shutil",
    "signal",
    "socket",
    "ssl",
    "subprocess",
    "sys",
    "tempfile",
    "urllib",
})

BLOCKED_CALL_NAMES = frozenset({
    "__import__",
    "breakpoint",
    "compile",
    "delattr",
    "dir",
    "eval",
    "exec",
    "getattr",
    "globals",
    "hasattr",
    "input",
    "locals",
    "open",
    "setattr",
    "type",
    "vars",
})

BLOCKED_ATTR_PATHS = frozenset({
    "os.environ",
    "os.getenv",
    "os.putenv",
    "os.system",
    "os.popen",
    "sys.modules",
    "sys.path",
    "sys.exit",
    "pandas.read_csv",
    "pandas.read_json",
    "pandas.read_parquet",
    "pandas.read_pickle",
    "pandas.read_sql",
    "numpy.load",
    "numpy.fromfile",
    "numpy.memmap",
    "polars.read_csv",
    "polars.read_json",
    "polars.read_parquet",
    "polars.scan_csv",
    "polars.scan_parquet",
    "operator.attrgetter",
    "operator.methodcaller",
})

BLOCKED_ATTR_PREFIXES = ("pandas.read_", "polars.read_", "polars.scan_")
BLOCKED_ATTR_NAMES = frozenset({
    "absolute",
    "chmod",
    "chown",
    "cwd",
    "expanduser",
    "home",
    "mkdir",
    "open",
    "read_bytes",
    "read_text",
    "rename",
    "replace",
    "resolve",
    "rmdir",
    "to_csv",
    "to_json",
    "to_parquet",
    "touch",
    "unlink",
    "write_bytes",
    "write_text",
})


@dataclass(frozen=True, slots=True)
class ScanFinding:
    severity: str
    code: str
    message: str
    line: int = 0
    column: int = 0


@dataclass(frozen=True, slots=True)
class ScanResult:
    path: str
    accepted: bool
    findings: tuple[ScanFinding, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["findings"] = [asdict(finding) for finding in self.findings]
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class SubmissionScanner(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: list[ScanFinding] = []
        self.import_aliases: dict[str, str] = {}
        self.model_submission_classes = 0

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_module(alias.name, node)
            self.import_aliases[alias.asname or alias.name.split(".")[0]] = alias.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is None or any(alias.name == "*" for alias in node.names):
            self._add(node, "blocked-import", "wildcard or relative imports are not allowed")
        else:
            self._check_module(node.module, node)
            root = node.module.split(".")[0]
            for alias in node.names:
                self.import_aliases[alias.asname or alias.name] = root
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if node.name == "ModelSubmission":
            self.model_submission_classes += 1
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call):
                self._add(decorator, "decorator-call", "callable class decorators are not allowed")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        path = self._call_path(node.func)
        if isinstance(node.func, ast.Name) and node.func.id in BLOCKED_CALL_NAMES:
            self._add(node, "blocked-call", f"call to {node.func.id} is not allowed")
        if path in BLOCKED_ATTR_PATHS or any(path.startswith(prefix) for prefix in BLOCKED_ATTR_PREFIXES):
            self._add(node, "blocked-attribute-call", f"call to {path} is not allowed")
        if isinstance(node.func, ast.Attribute) and node.func.attr in BLOCKED_ATTR_NAMES:
            self._add(node, "blocked-method", f"method {node.func.attr} is not allowed")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr.startswith("__") and node.attr.endswith("__"):
            self._add(node, "dunder-access", f"dunder attribute {node.attr} is not allowed")
        path = self._attr_path(node)
        if path in BLOCKED_ATTR_PATHS:
            self._add(node, "blocked-attribute", f"attribute {path} is not allowed")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_assignment_target(target)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_assignment_target(node.target)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._check_assignment_target(node.target)
        self.generic_visit(node)

    def _check_assignment_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name) and target.value.id == "self":
                return
            self._add(target, "attribute-assignment", "assignment to non-self attributes is not allowed")
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._check_assignment_target(item)

    def _check_module(self, module: str, node: ast.AST) -> None:
        root = module.split(".")[0]
        if root in BLOCKED_MODULES:
            self._add(node, "blocked-import", f"import of {root} is not allowed")
        elif root not in ALLOWED_MODULES:
            self._add(node, "unknown-import", f"import of {root} is not on the allowlist")

    def _add(self, node: ast.AST, code: str, message: str) -> None:
        self.findings.append(
            ScanFinding(
                severity="critical",
                code=code,
                message=message,
                line=getattr(node, "lineno", 0),
                column=getattr(node, "col_offset", 0),
            )
        )

    def _attr_path(self, node: ast.AST) -> str:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(self.import_aliases.get(cur.id, cur.id))
        return ".".join(reversed(parts))

    def _call_path(self, node: ast.AST) -> str:
        if isinstance(node, ast.Attribute):
            return self._attr_path(node)
        if isinstance(node, ast.Name):
            return node.id
        return ""


def scan_source(source: str, *, path: str = "<source>", enforce_model_class: bool = True) -> ScanResult:
    findings: list[ScanFinding] = []
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        finding = ScanFinding(
            severity="critical",
            code="syntax-error",
            message=str(exc),
            line=exc.lineno or 0,
            column=exc.offset or 0,
        )
        return ScanResult(path=path, accepted=False, findings=(finding,))
    scanner = SubmissionScanner()
    scanner.visit(tree)
    findings.extend(scanner.findings)
    if enforce_model_class and scanner.model_submission_classes != 1:
        findings.append(
            ScanFinding(
                severity="critical",
                code="model-class",
                message="submission must define exactly one class named ModelSubmission",
            )
        )
    return ScanResult(path=path, accepted=not findings, findings=tuple(findings))


def scan_file(path: str | Path, *, enforce_filename: bool = False) -> ScanResult:
    p = Path(path)
    findings: list[ScanFinding] = []
    if enforce_filename and p.name != "model_submission.py":
        findings.append(
            ScanFinding(
                severity="critical",
                code="filename",
                message="official submissions must be named model_submission.py",
            )
        )
    try:
        source = p.read_text()
    except OSError as exc:
        return ScanResult(
            path=str(p),
            accepted=False,
            findings=(ScanFinding("critical", "read-error", str(exc)),),
        )
    result = scan_source(source, path=str(p))
    findings.extend(result.findings)
    return ScanResult(path=str(p), accepted=not findings, findings=tuple(findings))


def reject_if_unsafe(path: str | Path, *, enforce_filename: bool = False) -> None:
    result = scan_file(path, enforce_filename=enforce_filename)
    if not result.accepted:
        raise SystemExit(result.to_json())

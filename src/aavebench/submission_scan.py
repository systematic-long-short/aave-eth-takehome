"""AST-based scanner for candidate ``model_submission.py`` files."""

from __future__ import annotations

import ast
import errno
import hashlib
import io
import json
import os
import stat
import tempfile
import tokenize
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class TaintedCallableEntry:
    source: str


@dataclass(frozen=True, slots=True)
class StringValueEntry:
    value: str


ContainerAliasEntry = str | TaintedCallableEntry | StringValueEntry | dict[int | str, object]
ContainerAliases = dict[int | str, ContainerAliasEntry]

FIRST_PARTY_ALLOWED = frozenset({
    "aavebench",
})

THIRD_PARTY_ALLOWED = frozenset({
    "numpy",
    "pandas",
})

PUBLIC_AAVEBENCH_SYMBOLS = frozenset({
    "CarryThresholdBaseline",
    "FLAT",
    "MarketInfo",
    "Model",
    "RunResult",
    "Signal",
    "Tick",
})

AAVEBENCH_INTERNAL_MODULES = frozenset({
    "clients",
    "marketdata",
    "reconciliation",
    "replay",
    "reporting",
    "validation",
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

ALLOWED_MODULES = STDLIB_ALLOWED | FIRST_PARTY_ALLOWED | THIRD_PARTY_ALLOWED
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
    "help",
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
    "pandas.eval",
    "pandas.show_versions",
    "pandas.test",
    "pandas.DataFrame.eval",
    "pandas.DataFrame.query",
    "pandas.ExcelFile",
    "numpy.lib.format.open_memmap",
    "numpy.load",
    "numpy.fromfile",
    "numpy.info",
    "numpy.memmap",
    "numpy.save",
    "numpy.show_config",
    "numpy.test",
    "polars.read_csv",
    "polars.read_json",
    "polars.read_parquet",
    "polars.scan_csv",
    "polars.scan_parquet",
    "operator.attrgetter",
    "operator.methodcaller",
    "string.Formatter",
    "time.sleep",
    "typing.ForwardRef",
    "typing.evaluate_forward_ref",
    "typing.get_type_hints",
})

BLOCKED_ATTR_PREFIXES = ("pandas.read_", "polars.read_", "polars.scan_")
INDIRECT_CALL_DISPATCHERS = frozenset({
    "functools.partial",
    "operator.call",
})
HIGHER_ORDER_CALLBACK_POSITIONS = {
    "map": (0,),
    "filter": (0,),
    "functools.reduce": (0,),
}
HIGHER_ORDER_METHOD_CALLBACK_POSITIONS = {
    "aggregate": (0,),
    "apply": (0,),
    "map": (0,),
    "agg": (0,),
    "transform": (0,),
    "pipe": (0,),
}
HIGHER_ORDER_KEYWORD_CALLBACKS = {
    "bisect.bisect": frozenset({"key"}),
    "bisect.bisect_left": frozenset({"key"}),
    "bisect.bisect_right": frozenset({"key"}),
    "bisect.insort": frozenset({"key"}),
    "bisect.insort_left": frozenset({"key"}),
    "bisect.insort_right": frozenset({"key"}),
    "heapq.merge": frozenset({"key"}),
    "heapq.nlargest": frozenset({"key"}),
    "heapq.nsmallest": frozenset({"key"}),
    "itertools.groupby": frozenset({"key"}),
    "max": frozenset({"key"}),
    "min": frozenset({"key"}),
    "sorted": frozenset({"key"}),
}
HIGHER_ORDER_METHOD_KEYWORD_CALLBACKS = {
    "aggregate": frozenset({"func"}),
    "apply": frozenset({"func"}),
    "map": frozenset({"arg", "func"}),
    "agg": frozenset({"func"}),
    "transform": frozenset({"func"}),
    "pipe": frozenset({"func"}),
    "sort": frozenset({"key"}),
}
PANDAS_STRING_DISPATCH_METHODS = frozenset({
    "agg",
    "aggregate",
    "apply",
    "map",
    "pipe",
    "transform",
})
BLOCKED_PATH_PREFIXES = (
    "numpy.f2py",
    "numpy.lib",
    "numpy.testing",
    "pandas.compat",
    "pandas.io",
    "pandas.core",
    "pandas.testing",
    "pandas.util",
)
BLOCKED_HELPER_PATH_SUFFIXES = (
    "lib.format.open_memmap",
    "f2py.crackfortran.openhook",
    "testing.temppath",
    "compat.get_bz2_file",
    "compat.get_lzma_file",
    "io.common.IOHandles",
    "io.common.check_parent_directory",
    "io.common.file_exists",
    "io.common.file_path_to_url",
    "io.common.get_bz2_file",
    "io.common.get_handle",
    "io.common.get_lzma_file",
    "io.common.is_file_like",
    "io.common.is_fsspec_url",
    "io.common.is_url",
    "io.common.parse_url",
    "io.common.stringify_path",
    "io.common.tarfile",
    "io.common.urlopen",
    "io.common.urljoin",
    "io.common.zipfile",
    "DataFrame.eval",
    "DataFrame.query",
)
BLOCKED_HELPER_PATH_LEAVES = frozenset({
    "check_parent_directory",
    "file_exists",
    "file_path_to_url",
    "get_bz2_file",
    "get_handle",
    "get_lzma_file",
    "open_memmap",
    "openhook",
    "temppath",
})
THIRD_PARTY_SUBMODULE_IMPORT_ROOTS = frozenset({
    "numpy",
    "pandas",
})
BLOCKED_LOADER_METHODS = frozenset({
    "exec_module",
    "get_code",
    "get_data",
    "get_filename",
    "get_source",
    "load_module",
    "set_data",
})
BLOCKED_PATH_SEGMENTS = frozenset({
    "__builtins__",
    "argv",
    "bltns",
    "builtins",
    "cdll",
    "client",
    "connection",
    "create_connection",
    "ctypes",
    "ctypeslib",
    "dlopen",
    "dlsym",
    "dump",
    "environ",
    "execv",
    "execve",
    "file",
    "fileio",
    "find_library",
    "fork",
    "getenv",
    "http",
    "httpx",
    "inspect",
    "libraryloader",
    "link",
    "loader",
    "load_library",
    "loadlibrary",
    "lstat",
    "mkfifo",
    "mknod",
    "modules",
    "ntpath",
    "oledll",
    "open",
    "os",
    "pathlib",
    "popen",
    "posixpath",
    "pydll",
    "pythonapi",
    "putenv",
    "read",
    "readdir",
    "readlink",
    "readline",
    "readlines",
    "request",
    "requests",
    "scandir",
    "socket",
    "spawn",
    "stat",
    "subprocess",
    "symlink",
    "sys",
    "system",
    "tofile",
    "urllib",
    "urlopen",
    "urlretrieve",
    "windll",
    "write",
    "writelines",
}) | BLOCKED_LOADER_METHODS
BLOCKED_CASE_SENSITIVE_PATH_SEGMENTS = frozenset({
    "ExcelFile",
    "HDFStore",
    "HTTPConnection",
    "HTTPSConnection",
    "Path",
    "PosixPath",
    "WindowsPath",
})
BLOCKED_PATH_SEGMENT_PREFIXES = (
    "loadlibrary",
    "read_",
    "save_",
    "write_",
)
READER_MODULE_ROOTS = frozenset({"numpy", "pandas", "polars"})
BLOCKED_READER_NAMES = frozenset({
    "fromfile",
    "fromregex",
    "genfromtxt",
    "open_memmap",
    "load",
    "loadtxt",
    "memmap",
    "recfromcsv",
    "recfromtxt",
    "read_clipboard",
    "read_csv",
    "read_excel",
    "read_feather",
    "read_fwf",
    "read_gbq",
    "read_hdf",
    "read_html",
    "read_ipc",
    "read_json",
    "read_orc",
    "read_parquet",
    "read_pickle",
    "read_sas",
    "read_spss",
    "read_sql",
    "read_sql_query",
    "read_sql_table",
    "read_stata",
    "read_table",
    "read_xml",
    "save",
    "save_to_buffer",
    "savetxt",
    "savez",
    "savez_compressed",
    "scan_csv",
    "scan_delta",
    "scan_ipc",
    "scan_ndjson",
    "scan_parquet",
})
BLOCKED_ATTR_NAMES = frozenset({
    "absolute",
    "chmod",
    "chown",
    "cwd",
    "dump",
    "eval",
    "expanduser",
    "format",
    "format_map",
    "fromfile",
    "get_field",
    "get_handle",
    "home",
    "link",
    "listdir",
    "listdrives",
    "listmounts",
    "listvolumes",
    "load",
    "lstat",
    "mkfifo",
    "mkdir",
    "mknod",
    "memmap",
    "open",
    "posix_spawn",
    "posix_spawnp",
    "query",
    "read_bytes",
    "readlink",
    "read_text",
    "remove",
    "removedirs",
    "rename",
    "replace",
    "rmdir",
    "scandir",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "stat",
    "symlink",
    "resolve",
    "to_csv",
    "to_excel",
    "to_feather",
    "to_hdf",
    "to_json",
    "to_orc",
    "to_parquet",
    "to_pickle",
    "to_sql",
    "to_stata",
    "tofile",
    "touch",
    "unlink",
    "vformat",
    "walk",
    "write_bytes",
    "write_text",
}) | BLOCKED_LOADER_METHODS
BLOCKED_ATTR_NAME_PREFIXES = (
    "ag_",
    "co_",
    "cr_",
    "f_",
    "gi_",
    "tb_",
    "to_",
)
BLOCKED_CALLBACK_PATH_LEAVES = (
    frozenset(path.rsplit(".", 1)[-1] for path in BLOCKED_ATTR_PATHS)
    | frozenset(suffix.rsplit(".", 1)[-1] for suffix in BLOCKED_HELPER_PATH_SUFFIXES)
    | BLOCKED_HELPER_PATH_LEAVES
    | BLOCKED_READER_NAMES
)
BLOCKED_SUBSCRIPT_CALL_KEYS = frozenset({
    "__import__",
    "chmod",
    "chown",
    "compile",
    "create_connection",
    "eval",
    "exec",
    "fork",
    "getenv",
    "help",
    "getpid",
    "getppid",
    "kill",
    "killpg",
    "listdir",
    "mkdir",
    "mkfifo",
    "mknod",
    "open",
    "popen",
    "putenv",
    "remove",
    "removedirs",
    "rename",
    "replace",
    "rmdir",
    "scandir",
    "socket",
    "stat",
    "symlink",
    "system",
    "unlink",
    "walk",
})
BLOCKED_SUBSCRIPT_CALL_KEY_PREFIXES = (
    "exec",
    "posix_spawn",
    "spawn",
)
PANDAS_WRITER_CONSTRUCTOR_SUFFIX = "Writer"
MATCH_ARGS_NAME = "__match_args__"
MAX_SUBMISSION_BYTES = 256 * 1024
_READ_CHUNK_BYTES = 64 * 1024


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


@dataclass(slots=True)
class PreparedSubmission:
    """A private copy of the exact submission bytes that were scanned."""

    original_path: Path
    scan: ScanResult
    staged_path: Path | None = None
    source_sha256: str | None = None
    size_bytes: int = 0
    _tempdir: tempfile.TemporaryDirectory | None = field(default=None, repr=False, compare=False)

    @property
    def import_path(self) -> Path:
        if self.staged_path is None:
            raise RuntimeError("submission was not staged because it could not be read safely")
        return self.staged_path

    def cleanup(self) -> None:
        if self._tempdir is not None:
            self._tempdir.cleanup()
            self._tempdir = None

    def __enter__(self) -> "PreparedSubmission":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.cleanup()


class SubmissionScanner(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: list[ScanFinding] = []
        self.import_aliases: dict[str, str] = {}
        self.assigned_aliases: dict[str, str] = {}
        self.sensitive_aliases: dict[str, str] = {}
        self.container_aliases: dict[str, ContainerAliases] = {}
        self.call_return_aliases: dict[str, str] = {}
        self.string_aliases: dict[str, str] = {}
        self.string_attribute_aliases: dict[str, str] = {}
        self.pandas_method_aliases: dict[str, str] = {}
        self.tainted_callable_aliases: set[str] = set()
        self.tainted_callable_attributes: set[str] = set()
        self.class_name_stack: list[str] = []
        self.function_depth = 0
        self.model_submission_classes = 0

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_module(alias.name, node)
            local_name = alias.asname or alias.name.split(".")[0]
            if alias.asname:
                self.import_aliases[local_name] = alias.name
            else:
                self.import_aliases[local_name] = alias.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is None or any(alias.name == "*" for alias in node.names):
            self._add(node, "blocked-import", "wildcard or relative imports are not allowed")
        else:
            self._check_module(node.module, node)
            for alias in node.names:
                resolved = f"{node.module}.{alias.name}"
                if self._is_blocked_imported_symbol(resolved):
                    self._add(
                        node,
                        "blocked-import",
                        f"direct import of {resolved} is not allowed",
                    )
                self.import_aliases[alias.asname or alias.name] = resolved
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if node.name == "ModelSubmission":
            self.model_submission_classes += 1
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call):
                self._add(decorator, "decorator-call", "callable class decorators are not allowed")
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword)
        self.class_name_stack.append(node.name)
        try:
            for statement in node.body:
                self.visit(statement)
        finally:
            self.class_name_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function_definition(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function_definition(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._check_argument_defaults(node.args)
        self.visit(node.args)
        self.function_depth += 1
        try:
            self.visit(node.body)
        finally:
            self.function_depth -= 1

    def _visit_function_definition(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        return_alias = self._function_return_alias_path(node)
        self._clear_alias_name(node.name)
        if return_alias:
            self.call_return_aliases[node.name] = return_alias
        self._check_argument_defaults(node.args)
        default_alias_state = self._capture_alias_state()
        defaulted_names = self._bind_function_default_aliases(node.args)
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.visit(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        for type_param in getattr(node, "type_params", ()):
            self.visit(type_param)
        self.function_depth += 1
        try:
            for statement in node.body:
                self.visit(statement)
        finally:
            self.function_depth -= 1
            self._restore_alias_names(default_alias_state, defaulted_names)

    def visit_Call(self, node: ast.Call) -> None:
        path = self._call_path(node.func)
        raw_name = node.func.id if isinstance(node.func, ast.Name) else ""
        subscript_key = self._blocked_subscript_call_key(node.func)
        dynamic_target = self._blocked_dynamic_call_target(node.func)
        indirect_dynamic_target = self._blocked_indirect_call_dispatch(node)
        tainted_callable_target = self._tainted_callable_target(node.func)
        lambda_callback_target = self._blocked_lambda_callback_dispatch(node)
        tainted_callback_target = self._blocked_higher_order_callback_dispatch(node)
        string_callback_target = self._blocked_higher_order_string_callback_dispatch(node)
        if raw_name in BLOCKED_CALL_NAMES:
            self._add(node, "blocked-call", f"call to {raw_name} is not allowed")
        if self._is_blocked_path(path):
            self._add(node, "blocked-attribute-call", f"call to {path} is not allowed")
        if subscript_key:
            self._add(
                node,
                "blocked-subscript-call",
                f"subscript call to {subscript_key} is not allowed",
            )
        if dynamic_target:
            self._add(
                node,
                "dynamic-call",
                f"dynamic callable target from {dynamic_target} is not allowed",
            )
        if indirect_dynamic_target:
            self._add(
                node,
                "dynamic-call",
                f"dynamic callable target from {indirect_dynamic_target} is not allowed",
            )
        if tainted_callable_target:
            self._add(
                node,
                "dynamic-call",
                f"tainted callable alias {tainted_callable_target} is not allowed",
            )
        if lambda_callback_target:
            self._add(
                node,
                "dynamic-call",
                f"dynamic callable lambda argument {lambda_callback_target} is not allowed",
            )
        if tainted_callback_target:
            self._add(
                node,
                "dynamic-call",
                f"tainted callable callback {tainted_callback_target} is not allowed",
            )
        if string_callback_target:
            self._add(
                node,
                "blocked-string-callback",
                f"string callback {string_callback_target} is not allowed",
            )
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in BLOCKED_CALL_NAMES:
                self._add(node, "blocked-call", f"call to {node.func.attr} is not allowed")
            if self._is_blocked_attr_name(node.func.attr):
                self._add(node, "blocked-method", f"method {node.func.attr} is not allowed")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if not isinstance(node.ctx, ast.Load):
            return
        resolved = self._resolve_name(node.id)
        if self._is_dunder_name(node.id):
            self._add(node, "dunder-reference", f"dunder name {node.id} is not allowed")
        if node.id in BLOCKED_CALL_NAMES:
            self._add(node, "blocked-reference", f"reference to {node.id} is not allowed")
        elif self._is_blocked_path(resolved):
            self._add(node, "blocked-reference", f"reference to {resolved} is not allowed")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if self._is_dunder_name(node.attr):
            self._add(node, "dunder-access", f"dunder attribute {node.attr} is not allowed")
        elif self._is_private_name(node.attr):
            self._add(node, "private-attribute", f"private attribute {node.attr} is not allowed")
        path = self._attr_path(node)
        if self._is_blocked_path(path):
            self._add(node, "blocked-attribute", f"attribute {path} is not allowed")
        elif self._is_blocked_reader_writer_leaf(node.attr):
            self._add(node, "blocked-attribute", f"attribute {node.attr} is not allowed")
        if self._is_blocked_attr_name(node.attr):
            self._add(node, "blocked-attribute", f"attribute {node.attr} is not allowed")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_assignment_target(target)
            self._check_match_args_definition(target, node.value)
        for target in node.targets:
            self._bind_assignment_value(target, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_assignment_target(node.target)
        self._check_match_args_definition(node.target, node.value)
        self._bind_assignment_value(node.target, node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._check_assignment_target(node.target)
        self._clear_assignment_alias(node.target)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._check_assignment_target(node.target)
        self._bind_assignment_value(node.target, node.value)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self._check_assignment_target(node.target)
        self._bind_iteration_target(node.target, node.iter)
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._check_assignment_target(node.target)
        self._bind_iteration_target(node.target, node.iter)
        self.generic_visit(node)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension((node.elt,), node.generators)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension((node.elt,), node.generators)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension((node.elt,), node.generators)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension((node.key, node.value), node.generators)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            if item.optional_vars is not None:
                self._check_assignment_target(item.optional_vars)
                self._clear_assignment_alias(item.optional_vars)
        self.generic_visit(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            if item.optional_vars is not None:
                self._check_assignment_target(item.optional_vars)
                self._clear_assignment_alias(item.optional_vars)
        self.generic_visit(node)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self._check_assignment_target(target)
            self._clear_assignment_alias(target)
        self.generic_visit(node)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        subject_path = self._match_expression_path(node.subject)
        pattern_names: set[str] = set()
        for case in node.cases:
            pattern_names.update(self._pattern_bound_names(case.pattern))
        for case in node.cases:
            for name in pattern_names:
                self._clear_alias_name(name)
            self._visit_pattern(case.pattern, subject_path, node.subject)
            if case.guard is not None:
                self.visit(case.guard)
            for statement in case.body:
                self.visit(statement)
        for name in pattern_names:
            self._clear_alias_name(name)

    def _check_assignment_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name) and target.value.id == "self":
                return
            self._add(target, "attribute-assignment", "assignment to non-self attributes is not allowed")
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._check_assignment_target(item)
        elif isinstance(target, ast.Starred):
            self._check_assignment_target(target.value)

    def _check_argument_defaults(self, arguments: ast.arguments) -> None:
        positional_args = (*arguments.posonlyargs, *arguments.args)
        defaulted_args = positional_args[len(positional_args) - len(arguments.defaults) :]
        for arg, default in zip(defaulted_args, arguments.defaults, strict=True):
            self._check_callable_default(arg.arg, default)
        for arg, default in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True):
            if default is not None:
                self._check_callable_default(arg.arg, default)

    def _bind_function_default_aliases(self, arguments: ast.arguments) -> set[str]:
        defaulted_names: set[str] = set()
        positional_args = (*arguments.posonlyargs, *arguments.args)
        defaulted_args = positional_args[len(positional_args) - len(arguments.defaults) :]
        for arg, default in zip(defaulted_args, arguments.defaults, strict=True):
            target = ast.Name(id=arg.arg, ctx=ast.Store())
            self._bind_assignment_value(target, default)
            defaulted_names.add(arg.arg)
        for arg, default in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True):
            if default is None:
                continue
            target = ast.Name(id=arg.arg, ctx=ast.Store())
            self._bind_assignment_value(target, default)
            defaulted_names.add(arg.arg)
        return defaulted_names

    def _check_callable_default(self, name: str, default: ast.AST) -> None:
        tainted_source = self._callable_default_taint_source(default)
        if not tainted_source:
            return
        self._add(
            default,
            "dynamic-call",
            f"tainted callable default for {name} from {tainted_source} is not allowed",
        )

    def _check_match_args_definition(self, target: ast.AST, value: ast.AST | None) -> None:
        if not self._target_defines_name(target, MATCH_ARGS_NAME):
            return
        self._add(target, "dunder-assignment", "__match_args__ definitions are not allowed")
        for attr_node in self._literal_string_nodes(value):
            self._check_pattern_attr(attr_node, attr_node.value, attr_node.value)

    def _target_defines_name(self, target: ast.AST, name: str) -> bool:
        if isinstance(target, ast.Name):
            return target.id == name
        if isinstance(target, (ast.Tuple, ast.List)):
            return any(self._target_defines_name(item, name) for item in target.elts)
        if isinstance(target, ast.Starred):
            return self._target_defines_name(target.value, name)
        return False

    def _literal_string_nodes(self, node: ast.AST | None) -> tuple[ast.Constant, ...]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return (node,)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            string_nodes: list[ast.Constant] = []
            for item in node.elts:
                string_nodes.extend(self._literal_string_nodes(item))
            return tuple(string_nodes)
        return ()

    def _check_module(self, module: str, node: ast.AST) -> None:
        root = module.split(".")[0]
        if root in BLOCKED_MODULES:
            self._add(node, "blocked-import", f"import of {root} is not allowed")
        elif root in THIRD_PARTY_SUBMODULE_IMPORT_ROOTS and module != root:
            self._add(node, "blocked-import", f"submodule import of {module} is not allowed")
        elif self._is_blocked_path(module):
            self._add(node, "blocked-import", f"import of {module} is not allowed")
        elif root == "aavebench" and module != "aavebench":
            self._add(
                node,
                "blocked-import",
                "only public symbols may be imported from aavebench",
            )
        elif root not in ALLOWED_MODULES:
            self._add(node, "unknown-import", f"import of {root} is not on the allowlist")

    def _is_blocked_imported_symbol(self, path: str) -> bool:
        if path.startswith("aavebench."):
            parts = path.split(".")
            return len(parts) != 2 or parts[1] not in PUBLIC_AAVEBENCH_SYMBOLS
        if self._has_private_import_segment(path.split(".")):
            return True
        return self._is_blocked_path(path)

    def _is_blocked_path(self, path: str) -> bool:
        if not path:
            return False
        parts = path.split(".")
        if path in BLOCKED_ATTR_PATHS or any(path.startswith(prefix) for prefix in BLOCKED_ATTR_PREFIXES):
            return True
        if parts[0] == "pandas" and any(
            part.endswith(PANDAS_WRITER_CONSTRUCTOR_SUFFIX) for part in parts[1:]
        ):
            return True
        if self._is_rootless_aavebench_internal_path(parts):
            return True
        if self._has_blocked_helper_suffix(parts):
            return True
        if self._has_blocked_prefix(parts) or self._has_blocked_segment(parts):
            return True
        if parts[0] in READER_MODULE_ROOTS and any(part in BLOCKED_READER_NAMES for part in parts[1:]):
            return True
        if parts[0] == "aavebench" and len(parts) > 1 and parts[1] not in PUBLIC_AAVEBENCH_SYMBOLS:
            return True
        return False

    def _is_rootless_aavebench_internal_path(self, parts: list[str]) -> bool:
        return len(parts) > 1 and parts[0] in AAVEBENCH_INTERNAL_MODULES

    def _is_blocked_attr_name(self, name: str) -> bool:
        return name in BLOCKED_ATTR_NAMES or any(
            name.startswith(prefix) for prefix in BLOCKED_ATTR_NAME_PREFIXES
        )

    def _is_blocked_reader_writer_leaf(self, name: str) -> bool:
        return name in BLOCKED_READER_NAMES or name.endswith(PANDAS_WRITER_CONSTRUCTOR_SUFFIX)

    def _is_dunder_name(self, name: str) -> bool:
        return len(name) > 4 and name.startswith("__") and name.endswith("__")

    def _is_private_name(self, name: str) -> bool:
        return name.startswith("_")

    def _has_blocked_prefix(self, parts: list[str]) -> bool:
        for prefix in BLOCKED_PATH_PREFIXES:
            prefix_parts = prefix.split(".")
            if len(parts) >= len(prefix_parts) and parts[: len(prefix_parts)] == prefix_parts:
                return True
        return False

    def _has_blocked_segment(self, parts: list[str]) -> bool:
        if any(part in BLOCKED_CASE_SENSITIVE_PATH_SEGMENTS for part in parts):
            return True
        for part in parts:
            normalized = part.lower()
            if normalized in BLOCKED_PATH_SEGMENTS:
                return True
            if any(normalized.startswith(prefix) for prefix in BLOCKED_PATH_SEGMENT_PREFIXES):
                return True
        return False

    def _has_blocked_helper_suffix(self, parts: list[str]) -> bool:
        if not parts:
            return False
        if parts[-1] in BLOCKED_HELPER_PATH_LEAVES:
            return True
        for suffix in BLOCKED_HELPER_PATH_SUFFIXES:
            suffix_parts = suffix.split(".")
            if len(parts) >= len(suffix_parts) and parts[-len(suffix_parts) :] == suffix_parts:
                return True
        return False

    def _has_private_import_segment(self, parts: list[str]) -> bool:
        return any(part.startswith("_") for part in parts[1:])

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

    def _bind_assignment_value(self, target: ast.AST, value: ast.AST | None) -> None:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            self._bind_sequence_assignment_value(target, value)
            return

        alias_path = self._assignment_alias_path(value)
        container_aliases = self._container_alias_paths(value)
        tainted_callable_source = self._tainted_callable_source(value)
        string_value = self._string_value(value)
        pandas_method_name = self._pandas_higher_order_method_alias(value)
        self._bind_assignment_alias(target, alias_path, container_aliases)
        self._bind_tainted_callable_alias(target, tainted_callable_source)
        self._bind_string_alias(target, string_value)
        self._bind_pandas_method_alias(target, pandas_method_name)
        self._bind_call_return_alias(target, value)

    def _bind_iteration_target(self, target: ast.AST, iterable: ast.AST) -> None:
        entries = self._iterable_element_entries(iterable)
        if entries:
            self._bind_target_from_container_entries(target, entries)
            return
        self._clear_assignment_alias(target)

    def _visit_comprehension(
        self,
        result_nodes: tuple[ast.AST, ...],
        generators: list[ast.comprehension],
    ) -> None:
        alias_state = self._capture_alias_state()
        target_names: set[str] = set()
        try:
            for generator in generators:
                self.visit(generator.iter)
                self._check_assignment_target(generator.target)
                target_names.update(self._target_bound_names(generator.target))
                self._bind_iteration_target(generator.target, generator.iter)
                for condition in generator.ifs:
                    self.visit(condition)
            for result_node in result_nodes:
                self.visit(result_node)
        finally:
            self._restore_alias_names(alias_state, target_names)

    def _capture_alias_state(
        self,
    ) -> tuple[
        dict[str, str],
        dict[str, str],
        dict[str, ContainerAliases],
        dict[str, str],
        dict[str, str],
        dict[str, str],
        set[str],
    ]:
        return (
            dict(self.assigned_aliases),
            dict(self.sensitive_aliases),
            {
                name: self._copy_container_aliases(aliases)
                for name, aliases in self.container_aliases.items()
            },
            dict(self.call_return_aliases),
            dict(self.string_aliases),
            dict(self.pandas_method_aliases),
            set(self.tainted_callable_aliases),
        )

    def _restore_alias_names(
        self,
        state: tuple[
            dict[str, str],
            dict[str, str],
            dict[str, ContainerAliases],
            dict[str, str],
            dict[str, str],
            dict[str, str],
            set[str],
        ],
        names: set[str],
    ) -> None:
        (
            assigned_aliases,
            sensitive_aliases,
            container_aliases,
            call_return_aliases,
            string_aliases,
            pandas_method_aliases,
            tainted_callable_aliases,
        ) = state
        for name in names:
            if name in assigned_aliases:
                self.assigned_aliases[name] = assigned_aliases[name]
            else:
                self.assigned_aliases.pop(name, None)

            if name in sensitive_aliases:
                self.sensitive_aliases[name] = sensitive_aliases[name]
            else:
                self.sensitive_aliases.pop(name, None)

            if name in container_aliases:
                self._set_container_aliases(name, container_aliases[name])
            else:
                self._clear_container_alias_name(name)

            if name in call_return_aliases:
                self.call_return_aliases[name] = call_return_aliases[name]
            else:
                self.call_return_aliases.pop(name, None)

            if name in string_aliases:
                self.string_aliases[name] = string_aliases[name]
            else:
                self.string_aliases.pop(name, None)

            if name in pandas_method_aliases:
                self.pandas_method_aliases[name] = pandas_method_aliases[name]
            else:
                self.pandas_method_aliases.pop(name, None)

            if name in tainted_callable_aliases:
                self.tainted_callable_aliases.add(name)

    def _target_bound_names(self, target: ast.AST) -> set[str]:
        if isinstance(target, ast.Name):
            return {target.id}
        if isinstance(target, (ast.Tuple, ast.List)):
            names: set[str] = set()
            for item in target.elts:
                names.update(self._target_bound_names(item))
            return names
        if isinstance(target, ast.Starred):
            return self._target_bound_names(target.value)
        return set()

    def _bind_sequence_assignment_value(
        self,
        target: ast.Tuple | ast.List,
        value: ast.Tuple | ast.List,
    ) -> None:
        starred_indices = [
            index for index, target_item in enumerate(target.elts) if isinstance(target_item, ast.Starred)
        ]
        if not starred_indices:
            if len(target.elts) != len(value.elts):
                self._clear_assignment_alias(target)
                return
            for target_item, value_item in zip(target.elts, value.elts, strict=True):
                self._bind_assignment_value(target_item, value_item)
            return

        if len(starred_indices) != 1:
            self._clear_assignment_alias(target)
            return

        starred_index = starred_indices[0]
        required_values = len(target.elts) - 1
        if len(value.elts) < required_values:
            self._clear_assignment_alias(target)
            return

        leading_targets = target.elts[:starred_index]
        trailing_targets = target.elts[starred_index + 1 :]
        trailing_value_start = len(value.elts) - len(trailing_targets)

        for target_item, value_item in zip(
            leading_targets,
            value.elts[:starred_index],
            strict=True,
        ):
            self._bind_assignment_value(target_item, value_item)

        self._bind_starred_assignment_value(
            target.elts[starred_index],
            value.elts[starred_index:trailing_value_start],
        )

        for target_item, value_item in zip(
            trailing_targets,
            value.elts[trailing_value_start:],
            strict=True,
        ):
            self._bind_assignment_value(target_item, value_item)

    def _bind_starred_assignment_value(self, target: ast.AST, values: list[ast.AST]) -> None:
        if not isinstance(target, ast.Starred):
            self._clear_assignment_alias(target)
            return
        container_aliases: dict[int | str, str] = {}
        for index, item in enumerate(values):
            alias_path = self._assignment_alias_path(item)
            if alias_path:
                container_aliases[index] = alias_path
        self._bind_assignment_alias(target.value, "", container_aliases)

    def _bind_target_from_container_entries(
        self,
        target: ast.AST,
        entries: tuple[ContainerAliasEntry, ...],
    ) -> None:
        tainted_source = self._container_entries_taint_source(entries)
        if tainted_source:
            self._bind_assignment_alias(target, "", None)
            self._bind_tainted_callable_alias(target, tainted_source)
            return

        if isinstance(target, ast.Name):
            alias_paths = [entry for entry in entries if isinstance(entry, str)]
            if len(alias_paths) == len(entries) and len(set(alias_paths)) == 1:
                self._bind_assignment_alias(target, alias_paths[0])
                return

            string_values = [entry.value for entry in entries if isinstance(entry, StringValueEntry)]
            if len(string_values) == len(entries) and len(set(string_values)) == 1:
                self._bind_assignment_alias(target, "", None)
                self._bind_string_alias(target, string_values[0])
                return

            nested_aliases = [entry for entry in entries if isinstance(entry, dict)]
            if len(nested_aliases) == len(entries) and len(nested_aliases) == 1:
                self._bind_assignment_alias(
                    target,
                    "",
                    self._copy_container_aliases(nested_aliases[0]),
                )
                return

            self._clear_assignment_alias(target)
            return

        if isinstance(target, (ast.Tuple, ast.List)):
            for index, item in enumerate(target.elts):
                if isinstance(item, ast.Starred):
                    self._clear_assignment_alias(item)
                    continue
                child_entries = tuple(
                    entry[index]
                    for entry in entries
                    if isinstance(entry, dict) and index in entry
                )
                if child_entries:
                    self._bind_target_from_container_entries(item, child_entries)
                else:
                    self._clear_assignment_alias(item)
            return

        if isinstance(target, ast.Starred):
            self._clear_assignment_alias(target)
            return

        self._clear_assignment_alias(target)

    def _container_entries_taint_source(
        self,
        entries: tuple[ContainerAliasEntry, ...],
    ) -> str:
        for entry in entries:
            nested_source = self._container_entry_taint_source(entry)
            if nested_source:
                return nested_source
        return ""

    def _container_entry_taint_source(self, entry: ContainerAliasEntry | None) -> str:
        if isinstance(entry, TaintedCallableEntry):
            return entry.source
        if isinstance(entry, dict):
            return self._container_entries_taint_source(tuple(entry.values()))
        return ""

    def _bind_assignment_alias(
        self,
        target: ast.AST,
        alias_path: str,
        container_aliases: ContainerAliases | None = None,
    ) -> None:
        if isinstance(target, ast.Name):
            if self._in_class_body():
                self._check_sensitive_attribute_alias_assignment(
                    target,
                    alias_path,
                    container_aliases,
                    "class attribute",
                )
            self.call_return_aliases.pop(target.id, None)
            if alias_path:
                self.assigned_aliases[target.id] = alias_path
                self._record_sensitive_alias(target.id, alias_path)
            else:
                self.assigned_aliases.pop(target.id, None)
            self._set_container_aliases(target.id, container_aliases)
        elif isinstance(target, ast.Attribute):
            self._check_sensitive_attribute_alias_assignment(
                target,
                alias_path,
                container_aliases,
                "attribute",
            )
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._clear_assignment_alias(item)
        elif isinstance(target, ast.Starred):
            self._bind_assignment_alias(target.value, alias_path, container_aliases)

    def _clear_assignment_alias(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._clear_alias_name(target.id)
        elif isinstance(target, ast.Attribute):
            self._clear_assignment_alias(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._clear_assignment_alias(item)
        elif isinstance(target, ast.Starred):
            self._clear_assignment_alias(target.value)

    def _clear_alias_name(self, name: str) -> None:
        self.assigned_aliases.pop(name, None)
        self.call_return_aliases.pop(name, None)
        self.string_aliases.pop(name, None)
        self.pandas_method_aliases.pop(name, None)
        self._clear_container_alias_name(name)

    def _set_container_aliases(
        self,
        name: str,
        container_aliases: ContainerAliases | None,
    ) -> None:
        if container_aliases:
            aliases = self._copy_container_aliases(container_aliases)
            existing_aliases = self.container_aliases.get(name)
            if existing_aliases:
                self._merge_tainted_container_aliases(aliases, existing_aliases)
            self.container_aliases[name] = aliases
            return
        self._clear_container_alias_name(name)

    def _clear_container_alias_name(self, name: str) -> None:
        aliases = self.container_aliases.get(name)
        if aliases and self._container_aliases_have_tainted_callable(aliases):
            return
        self.container_aliases.pop(name, None)

    def _merge_tainted_container_aliases(
        self,
        target: ContainerAliases,
        source: ContainerAliases,
    ) -> None:
        for key, entry in source.items():
            if isinstance(entry, TaintedCallableEntry):
                target[key] = entry
            elif isinstance(entry, dict) and self._container_aliases_have_tainted_callable(entry):
                target_entry = target.get(key)
                if isinstance(target_entry, dict):
                    self._merge_tainted_container_aliases(target_entry, entry)
                else:
                    target[key] = self._copy_container_aliases(entry)

    def _container_aliases_have_tainted_callable(self, aliases: ContainerAliases) -> bool:
        for entry in aliases.values():
            if isinstance(entry, TaintedCallableEntry):
                return True
            if isinstance(entry, dict) and self._container_aliases_have_tainted_callable(entry):
                return True
        return False

    def _bind_tainted_callable_alias(self, target: ast.AST, source: str) -> None:
        if isinstance(target, ast.Name):
            if source:
                self.tainted_callable_aliases.add(target.id)
                if self._in_class_body():
                    self._bind_tainted_class_attribute(target.id)
            return
        if isinstance(target, ast.Attribute):
            attr_path = self._attribute_taint_path(target)
            if attr_path and source:
                self.tainted_callable_attributes.add(attr_path)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._clear_assignment_alias(item)
            return
        if isinstance(target, ast.Starred):
            self._bind_tainted_callable_alias(target.value, source)

    def _bind_string_alias(self, target: ast.AST, value: str) -> None:
        if isinstance(target, ast.Name):
            if self._in_class_body():
                self._bind_string_class_attribute(target.id, value)
            if value:
                self.string_aliases[target.id] = value
            else:
                self.string_aliases.pop(target.id, None)
            return
        if isinstance(target, ast.Attribute):
            attr_path = self._attribute_taint_path(target)
            if not attr_path:
                return
            if value:
                self.string_attribute_aliases[attr_path] = value
            else:
                self.string_attribute_aliases.pop(attr_path, None)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._bind_string_alias(item, "")
            return
        if isinstance(target, ast.Starred):
            self._bind_string_alias(target.value, value)

    def _bind_string_class_attribute(self, name: str, value: str) -> None:
        class_name = self.class_name_stack[-1]
        for attr_path in (f"{class_name}.{name}", f"self.{name}", f"type(self).{name}"):
            if value:
                self.string_attribute_aliases[attr_path] = value
            else:
                self.string_attribute_aliases.pop(attr_path, None)

    def _bind_pandas_method_alias(self, target: ast.AST, method_name: str) -> None:
        if isinstance(target, ast.Name):
            if method_name:
                self.pandas_method_aliases[target.id] = method_name
            else:
                self.pandas_method_aliases.pop(target.id, None)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._bind_pandas_method_alias(item, "")
            return
        if isinstance(target, ast.Starred):
            self._bind_pandas_method_alias(target.value, method_name)

    def _pandas_higher_order_method_alias(self, value: ast.AST | None) -> str:
        if isinstance(value, ast.Attribute) and value.attr in HIGHER_ORDER_METHOD_CALLBACK_POSITIONS:
            return value.attr
        if isinstance(value, ast.NamedExpr):
            return self._pandas_higher_order_method_alias(value.value)
        return ""

    def _in_class_body(self) -> bool:
        return bool(self.class_name_stack) and self.function_depth == 0

    def _bind_tainted_class_attribute(self, name: str) -> None:
        class_name = self.class_name_stack[-1]
        self.tainted_callable_attributes.add(f"{class_name}.{name}")
        self.tainted_callable_attributes.add(f"self.{name}")
        self.tainted_callable_attributes.add(f"type(self).{name}")

    def _visit_pattern(
        self,
        pattern: ast.AST,
        subject_path: str = "",
        subject_value: ast.AST | ContainerAliasEntry | None = None,
    ) -> None:
        if isinstance(pattern, ast.MatchValue):
            self.visit(pattern.value)
        elif isinstance(pattern, ast.MatchSequence):
            entries = self._sequence_pattern_entries(subject_value)
            for index, item in enumerate(pattern.patterns):
                item_value = entries.get(index)
                self._visit_pattern(item, "", item_value)
        elif isinstance(pattern, ast.MatchMapping):
            for key in pattern.keys:
                self.visit(key)
            for key, item in zip(pattern.keys, pattern.patterns, strict=True):
                key_entry = self._mapping_pattern_entry(subject_value, key)
                key_path = key_entry if isinstance(key_entry, str) else self._pattern_key_path(
                    subject_path,
                    key,
                )
                self._visit_pattern(item, key_path, key_entry)
            if pattern.rest is not None:
                self._clear_alias_name(pattern.rest)
        elif isinstance(pattern, ast.MatchClass):
            self._visit_match_class_pattern(pattern, subject_path)
        elif isinstance(pattern, ast.MatchStar):
            if pattern.name is not None:
                self._clear_alias_name(pattern.name)
        elif isinstance(pattern, ast.MatchAs):
            if pattern.pattern is not None:
                self._visit_pattern(pattern.pattern, subject_path, subject_value)
            if pattern.name is not None:
                self._bind_pattern_name(pattern.name, subject_path, subject_value)
        elif isinstance(pattern, ast.MatchOr):
            for item in pattern.patterns:
                self._visit_pattern(item, subject_path, subject_value)
            for name in self._pattern_bound_names(pattern):
                self._clear_alias_name(name)

    def _visit_match_class_pattern(self, pattern: ast.MatchClass, subject_path: str) -> None:
        self.visit(pattern.cls)
        class_path = self._match_expression_path(pattern.cls)
        if pattern.patterns:
            self._add(
                pattern,
                "positional-match-class",
                "positional class patterns are not allowed",
            )
        for item in pattern.patterns:
            self._visit_pattern(item)
        for attr, item in zip(pattern.kwd_attrs, pattern.kwd_patterns, strict=True):
            attr_path = self._pattern_attr_path(subject_path, class_path, attr)
            self._check_pattern_attr(pattern, attr, attr_path)
            self._visit_pattern(item, attr_path)

    def _bind_pattern_name(
        self,
        name: str,
        alias_path: str,
        subject_value: ast.AST | ContainerAliasEntry | None = None,
    ) -> None:
        target = ast.Name(id=name, ctx=ast.Store())
        if isinstance(subject_value, TaintedCallableEntry):
            self._bind_assignment_alias(target, "", None)
            self._bind_tainted_callable_alias(target, subject_value.source)
            return
        if isinstance(subject_value, str):
            self._bind_assignment_alias(target, subject_value)
            return
        if isinstance(subject_value, dict):
            self._bind_assignment_alias(target, "", self._copy_container_aliases(subject_value))
            return
        if isinstance(subject_value, ast.AST):
            self._bind_assignment_value(target, subject_value)
            if (
                alias_path
                and name not in self.assigned_aliases
                and name not in self.container_aliases
                and name not in self.tainted_callable_aliases
            ):
                self.assigned_aliases[name] = alias_path
                self._record_sensitive_alias(name, alias_path)
            return
        if alias_path:
            self.assigned_aliases[name] = alias_path
            self._record_sensitive_alias(name, alias_path)
            self._clear_container_alias_name(name)
        else:
            self._clear_alias_name(name)

    def _record_sensitive_alias(self, name: str, alias_path: str) -> None:
        if self._is_sensitive_alias_path(alias_path):
            self.sensitive_aliases[name] = alias_path

    def _is_sensitive_alias_path(self, path: str) -> bool:
        if not path:
            return False
        root = path.split(".", 1)[0]
        return root in FIRST_PARTY_ALLOWED | THIRD_PARTY_ALLOWED or self._is_blocked_path(path)

    def _check_sensitive_attribute_alias_assignment(
        self,
        target: ast.AST,
        alias_path: str,
        container_aliases: ContainerAliases | None,
        target_kind: str,
    ) -> None:
        if alias_path and self._is_sensitive_attribute_alias_path(alias_path):
            self._add(
                target,
                "attribute-assignment",
                f"assignment of sensitive alias {alias_path} to {target_kind} is not allowed",
            )
        if container_aliases and self._container_aliases_have_sensitive_attribute_alias(
            container_aliases
        ):
            self._add(
                target,
                "attribute-assignment",
                f"assignment of sensitive alias container to {target_kind} is not allowed",
            )

    def _container_aliases_have_sensitive_attribute_alias(
        self,
        aliases: ContainerAliases,
    ) -> bool:
        for entry in aliases.values():
            if isinstance(entry, str) and self._is_sensitive_attribute_alias_path(entry):
                return True
            if isinstance(entry, dict) and self._container_aliases_have_sensitive_attribute_alias(
                entry
            ):
                return True
        return False

    def _is_sensitive_attribute_alias_path(self, path: str) -> bool:
        if not path:
            return False
        if self._is_blocked_path(path):
            return True

        root = path.split(".", 1)[0]
        if path in FIRST_PARTY_ALLOWED | THIRD_PARTY_ALLOWED | READER_MODULE_ROOTS:
            return True
        if path in BLOCKED_MODULES:
            return True
        return root in STDLIB_ALLOWED and self._stdlib_root_has_blocked_descendant(root)

    def _stdlib_root_has_blocked_descendant(self, root: str) -> bool:
        prefix = f"{root}."
        return any(path.startswith(prefix) for path in BLOCKED_ATTR_PATHS) or any(
            path.startswith(prefix) for path in BLOCKED_ATTR_PREFIXES
        )

    def _pattern_bound_names(self, pattern: ast.AST) -> set[str]:
        names: set[str] = set()
        if isinstance(pattern, ast.MatchAs):
            if pattern.name is not None:
                names.add(pattern.name)
            if pattern.pattern is not None:
                names.update(self._pattern_bound_names(pattern.pattern))
        elif isinstance(pattern, ast.MatchStar):
            if pattern.name is not None:
                names.add(pattern.name)
        elif isinstance(pattern, ast.MatchMapping):
            if pattern.rest is not None:
                names.add(pattern.rest)
            for item in pattern.patterns:
                names.update(self._pattern_bound_names(item))
        elif isinstance(pattern, ast.MatchClass):
            for item in pattern.patterns:
                names.update(self._pattern_bound_names(item))
            for item in pattern.kwd_patterns:
                names.update(self._pattern_bound_names(item))
        elif isinstance(pattern, ast.MatchOr):
            for item in pattern.patterns:
                names.update(self._pattern_bound_names(item))
        elif isinstance(pattern, ast.MatchSequence):
            for item in pattern.patterns:
                names.update(self._pattern_bound_names(item))
        return names

    def _pattern_attr_path(self, subject_path: str, class_path: str, attr: str) -> str:
        root = subject_path or class_path
        if not root:
            return attr
        return f"{root}.{attr}"

    def _pattern_key_path(self, subject_path: str, key: ast.AST | None) -> str:
        literal_key = self._literal_subscript_key(key)
        if subject_path and literal_key is not None:
            return f"{subject_path}.{literal_key}"
        return ""

    def _mapping_pattern_entry(
        self,
        subject_value: ast.AST | ContainerAliasEntry | None,
        key: ast.AST | None,
    ) -> ContainerAliasEntry | None:
        literal_key = self._literal_subscript_key(key)
        if literal_key is None:
            return None
        if isinstance(subject_value, dict):
            return subject_value.get(literal_key)
        if isinstance(subject_value, ast.Dict):
            for key_node, value_node in zip(subject_value.keys, subject_value.values, strict=True):
                if self._literal_subscript_key(key_node) == literal_key:
                    return self._container_entry_from_value(value_node)
            return None
        if isinstance(subject_value, ast.NamedExpr):
            return self._mapping_pattern_entry(subject_value.value, key)
        if isinstance(subject_value, ast.AST):
            container = self._expression_container_aliases(subject_value)
            if not container:
                container = self._container_alias_paths(subject_value)
            return container.get(literal_key)
        return None

    def _sequence_pattern_entries(
        self,
        subject_value: ast.AST | ContainerAliasEntry | None,
    ) -> dict[int, ContainerAliasEntry]:
        if isinstance(subject_value, dict):
            return {
                key: value
                for key, value in subject_value.items()
                if isinstance(key, int)
            }
        if isinstance(subject_value, (ast.Tuple, ast.List)):
            entries: dict[int, ContainerAliasEntry] = {}
            for index, item in enumerate(subject_value.elts):
                entry = self._container_entry_from_value(item)
                if entry is not None:
                    entries[index] = entry
            return entries
        if isinstance(subject_value, ast.NamedExpr):
            return self._sequence_pattern_entries(subject_value.value)
        if isinstance(subject_value, ast.AST):
            container = self._expression_container_aliases(subject_value)
            if not container:
                container = self._container_alias_paths(subject_value)
            return {
                key: value
                for key, value in container.items()
                if isinstance(key, int)
            }
        return {}

    def _check_pattern_attr(self, node: ast.AST, attr: str, attr_path: str) -> None:
        if self._is_dunder_name(attr):
            self._add(node, "dunder-access", f"dunder pattern attribute {attr} is not allowed")
        elif self._is_private_name(attr):
            self._add(node, "private-attribute", f"private pattern attribute {attr} is not allowed")
        if self._is_blocked_attr_name(attr):
            self._add(node, "blocked-attribute", f"pattern attribute {attr} is not allowed")
        if self._is_blocked_path(attr_path):
            self._add(node, "blocked-attribute", f"pattern attribute {attr_path} is not allowed")

    def _assignment_alias_path(self, value: ast.AST | None) -> str:
        if isinstance(value, ast.Name):
            return self._known_alias_path(value.id)
        if isinstance(value, ast.Attribute):
            return self._known_attr_alias_path(value)
        if isinstance(value, ast.Subscript):
            return self._known_subscript_alias_path(value)
        if isinstance(value, ast.Call):
            return self._known_call_return_alias_path(value)
        if isinstance(value, ast.NamedExpr):
            return self._assignment_alias_path(value.value)
        return ""

    def _bind_call_return_alias(self, target: ast.AST, value: ast.AST | None) -> None:
        if not isinstance(target, ast.Name):
            return
        alias_path = self._callable_return_alias_path(value)
        if alias_path:
            self.call_return_aliases[target.id] = alias_path

    def _callable_return_alias_path(self, value: ast.AST | None) -> str:
        if isinstance(value, ast.Lambda):
            return self._lambda_return_alias_path(value)
        if isinstance(value, ast.Name):
            return self.call_return_aliases.get(value.id, "")
        if isinstance(value, ast.NamedExpr):
            return self._callable_return_alias_path(value.value)
        return ""

    def _function_return_alias_path(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
        aliases: list[str] = []

        def visit_returns(current: ast.AST) -> None:
            if current is not node and isinstance(
                current,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
            ):
                return
            if isinstance(current, ast.Return):
                alias_path = self._assignment_alias_path(current.value)
                if alias_path and self._is_sensitive_alias_path(alias_path):
                    aliases.append(alias_path)
                return
            for child in ast.iter_child_nodes(current):
                visit_returns(child)

        for statement in node.body:
            visit_returns(statement)
        return aliases[0] if aliases else ""

    def _lambda_return_alias_path(self, node: ast.Lambda) -> str:
        alias_path = self._assignment_alias_path(node.body)
        if alias_path and self._is_sensitive_alias_path(alias_path):
            return alias_path
        return ""

    def _container_alias_paths(self, value: ast.AST | None) -> ContainerAliases:
        if isinstance(value, (ast.Tuple, ast.List)):
            paths: ContainerAliases = {}
            for index, item in enumerate(value.elts):
                self._bind_container_item_alias(paths, index, item)
            return paths
        if isinstance(value, ast.Dict):
            paths: ContainerAliases = {}
            for key_node, item in zip(value.keys, value.values, strict=True):
                key = self._literal_subscript_key(key_node)
                if key is None:
                    continue
                self._bind_container_item_alias(paths, key, item)
            return paths
        expression_container = self._expression_container_aliases(value)
        if expression_container:
            return self._copy_container_aliases(expression_container)
        return {}

    def _bind_container_item_alias(
        self,
        paths: ContainerAliases,
        key: int | str,
        item: ast.AST,
    ) -> None:
        entry = self._container_entry_from_value(item)
        if entry is not None:
            paths[key] = entry

    def _container_entry_from_value(self, item: ast.AST) -> ContainerAliasEntry | None:
        alias_path = self._assignment_alias_path(item)
        if alias_path:
            return alias_path

        string_value = self._string_value(item)
        if string_value:
            return StringValueEntry(string_value)

        tainted_source = self._container_item_taint_source(item)
        if tainted_source:
            return TaintedCallableEntry(tainted_source)

        nested_aliases = self._container_alias_paths(item)
        if nested_aliases:
            return nested_aliases
        return None

    def _container_item_taint_source(self, item: ast.AST) -> str:
        tainted_source = self._tainted_callable_source(item)
        if tainted_source:
            return tainted_source
        if isinstance(item, ast.Lambda):
            return "lambda in dynamic container"
        if isinstance(item, ast.Name):
            return item.id if not self._assignment_alias_path(item) else ""
        if isinstance(item, ast.Attribute):
            return self._attr_path(item) if not self._assignment_alias_path(item) else ""
        return ""

    def _copy_container_aliases(self, aliases: ContainerAliases) -> ContainerAliases:
        copied: ContainerAliases = {}
        for key, value in aliases.items():
            if isinstance(value, dict):
                copied[key] = self._copy_container_aliases(value)
            else:
                copied[key] = value
        return copied

    def _iterable_element_entries(self, node: ast.AST) -> tuple[ContainerAliasEntry, ...]:
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return tuple(
                entry
                for item in node.elts
                if (entry := self._container_entry_from_value(item)) is not None
            )
        if isinstance(node, ast.Dict):
            return tuple(
                entry
                for item in node.values
                if (entry := self._container_entry_from_value(item)) is not None
            )
        if isinstance(node, ast.NamedExpr):
            return self._iterable_element_entries(node.value)
        if isinstance(node, ast.Call) and self._is_values_dispatch_call(node):
            container = self._expression_container_aliases(node.func.value)
            if not container:
                container = self._container_alias_paths(node.func.value)
            return tuple(container.values())
        container = self._expression_container_aliases(node)
        if container:
            return tuple(container.values())
        return ()

    def _is_values_dispatch_call(self, node: ast.Call) -> bool:
        return isinstance(node.func, ast.Attribute) and node.func.attr == "values"

    def _known_attr_alias_path(self, node: ast.Attribute) -> str:
        parts: list[str] = []
        cur: ast.AST = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        root = self._known_expression_alias_path(cur)
        if not root:
            return ""
        parts.append(root)
        return ".".join(reversed(parts))

    def _known_subscript_alias_path(self, node: ast.Subscript) -> str:
        entry = self._known_subscript_alias_entry(node)
        if isinstance(entry, str):
            return entry
        return ""

    def _known_subscript_alias_entry(self, node: ast.Subscript) -> ContainerAliasEntry | None:
        key = self._literal_subscript_key(node.slice)
        if key is None:
            return None
        container = self._expression_container_aliases(node.value)
        if not container:
            container = self._container_alias_paths(node.value)
        return container.get(key)

    def _expression_container_aliases(self, node: ast.AST | None) -> ContainerAliases:
        if isinstance(node, ast.Name):
            return self.container_aliases.get(node.id, {})
        if isinstance(node, ast.NamedExpr):
            return self._container_alias_paths(node.value)
        if isinstance(node, ast.Subscript):
            entry = self._known_subscript_alias_entry(node)
            if isinstance(entry, dict):
                return entry
        return {}

    def _known_alias_path(self, name: str) -> str:
        current = self.assigned_aliases.get(name, "")
        if current and self._is_sensitive_alias_path(current):
            return current
        return self.sensitive_aliases.get(name, current or self.import_aliases.get(name, ""))

    def _known_expression_alias_path(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self._known_alias_path(node.id)
        if isinstance(node, ast.Subscript):
            return self._known_subscript_alias_path(node)
        if isinstance(node, ast.NamedExpr):
            return self._assignment_alias_path(node.value)
        if isinstance(node, ast.Call):
            return self._known_call_return_alias_path(node)
        return ""

    def _match_expression_path(self, node: ast.AST | None) -> str:
        if isinstance(node, ast.Name):
            return self._resolve_name(node.id)
        if isinstance(node, ast.Attribute):
            return self._attr_path(node)
        if isinstance(node, ast.Subscript):
            alias_path = self._known_subscript_alias_path(node)
            if alias_path:
                return alias_path
            base_path = self._match_expression_path(node.value)
            literal_key = self._literal_subscript_key(node.slice)
            if base_path and literal_key is not None:
                return f"{base_path}.{literal_key}"
        if isinstance(node, ast.NamedExpr):
            return self._match_expression_path(node.value)
        if isinstance(node, ast.Call):
            return self._known_call_return_alias_path(node)
        return ""

    def _resolve_name(self, name: str) -> str:
        return self._known_alias_path(name) or name

    def _attr_path(self, node: ast.AST) -> str:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(self._resolve_name(cur.id))
        elif isinstance(cur, ast.Subscript):
            root = self._known_subscript_alias_path(cur)
            if root:
                parts.append(root)
        elif isinstance(cur, ast.NamedExpr):
            root = self._assignment_alias_path(cur.value)
            if root:
                parts.append(root)
        elif isinstance(cur, ast.Call):
            root = self._known_call_return_alias_path(cur)
            if root:
                parts.append(root)
        return ".".join(reversed(parts))

    def _call_path(self, node: ast.AST) -> str:
        if isinstance(node, ast.Attribute):
            return self._attr_path(node)
        if isinstance(node, ast.Name):
            return self._resolve_name(node.id)
        if isinstance(node, ast.Subscript):
            return self._known_subscript_alias_path(node)
        if isinstance(node, ast.Call):
            return self._known_call_return_alias_path(node)
        return ""

    def _callable_default_taint_source(self, node: ast.AST) -> str:
        if isinstance(node, ast.Lambda):
            return "lambda default"
        if isinstance(node, ast.NamedExpr):
            return self._callable_default_taint_source(node.value)
        return self._tainted_callable_source(node)

    def _tainted_callable_source(self, node: ast.AST | None) -> str:
        if isinstance(node, ast.Name):
            if node.id in BLOCKED_CALL_NAMES:
                return node.id
            if node.id in self.tainted_callable_aliases:
                return node.id
            return ""
        if isinstance(node, ast.Attribute):
            return self._tainted_callable_target(node)
        if isinstance(node, ast.NamedExpr):
            return self._tainted_callable_source(node.value)
        if isinstance(node, (ast.Subscript, ast.Call)):
            return self._blocked_dynamic_call_target(node)
        return ""

    def _tainted_callable_target(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name) and node.id in self.tainted_callable_aliases:
            return node.id
        if isinstance(node, ast.Attribute):
            attr_path = self._attribute_taint_path(node)
            if attr_path in self.tainted_callable_attributes:
                return attr_path
        if isinstance(node, ast.NamedExpr):
            return self._tainted_callable_source(node.value)
        return ""

    def _attribute_taint_path(self, node: ast.Attribute) -> str:
        parts: list[str] = []
        cur: ast.AST = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        elif isinstance(cur, ast.Call) and self._is_type_self_call(cur):
            parts.append("type(self)")
        else:
            return ""
        return ".".join(reversed(parts))

    def _is_type_self_call(self, node: ast.Call) -> bool:
        return (
            isinstance(node.func, ast.Name)
            and node.func.id == "type"
            and len(node.args) == 1
            and not node.keywords
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id == "self"
        )

    def _blocked_dynamic_call_target(self, node: ast.AST) -> str:
        if isinstance(node, ast.Subscript):
            path = self._known_subscript_alias_path(node)
            if self._is_statically_safe_callable_path(path):
                return ""
            key = self._subscript_string_key(node.slice)
            if key:
                return f"subscript key {key!r}"
            return "subscript dispatch"
        if isinstance(node, ast.Call) and self._is_get_dispatch_call(node):
            path = self._known_get_call_alias_path(node)
            if self._is_statically_safe_callable_path(path):
                return ""
            key = self._get_call_key(node)
            if key is not None:
                return f".get({key!r})"
            return ".get(...)"
        if isinstance(node, ast.Call):
            path = self._known_call_return_alias_path(node)
            if self._is_statically_safe_callable_path(path):
                return ""
            invoker_target = self._blocked_indirect_call_dispatch(node)
            if invoker_target:
                return invoker_target
            call_path = self._call_path(node.func)
            if call_path:
                return f"{call_path}(...)"
            return "call result"
        return ""

    def _blocked_indirect_call_dispatch(self, node: ast.Call) -> str:
        path = self._call_path(node.func)
        if path not in INDIRECT_CALL_DISPATCHERS or not node.args:
            return ""
        target = self._blocked_dynamic_call_target(node.args[0])
        if target:
            return f"{path}({target})"
        return ""

    def _blocked_lambda_callback_dispatch(self, node: ast.Call) -> str:
        if not isinstance(node.func, ast.Lambda):
            return ""
        invoked_parameters = self._lambda_invoked_parameters(node.func)
        if not invoked_parameters:
            return ""

        positional_parameters = [
            arg.arg for arg in (*node.func.args.posonlyargs, *node.func.args.args)
        ]
        for index, argument in enumerate(node.args):
            if index >= len(positional_parameters):
                continue
            parameter = positional_parameters[index]
            if parameter not in invoked_parameters:
                continue
            target = self._tainted_callable_source(argument)
            if target:
                return f"{parameter}={target}"

        for keyword in node.keywords:
            if keyword.arg not in invoked_parameters:
                continue
            target = self._tainted_callable_source(keyword.value)
            if target:
                return f"{keyword.arg}={target}"
        return ""

    def _lambda_invoked_parameters(self, node: ast.Lambda) -> set[str]:
        parameter_names = {
            arg.arg
            for arg in (
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
            )
        }
        if node.args.vararg is not None:
            parameter_names.add(node.args.vararg.arg)
        if node.args.kwarg is not None:
            parameter_names.add(node.args.kwarg.arg)

        invoked: set[str] = set()
        for child in ast.walk(node.body):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                if child.func.id in parameter_names:
                    invoked.add(child.func.id)
        return invoked

    def _blocked_higher_order_callback_dispatch(self, node: ast.Call) -> str:
        path = self._call_path(node.func)
        for index in HIGHER_ORDER_CALLBACK_POSITIONS.get(path, ()):
            if len(node.args) <= index:
                continue
            target = self._tainted_callable_source(node.args[index])
            if target:
                return f"{path}({target})"
        keyword_names = HIGHER_ORDER_KEYWORD_CALLBACKS.get(path, frozenset())
        for keyword in node.keywords:
            if keyword.arg in keyword_names:
                target = self._tainted_callable_source(keyword.value)
                if target:
                    return f"{path}({keyword.arg}={target})"
        method_name = self._higher_order_method_name(node.func)
        if method_name:
            method_path = path or method_name
            for index in HIGHER_ORDER_METHOD_CALLBACK_POSITIONS.get(method_name, ()):
                if len(node.args) <= index:
                    continue
                target = self._tainted_callable_source(node.args[index])
                if target:
                    return f"{method_path}({target})"

            method_keyword_names = HIGHER_ORDER_METHOD_KEYWORD_CALLBACKS.get(
                method_name,
                frozenset(),
            )
            for keyword in node.keywords:
                if keyword.arg in method_keyword_names:
                    target = self._tainted_callable_source(keyword.value)
                    if target:
                        return f"{method_path}({keyword.arg}={target})"
        return ""

    def _blocked_higher_order_string_callback_dispatch(self, node: ast.Call) -> str:
        method_name = self._higher_order_method_name(node.func)
        if method_name not in PANDAS_STRING_DISPATCH_METHODS:
            return ""

        method_path = self._call_path(node.func) or method_name
        for index in HIGHER_ORDER_METHOD_CALLBACK_POSITIONS.get(method_name, ()):
            if len(node.args) <= index:
                continue
            blocked_callback = self._unsafe_pandas_string_dispatch_callback(node.args[index])
            if blocked_callback:
                return f"{method_path}({blocked_callback})"

        method_keyword_names = HIGHER_ORDER_METHOD_KEYWORD_CALLBACKS.get(
            method_name,
            frozenset(),
        )
        for keyword in node.keywords:
            if keyword.arg not in method_keyword_names:
                continue
            blocked_callback = self._unsafe_pandas_string_dispatch_callback(keyword.value)
            if blocked_callback:
                return f"{method_path}({keyword.arg}={blocked_callback})"
        return ""

    def _higher_order_method_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Attribute):
            return node.attr
        if isinstance(node, ast.Name):
            return self.pandas_method_aliases.get(node.id, "")
        if isinstance(node, ast.NamedExpr):
            return self._higher_order_method_name(node.value)
        return ""

    def _blocked_string_callback(self, node: ast.AST) -> str:
        for callback_name in self._callback_strings(node):
            if self._is_blocked_string_callback_name(callback_name):
                return repr(callback_name)
        return ""

    def _unsafe_pandas_string_dispatch_callback(self, node: ast.AST) -> str:
        blocked_callback = self._blocked_string_callback(node)
        if blocked_callback:
            return blocked_callback
        if self._is_safe_literal_pandas_string_callback(node):
            return ""
        if self._is_statically_safe_callable_callback(node):
            return ""
        return self._unresolved_pandas_callback_source(node)

    def _is_safe_literal_pandas_string_callback(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return not self._is_blocked_string_callback_name(node.value)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return bool(node.elts) and all(
                self._is_safe_literal_pandas_string_callback(item) for item in node.elts
            )
        if isinstance(node, ast.Dict):
            return bool(node.values) and all(
                value is not None and self._is_safe_literal_pandas_string_callback(value)
                for value in node.values
            )
        return False

    def _is_statically_safe_callable_callback(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Lambda):
            return True
        return self._is_statically_safe_callable_path(self._assignment_alias_path(node))

    def _unresolved_pandas_callback_source(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return f"name {node.id!r}"
        if isinstance(node, ast.Attribute):
            return f"attribute {self._attr_path(node) or node.attr!r}"
        if isinstance(node, ast.Subscript):
            key = self._subscript_string_key(node.slice)
            if key:
                return f"subscript key {key!r}"
            return "subscript callback"
        if isinstance(node, ast.BinOp):
            return "computed callback expression"
        if isinstance(node, ast.JoinedStr):
            return "f-string callback expression"
        if isinstance(node, ast.IfExp):
            return "conditional callback expression"
        if isinstance(node, ast.Call):
            call_path = self._call_path(node.func)
            if call_path:
                return f"call result {call_path}(...)"
            return "call result callback"
        if isinstance(node, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
            return "container callback expression"
        if isinstance(node, ast.NamedExpr):
            return self._unresolved_pandas_callback_source(node.value) or "assignment expression"
        return f"{type(node).__name__} callback expression"

    def _callback_strings(self, node: ast.AST) -> tuple[str, ...]:
        string_value = self._string_value(node)
        if string_value:
            return (string_value,)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            callback_names: list[str] = []
            for item in node.elts:
                callback_names.extend(self._callback_strings(item))
            return tuple(callback_names)
        if isinstance(node, ast.Dict):
            callback_names = []
            for value in node.values:
                callback_names.extend(self._callback_strings(value))
            return tuple(callback_names)
        return ()

    def _is_blocked_string_callback_name(self, name: str) -> bool:
        if not name:
            return False
        parts = name.split(".")
        leaf = parts[-1]
        if any(self._is_dunder_name(part) or self._is_private_name(part) for part in parts):
            return True
        if leaf in BLOCKED_CALL_NAMES or leaf in BLOCKED_CALLBACK_PATH_LEAVES:
            return True
        if self._is_blocked_attr_name(leaf) or self._is_blocked_reader_writer_leaf(leaf):
            return True
        if self._is_blocked_path(name):
            return True
        return (
            self._has_blocked_helper_suffix(parts)
            or self._has_blocked_prefix(parts)
            or self._has_blocked_segment(parts)
        )

    def _is_statically_safe_callable_path(self, path: str) -> bool:
        if not path:
            return False
        leaf = path.rsplit(".", 1)[-1]
        return (
            leaf not in BLOCKED_CALL_NAMES
            and not self._is_blocked_attr_name(leaf)
            and not self._is_blocked_path(path)
        )

    def _is_get_dispatch_call(self, node: ast.Call) -> bool:
        return isinstance(node.func, ast.Attribute) and node.func.attr == "get"

    def _known_call_return_alias_path(self, node: ast.Call) -> str:
        get_path = self._known_get_call_alias_path(node)
        if get_path:
            return get_path
        partial_path = self._known_partial_call_alias_path(node)
        if partial_path:
            return partial_path
        if isinstance(node.func, ast.Lambda):
            return self._lambda_return_alias_path(node.func)
        if isinstance(node.func, ast.Name):
            return self.call_return_aliases.get(node.func.id, "")
        return ""

    def _known_partial_call_alias_path(self, node: ast.Call) -> str:
        if self._call_path(node.func) != "functools.partial" or not node.args:
            return ""
        return self._assignment_alias_path(node.args[0])

    def _known_get_call_alias_path(self, node: ast.Call) -> str:
        if not self._is_get_dispatch_call(node) or not node.args:
            return ""
        key = self._get_call_key(node)
        if key is None:
            return ""
        get_func = node.func
        if not isinstance(get_func, ast.Attribute):
            return ""
        container = self._expression_container_aliases(get_func.value)
        if not container:
            container = self._container_alias_paths(get_func.value)
        entry = container.get(key)
        if isinstance(entry, str):
            return entry
        if entry is None and len(node.args) >= 2:
            return self._assignment_alias_path(node.args[1])
        return ""

    def _string_value(self, node: ast.AST | None) -> str:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            for value in node.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    parts.append(value.value)
                    continue
                if isinstance(value, ast.FormattedValue):
                    formatted = self._string_value(value.value)
                    if formatted:
                        parts.append(formatted)
                        continue
                return ""
            return "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._string_value(node.left)
            right = self._string_value(node.right)
            if left and right:
                return left + right
            return ""
        if isinstance(node, ast.Name):
            return self.string_aliases.get(node.id, "")
        if isinstance(node, ast.Attribute):
            attr_path = self._attribute_taint_path(node)
            if attr_path:
                return self.string_attribute_aliases.get(attr_path, "")
            return ""
        if isinstance(node, ast.Subscript):
            entry = self._known_subscript_alias_entry(node)
            if isinstance(entry, StringValueEntry):
                return entry.value
            return ""
        if isinstance(node, ast.Call):
            return self._known_get_call_string_value(node)
        if isinstance(node, ast.NamedExpr):
            return self._string_value(node.value)
        return ""

    def _known_get_call_string_value(self, node: ast.Call) -> str:
        if not self._is_get_dispatch_call(node) or not node.args:
            return ""
        key = self._get_call_key(node)
        if key is None:
            return ""
        get_func = node.func
        if not isinstance(get_func, ast.Attribute):
            return ""
        container = self._expression_container_aliases(get_func.value)
        if not container:
            container = self._container_alias_paths(get_func.value)
        entry = container.get(key)
        if isinstance(entry, StringValueEntry):
            return entry.value
        if entry is None and len(node.args) >= 2:
            return self._string_value(node.args[1])
        return ""

    def _get_call_key(self, node: ast.Call) -> int | str | None:
        if not node.args:
            return None
        return self._literal_subscript_key(node.args[0])

    def _blocked_subscript_call_key(self, node: ast.AST) -> str:
        if not isinstance(node, ast.Subscript):
            return ""
        key = self._subscript_string_key(node.slice)
        if not key:
            return ""
        normalized = key.lower()
        if normalized in BLOCKED_SUBSCRIPT_CALL_KEYS or any(
            normalized.startswith(prefix) for prefix in BLOCKED_SUBSCRIPT_CALL_KEY_PREFIXES
        ):
            return key
        return ""

    def _subscript_string_key(self, node: ast.AST) -> str:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return ""

    def _literal_subscript_key(self, node: ast.AST | None) -> int | str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, str)):
            return node.value
        return None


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


def _file_finding(code: str, message: str) -> ScanFinding:
    return ScanFinding(severity="critical", code=code, message=message)


def _read_submission_bytes(path: Path, *, max_bytes: int = MAX_SUBMISSION_BYTES) -> tuple[bytes | None, tuple[ScanFinding, ...]]:
    try:
        initial_stat = path.lstat()
    except OSError as exc:
        return None, (_file_finding("read-error", str(exc)),)

    initial_mode = initial_stat.st_mode
    if stat.S_ISLNK(initial_mode):
        return None, (_file_finding("symlink", "submission path must be a regular file, not a symlink"),)
    if not stat.S_ISREG(initial_mode):
        return None, (
            _file_finding("non-regular-file", "submission path must be a regular file, not a special file"),
        )
    if initial_stat.st_size > max_bytes:
        return None, (
            _file_finding(
                "file-too-large",
                f"submission file is {initial_stat.st_size} bytes; maximum is {max_bytes} bytes",
            ),
        )

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, (_file_finding("symlink", "submission path must not be a symlink"),)
        return None, (_file_finding("read-error", str(exc)),)

    try:
        opened_stat = os.fstat(fd)
        if not stat.S_ISREG(opened_stat.st_mode):
            return None, (
                _file_finding("non-regular-file", "opened submission must be a regular file"),
            )
        if (opened_stat.st_dev, opened_stat.st_ino) != (initial_stat.st_dev, initial_stat.st_ino):
            return None, (_file_finding("file-changed", "submission file changed before it could be opened"),)
        if opened_stat.st_size > max_bytes:
            return None, (
                _file_finding(
                    "file-too-large",
                    f"submission file is {opened_stat.st_size} bytes; maximum is {max_bytes} bytes",
                ),
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                return None, (
                    _file_finding("file-too-large", f"submission file exceeds {max_bytes} bytes"),
                )
        return b"".join(chunks), ()
    except OSError as exc:
        return None, (_file_finding("read-error", str(exc)),)
    finally:
        os.close(fd)


def _decode_source_bytes(source_bytes: bytes, *, path: Path) -> tuple[str | None, tuple[ScanFinding, ...]]:
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source_bytes).readline)
        return source_bytes.decode(encoding), ()
    except (SyntaxError, UnicodeDecodeError) as exc:
        return None, (_file_finding("decode-error", f"could not decode {path}: {exc}"),)


def _scan_file_bytes(
    path: str | Path, *, enforce_filename: bool = False, max_bytes: int = MAX_SUBMISSION_BYTES
) -> tuple[ScanResult, bytes | None]:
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

    source_bytes, read_findings = _read_submission_bytes(p, max_bytes=max_bytes)
    findings.extend(read_findings)
    if source_bytes is None:
        return ScanResult(path=str(p), accepted=False, findings=tuple(findings)), None

    source, decode_findings = _decode_source_bytes(source_bytes, path=p)
    findings.extend(decode_findings)
    if source is None:
        return ScanResult(path=str(p), accepted=False, findings=tuple(findings)), source_bytes

    result = scan_source(source, path=str(p))
    findings.extend(result.findings)
    return ScanResult(path=str(p), accepted=not findings, findings=tuple(findings)), source_bytes


def scan_file(path: str | Path, *, enforce_filename: bool = False, max_bytes: int = MAX_SUBMISSION_BYTES) -> ScanResult:
    result, _ = _scan_file_bytes(path, enforce_filename=enforce_filename, max_bytes=max_bytes)
    return result


def _staged_submission_name(path: Path) -> str:
    return path.name if path.suffix == ".py" and path.name else "model_submission.py"


def prepare_submission(
    path: str | Path, *, enforce_filename: bool = False, max_bytes: int = MAX_SUBMISSION_BYTES
) -> PreparedSubmission:
    result, source_bytes = _scan_file_bytes(path, enforce_filename=enforce_filename, max_bytes=max_bytes)
    original_path = Path(path)
    if source_bytes is None:
        return PreparedSubmission(original_path=original_path, scan=result)

    tempdir = tempfile.TemporaryDirectory(prefix="aavebench-submission-")
    staged_path = Path(tempdir.name) / _staged_submission_name(original_path)
    staged_path.write_bytes(source_bytes)
    return PreparedSubmission(
        original_path=original_path,
        scan=result,
        staged_path=staged_path,
        source_sha256=hashlib.sha256(source_bytes).hexdigest(),
        size_bytes=len(source_bytes),
        _tempdir=tempdir,
    )


def reject_if_unsafe(path: str | Path, *, enforce_filename: bool = False) -> None:
    result = scan_file(path, enforce_filename=enforce_filename)
    if not result.accepted:
        raise SystemExit(result.to_json())

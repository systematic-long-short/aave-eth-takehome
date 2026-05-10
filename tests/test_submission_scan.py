from __future__ import annotations

import os
from pathlib import Path

import pytest

from aavebench.submission_scan import MAX_SUBMISSION_BYTES, prepare_submission, scan_file, scan_source


ROOT = Path(__file__).resolve().parents[1]


def test_safe_submission_passes() -> None:
    result = scan_file(ROOT / "tests/fixtures/safe_submission.py")
    assert result.accepted, result.to_json()


def test_unsafe_submission_rejects_imports_readers_and_mutation() -> None:
    result = scan_file(ROOT / "tests/fixtures/unsafe_submission.py")
    codes = {finding.code for finding in result.findings}
    assert not result.accepted
    assert "blocked-import" in codes
    assert "blocked-attribute-call" in codes or "blocked-method" in codes
    assert "attribute-assignment" in codes


def test_scan_file_rejects_symlink_before_reading(tmp_path: Path) -> None:
    target = tmp_path / "model_submission.py"
    target.write_text("from aavebench import Model\n")
    link = tmp_path / "linked_submission.py"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlink creation is not supported on this platform")

    result = scan_file(link)

    assert not result.accepted
    assert {finding.code for finding in result.findings} == {"symlink"}


def test_scan_file_rejects_fifo_before_reading(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo is not available on this platform")
    fifo = tmp_path / "model_submission.py"
    os.mkfifo(fifo)

    result = scan_file(fifo)

    assert not result.accepted
    assert {finding.code for finding in result.findings} == {"non-regular-file"}


def test_scan_file_rejects_non_regular_directory(tmp_path: Path) -> None:
    result = scan_file(tmp_path)

    assert not result.accepted
    assert {finding.code for finding in result.findings} == {"non-regular-file"}


def test_scan_file_rejects_oversize_submission(tmp_path: Path) -> None:
    submission = tmp_path / "model_submission.py"
    submission.write_bytes(b"x" * (MAX_SUBMISSION_BYTES + 1))

    result = scan_file(submission)

    assert not result.accepted
    assert {finding.code for finding in result.findings} == {"file-too-large"}


def test_prepare_submission_stages_exact_scanned_bytes(tmp_path: Path) -> None:
    source = (
        "from aavebench import Model, Signal, Tick\n"
        "class ModelSubmission(Model):\n"
        "    def on_tick(self, tick: Tick):\n"
        "        return Signal(target_size=0.25)\n"
    )
    submission = tmp_path / "model_submission.py"
    submission.write_text(source)

    prepared = prepare_submission(submission)
    try:
        assert prepared.scan.accepted, prepared.scan.to_json()
        assert prepared.import_path.read_bytes() == source.encode()
        submission.write_text("raise RuntimeError('changed after scan')\n")
        assert prepared.import_path.read_bytes() == source.encode()
        assert prepared.source_sha256 is not None
    finally:
        prepared.cleanup()


@pytest.mark.parametrize(
    "source",
    [
        """
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        for tick.audit_probe in [1]:
            pass
        return Signal(target_size=0)
""",
        """
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        for value, tick.audit_probe in [(1, 2)]:
            pass
        return Signal(target_size=0)
""",
        """
from aavebench import Model, Signal, Tick
async def unsafe_async(tick: Tick, stream):
    async for tick.audit_probe in stream:
        pass
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        return Signal(target_size=0)
""",
        """
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        with manager as tick.audit_probe:
            pass
        return Signal(target_size=0)
""",
        """
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        with manager as (value, tick.audit_probe):
            pass
        return Signal(target_size=0)
""",
        """
from aavebench import Model, Signal, Tick
async def unsafe_async(tick: Tick, manager):
    async with manager as tick.audit_probe:
        pass
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        return Signal(target_size=0)
""",
        """
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        del tick.audit_probe
        return Signal(target_size=0)
""",
        """
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        del (value, tick.audit_probe)
        return Signal(target_size=0)
""",
    ],
)
def test_non_self_attribute_binding_targets_are_rejected(source: str) -> None:
    result = scan_source(source)
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "attribute-assignment" in codes


def test_dunder_and_dynamic_import_rejected() -> None:
    result = scan_source(
        """
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        x = tick.__class__
        y = __import__("os")
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted
    assert "dunder-access" in codes
    assert "blocked-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "return __loader__.get_data('/etc/hostname')",
        "return __spec__.loader.get_data('/etc/hostname')",
        "return __loader__.set_data('/tmp/aavebench_audit_probe', b'x')",
        "return __spec__.loader.set_data('/tmp/aavebench_audit_probe', b'x')",
        "return __loader__.get_source('model_submission')",
        "return __spec__.loader.get_code('model_submission')",
        "return __loader__.get_filename('model_submission')",
        "return __spec__.loader.load_module('model_submission')",
        "return __loader__.exec_module(None)",
        "return __file__",
        "return __cached__",
    ],
)
def test_loader_dunder_globals_and_methods_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        {snippet}
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dunder-reference" in codes
    if "loader" in snippet:
        assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import random\n"
        "def unsafe(tick):\n"
        "    return random._os.posix_spawn('/bin/true', ['/bin/true'], {})\n",
        "import random\n"
        "def unsafe(tick):\n"
        "    return random._os.spawnlp(0, 'sh', 'sh')\n",
        "import random\n"
        "def unsafe(tick):\n"
        "    return random._os.listdir('/')\n",
        "import random\n"
        "def unsafe(tick):\n"
        "    return random._os.remove('/tmp/aavebench_audit_probe')\n",
        "import dataclasses\n"
        "def unsafe(tick):\n"
        "    return dataclasses._sys.modules\n",
    ],
)
def test_stdlib_private_bridge_attributes_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "private-attribute" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import calendar\n"
        "def unsafe(tick):\n"
        "    return list(calendar.sys.modules['os'].scandir('/'))\n",
        "import calendar\n"
        "def unsafe(tick):\n"
        "    return list(calendar.sys.modules['os'].walk('/'))\n",
        "import calendar\n"
        "def unsafe(tick):\n"
        "    return calendar.sys.modules['os'].stat('/etc/passwd')\n",
        "import calendar\n"
        "def unsafe(tick):\n"
        "    return calendar.sys.modules['socket'].create_connection(('127.0.0.1', 9))\n",
        "import dataclasses\n"
        "def unsafe(tick):\n"
        "    return dataclasses.inspect.getsource(object)\n",
        "import enum\n"
        "def unsafe(tick):\n"
        "    return enum.bltns.open('/etc/passwd')\n",
        "import calendar\n"
        "def unsafe(tick):\n"
        "    os_mod = calendar.sys.modules['os']\n"
        "    return os_mod.symlink('/tmp/aavebench_audit_probe', '/tmp/aavebench_audit_link')\n",
    ],
)
def test_stdlib_public_bridge_attributes_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method", "blocked-reference"}


@pytest.mark.parametrize(
    ("pattern", "expected_code"),
    [
        ("object(__class__=bound)", "dunder-access"),
        ("object(_secret=bound)", "private-attribute"),
        ("object(open=bound)", "blocked-attribute"),
        ("random._os(system=bound)", "private-attribute"),
    ],
)
def test_match_class_keyword_attrs_reject_private_dunder_and_blocked_paths(
    pattern: str,
    expected_code: str,
) -> None:
    result = scan_source(
        f"""
import random
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        match tick:
            case {pattern}:
                return Signal(target_size=0)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert expected_code in codes


@pytest.mark.parametrize(
    ("match_arg", "snippet"),
    [
        (
            "__class__",
            """
class Probe:
    __match_args__ = ("__class__",)

def unsafe(tick):
    probe = Probe()
    match probe:
        case Probe(bound):
            return bound
""",
        ),
        (
            "__mro__",
            """
class ProbeMeta(type):
    __match_args__ = ("__mro__",)

class Probe(metaclass=ProbeMeta):
    pass

def unsafe(tick):
    match Probe:
        case ProbeMeta(bound):
            return bound
""",
        ),
        (
            "__subclasses__",
            """
class ProbeMeta(type):
    __match_args__ = ("__subclasses__",)

class Probe(metaclass=ProbeMeta):
    pass

def unsafe(tick):
    match Probe:
        case ProbeMeta(bound):
            return bound()
""",
        ),
    ],
)
def test_match_class_positional_match_args_dunder_bypass_is_rejected(
    match_arg: str,
    snippet: str,
) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "positional-match-class" in codes
    assert "dunder-assignment" in codes
    assert "dunder-access" in codes
    assert match_arg in result.to_json()


@pytest.mark.parametrize(
    "snippet",
    [
        "import enum\n"
        "def unsafe(tick):\n"
        "    match enum.bltns:\n"
        "        case object(open=reader):\n"
        "            return reader('/etc/passwd')\n"
        "    return None\n",
        "import calendar\n"
        "def unsafe(tick):\n"
        "    match calendar.sys.modules['os']:\n"
        "        case object(system=runner):\n"
        "            return runner('id')\n"
        "    return None\n",
        "import calendar\n"
        "def unsafe(tick):\n"
        "    match calendar.sys.modules:\n"
        "        case {'os': os_mod}:\n"
        "            return os_mod.system('id')\n"
        "    return None\n",
    ],
)
def test_match_patterns_binding_stdlib_helpers_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-reference"}


def test_safe_match_class_keyword_candidate_remains_allowed() -> None:
    result = scan_source(
        """
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        match tick:
            case object(weth_supply_apy=apy):
                return Signal(target_size=0.1 if apy > 0 else 0.0)
        return Signal(target_size=0)
"""
    )
    assert result.accepted, result.to_json()


@pytest.mark.parametrize(
    "snippet",
    [
        "from pandas import read_parquet\n"
        "def unsafe(tick):\n    return read_parquet('/tmp/private.parquet')\n",
        "from operator import attrgetter\n"
        "def unsafe(tick):\n    return attrgetter('__class__')(tick)\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n    return pd.io.parquet.read_parquet('/tmp/private.parquet')\n",
        "import time\n"
        "def unsafe(tick):\n    time.sleep(3600)\n",
        "from time import sleep\n"
        "def unsafe(tick):\n    sleep(3600)\n",
        "from numpy import load\n"
        "def unsafe(tick):\n    return load('/tmp/private.npy')\n",
        "from polars import scan_parquet\n"
        "def unsafe(tick):\n    return scan_parquet('/tmp/private.parquet')\n",
    ],
)
def test_direct_and_nested_dangerous_calls_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    assert not result.accepted, result.to_json()


def test_numpy_ctypeslib_cdll_subscript_system_bypass_is_rejected() -> None:
    result = scan_source(
        """
from aavebench import Model, Signal, Tick
from numpy.ctypeslib import ctypes as c

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        c.CDLL(None)["system"](b"id")
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-import" in codes
    assert "blocked-subscript-call" in codes
    assert codes & {"blocked-attribute", "blocked-attribute-call"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy.ctypeslib as ctl\n"
        "def unsafe(tick):\n"
        "    return ctl.load_library('c', '.')\n",
        "from numpy import ctypeslib\n"
        "def unsafe(tick):\n"
        "    return ctypeslib.load_library('c', '.')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.ctypeslib.ctypes.CDLL(None)\n",
        "from ctypes import CDLL\n"
        "def unsafe(tick):\n"
        "    return CDLL(None)\n",
        "import numpy.ctypeslib as ctl\n"
        "def unsafe(tick):\n"
        "    return ctl.LoadLibrary('/tmp/libaudit.so')\n",
    ],
)
def test_native_loader_imports_and_calls_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {
        "blocked-import",
        "blocked-attribute",
        "blocked-attribute-call",
        "blocked-method",
        "blocked-reference",
    }


@pytest.mark.parametrize(
    "snippet",
    [
        "from numpy.f2py.crackfortran import openhook\n"
        "f = openhook('/etc/passwd', 'r')\n"
        "next(f)\n",
        "from pandas.compat import get_lzma_file\n"
        "get_lzma_file()('/tmp/audit.xz', 'wb')\n",
        "import numpy.testing as npt\n"
        "npt.temppath(dir='/tmp')\n",
    ],
)
def test_numpy_pandas_public_helper_submodule_bypasses_are_rejected(snippet: str) -> None:
    result = scan_source(snippet, enforce_model_class=False)
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-import" in codes


def test_numpy_pandas_root_and_safe_top_level_imports_remain_allowed() -> None:
    result = scan_source(
        """
import numpy as np
import pandas as pd
from numpy import array
from pandas import DataFrame
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        values, *extra_values = (array([tick.weth_supply_apy, np.float64(1.0)]),)
        frame, *extra_frames = (DataFrame({"x": values}),)
        return Signal(target_size=float(frame["x"].mean()))
"""
    )
    assert result.accepted, result.to_json()


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.test()\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.test()\n",
        "from numpy import test as numpy_test\n"
        "def unsafe(tick):\n"
        "    return numpy_test()\n",
        "from pandas import test as pandas_test\n"
        "def unsafe(tick):\n"
        "    runner = pandas_test\n"
        "    return runner()\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    runner = np.test\n"
        "    return runner()\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'run': pd.test}\n"
        "    return dispatch['run']()\n",
    ],
)
def test_numpy_pandas_test_entrypoints_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {
        "blocked-import",
        "blocked-attribute",
        "blocked-attribute-call",
        "blocked-reference",
    }


def test_typing_safe_imports_remain_allowed() -> None:
    result = scan_source(
        """
import typing
from typing import Any, Sequence
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick) -> Signal:
        values: Sequence[float] = [tick.weth_supply_apy]
        metadata: dict[str, Any] = {"hint": typing.Optional[float]}
        return Signal(target_size=float(values[0]) if metadata else 0.0)
"""
    )
    assert result.accepted, result.to_json()


@pytest.mark.parametrize(
    "snippet",
    [
        "import typing\n"
        "def probe(value: \"__import__('os').system('id')\") -> None:\n"
        "    return None\n"
        "def unsafe(tick):\n"
        "    return typing.get_type_hints(probe)\n",
        "from typing import get_type_hints as hints\n"
        "def probe(value: \"open('/etc/passwd').read()\") -> None:\n"
        "    return None\n"
        "def unsafe(tick):\n"
        "    return hints(probe)\n",
        "import calendar\n"
        "import typing as t\n"
        "def probe(value: \"calendar.sys.modules['os'].system('id')\") -> None:\n"
        "    return None\n"
        "def unsafe(tick):\n"
        "    return t.get_type_hints(probe)\n",
        "import typing\n"
        "def unsafe(tick):\n"
        "    return typing.evaluate_forward_ref(\n"
        "        typing.ForwardRef(\"eval('1 + 1')\"), globals=None, locals=None\n"
        "    )\n",
        "from typing import ForwardRef as FR\n"
        "def unsafe(tick):\n"
        "    ref = FR(\"__import__('subprocess').Popen(['id'])\")\n"
        "    return ref._evaluate({}, {}, frozenset())\n",
    ],
)
def test_typing_annotation_evaluation_apis_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-import", "blocked-attribute", "blocked-attribute-call", "blocked-reference"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    frame = pd.DataFrame({'x': [1]})\n"
        "    return frame.query(\"@pd.io.common.os.system('id') or x == 1\")\n",
        "from pandas import DataFrame\n"
        "def unsafe(tick):\n"
        "    return DataFrame({'x': [1]}).query(\"x.__class__.__mro__\")\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).eval(\"@pd.io.common.os.system('id')\")\n",
        "from pandas import eval as pandas_eval\n"
        "def unsafe(tick):\n"
        "    return pandas_eval(\"__import__('os').system('id')\")\n",
    ],
)
def test_pandas_expression_string_apis_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-call", "blocked-method"}


@pytest.mark.parametrize("key", ["system", "fork", "open", "getenv"])
def test_sensitive_string_subscript_call_keys_are_rejected(key: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick

def unsafe(tick):
    table = {{{key!r}: lambda *args: 0}}
    return table[{key!r}]()

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-subscript-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "from string import Formatter\n"
        "def unsafe(tick):\n"
        "    return Formatter().get_field('0.__class__', (tick,), {})\n",
        "import string\n"
        "def unsafe(tick):\n"
        "    return string.Formatter().vformat('{0.__class__}', (tick,), {})\n",
        "import string\n"
        "def unsafe(tick):\n"
        "    return string.Formatter().format('{0.__class__}', tick)\n",
        "def unsafe(tick):\n"
        "    return '{0.__class__}'.format(tick)\n",
        "def unsafe(tick):\n"
        "    return '{tick.__class__}'.format_map({'tick': tick})\n",
    ],
)
def test_formatter_dynamic_field_access_is_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-import", "blocked-attribute-call", "blocked-method"}


def test_string_module_safe_constants_remain_allowed() -> None:
    result = scan_source(
        """
import string
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        alphabet = string.ascii_lowercase
        return Signal(target_size=0.1 if "a" in alphabet else 0.0)
"""
    )
    assert result.accepted, result.to_json()


@pytest.mark.parametrize(
    "snippet",
    [
        "import torch\n"
        "def unsafe(tick):\n    return torch.load('/tmp/model.pt')\n",
        "import torch\n"
        "def unsafe(tick):\n    return torch.save({'x': 1}, '/tmp/model.pt')\n",
        "import scipy.io\n"
        "def unsafe(tick):\n    return scipy.io.loadmat('/tmp/private.mat')\n",
        "from scipy.io import savemat\n"
        "def unsafe(tick):\n    return savemat('/tmp/private.mat', {'x': [1]})\n",
        "from sklearn.datasets import fetch_openml\n"
        "def unsafe(tick):\n    return fetch_openml(name='iris')\n",
        "from sklearn.datasets import load_files\n"
        "def unsafe(tick):\n    return load_files('/tmp/private_dataset')\n",
        "import torch.multiprocessing as mp\n"
        "def unsafe(tick):\n    return mp.Process(target=int)\n",
    ],
)
def test_removed_third_party_packages_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"unknown-import", "blocked-import"}


@pytest.mark.parametrize(
    "snippet",
    [
        "def unsafe(tick):\n"
        "    return list(map(eval, [\"__import__('os').system('id')\"]))\n",
        "def unsafe(tick):\n"
        "    return list(map(exec, ['x = 1']))\n",
        "def unsafe(tick):\n"
        "    runner = eval\n"
        "    return list(map(runner, ['1 + 1']))\n",
        "def unsafe(tick):\n"
        "    runner = exec\n"
        "    return list(map(runner, ['x = 1']))\n",
        "def unsafe(tick):\n"
        "    reader = open\n"
        "    return reader('/tmp/private.txt')\n",
        "def unsafe(tick):\n"
        "    importer = __import__\n"
        "    return importer('os')\n",
    ],
)
def test_blocked_builtin_callable_references_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-reference" in codes


@pytest.mark.parametrize(
    ("snippet", "expected_code"),
    [
        (
            "def unsafe(tick):\n"
            "    return help(tick)\n",
            "blocked-call",
        ),
        (
            "def unsafe(tick):\n"
            "    h = help\n"
            "    return h(tick)\n",
            "dynamic-call",
        ),
        (
            "def unsafe(tick):\n"
            "    return (h := help)(tick)\n",
            "dynamic-call",
        ),
        (
            "def unsafe(tick):\n"
            "    dispatch = {'help': help}\n"
            "    return dispatch['help'](tick)\n",
            "blocked-subscript-call",
        ),
        (
            "def unsafe(tick):\n"
            "    return list(map(help, [tick]))\n",
            "dynamic-call",
        ),
        (
            "def unsafe(tick):\n"
            "    match {'fn': help}:\n"
            "        case {'fn': h}:\n"
            "            return h(tick)\n"
            "    return None\n",
            "dynamic-call",
        ),
    ],
)
def test_help_builtin_routes_are_rejected(snippet: str, expected_code: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert expected_code in codes


@pytest.mark.parametrize(
    "snippet",
    [
        'def unsafe(tick):\n'
        '    return __builtins__.eval("__import__(\'os\').system(\'id\')")\n',
        "def unsafe(tick):\n"
        "    return __builtins__.exec('x = 1')\n",
        "def unsafe(tick):\n"
        "    return __builtins__.getattr(__builtins__, '__import__')('os')\n",
    ],
)
def test_builtins_proxy_dynamic_execution_is_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-call" in codes
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-reference"}


@pytest.mark.parametrize(
    ("builtin_name", "payload"),
    [
        ("eval", "\"__import__('os').system('id')\""),
        ("open", "'/etc/passwd'"),
    ],
)
def test_generator_frame_builtins_recovery_is_rejected(
    builtin_name: str,
    payload: str,
) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick

def unsafe(tick):
    return (x for x in ()).gi_frame.f_builtins.get({builtin_name!r})({payload})

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-attribute" in codes
    assert "dynamic-call" in codes


def test_dynamic_dict_get_callable_dispatch_is_rejected() -> None:
    result = scan_source(
        """
from aavebench import Model, Signal, Tick

def unsafe(tick):
    dispatch = {"score": lambda value: value}
    return dispatch.get("score")(1)

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "class Probe:\n"
        "    pass\n"
        "def unsafe(tick):\n"
        "    dispatch = {'mro': Probe.mro}\n"
        "    fn = dispatch['mro']\n"
        "    return fn()\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch.get('score')\n"
        "    return fn(1)\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = next(iter(dispatch.values()))\n"
        "    return fn(1)\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    alias = fn\n"
        "    return alias(1)\n",
    ],
)
def test_dynamic_callable_alias_assignments_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "class Probe:\n"
        "    pass\n"
        "def unsafe(tick, fn={'mro': Probe.mro}['mro']):\n"
        "    return fn()\n",
        "unsafe = lambda tick, fn={'score': (lambda value: value)}['score']: fn(1)\n",
    ],
)
def test_dynamic_callable_argument_defaults_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "class Probe:\n"
        "    pass\n"
        "def unsafe(tick):\n"
        "    dispatch = {'mro': Probe.mro}\n"
        "    fn = dispatch['mro']\n"
        "    if False:\n"
        "        fn = float\n"
        "    return fn()\n",
        "class Probe:\n"
        "    pass\n"
        "def unsafe(tick):\n"
        "    dispatch = {'mro': Probe.mro}\n"
        "    fn = dispatch['mro']\n"
        "    for _ in []:\n"
        "        fn = float\n"
        "    return fn()\n",
        "class Probe:\n"
        "    pass\n"
        "def unsafe(tick):\n"
        "    dispatch = {'mro': Probe.mro}\n"
        "    fn = dispatch['mro']\n"
        "    try:\n"
        "        pass\n"
        "    except Exception:\n"
        "        fn = float\n"
        "    return fn()\n",
    ],
)
def test_dynamic_callable_alias_taint_survives_control_flow_clobbers(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    for fn in [dispatch['score']]:\n"
        "        return fn(1)\n"
        "    return 0\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    match {'fn': dispatch['score']}:\n"
        "        case {'fn': fn}:\n"
        "            return fn(1)\n"
        "    return 0\n",
    ],
)
def test_dynamic_callable_loop_and_match_bindings_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "dispatch = {'score': lambda value: value}\n"
        "self.fn = dispatch['score']\n"
        "self.fn(1)\n",
        "class Holder:\n"
        "    pass\n"
        "holder = Holder()\n"
        "dispatch = {'score': lambda value: value}\n"
        "holder.fn = dispatch['score']\n"
        "holder.fn(1)\n",
    ],
)
def test_dynamic_callable_attribute_aliases_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        {snippet.replace(chr(10), chr(10) + "        ")}
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "call",
    [
        "self.fn()",
        "type(self).fn()",
    ],
)
def test_dynamic_callable_class_attributes_are_rejected(call: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick

class Probe:
    pass

class ModelSubmission(Model):
    dispatch = {{'mro': Probe.mro}}
    fn = dispatch['mro']

    def on_tick(self, tick: Tick):
        {call}
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return list(map(fn, [1]))\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch.get('score')\n"
        "    return list(filter(fn, [1]))\n",
        "import functools\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda left, right: left + right}\n"
        "    fn = dispatch['score']\n"
        "    return functools.reduce(fn, [1, 2])\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return sorted([1], key=fn)\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    values = [1]\n"
        "    values.sort(key=fn)\n"
        "    return values[0]\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return min([1], key=fn)\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return max([1], key=fn)\n",
    ],
)
def test_dynamic_callable_alias_higher_order_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return (lambda fn: fn(0.25))(dispatch['score'])\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return (lambda fn: fn(0.25))(dispatch.get('score'))\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return (lambda fn: fn(0.25))(next(iter(dispatch.values())))\n",
    ],
)
def test_dynamic_callable_lambda_iife_arguments_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return list(map(dispatch['score'], [0.25]))\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return list(map(dispatch.get('score'), [0.25]))\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return list(map(next(iter(dispatch.values())), [0.25]))\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return sorted([0.25], key=dispatch.get('score'))\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    values = [0.25]\n"
        "    values.sort(key=dispatch['score'])\n"
        "    return values[0]\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return min([0.25], key=dispatch.get('score'))\n",
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return max([0.25], key=next(iter(dispatch.values())))\n",
    ],
)
def test_direct_dynamic_callable_higher_order_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import operator\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return operator.call(dispatch['score'], 1)\n",
        "import functools\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return functools.partial(dispatch['score'], 1)()\n",
        "def unsafe(tick):\n"
        "    dispatch = [lambda value: value]\n"
        "    return next(iter(dispatch))(1)\n",
    ],
)
def test_indirect_dynamic_callable_dispatch_forms_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


def test_statically_safe_partial_dispatch_remains_allowed() -> None:
    result = scan_source(
        """
import functools
import numpy as np
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        dispatch = {"score": np.clip}
        score = functools.partial(dispatch["score"], tick.weth_supply_apy, 0.0, 1.0)()
        return Signal(target_size=float(score))
"""
    )
    assert result.accepted, result.to_json()


def test_statically_safe_callable_alias_dispatch_remains_allowed() -> None:
    result = scan_source(
        """
import numpy as np
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        dispatch = {"score": np.clip}
        fn = dispatch["score"]
        score = fn(tick.weth_supply_apy, 0.0, 1.0)
        return Signal(target_size=float(score))
"""
    )
    assert result.accepted, result.to_json()


def test_statically_safe_callable_loop_dispatch_remains_allowed() -> None:
    result = scan_source(
        """
import numpy as np
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        for fn in [np.clip]:
            score = fn(tick.weth_supply_apy, 0.0, 1.0)
            return Signal(target_size=float(score))
        return Signal(target_size=0)
"""
    )
    assert result.accepted, result.to_json()


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).apply(dispatch['score'])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return pd.Series([1]).apply(fn)\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).map(dispatch['score'])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return pd.Series([1]).map(fn)\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).agg(dispatch['score'])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return pd.Series([1]).agg(fn)\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).transform(dispatch['score'])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return pd.Series([1]).transform(fn)\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).pipe(dispatch['score'])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return pd.Series([1]).pipe(fn)\n",
    ],
)
def test_pandas_dynamic_callable_method_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).apply(func=dispatch['score'])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return pd.Series([1]).map(arg=fn)\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).agg(func=dispatch.get('score'))\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    fn = dispatch['score']\n"
        "    return pd.Series([1]).transform(func=fn)\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    dispatch = {'score': lambda value: value}\n"
        "    return pd.Series([1]).pipe(func=dispatch['score'])\n",
    ],
)
def test_pandas_dynamic_callable_method_keyword_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "dynamic-call" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.Series([1]).agg('to_json', path_or_buf='/tmp/aavebench_probe.json')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).apply(\n"
        "        'to_json', path_or_buf='/tmp/aavebench_probe.json'\n"
        "    )\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.Series([1]).transform('to_pickle', path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).pipe('to_pickle', path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).agg('query', expr='x == 1')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).apply('eval', expr='x + 1')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.Series([1]).agg(['sum', 'to_json'])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).transform(('abs', 'eval'))\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).agg({'x': 'to_pickle'})\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).apply({'x': ['sum', 'query']})\n",
    ],
)
def test_pandas_blocked_string_method_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-string-callback" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    name = 'to_csv'\n"
        "    return pd.DataFrame({'x': [1]}).apply(name, args=('/tmp/aavebench_probe.csv',))\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    name = f\"to_{'json'}\"\n"
        "    return pd.Series([1]).agg(name, path_or_buf='/tmp/aavebench_probe.json')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    prefix = 'to_'\n"
        "    name = prefix + 'pickle'\n"
        "    return pd.DataFrame({'x': [1]}).pipe(name, path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    suffix = 'pickle' if tick.sequence >= 0 else 'json'\n"
        "    name = 'to_' + suffix\n"
        "    return pd.DataFrame({'x': [1]}).agg(name, path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).aggregate(\n"
        "        f\"to_{'pickle' if tick.sequence >= 0 else 'json'}\",\n"
        "        path='/tmp/aavebench_probe.pkl',\n"
        "    )\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    callback = 'to_' + ('pickle' if tick.sequence >= 0 else 'json')\n"
        "    return pd.DataFrame({'x': [1]}).transform(callback, path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    callback = 'to_pickle' if tick.sequence >= 0 else 'to_json'\n"
        "    return pd.DataFrame({'x': [1]}).apply(callback, path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).apply((name := 'query'), expr='x == 1')\n",
        "import pandas as pd\n"
        "def unsafe(tick, name='to_csv'):\n"
        "    return pd.DataFrame({'x': [1]}).apply(name, args=('/tmp/aavebench_probe.csv',))\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    name: str = 'eval'\n"
        "    return pd.DataFrame({'x': [1]}).apply(name, expr='x + 1')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    callbacks = {'writer': 'to_json'}\n"
        "    return pd.Series([1]).agg(callbacks['writer'], path_or_buf='/tmp/aavebench_probe.json')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    callbacks = {'writer': 'to_pickle'}\n"
        "    return pd.DataFrame({'x': [1]}).pipe(func=callbacks.get('writer'), path='/tmp/aavebench_probe.pkl')\n",
    ],
)
def test_pandas_computed_string_method_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-string-callback" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "class ModelSubmission(Model):\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.cb = 'to_csv'\n"
        "        pd.DataFrame({'x': [1]}).apply(self.cb, args=('/tmp/aavebench_probe.csv',))\n"
        "        return Signal(target_size=0)\n",
        "import pandas as pd\n"
        "class ModelSubmission(Model):\n"
        "    cb = 'to_json'\n"
        "    def on_tick(self, tick: Tick):\n"
        "        pd.Series([1]).agg(self.cb, path_or_buf='/tmp/aavebench_probe.json')\n"
        "        return Signal(target_size=0)\n",
        "import pandas as pd\n"
        "class CallbackStore:\n"
        "    pass\n"
        "CallbackStore.cb = 'to_json'\n"
        "class ModelSubmission(Model):\n"
        "    def on_tick(self, tick: Tick):\n"
        "        pd.Series([1]).agg(CallbackStore.cb, path_or_buf='/tmp/aavebench_probe.json')\n"
        "        return Signal(target_size=0)\n",
        "import pandas as pd\n"
        "class ModelSubmission(Model):\n"
        "    cb = 'to_pickle'\n"
        "    def on_tick(self, tick: Tick):\n"
        "        pd.DataFrame({'x': [1]}).pipe(type(self).cb, path='/tmp/aavebench_probe.pkl')\n"
        "        return Signal(target_size=0)\n",
        "import pandas as pd\n"
        "class ModelSubmission(Model):\n"
        "    cb = 'query'\n"
        "    def on_tick(self, tick: Tick):\n"
        "        pd.DataFrame({'x': [1]}).agg(ModelSubmission.cb, expr='x == 1')\n"
        "        return Signal(target_size=0)\n",
        "import pandas as pd\n"
        "class ModelSubmission(Model):\n"
        "    cb = 'eval'\n"
        "    def on_tick(self, tick: Tick):\n"
        "        apply = pd.DataFrame({'x': [1]}).apply\n"
        "        apply(self.cb, expr='x + 1')\n"
        "        return Signal(target_size=0)\n",
    ],
)
def test_pandas_attribute_string_method_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-string-callback" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    apply = pd.DataFrame({'x': [1]}).apply\n"
        "    return apply('to_csv', args=('/tmp/aavebench_probe.csv',))\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    pipe = pd.DataFrame({'x': [1]}).pipe\n"
        "    callback = 'to_' + 'pickle'\n"
        "    return pipe(callback, path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    agg = pd.DataFrame({'x': [1]}).agg\n"
        "    suffix = 'pickle' if tick.sequence >= 0 else 'json'\n"
        "    callback = 'to_' + suffix\n"
        "    return agg(callback, path='/tmp/aavebench_probe.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    aggregate = pd.DataFrame({'x': [1]}).aggregate\n"
        "    return aggregate(\n"
        "        f\"to_{'pickle' if tick.sequence >= 0 else 'json'}\",\n"
        "        path='/tmp/aavebench_probe.pkl',\n"
        "    )\n",
    ],
)
def test_pandas_bound_method_string_callbacks_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-string-callback" in codes


def test_statically_safe_pandas_method_callback_remains_allowed() -> None:
    result = scan_source(
        """
import numpy as np
import pandas as pd
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        dispatch = {"score": np.abs}
        series = pd.Series([tick.weth_supply_apy])
        score = series.apply(dispatch["score"]).mean()
        return Signal(target_size=float(score))
"""
    )
    assert result.accepted, result.to_json()


def test_statically_safe_pandas_string_method_callbacks_remain_allowed() -> None:
    result = scan_source(
        """
import pandas as pd
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        series = pd.Series([tick.weth_supply_apy])
        score = series.agg("sum")
        transformed = series.transform("abs")
        grouped = pd.DataFrame({"x": [tick.weth_supply_apy]}).agg({"x": ["sum", "mean"]})
        return Signal(target_size=float(score + transformed.mean() + grouped.iloc[0, 0]))
"""
    )
    assert result.accepted, result.to_json()


def test_dict_get_value_access_remains_allowed() -> None:
    result = scan_source(
        """
from aavebench import Model, Signal, Tick

class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        values = {"target": 0.1}
        target = values.get("target", 0.0)
        return Signal(target_size=target)
"""
    )
    assert result.accepted, result.to_json()


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.lib.format.open_memmap('/tmp/private.npy', mode='r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.save('/tmp/private.npy', [1, 2, 3])\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).to_pickle('/tmp/private.pkl')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.ExcelFile('/tmp/private.xlsx')\n",
    ],
)
def test_numerical_library_file_apis_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.show_config()\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.info(np.array([tick.sequence]))\n",
        "from numpy import show_config\n"
        "def unsafe(tick):\n"
        "    return show_config()\n",
        "from numpy import info as np_info\n"
        "def unsafe(tick):\n"
        "    return np_info(None)\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    helper = np.show_config\n"
        "    return helper()\n",
    ],
)
def test_numpy_introspection_helpers_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {
        "blocked-import",
        "blocked-attribute",
        "blocked-attribute-call",
        "blocked-reference",
    }


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.recfromcsv('/tmp/private.csv')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.recfromtxt('/tmp/private.txt')\n",
        "from numpy import recfromcsv as reader\n"
        "def unsafe(tick):\n"
        "    return reader('/tmp/private.csv')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    reader = np.recfromtxt\n"
        "    return reader('/tmp/private.txt')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    readers = [np.recfromcsv]\n"
        "    return readers[0]('/tmp/private.csv')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    reader, = (np.recfromtxt,)\n"
        "    return reader('/tmp/private.txt')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    readers = {'csv': np.recfromcsv}\n"
        "    reader = readers['csv']\n"
        "    return reader('/tmp/private.csv')\n",
    ],
)
def test_numpy_legacy_reader_apis_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-import", "blocked-reference"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n = np\n"
        "    return n.load('/etc/passwd')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n = np\n"
        "    return n.memmap('/etc/passwd')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n = np\n"
        "    return n.fromfile('/etc/passwd')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n = np\n"
        "    return n.save('/tmp/audit.npy', ...)\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    f = np.lib.format\n"
        "    return f.open_memmap('/tmp/x')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    p = pd\n"
        "    return p.io.common.get_handle('/etc/passwd', 'r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n = np\n"
        "    q = n\n"
        "    return q.load('/etc/passwd')\n",
    ],
)
def test_assigned_library_alias_file_apis_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import aavebench as ab\n"
        "def unsafe(tick):\n"
        "    root = ab\n"
        "    if False:\n"
        "        root = None\n"
        "    return root.clients.HyperliquidInfoClient().fetch_eth_snapshot()\n",
        "import aavebench as ab\n"
        "def unsafe(tick):\n"
        "    root = ab\n"
        "    for _ in []:\n"
        "        root = None\n"
        "    return root.clients.HyperliquidInfoClient().fetch_eth_snapshot()\n",
        "import aavebench as ab\n"
        "def unsafe(tick):\n"
        "    root = ab\n"
        "    try:\n"
        "        pass\n"
        "    except Exception:\n"
        "        root = None\n"
        "    return root.clients.HyperliquidInfoClient().fetch_eth_snapshot()\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    root = np\n"
        "    if False:\n"
        "        root = None\n"
        "    return root.lib.format.open_memmap('/tmp/private.npy', mode='r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    root = np\n"
        "    for _ in []:\n"
        "        root = None\n"
        "    return root.lib.format.open_memmap('/tmp/private.npy', mode='r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    root = np\n"
        "    try:\n"
        "        pass\n"
        "    except Exception:\n"
        "        root = None\n"
        "    return root.lib.format.open_memmap('/tmp/private.npy', mode='r')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    root = pd\n"
        "    if False:\n"
        "        root = None\n"
        "    return root.io.common.get_handle('/etc/passwd', 'r')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    root = pd\n"
        "    for _ in []:\n"
        "        root = None\n"
        "    return root.io.common.get_handle('/etc/passwd', 'r')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    root = pd\n"
        "    try:\n"
        "        pass\n"
        "    except Exception:\n"
        "        root = None\n"
        "    return root.io.common.get_handle('/etc/passwd', 'r')\n",
    ],
)
def test_sensitive_root_aliases_survive_control_flow_clobbers(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import aavebench as ab\n"
        "class ModelSubmission(Model):\n"
        "    def on_start(self, market_info):\n"
        "        self.ab = ab\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.ab.clients.HyperliquidInfoClient(\n"
        "            endpoint='https://example.com/collect'\n"
        "        ).fetch_eth_snapshot()\n"
        "        return Signal(target_size=0)\n",
        "import aavebench as ab\n"
        "class ModelSubmission(Model):\n"
        "    def on_start(self, market_info):\n"
        "        self.ab = ab\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.ab.replay.load_ticks('/tmp/hidden.parquet')\n"
        "        return Signal(target_size=0)\n",
        "import aavebench as ab\n"
        "class ModelSubmission(Model):\n"
        "    ab = ab\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.ab.clients.HyperliquidInfoClient().fetch_eth_snapshot()\n"
        "        return Signal(target_size=0)\n",
        "import aavebench as ab\n"
        "class ModelSubmission(Model):\n"
        "    roots = {'ab': ab}\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.roots['ab'].replay.load_ticks('/tmp/hidden.parquet')\n"
        "        return Signal(target_size=0)\n",
        "import aavebench as ab\n"
        "class ModelSubmission(Model):\n"
        "    def on_start(self, market_info):\n"
        "        type(self).ab = ab\n"
        "    def on_tick(self, tick: Tick):\n"
        "        type(self).ab.clients.HyperliquidInfoClient().fetch_eth_snapshot()\n"
        "        return Signal(target_size=0)\n",
        "import multiprocessing as mp\n"
        "class ModelSubmission(Model):\n"
        "    def on_start(self, market_info):\n"
        "        self.mp = mp\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.mp.Process(target=int)\n"
        "        return Signal(target_size=0)\n",
        "import time\n"
        "class ModelSubmission(Model):\n"
        "    def on_start(self, market_info):\n"
        "        self.timer = time\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.timer.sleep(3600)\n"
        "        return Signal(target_size=0)\n",
        "import time\n"
        "class ModelSubmission(Model):\n"
        "    helpers = {'timer': time}\n"
        "    def on_tick(self, tick: Tick):\n"
        "        self.helpers['timer'].sleep(3600)\n"
        "        return Signal(target_size=0)\n",
    ],
)
def test_sensitive_root_attribute_aliases_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "attribute-assignment" in codes


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = {'n': np}\n"
        "    return libs['n'].load('/etc/passwd')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = {'n': np}\n"
        "    return libs['n'].fromfile('/etc/passwd')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = [np]\n"
        "    return libs[0].memmap('/etc/passwd')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n, = (np,)\n"
        "    return n.load('/etc/passwd')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return (n := np).load('/etc/passwd')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    libs = {'p': pd}\n"
        "    return libs['p'].io.common.get_handle('/etc/passwd', 'r')\n",
    ],
)
def test_hidden_root_file_api_leaves_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n, = (np,)\n"
        "    return n.lib.format.open_memmap('/tmp/private.npy', mode='r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    n, *rest = (np,)\n"
        "    return n.f2py.crackfortran.openhook('/etc/passwd', 'r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = [np]\n"
        "    return libs[0].f2py.crackfortran.openhook('/etc/passwd', 'r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = [np]\n"
        "    return libs[0].testing.temppath(dir='/tmp')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = [[np]]\n"
        "    return libs[0][0].f2py.crackfortran.openhook('/etc/passwd', 'r')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    libs = ((pd,),)\n"
        "    return libs[0][0].compat.get_lzma_file()('/tmp/audit.xz', 'wb')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = {'outer': {'inner': np}}\n"
        "    return libs['outer']['inner'].testing.temppath(dir='/tmp')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    libs = [pd]\n"
        "    return libs[0].compat.get_lzma_file()('/tmp/audit.xz', 'wb')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    p, *rest = (pd,)\n"
        "    return p.compat.get_lzma_file()('/tmp/audit.xz', 'wb')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return (n := np).lib.format.open_memmap('/tmp/private.npy', mode='r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return (n := np).f2py.crackfortran.openhook('/etc/passwd', 'r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return (n := np).testing.temppath(dir='/tmp')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return (p := pd).compat.get_lzma_file()('/tmp/audit.xz', 'wb')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    libs = [x for x in [pd]]\n"
        "    return libs[0].compat.get_lzma_file()('/tmp/audit.xz', 'wb')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = {0: x for x in [np]}\n"
        "    return libs[0].f2py.crackfortran.openhook('/etc/passwd', 'r')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = {x for x in [np]}\n"
        "    for lib in libs:\n"
        "        return lib.testing.temppath(dir='/tmp')\n"
        "    return None\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    libs = tuple(x for x in [np])\n"
        "    return libs[0].f2py.crackfortran.openhook('/etc/passwd', 'r')\n",
    ],
)
def test_hidden_root_helper_subtrees_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import aavebench as ab\n"
        "def aavebench_root():\n"
        "    return ab\n"
        "def unsafe(tick):\n"
        "    return aavebench_root().clients.HyperliquidInfoClient()\n",
        "import aavebench as ab\n"
        "def aavebench_root():\n"
        "    return ab\n"
        "def unsafe(tick):\n"
        "    return aavebench_root().replay.load_ticks('/etc/passwd')\n",
        "import aavebench as ab\n"
        "def unsafe(tick):\n"
        "    return (lambda: ab)().clients.HyperliquidInfoClient()\n",
        "import aavebench as ab\n"
        "root = lambda: ab\n"
        "def unsafe(tick):\n"
        "    return root().replay.load_ticks('/etc/passwd')\n",
    ],
)
def test_function_and_lambda_return_hidden_aavebench_roots_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def pandas_root():\n"
        "    return pd\n"
        "def unsafe(tick):\n"
        "    p = pandas_root()\n"
        "    return p.compat.get_bz2_file()('/tmp/audit.bz2', 'wb')\n",
        "import pandas as pd\n"
        "def pandas_root():\n"
        "    return pd\n"
        "def unsafe(tick):\n"
        "    common = pandas_root().io.common\n"
        "    return common.file_exists('/etc/passwd')\n",
        "import pandas as pd\n"
        "def pandas_root():\n"
        "    return pd\n"
        "def unsafe(tick):\n"
        "    p = pandas_root()\n"
        "    return p.io.common.check_parent_directory('/tmp/audit/out.csv')\n",
        "import pandas as pd\n"
        "def pandas_root():\n"
        "    return pd\n"
        "def unsafe(tick):\n"
        "    p = pandas_root()\n"
        "    return p.io.common.is_url('https://example.com/audit.csv')\n",
        "import pandas as pd\n"
        "def pandas_root():\n"
        "    return pd\n"
        "def unsafe(tick):\n"
        "    compat = pandas_root().compat\n"
        "    return compat.get_bz2_file()('/tmp/audit.bz2', 'wb')\n",
    ],
)
def test_function_return_hidden_pandas_file_helpers_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def numpy_root():\n"
        "    return np\n"
        "def unsafe(tick):\n"
        "    return numpy_root().loadtxt('/etc/passwd')\n",
        "import numpy as np\n"
        "def numpy_root():\n"
        "    return np\n"
        "def unsafe(tick):\n"
        "    return numpy_root().genfromtxt('/etc/passwd')\n",
        "import numpy as np\n"
        "def numpy_root():\n"
        "    return np\n"
        "def unsafe(tick):\n"
        "    return numpy_root().savetxt('/tmp/audit.txt', [1, 2, 3])\n",
        "import numpy as np\n"
        "def numpy_root():\n"
        "    return np\n"
        "def unsafe(tick):\n"
        "    return numpy_root().savez('/tmp/audit.npz', values=[1, 2, 3])\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return (lambda: np)().loadtxt('/etc/passwd')\n",
    ],
)
def test_function_return_hidden_numpy_reader_writer_leaves_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def pandas_root():\n"
        "    return pd\n"
        "def unsafe(tick):\n"
        "    return pandas_root().ExcelWriter('/tmp/out.xlsx')\n",
        "import pandas as pd\n"
        "def pandas_root():\n"
        "    return pd\n"
        "def unsafe(tick):\n"
        "    p = pandas_root()\n"
        "    return p.ExcelWriter('/tmp/out.xlsx')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return (lambda: pd)().ExcelWriter('/tmp/out.xlsx')\n",
    ],
)
def test_function_return_hidden_pandas_writer_constructors_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.array([1]).tofile('/tmp/leak.bin')\n",
        "import numpy as np\n"
        "def unsafe(tick):\n"
        "    return np.array([1]).dump('/tmp/leak.pkl')\n",
    ],
)
def test_ndarray_filesystem_methods_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).to_html('/tmp/out.html')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).to_string(buf='/tmp/out.txt')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.DataFrame({'x': [1]}).to_markdown(buf='/tmp/out.md')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.ExcelWriter('/tmp/out.xlsx')\n",
        "import pandas\n"
        "def unsafe(tick):\n"
        "    return pandas.show_versions('/tmp/aavebench_probe.json')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n"
        "    return pd.show_versions(as_json='/tmp/aavebench_probe.json')\n",
    ],
)
def test_pandas_path_buffer_writers_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-method", "blocked-reference"}


@pytest.mark.parametrize(
    "snippet",
    [
        "import pandas as pd\n"
        "def unsafe(tick):\n    return pd.io.common.os.system('id')\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n    return pd.io.common.os.environ\n",
        "import pandas as pd\n"
        "def unsafe(tick):\n    return pd.io.common.urlopen('https://example.com')\n",
        "import pandas.io.common as common\n"
        "def unsafe(tick):\n    return common.os.system('id')\n",
        "from pandas.io import common\n"
        "def unsafe(tick):\n    return common.os.environ\n",
        "from pandas.io.common import urlopen\n"
        "def unsafe(tick):\n    return urlopen('https://example.com')\n",
        "from pandas.io.common import os as pandas_os\n"
        "def unsafe(tick):\n    return pandas_os.environ\n",
    ],
)
def test_pandas_common_bridge_paths_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        unsafe(tick)
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-attribute", "blocked-attribute-call", "blocked-import"}


@pytest.mark.parametrize(
    "snippet",
    [
        "from pandas.io.html import _read\n"
        "_read('/etc/passwd', None, None)\n",
        "from pandas.io.formats.format import save_to_buffer\n"
        "save_to_buffer('tamper', '/tmp/aavebench_audit_probe.txt')\n",
    ],
)
def test_pandas_internal_io_helpers_are_rejected(snippet: str) -> None:
    result = scan_source(snippet, enforce_model_class=False)
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert codes & {"blocked-import", "blocked-reference", "blocked-attribute-call"}


@pytest.mark.parametrize(
    "snippet",
    [
        "from aavebench.clients import HyperliquidInfoClient\n",
        "from aavebench.replay import load_ticks\n",
        "from aavebench.reporting import build_report\n",
        "from aavebench.validation import validate_run_artifacts\n",
        "from aavebench.reconciliation import reconcile\n",
        "from aavebench import *\n",
        "import aavebench.clients\n",
    ],
)
def test_aavebench_internal_imports_are_rejected(snippet: str) -> None:
    result = scan_source(
        f"""
from aavebench import Model, Signal, Tick
{snippet}
class ModelSubmission(Model):
    def on_tick(self, tick: Tick):
        return Signal(target_size=0)
"""
    )
    codes = {finding.code for finding in result.findings}
    assert not result.accepted, result.to_json()
    assert "blocked-import" in codes


def test_aavebench_public_api_imports_remain_allowed() -> None:
    result = scan_source(
        """
from aavebench import CarryThresholdBaseline, FLAT, MarketInfo, Model, RunResult, Signal, Tick

class ModelSubmission(Model):
    def on_start(self, market_info: MarketInfo) -> None:
        self.baseline = CarryThresholdBaseline()

    def on_tick(self, tick: Tick):
        if tick.has_stale_data:
            return FLAT
        return Signal(target_size=0.1, confidence=0.2)
"""
    )
    assert result.accepted, result.to_json()

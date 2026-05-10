from __future__ import annotations

from pathlib import Path

from aavebench.submission_scan import scan_file, scan_source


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

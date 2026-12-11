"""Shared pytest fixtures for the RAE tests that appraise a copy of a real run."""
from pathlib import Path

import pytest

import runs
from rae_case import REAL_LEDGER, Case


@pytest.fixture(scope="session", autouse=True)
def real_ledger_untouched():
    """Every test works on a scratch ledger; the real one must come out byte for byte the same."""
    before = REAL_LEDGER.read_bytes() if REAL_LEDGER.exists() else None
    yield
    after = REAL_LEDGER.read_bytes() if REAL_LEDGER.exists() else None
    assert before == after, "the real RAE ledger was modified"


def _newest_or_skip(fixture: str, *, hardware: bool) -> Path:
    try:
        return runs.newest(fixture, hardware=hardware)
    except FileNotFoundError as e:
        pytest.skip(str(e))


@pytest.fixture(scope="session")
def hardware_gateway_run():
    return _newest_or_skip("gateway", hardware=True)


@pytest.fixture
def new_case(tmp_path, hardware_gateway_run):
    """Factory: a fresh copy of a run (default: the hardware gateway run) with its own scratch ledger and keys."""
    def make(name: str, source: Path | None = None) -> Case:
        return Case(tmp_path, source or hardware_gateway_run, name)
    return make

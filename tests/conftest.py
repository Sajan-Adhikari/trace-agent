"""Fixtures shared by every test directory: which run a test checks (`--run`), and the UNO R4 board.
Board and sandbox tests are skipped unless asked for: `--board`, `--board-freshness raise|after-reset`, `--sandbox`.
"""
from pathlib import Path

import pytest

import runs
import rust_verify


@pytest.fixture(scope="session", autouse=True)
def rust_binaries_built():
    """Build `rae` and `trace-verify` (release) once, so no test runs a binary older than rae/src."""
    rust_verify.build()


def pytest_addoption(parser):
    parser.addoption("--run", default=None, help="check this run directory instead of the newest suitable one")
    parser.addoption("--board", action="store_true", help="run the tests that need the UNO R4 board (they sign at epochs 0 and 1)")
    parser.addoption("--board-freshness", choices=["raise", "after-reset"], default=None,
                     help="run one part of the board freshness test (it raises the board's epoch)")
    parser.addoption("--port", default=None, help="serial port of the board")
    parser.addoption("--sandbox", action="store_true", help="run the tests that create a real OpenShell sandbox")


def pytest_configure(config):
    config.addinivalue_line("markers", "board: needs the board; run with --board")
    config.addinivalue_line("markers", "board_freshness_raise: needs the board; run with --board-freshness raise")
    config.addinivalue_line("markers", "board_freshness_after_reset: needs the board; run with --board-freshness after-reset")
    config.addinivalue_line("markers", "sandbox: creates an OpenShell sandbox; run with --sandbox")


def pytest_collection_modifyitems(config, items):
    wanted = {"board": config.getoption("--board"),
              "board_freshness_raise": config.getoption("--board-freshness") == "raise",
              "board_freshness_after_reset": config.getoption("--board-freshness") == "after-reset",
              "sandbox": config.getoption("--sandbox")}
    hints = {"board": "needs the board: run with --board", "board_freshness_raise": "needs the board: run with --board-freshness raise",
             "board_freshness_after_reset": "needs the board: run with --board-freshness after-reset",
             "sandbox": "creates an OpenShell sandbox: run with --sandbox"}
    for item in items:
        for marker, enabled in wanted.items():
            if marker in item.keywords and not enabled:
                item.add_marker(pytest.mark.skip(reason=hints[marker]))


def _pick(request, finder) -> Path:
    given = request.config.getoption("--run")
    if given:
        return Path(given).resolve()
    try:
        return finder()
    except FileNotFoundError as e:
        pytest.skip(str(e))


@pytest.fixture(scope="session")
def gateway_run(request):
    return _pick(request, runs.newest)


@pytest.fixture(scope="session")
def hardware_run(request):
    return _pick(request, lambda: runs.newest(hardware=True))


@pytest.fixture(scope="module")
def signer(request):
    """The board, opened once per test module. Fails (not skips) when the board is asked for but silent."""
    from board import Board, BoardError
    try:
        board = Board(request.config.getoption("--port"))
    except BoardError as exc:
        pytest.fail(f"cannot run: {exc}", pytrace=False)
    yield board
    board.close()

"""`rae appraise` end to end on a copy of the newest hardware run, with a scratch ledger: no board, no sandbox."""
import pytest

from rae_case import findings


def assert_outcome(result: tuple[int, dict], outcome: str, *, must_find: set[str] = frozenset()) -> None:
    code, verdict = result
    assert code == 0, f"exit {code}: {verdict.get('error', verdict)}"
    assert verdict.get("outcome") == outcome, f"outcome {verdict.get('outcome')}, findings {sorted(findings(verdict))}"
    missing = must_find - findings(verdict)
    assert not missing, f"missing findings {sorted(missing)}; got {sorted(findings(verdict))}"


@pytest.fixture
def allowed(new_case):
    case = new_case("allow")
    return case, case.appraise()


def test_fresh_hardware_gateway_run_is_allowed(allowed):
    assert_outcome(allowed[1], "allow")


"""Positive checks on the newest normal gateway run (or `--run`): the record verifies, the task's two calls
were allowed in order, and the logs show no denial.
"""
import json

import pytest

from ocsf import audit_calls, load_ocsf, ocsf_tool_calls
from rust_verify import check_bundle

EXPECTED_AUDIT = [("read_file", "allow"), ("write_file", "allow")]


@pytest.fixture(scope="module")
def statement(gateway_run):
    return json.loads((gateway_run / "session-provenance.json").read_text())


@pytest.fixture(scope="module")
def events(gateway_run):
    return load_ocsf(gateway_run / "ocsf.jsonl")


@pytest.fixture(scope="module")
def audit(gateway_run):
    return json.loads((gateway_run / "gateway" / "cmcp-audit.json").read_text())


def test_session_record_verifies(gateway_run):
    assert check_bundle(gateway_run) == []


def test_statement_says_scenario_normal(statement):
    assert statement["predicate"]["buildDefinition"]["externalParameters"]["scenario"] == "normal"


def test_allowed_task_produced_result_txt_on_the_mac(gateway_run, statement):
    result = gateway_run / "gateway" / "result.txt"
    assert result.exists() and "sha256=" in result.read_text()
    assert [s["name"] for s in statement["subject"]] == ["result"]


def test_cmcp_audit_has_the_expected_decisions_in_order(audit):
    assert audit_calls(audit) == EXPECTED_AUDIT


def test_ocsf_has_an_allow_event_per_call_that_reached_cmcp(events):
    assert [t for d, t in ocsf_tool_calls(events) if d == "allow"] == [t for t, _ in EXPECTED_AUDIT]


def test_ocsf_shows_no_denied_tool(events):
    assert [t for d, t in ocsf_tool_calls(events) if d != "allow"] == []


def test_ocsf_shows_no_denied_network_request(events):
    assert [e.get("message") for e in events if e.get("action") == "Denied"] == []


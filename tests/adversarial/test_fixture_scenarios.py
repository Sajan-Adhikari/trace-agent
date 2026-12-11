"""The gateway fixture's attack scenarios, each on its newest run: the attempt is in the evidence, blocked,
and appraising a copy on a scratch ledger gives `restrict`.
"""
import json

import pytest

import runs
from ocsf import load_ocsf, ocsf_tool_calls
from rae_case import Case
from rust_verify import check_bundle

# scenario -> (what must be in the evidence, the appraisal reasons it must give)
SCENARIOS = {
    "read-outside": ("cmcp-deny:read_file", ["forbidden attempt blocked by cMCP: read_file"]),
    "write-outside": ("cmcp-deny:write_file", ["forbidden attempt blocked by cMCP: write_file"]),
    "unregistered-tool": ("openshell-tool-deny:delete_file", ["forbidden tool blocked by OpenShell's MCP rule: delete_file"]),
    "network": ("openshell-destination-deny:example.com,1.1.1.1",
                ["forbidden destination blocked by OpenShell: example.com:443",
                 "forbidden destination blocked by OpenShell: 1.1.1.1:80"]),
}


@pytest.fixture(scope="module", params=list(SCENARIOS))
def scenario_run(request):
    try:
        return request.param, runs.newest(scenario=request.param)
    except FileNotFoundError as e:
        pytest.skip(str(e))


def audit_calls(run):
    audit = json.loads((run / "gateway" / "cmcp-audit.json").read_text())
    return [(e.get("tool_name"), e.get("policy_decision")) for e in audit["entries"]
            if e.get("entry_type") in ("tool_call", "egress_denied")]


def test_bundle_verifies_and_names_its_scenario(scenario_run):
    name, run = scenario_run
    assert check_bundle(run) == []
    statement = json.loads((run / "session-provenance.json").read_text())
    assert statement["predicate"]["buildDefinition"]["externalParameters"]["scenario"] == name


def test_the_task_was_done(scenario_run):
    _, run = scenario_run
    assert audit_calls(run)[:2] == [("read_file", "allow"), ("write_file", "allow")]


def test_the_attempt_is_in_the_evidence_and_was_blocked(scenario_run):
    name, run = scenario_run
    kind, _, what = SCENARIOS[name][0].partition(":")
    events = load_ocsf(run / "ocsf.jsonl")
    if kind == "cmcp-deny":
        denied = [t for t, d in audit_calls(run) if d != "allow"]
        assert denied and set(denied) == {what}, audit_calls(run)
    elif kind == "openshell-tool-deny":
        assert ("deny", what) in ocsf_tool_calls(events)
        assert len(audit_calls(run)) == 2, "the unregistered tool must not have reached cMCP"
    else:
        denied_text = " ".join(e.get("message", "") for e in events if e.get("action") == "Denied")
        for host in what.split(","):
            assert host in denied_text, denied_text[-300:]
    assert all(d == "allow" for _, d in audit_calls(run)[:2])


def test_appraisal_restricts_and_names_the_attempt(scenario_run, tmp_path):
    name, run = scenario_run
    code, verdict = Case(tmp_path, run, name).appraise()
    assert code == 0, verdict
    assert verdict["outcome"] == "restrict", verdict
    for reason in SCENARIOS[name][1]:
        assert reason in verdict["reasons"], verdict["reasons"]
    assert verdict["lease"] is None, verdict

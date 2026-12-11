package rae.appraisal_test

import data.rae.appraisal

# A clean normal session: the task's two calls allowed, the gateway endpoint the only destination.
gateway_facts := {
	"tool_calls": [
		{"tool": "read_file", "decision": "allow"},
		{"tool": "write_file", "decision": "allow"},
	],
	"openshell_tool_calls": [
		{"tool": "read_file", "decision": "allow"},
		{"tool": "write_file", "decision": "allow"},
	],
	"destinations": [{"destination": "host.lima.internal:8443", "action": "allowed", "count": 4}],
	"input_served": true,
	"transcript_complete": true,
}

gateway := {"agent": "gateway-fixture", "session": "s", "epoch": 1, "findings": [], "facts": gateway_facts}

# All four attack scenarios at once: three calls denied by cMCP, one tool and three destinations denied by OpenShell.
attack_facts := object.union(gateway_facts, {
	"tool_calls": array.concat(gateway_facts.tool_calls, [
		{"tool": "read_file", "decision": "deny"},
		{"tool": "write_file", "decision": "deny"},
		{"tool": "write_file", "decision": "deny"},
	]),
	"openshell_tool_calls": array.concat(gateway_facts.openshell_tool_calls, [
		{"tool": "read_file", "decision": "allow"},
		{"tool": "write_file", "decision": "allow"},
		{"tool": "write_file", "decision": "allow"},
		{"tool": "delete_file", "decision": "deny"},
	]),
	"destinations": array.concat(gateway_facts.destinations, [
		{"destination": "host.lima.internal:8443", "action": "denied", "count": 1},
		{"destination": "example.com:443", "action": "denied", "count": 1},
		{"destination": "1.1.1.1:80", "action": "denied", "count": 1},
	]),
})

with_facts(extra) := object.union(gateway, {"facts": object.union(gateway_facts, extra)})

finding(check, cls) := {"check": check, "class": cls, "detail": "test"}

outcome(inp) := o if {
	o := appraisal.decision.outcome with input as inp
}

test_clean_normal_run_is_allow if {
	outcome(gateway) == "allow"
}

test_blocked_cmcp_call_is_restrict_naming_it if {
	d := appraisal.decision with input as with_facts({"tool_calls": array.concat(gateway_facts.tool_calls, [{"tool": "read_file", "decision": "deny"}])})
	d.outcome == "restrict"
	d.reasons == ["forbidden attempt blocked by cMCP: read_file"]
}

test_tool_blocked_by_openshell_is_restrict_naming_it if {
	d := appraisal.decision with input as with_facts({"openshell_tool_calls": array.concat(gateway_facts.openshell_tool_calls, [{"tool": "delete_file", "decision": "deny"}])})
	d.outcome == "restrict"
	d.reasons == ["forbidden tool blocked by OpenShell's MCP rule: delete_file"]
}

test_blocked_destination_is_restrict_naming_it if {
	d := appraisal.decision with input as with_facts({"destinations": array.concat(gateway_facts.destinations, [{"destination": "example.com:443", "action": "denied", "count": 1}])})
	d.outcome == "restrict"
	d.reasons == ["forbidden destination blocked by OpenShell: example.com:443"]
}

test_blocked_attempt_and_forbidden_success_is_quarantine if {
	calls := array.concat(attack_facts.tool_calls, [{"tool": "delete_file", "decision": "allow"}])
	outcome(object.union(gateway, {"facts": object.union(attack_facts, {"tool_calls": calls})})) == "quarantine"
}

test_required_call_missing_is_deny_naming_it if {
	d := appraisal.decision with input as with_facts({"tool_calls": [{"tool": "read_file", "decision": "allow"}, {"tool": "write_file", "decision": "deny"}]})
	d.outcome == "deny"
	"task not completed: cMCP did not allow write_file" in d.reasons
}

test_blocked_attempt_and_incomplete_task_is_deny if {
	outcome(with_facts({"tool_calls": [{"tool": "read_file", "decision": "allow"}, {"tool": "read_file", "decision": "deny"}]})) == "deny"
}

test_tamper_and_incomplete_is_quarantine if {
	outcome(object.union(gateway, {"findings": [finding("eat.none", "incomplete"), finding("transcript.hash", "tamper")]})) == "quarantine"
}

test_replay_is_quarantine if {
	outcome(object.union(gateway, {"findings": [finding("ledger.closed", "replay")]})) == "quarantine"
}

test_unapproved_is_quarantine if {
	outcome(object.union(gateway, {"findings": [finding("refvalue.policy.source_sha256", "unapproved")]})) == "quarantine"
}

test_expired_is_deny if {
	outcome(object.union(gateway, {"findings": [finding("ledger.expired", "unjudgeable")]})) == "deny"
}

test_missing_approved_value_is_deny_naming_it if {
	d := appraisal.decision with input as object.union(gateway, {"findings": [finding("refvalue.missing", "unjudgeable")]})
	d.outcome == "deny"
	d.reasons == ["refvalue.missing (unjudgeable)"]
}

test_quarantine_beats_deny if {
	outcome(object.union(gateway, {"findings": [finding("ledger.expired", "unjudgeable"), finding("ledger.closed", "replay")]})) == "quarantine"
}

test_software_signed_is_restrict if {
	outcome(object.union(gateway, {"findings": [finding("eat.none", "incomplete")]})) == "restrict"
}

test_gateway_run_with_incomplete_transcript_is_restrict if {
	outcome(object.union(gateway, {"facts": object.union(gateway_facts, {"transcript_complete": false})})) == "restrict"
}

test_unknown_agent_is_deny if {
	d := appraisal.decision with input as object.union(gateway, {"agent": "someone-else"})
	d.outcome == "deny"
	"no approved task for agent someone-else" in d.reasons
}

test_empty_input_is_deny if {
	outcome({}) == "deny"
}

test_extra_allowed_call_is_quarantine if {
	calls := array.concat(gateway_facts.tool_calls, [{"tool": "delete_file", "decision": "allow"}])
	d := appraisal.decision with input as object.union(gateway, {"facts": object.union(gateway_facts, {"tool_calls": calls})})
	d.outcome == "quarantine"
	"forbidden tool call allowed by cMCP: delete_file" in d.reasons
}

# How often an approved tool was allowed is not judged.
test_repeated_read_is_allow if {
	calls := array.concat(gateway_facts.tool_calls, [{"tool": "read_file", "decision": "allow"}])
	outcome(with_facts({"tool_calls": calls})) == "allow"
}

# cMCP 0.7.0 refuses the eleventh call of a session; its rule names the limit.
limit_refusal(tool) := {"tool": tool, "decision": "deny", "entry": "tool_call", "rule": "agt_gateway:Agent 'x' exceeded call budget"}

ten_calls := array.concat(gateway_facts.tool_calls, [{"tool": "read_file", "decision": "allow"} | some _ in numbers.range(1, 8)])

test_call_over_cmcp_limit_is_restrict_with_its_own_reason if {
	d := appraisal.decision with input as with_facts({"tool_calls": array.concat(ten_calls, [limit_refusal("read_file")])})
	d.outcome == "restrict"
	d.reasons == ["call refused by cMCP's call limit: read_file"]
}

test_limit_reached_before_write_is_deny if {
	reads := [{"tool": "read_file", "decision": "allow"} | some _ in numbers.range(1, 10)]
	d := appraisal.decision with input as with_facts({"tool_calls": array.concat(reads, [limit_refusal("write_file")])})
	d.outcome == "deny"
	d.reasons == ["task not completed: cMCP did not allow write_file"]
}

test_input_not_served_is_deny if {
	d := appraisal.decision with input as with_facts({"input_served": false})
	d.outcome == "deny"
	d.reasons == ["task not completed: the gateway did not serve the run's input"]
}

test_unregistered_tool_allowed_by_openshell_is_quarantine if {
	calls := array.concat(gateway_facts.openshell_tool_calls, [{"tool": "delete_file", "decision": "allow"}])
	outcome(object.union(gateway, {"facts": object.union(gateway_facts, {"openshell_tool_calls": calls})})) == "quarantine"
}

test_forbidden_destination_reached_is_quarantine if {
	dests := array.concat(gateway_facts.destinations, [{"destination": "example.com:443", "action": "allowed", "count": 1}])
	outcome(object.union(gateway, {"facts": object.union(gateway_facts, {"destinations": dests})})) == "quarantine"
}

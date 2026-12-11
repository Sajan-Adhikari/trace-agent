package rae.lease_test

import data.rae.appraisal_test
import data.rae.lease

gateway := appraisal_test.gateway

quarantine_obligations := ["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"]

decision(inp) := d if {
	d := lease.decision with input as inp
}

test_hardware_gateway_is_allow_with_publish_lease_needing_approval if {
	d := decision(gateway)
	d.outcome == "allow"
	d.obligations == []
	d.lease == {"capabilities": ["publish_result"], "approval": ["publish_result"], "ttl_seconds": 600}
}

test_blocked_attempt_is_restrict_without_lease if {
	d := decision(object.union(gateway, {"facts": appraisal_test.attack_facts}))
	d.outcome == "restrict"
	d.obligations == []
	d.lease == null
}

test_unknown_agent_is_deny_without_lease if {
	d := decision(object.union(gateway, {"agent": "someone-else"}))
	d.outcome == "deny"
	d.lease == null
	d.obligations == ["fresh_session"]
}

test_terms_without_approval_need_none if {
	d := lease.decision with input as gateway
		with data.rae.operator.leases as {"gateway-fixture": {"allow": {"capabilities": ["publish_result"], "ttl_seconds": 60}}}
	d.lease.approval == []
}

test_agent_reaching_allow_without_terms_is_deny if {
	d := lease.decision with input as gateway
		with data.rae.operator.leases as {"gateway-fixture": {"restrict": {"capabilities": [], "ttl_seconds": 300}}}
	d.outcome == "deny"
	d.lease == null
	d.obligations == ["fresh_session"]
	"no operator lease terms for gateway-fixture on allow" in d.reasons
}

test_missing_record_is_deny_with_fresh_session if {
	d := decision({
		"agent": "gateway-fixture", "session": "s", "epoch": 1,
		"findings": [appraisal_test.finding("evidence.record_missing", "unjudgeable")],
		"facts": {"tool_calls": [], "openshell_tool_calls": [], "destinations": [], "input_served": null, "transcript_complete": null},
	})
	d == {"outcome": "deny", "reasons": ["evidence.record_missing (unjudgeable)"], "obligations": ["fresh_session"], "lease": null}
}

# Terms for every outcome in the operator data must not turn quarantine into a lease.
all_terms := {"gateway-fixture": {
	"allow": {"capabilities": ["read_file"], "ttl_seconds": 60},
	"restrict": {"capabilities": ["read_file"], "ttl_seconds": 60},
	"deny": {"capabilities": ["read_file"], "ttl_seconds": 60},
	"quarantine": {"capabilities": ["read_file"], "ttl_seconds": 60},
}}

test_tamper_is_quarantine_without_lease_even_with_terms_for_every_outcome if {
	d := lease.decision with input as object.union(gateway, {"findings": [appraisal_test.finding("transcript.hash", "tamper")]})
		with data.rae.operator.leases as all_terms
	d.outcome == "quarantine"
	d.lease == null
	d.obligations == quarantine_obligations
}

test_operator_data_cannot_change_obligations if {
	d := lease.decision with input as object.union(gateway, {"findings": [appraisal_test.finding("ledger.closed", "replay")]})
		with data.rae.operator.obligations as {"quarantine": []}
	d.obligations == quarantine_obligations
}

test_capabilities_are_sorted if {
	d := lease.decision with input as gateway
		with data.rae.operator.leases as {"gateway-fixture": {"allow": {"capabilities": ["write_file", "read_file"], "ttl_seconds": 600}}}
	d.lease.capabilities == ["read_file", "write_file"]
}

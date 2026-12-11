package rae.lease

base := data.rae.appraisal.decision
obligations_for := {
	"allow": [],
	"restrict": [],
	"deny": ["fresh_session"],
	"quarantine": ["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"],
}

leasing if base.outcome == "allow"

terms := data.rae.operator.leases[input.agent].allow

approval := sort(object.get(terms, "approval", []))

default decision := {
	"outcome": "deny",
	"reasons": ["no rule applies (fail closed)"],
	"obligations": ["fresh_session"],
	"lease": null,
}

decision := {
	"outcome": base.outcome,
	"reasons": base.reasons,
	"obligations": obligations_for[base.outcome],
	"lease": {"capabilities": sort(terms.capabilities), "approval": approval, "ttl_seconds": terms.ttl_seconds},
} if {
	leasing
	terms
} else := {
	"outcome": "deny",
	"reasons": array.concat([sprintf("no operator lease terms for %v on %v", [input.agent, base.outcome])], base.reasons),
	"obligations": obligations_for.deny,
	"lease": null,
} if {
	leasing
} else := {
	"outcome": base.outcome,
	"reasons": base.reasons,
	"obligations": obligations_for[base.outcome],
	"lease": null,
}

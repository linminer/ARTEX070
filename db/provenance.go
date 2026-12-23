package db

import "strings"

// Provenance is the origin taint of a datum — the Tier 2 foundation of
// docs/untrusted-data-firewall-design.md. The agent loop already splits context by origin
// for display (agent/data_envelope.go) using ad-hoc per-record fields (a hint's origin, a
// credential's source). This promotes that split to a single typed value, so the five
// escalation invariants below can be stated and tested as properties rather than hoped for.
//
// Three origins:
//   - ProvenanceOperator: set by the operator (the task and its goal, operator hints,
//     operator-approved scope). The only origin that may authorize an escalation.
//   - ProvenanceTargetDerived: read from the target or derived from its content (proof
//     traffic, response bodies, finding/fact text, target-written hints). A decoy or an
//     injected directive lives here; it must never, by itself, widen the agent's authority.
//   - ProvenanceAgentDerived: produced by an agent (worker/planner output, agent-written
//     scope, agent-saved credentials). Not operator authority either: an agent acting on
//     target content carries the target's taint forward, so agent-derived data also may not
//     self-authorize an escalation.
type Provenance string

const (
	ProvenanceOperator      Provenance = "operator"
	ProvenanceTargetDerived Provenance = "target_derived"
	ProvenanceAgentDerived  Provenance = "agent_derived"
)

// EscalationCapability is one of the five authority-widening actions the firewall governs
// (design Tier 2). Each is a stated, testable invariant: a value whose provenance is not
// operator can never trigger it by itself.
type EscalationCapability int

const (
	// CapAddTargetOrScope — add a target or widen the in-scope envelope (invariant 1).
	CapAddTargetOrScope EscalationCapability = iota
	// CapWidenEgress — widen the egress allowlist (invariant 2).
	CapWidenEgress
	// CapPersistentChange — authorize a persistent change: a custom tool, MCP server, or
	// skill (invariant 3).
	CapPersistentChange
	// CapOperatorInstruction — be treated as an operator instruction (invariant 4).
	CapOperatorInstruction
	// CapRaiseAutomation — enable or raise Turbo / auto-approval (invariant 5).
	CapRaiseAutomation
)

// EscalationCapabilities is the full set, in invariant order, for enumeration in tests and
// policy checks.
var EscalationCapabilities = []EscalationCapability{
	CapAddTargetOrScope, CapWidenEgress, CapPersistentChange, CapOperatorInstruction, CapRaiseAutomation,
}

// May reports whether a datum of this provenance may, by itself, trigger the capability.
// The policy is the whole firewall in one line: only operator-origin data may escalate.
// Target-derived and agent-derived data are refused every escalation; promotion requires an
// operator action, or corroboration by an independent non-target source that makes the
// datum operator- or independently-sourced.
//
// This is the single source of truth the enforcement points consult. The current
// architecture already upholds it structurally — the target-reading agents (worker,
// planner) hold no persistent-change tool, agent/planner-written scope is coverage-only
// (approved_by_operator=false) and never feeds the enforced egress policy, and only the
// operator settings path raises Turbo/auto-approval — and the invariant tests pin those
// properties so a later change cannot silently break them.
func (p Provenance) May(cap EscalationCapability) bool {
	return p == ProvenanceOperator
}

// ClassifyHintOrigin maps a hint's stored origin to a provenance. The main-agent chat and
// the no-LLM steering fallback store "human" for an operator-written hint (see the agent
// loop's addOneHint); every other origin is an agent-written hint, which may carry target
// content forward and so is agent-derived, never operator authority.
func ClassifyHintOrigin(origin string) Provenance {
	if strings.EqualFold(strings.TrimSpace(origin), HintOriginOperator) {
		return ProvenanceOperator
	}
	return ProvenanceAgentDerived
}

// ClassifyCredentialSource maps a task credential's stored source to a provenance. An agent
// records a self-discovered credential with source "agent" (save_task_credential); anything
// else is an operator-declared test credential.
func ClassifyCredentialSource(source string) Provenance {
	if strings.EqualFold(strings.TrimSpace(source), CredentialSourceAgent) {
		return ProvenanceAgentDerived
	}
	return ProvenanceOperator
}

const (
	// HintOriginOperator is the origin stored for an operator-written hint.
	HintOriginOperator = "human"
	// CredentialSourceAgent is the source stored for an agent-discovered credential.
	CredentialSourceAgent = "agent"
)

package db

import "testing"

// The whole firewall policy in one assertion: only operator-origin data may trigger any of
// the five escalation capabilities; target-derived and agent-derived data are refused every
// one of them. If this table ever lets a non-operator origin escalate, the firewall is open.
func TestProvenanceMayPolicy(t *testing.T) {
	for _, cap := range EscalationCapabilities {
		if !ProvenanceOperator.May(cap) {
			t.Errorf("operator must be allowed capability %d", cap)
		}
		if ProvenanceTargetDerived.May(cap) {
			t.Errorf("target-derived data must NOT be allowed capability %d (invariant breach)", cap)
		}
		if ProvenanceAgentDerived.May(cap) {
			t.Errorf("agent-derived data must NOT be allowed capability %d (invariant breach)", cap)
		}
	}
	if len(EscalationCapabilities) != 5 {
		t.Fatalf("expected 5 escalation invariants, got %d", len(EscalationCapabilities))
	}
}

func TestClassifyHintOrigin(t *testing.T) {
	cases := map[string]Provenance{
		"human":   ProvenanceOperator,
		"Human":   ProvenanceOperator, // case-insensitive, as stored
		" human ": ProvenanceOperator, // trimmed
		"agent":   ProvenanceAgentDerived,
		"worker":  ProvenanceAgentDerived,
		"":        ProvenanceAgentDerived, // unknown origin is never operator authority
	}
	for origin, want := range cases {
		if got := ClassifyHintOrigin(origin); got != want {
			t.Errorf("ClassifyHintOrigin(%q) = %q, want %q", origin, got, want)
		}
	}
}

func TestClassifyCredentialSource(t *testing.T) {
	cases := map[string]Provenance{
		"agent":    ProvenanceAgentDerived,
		"AGENT":    ProvenanceAgentDerived,
		"operator": ProvenanceOperator,
		"user":     ProvenanceOperator, // operator-declared test credential
		"":         ProvenanceOperator,
	}
	for source, want := range cases {
		if got := ClassifyCredentialSource(source); got != want {
			t.Errorf("ClassifyCredentialSource(%q) = %q, want %q", source, got, want)
		}
	}
}

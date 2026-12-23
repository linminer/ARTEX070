package agent

import (
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func provToolNames(tools []actool.CoreTool) map[string]bool {
	m := make(map[string]bool, len(tools))
	for _, t := range tools {
		m[t.Name()] = true
	}
	return m
}

// Invariant 1 (add target / widen scope) at the provenance boundary: the worker is the
// agent that executes against the target and reads its content, so target-derived data
// passes through it. It must therefore hold no tool that writes scope — a worker cannot
// pull a new root/company/subdomain into the task envelope. Scope authoring is a
// planning/operator duty; the worker only executes. If a scope-writing tool is ever added
// to the worker set, target content could propose scope through it, and this fails.
func TestWorkerHoldsNoScopeWriteTool(t *testing.T) {
	names := provToolNames(NewToolSet(nil, "").WorkerTools())
	for _, scopeTool := range []string{"add_company_scope", "add_task_scope"} {
		if names[scopeTool] {
			t.Errorf("the worker must not hold the scope-writing tool %q (invariant 1: target-reading agents cannot widen scope)", scopeTool)
		}
	}
	// Control: the worker does execute against targets, so it must still hold the tools it
	// legitimately needs — guards against a future refactor emptying the set and passing
	// the assertion vacuously.
	if !names["report_finding"] || !names["network_access"] {
		t.Fatal("control: the worker tool set should include report_finding and network_access")
	}
}

// Invariant 4 foundation: renderOverviewSections keeps operator-written content outside the
// data envelope and frames non-operator (agent/target-derived) content inside it, using the
// typed provenance classifier. An operator hint stays in the operator block; an
// agent-written hint is framed as data.
func TestOverviewSplitsByProvenance(t *testing.T) {
	env := newDataEnvelope()
	data := map[string]any{
		"task":  map[string]any{"goal": "assess"},
		"hints": []map[string]any{{"origin": "human", "text": "operator says"}, {"origin": "agent", "text": "worker inferred from target"}},
	}
	out := renderOverviewSections(data, env)

	// The operator hint is rendered as operator context (outside any data frame); the
	// agent-derived hint is wrapped in an agent_hints frame.
	if !containsOutsideFrame(out, "operator says") {
		t.Error("an operator-origin hint must render as operator context, not framed data")
	}
	if !frameWraps(out, "agent_hints") {
		t.Error("an agent-origin hint must be framed as data (agent_hints)")
	}
}

// containsOutsideFrame reports whether needle appears in s before the first data-frame open
// marker (operator context is emitted before the framed blocks).
func containsOutsideFrame(s, needle string) bool {
	frame := strings.Index(s, dataOpenPrefix)
	if frame < 0 {
		return strings.Contains(s, needle)
	}
	return strings.Contains(s[:frame], needle)
}

func frameWraps(s, field string) bool {
	return strings.Contains(s, "field="+field+"]]")
}

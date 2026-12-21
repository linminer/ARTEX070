package agent

import (
	"strings"
	"testing"
)

// Phase B Rung 0: the shipped retester prompt carries the credential-dependency guard,
// and the pre-guard text is retained as a prior default so an un-customized install is
// upgraded in place (upgradeRetesterPrompt) rather than left on the old prompt.
func TestRetesterPromptCredentialGuard(t *testing.T) {
	for _, marker := range []string{
		// Phase B: the Rung 0 guard.
		"Credential-dependency guard",
		"get_finding_retest_context reports a credential_dependency",
		"must not seal reproduced",
		"never revoked",
		// Phase C: the source-state conditioning.
		"credential_dependency.sources",
		"Retesting the source first is a normal replay",
	} {
		if !strings.Contains(RetesterDefaultPrompt, marker) {
			t.Errorf("default retester prompt missing credential-guard marker %q", marker)
		}
	}

	if len(RetesterPriorDefaults) == 0 {
		t.Fatal("expected prior defaults for in-place upgrade")
	}
	// The newest prior is the Phase B default (it carries the Rung 0 guard) but lacks the
	// Phase C source-state conditioning, so the boot upgrade adds that rather than being a
	// no-op.
	newest := RetesterPriorDefaults[0]
	if !strings.Contains(newest, "Credential-dependency guard") {
		t.Error("newest prior default should be the Phase B guarded prompt")
	}
	if strings.Contains(newest, "Retesting the source first is a normal replay") {
		t.Error("newest prior default already has the Phase C conditioning; upgrade would be a no-op")
	}
	// No prior may equal the current default — that would mean the default never changed.
	for i, p := range RetesterPriorDefaults {
		if p == RetesterDefaultPrompt {
			t.Errorf("prior default %d equals the current default", i)
		}
	}
}

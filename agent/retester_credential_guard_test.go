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
		"Credential-dependency guard",
		"get_finding_retest_context reports a credential_dependency",
		"must not seal reproduced",
		"never revoked",
	} {
		if !strings.Contains(RetesterDefaultPrompt, marker) {
			t.Errorf("default retester prompt missing credential-guard marker %q", marker)
		}
	}

	if len(RetesterPriorDefaults) == 0 {
		t.Fatal("expected prior defaults for in-place upgrade")
	}
	// The newest prior is the pre-guard replay-first prompt, so the boot upgrade replaces
	// it with the guarded default rather than being a no-op.
	newest := RetesterPriorDefaults[0]
	if strings.Contains(newest, "Credential-dependency guard") {
		t.Error("newest prior default already carries the guard; upgrade would be a no-op")
	}
	if !strings.Contains(newest, "Replay the original proof first") {
		t.Error("newest prior default should be the replay-first pre-guard text")
	}
	// No prior may equal the current default — that would mean the default never changed.
	for i, p := range RetesterPriorDefaults {
		if p == RetesterDefaultPrompt {
			t.Errorf("prior default %d equals the current default", i)
		}
	}
}

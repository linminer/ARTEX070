package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseOperatingMode(t *testing.T) {
	cases := []struct {
		in       string
		wantMode OperatingMode
		wantOK   bool
	}{
		{"stealth", ModeStealth, true},
		{"default", ModeDefault, true},
		{"aggressive", ModeAggressive, true},
		{"", ModeDefault, true},        // unset = today's behavior
		{"  STEALTH ", ModeStealth, true}, // trimmed + case-insensitive
		{"turbo", ModeDefault, false},  // unknown rejected, falls back to default
	}
	for _, c := range cases {
		got, ok := parseOperatingMode(c.in)
		if got != c.wantMode || ok != c.wantOK {
			t.Errorf("parseOperatingMode(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.wantMode, c.wantOK)
		}
	}
}

// TestDefaultPreservesConcurrency is the hard constraint: default concurrency is
// exactly the configured base, for every base.
func TestDefaultPreservesConcurrency(t *testing.T) {
	for _, base := range []int{1, 2, 3, 5, 10} {
		if got := ModeDefault.workerCount(base); got != base {
			t.Errorf("ModeDefault.workerCount(%d) = %d, want %d", base, got, base)
		}
	}
}

// TestDefaultAddsNoDelay is the hard constraint on the timing axis: default (and
// aggressive) never add a dispatch delay.
func TestDefaultAddsNoDelay(t *testing.T) {
	for i := 0; i < 1000; i++ {
		if d := ModeDefault.dispatchDelay(); d != 0 {
			t.Fatalf("ModeDefault.dispatchDelay() = %v, want 0", d)
		}
		if d := ModeAggressive.dispatchDelay(); d != 0 {
			t.Fatalf("ModeAggressive.dispatchDelay() = %v, want 0", d)
		}
	}
}

func TestWorkerCountPresets(t *testing.T) {
	base := 3
	if got := ModeStealth.workerCount(base); got != 1 {
		t.Errorf("stealth workerCount(%d) = %d, want 1", base, got)
	}
	if got := ModeAggressive.workerCount(base); got != 6 {
		t.Errorf("aggressive workerCount(%d) = %d, want 6", base, got)
	}
	// Every mode keeps at least one worker, so index 0 never parks.
	for _, m := range []OperatingMode{ModeStealth, ModeDefault, ModeAggressive} {
		if m.workerCount(0) < 1 {
			t.Errorf("%s.workerCount(0) < 1", m)
		}
	}
}

// TestPoolSizeCoversEveryMode: the spawned pool must be large enough for the
// hottest mode a mid-run switch could select, for every mode and base.
func TestPoolSizeCoversEveryMode(t *testing.T) {
	for _, base := range []int{1, 2, 3, 5, 10} {
		pool := maxModeWorkers(base)
		for _, m := range []OperatingMode{ModeStealth, ModeDefault, ModeAggressive} {
			if want := m.workerCount(base); want > pool {
				t.Errorf("base=%d: %s wants %d workers but pool is only %d", base, m, want, pool)
			}
		}
	}
}

// TestStealthDelayWithinClaimTTL: the longest stealth wait must stay under the
// intent-claim TTL, or a just-claimed intent could go stale during the jitter
// before runIntent starts its heartbeat.
func TestStealthDelayWithinClaimTTL(t *testing.T) {
	// Deterministic worst case from the constants, not a sampled run.
	worst := stealthQuietMax
	if margin := db.IntentClaimTTL - worst; margin < 30*time.Second {
		t.Fatalf("stealth worst-case delay %v leaves only %v before IntentClaimTTL %v", worst, margin, db.IntentClaimTTL)
	}
	// A sampled stealth delay is always positive and never exceeds the worst case.
	for i := 0; i < 5000; i++ {
		d := ModeStealth.dispatchDelay()
		if d <= 0 || d > worst {
			t.Fatalf("stealth dispatchDelay() = %v out of (0, %v]", d, worst)
		}
	}
}

func TestCurrentOperatingModeLiveSwap(t *testing.T) {
	prev := activeOperatingMode.Load()
	t.Cleanup(func() { activeOperatingMode.Store(prev) })

	setActiveOperatingMode(ModeAggressive)
	if got := currentOperatingMode(); got != ModeAggressive {
		t.Errorf("after set aggressive, currentOperatingMode() = %q", got)
	}
	setActiveOperatingMode(ModeStealth)
	if got := currentOperatingMode(); got != ModeStealth {
		t.Errorf("after set stealth, currentOperatingMode() = %q", got)
	}
}

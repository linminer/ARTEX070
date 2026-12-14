package server

import "testing"

// The default preset must include all four aggressive-automation toggles at their
// hottest values — that is what makes "Apply YOLO" meaningful out of the box.
func TestDefaultYoloPreset(t *testing.T) {
	p := defaultYoloPreset()
	if p.TurboDefault == nil || !*p.TurboDefault {
		t.Errorf("default preset should enable turbo_default, got %v", p.TurboDefault)
	}
	if p.ScopeAutoApprove == nil || !*p.ScopeAutoApprove {
		t.Errorf("default preset should enable scope_auto_approve, got %v", p.ScopeAutoApprove)
	}
	if p.OperatingMode == nil || *p.OperatingMode != "aggressive" {
		t.Errorf("default preset operating_mode = %v, want aggressive", p.OperatingMode)
	}
	if p.NoiseProfile == nil || *p.NoiseProfile != "aggressive" {
		t.Errorf("default preset noise_profile = %v, want aggressive", p.NoiseProfile)
	}
	if err := validateYoloPreset(p); err != nil {
		t.Fatalf("default preset must validate, got %v", err)
	}
}

func TestValidateYoloPreset(t *testing.T) {
	ptr := func(s string) *string { return &s }

	// An empty preset (nothing included) is valid: it just applies nothing.
	if err := validateYoloPreset(yoloPreset{}); err != nil {
		t.Errorf("empty preset should validate, got %v", err)
	}

	bad := []yoloPreset{
		{OperatingMode: ptr("ludicrous")},
		{NoiseProfile: ptr("deafening")},
	}
	for _, p := range bad {
		if err := validateYoloPreset(p); err == nil {
			t.Errorf("validateYoloPreset(%+v) = nil, want error", p)
		}
	}

	// Accepted the same way the live PUT accepts them: the canonical values, plus
	// the leniency those parsers already allow (case-insensitive; empty mode = default).
	good := []yoloPreset{
		{OperatingMode: ptr("stealth")},
		{OperatingMode: ptr("default")},
		{OperatingMode: ptr("aggressive")},
		{OperatingMode: ptr("")},          // parseOperatingMode treats empty as "default"
		{NoiseProfile: ptr("Aggressive")}, // profile names are case-insensitive
		{NoiseProfile: ptr("off")},
		{NoiseProfile: ptr("quiet")},
		{NoiseProfile: ptr("balanced")},
		{NoiseProfile: ptr("aggressive")},
	}
	for _, p := range good {
		if err := validateYoloPreset(p); err != nil {
			t.Errorf("validateYoloPreset(%+v) = %v, want nil", p, err)
		}
	}
}

// resolveTaskTurbo: an explicit per-task value always wins over the global default.
// The default-consulting branch needs a Manager/DB and is covered by the handler path;
// here we pin the explicit-override contract, which is the security-relevant half.
func TestResolveTaskTurboExplicitWins(t *testing.T) {
	s := &Server{}
	yes, no := true, false
	if !s.resolveTaskTurbo(&yes) {
		t.Error("explicit turbo=true should resolve to true regardless of the global default")
	}
	if s.resolveTaskTurbo(&no) {
		t.Error("explicit turbo=false should resolve to false regardless of the global default")
	}
}

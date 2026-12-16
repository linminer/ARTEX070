package server

import (
	"fmt"
	"log"
	"strings"
)

// Startup self-test of agent isolation. Before the stores open, the server checks
// that what an agent can run really is isolated from it: IsolationSelfTest
// (isolation_unix.go) starts a probe through the Bash shim, the way the agent's Bash
// starts, and checks from inside it that it runs as the executor, cannot read the
// server's secrets or its process, sees only the allowlisted environment and cannot
// open a database session without the server's password; it also checks that the
// file tools cannot read the secrets. EnforceIsolation then requires it: ARTEX is
// Docker-only and fail-closed, so the server starts only when the self-test passes
// (Linux, running as root with the executor privilege drop on, as in the container
// images). There is no unisolated or degraded mode and no bypass: a failed self-test
// always stops startup.

// IsolationIsolated is the only isolation mode the server runs in; it is reported in
// GET /api/health.
const IsolationIsolated = "isolated"

// IsolationStatus is the agent isolation the server runs with.
type IsolationStatus struct {
	Mode string `json:"mode"`
}

// WithIsolationStatus records the result of EnforceIsolation for GET /api/health.
func WithIsolationStatus(st IsolationStatus) Option {
	return func(s *Server) { s.isolation = st }
}

// IsolationTargets are the server's paths and database the self-test checks the
// executor cannot reach.
type IsolationTargets struct {
	DataDir    string
	KeyDir     string
	ConfigPath string
	SkillDir   string
	// DSN is the server's database DSN; only its hosts, ports, user and database
	// name reach the probe, never its password.
	DSN string
}

// EnforceIsolation requires the startup self-test to pass. ARTEX runs only in a
// fully isolated (Docker) deployment: a failed self-test always stops the server,
// with no development or environment bypass.
func EnforceIsolation(selfTest error) (IsolationStatus, error) {
	if selfTest != nil {
		return IsolationStatus{}, fmt.Errorf("agent isolation self-test failed: %v. ARTEX is Docker-only and fail-closed: run it with the supported container images (Linux, the server as root with the executor privilege drop); there is no unisolated mode", selfTest)
	}
	log.Printf("[isolation] self-test passed: agent processes and file tools run as the executor and cannot reach the server's secrets")
	return IsolationStatus{Mode: IsolationIsolated}, nil
}

// SecurityPostureCheck describes the startup snapshot for target approvals and egress enforcement.
type SecurityPostureCheck struct {
	EgressMode                   string
	UngatedActiveTasks           int
	TargetGateOptedOut           bool
	TargetGatePostureUnavailable bool
}

// SecurityStartupWarnings builds loud operator warnings when egress enforcement
// or target gating is disabled. Returns nil when both protections are active.
func SecurityStartupWarnings(c SecurityPostureCheck) []string {
	var warnings []string
	mode := strings.ToLower(strings.TrimSpace(c.EgressMode))
	if mode != "enforce" {
		if mode == "" {
			mode = "unset/off"
		}
		warnings = append(warnings,
			fmt.Sprintf("EGRESS ENFORCEMENT IS OFF (EGRESS_MODE=%s): outbound connections from agent commands are not restricted by egress-guard. Enable docker-compose.egress.yml with EGRESS_MODE=enforce and populate egress-guard/lists/scope-domains.txt.", mode),
		)
	}
	if c.TargetGatePostureUnavailable {
		warnings = append(warnings,
			"TARGET GATE STATUS UNKNOWN AT STARTUP: the task posture could not be read. Review task settings after database access is restored.",
		)
		return warnings
	}
	if c.TargetGateOptedOut {
		warnings = append(warnings,
			"TARGET GATE IS OFF BY EXPLICIT OPT-OUT AT STARTUP: one or more unfinished tasks do not require approval for declared targets. Other network controls apply separately.",
		)
	}
	if c.UngatedActiveTasks > 0 {
		warnings = append(warnings,
			fmt.Sprintf("TARGET GATE IS OFF ON %d UNFINISHED TASK(S) AT STARTUP: declared targets for these tasks do not require target-gate approval. Other network controls apply separately.", c.UngatedActiveTasks),
		)
	}
	return warnings
}

// LogSecurityStartupWarnings logs a prominent warning banner for each active posture gap.
func LogSecurityStartupWarnings(c SecurityPostureCheck) {
	warnings := SecurityStartupWarnings(c)
	if len(warnings) == 0 {
		return
	}
	bar := strings.Repeat("!", 78)
	log.Print("[security] " + bar)
	log.Print("[security] !! SECURITY POSTURE WARNING")
	for _, w := range warnings {
		log.Print("[security] !! " + w)
	}
	log.Print("[security] " + bar)
}

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureLog collects what the standard logger writes while fn runs.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prev); log.SetFlags(flags) }()
	fn()
	return buf.String()
}

// The start decision: fail-closed, no bypass.
func TestEnforceIsolation(t *testing.T) {
	cause := errors.New("Bash runs as uid 0, not the executor uid 10001")

	// A failed self-test always stops the start — there is no environment or
	// development bypass.
	st, err := EnforceIsolation(cause)
	if err == nil || !strings.Contains(err.Error(), cause.Error()) {
		t.Fatalf("failed self-test: err = %v, want a fatal error naming the cause", err)
	}
	if st.Mode != "" {
		t.Fatalf("failed self-test: status %+v, want the zero status", st)
	}

	// A passing self-test starts isolated.
	out := captureLog(t, func() { st, err = EnforceIsolation(nil) })
	if err != nil || st.Mode != IsolationIsolated || !strings.Contains(out, "self-test passed") {
		t.Fatalf("passing self-test: status %+v err=%v\n%s", st, err, out)
	}
}

// GET /api/health reports the isolation status to a signed-in caller only.
func TestHealthReportsIsolation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	WithIsolationStatus(IsolationStatus{Mode: IsolationIsolated})(s)

	w := httptest.NewRecorder()
	s.health(w, httptest.NewRequest("GET", "/api/health", nil))
	if got := strings.TrimSpace(w.Body.String()); got != `{"ok":true}` {
		t.Fatalf("no token: %s, want no isolation status", got)
	}

	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w = httptest.NewRecorder()
	s.health(w, r)
	var body struct {
		Isolation *IsolationStatus `json:"isolation"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Isolation == nil ||
		body.Isolation.Mode != IsolationIsolated {
		t.Fatalf("signed in: %s, want the isolated status", w.Body.String())
	}
}

// With the drop disabled (the server is not root, -exec-uid=-1, or no credentials
// on this platform) the self-test reports isolation as unavailable.
func TestIsolationSelfTestUnavailableWithoutDrop(t *testing.T) {
	if err := IsolationSelfTest(ExecPrivilege{}, IsolationTargets{}); err == nil {
		t.Fatal("a disabled drop must fail the self-test")
	}
}

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestRoleResolutionAndAuthMe covers the RBAC foundation end to end on the
// in-memory session store: isManager resolves the role from the user record
// (not the token), and /api/auth/me returns the authoritative role. No
// PostgreSQL needed.
func TestRoleResolutionAndAuthMe(t *testing.T) {
	store := newMemSessions()
	store.users["artex"].Role = db.UserRoleManager // seeded break-glass → manager
	op := store.addUser(t, "operator-user", "")
	op.Role = db.UserRoleOperator
	noRole := store.addUser(t, "legacy-user", "") // role "" must never read as manager

	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}

	mint := func(u *db.User) string {
		t.Helper()
		tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), u, 0)
		if err != nil {
			t.Fatalf("issueSession(%s): %v", u.Username, err)
		}
		return tok
	}
	reqWith := func(tok string) *http.Request {
		r := httptest.NewRequest("GET", "/api/auth/me", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		return r
	}

	mgrTok := mint(store.users["artex"])
	opTok := mint(op)
	noRoleTok := mint(noRole)

	// isManager: only the manager resolves true; a store-backed role, not the token.
	for _, tc := range []struct {
		name string
		tok  string
		want bool
	}{
		{"manager", mgrTok, true},
		{"operator", opTok, false},
		{"empty role", noRoleTok, false},
		{"no token", "", false},
	} {
		got, err := s.isManager(reqWith(tc.tok))
		if err != nil {
			t.Fatalf("isManager(%s): %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("isManager(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	// authMe returns the authoritative role; 401 without a session.
	meRole := func(tok string) (int, string) {
		w := httptest.NewRecorder()
		s.authMe(w, reqWith(tok))
		var out struct {
			Role     string `json:"role"`
			Username string `json:"username"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Role
	}
	if code, role := meRole(mgrTok); code != 200 || role != db.UserRoleManager {
		t.Errorf("authMe(manager) = (%d, %q), want (200, manager)", code, role)
	}
	if code, role := meRole(opTok); code != 200 || role != db.UserRoleOperator {
		t.Errorf("authMe(operator) = (%d, %q), want (200, operator)", code, role)
	}
	if code, _ := meRole(""); code != 401 {
		t.Errorf("authMe(no token) = %d, want 401", code)
	}
}

// TestRoleDemotionTakesEffectImmediately proves the role is read fresh on every
// request: demoting a user flips isManager without reissuing the token.
func TestRoleDemotionTakesEffectImmediately(t *testing.T) {
	store := newMemSessions()
	store.users["artex"].Role = db.UserRoleManager
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}

	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), store.users["artex"], 0)
	if err != nil {
		t.Fatal(err)
	}
	req := func() *http.Request {
		r := httptest.NewRequest("GET", "/api/auth/me", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}
	if ok, _ := s.isManager(req()); !ok {
		t.Fatal("manager before demotion must be manager")
	}
	store.users["artex"].Role = db.UserRoleOperator // demote, same token
	if ok, _ := s.isManager(req()); ok {
		t.Fatal("after demotion the same token must no longer be manager")
	}
}

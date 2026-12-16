package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// newUsersAdminServer opens the shared test database and builds a Server wired
// to it, as the user-administration handlers expect (they read s.pg(w)).
func newUsersAdminServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("users-admin-test-signing-key-0001")}
	t.Cleanup(func() { pg.Close() })
	return s, pg
}

var userTestSeq atomic.Int64

// uniqueName returns a username unlikely to collide with another test's rows in
// the shared database, even across a previously failed run.
func uniqueName(base string) string {
	return fmt.Sprintf("%s_%d_%d", base, time.Now().UnixNano(), userTestSeq.Add(1))
}

// mkUser inserts a local user (manager role when asked) and schedules removal of
// the row and its sessions, so the shared database is left as it was found.
func mkUser(t *testing.T, pg *db.DB, base, role string) *db.User {
	t.Helper()
	u, err := pg.CreateUser(db.NewUser{
		Username:     uniqueName(base),
		DisplayName:  base,
		Source:       db.UserSourceLocal,
		PasswordHash: dummyPasswordHash,
	})
	if err != nil {
		t.Fatalf("create %s: %v", base, err)
	}
	if role == db.UserRoleManager {
		if _, err := pg.SetUserRole(u.ID, role); err != nil {
			t.Fatalf("promote %s: %v", base, err)
		}
		u.Role = role
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM user_sessions WHERE user_id=$1`, u.ID)
		_, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID)
	})
	return u
}

// actingReq builds a request whose context carries the session claims
// requireAuth would have set for subject (empty leaves none).
func actingReq(method, target, subject string, body any) *http.Request {
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, target, bytes.NewReader(b))
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if subject != "" {
		c := &sessionClaims{}
		c.Subject = subject
		r = r.WithContext(context.WithValue(r.Context(), sessionClaimsKey{}, c))
	}
	return r
}

func run(h http.HandlerFunc, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

func TestUserRoutesAreManagerOnly(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	perms := s.apiRoutes().perms
	for _, pattern := range []string{
		"GET /api/users",
		"POST /api/users",
		"PATCH /api/users/{id}",
		"POST /api/users/{id}/password",
		"GET /api/users/{id}/sessions",
		"DELETE /api/users/{id}/sessions/{sid}",
	} {
		if perms[pattern] != perm.Manager {
			t.Errorf("%s: permission = %v, want manager", pattern, perms[pattern])
		}
	}
}

func TestUsersCreateAndList(t *testing.T) {
	s, pg := newUsersAdminServer(t)
	name := uniqueName("newop")

	rec := run(s.usersCreate, actingReq("POST", "/api/users", "", map[string]any{
		"username": name, "display_name": "New Op", "password": "correct horse battery", "role": "operator",
	}))
	if rec.Code != 201 {
		t.Fatalf("create: status %d body %s", rec.Code, rec.Body.String())
	}
	var created db.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM user_sessions WHERE user_id=$1`, created.ID)
		_, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, created.ID)
	})
	if created.Role != db.UserRoleOperator || created.Source != db.UserSourceLocal {
		t.Fatalf("created = %+v", created)
	}

	// The roster includes it.
	rec = run(s.usersList, actingReq("GET", "/api/users", "", nil))
	if rec.Code != 200 {
		t.Fatalf("list: status %d", rec.Code)
	}
	var listed struct {
		Users []db.User `json:"users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range listed.Users {
		if u.ID == created.ID {
			found = true
			if u.PasswordHash != "" {
				t.Error("list leaked a password hash")
			}
		}
	}
	if !found {
		t.Error("created user not in the roster")
	}

	// A duplicate username is a 409, a short password a 400.
	rec = run(s.usersCreate, actingReq("POST", "/api/users", "", map[string]any{"username": name, "password": "correct horse battery"}))
	if rec.Code != 409 {
		t.Errorf("duplicate username: status %d, want 409", rec.Code)
	}
	rec = run(s.usersCreate, actingReq("POST", "/api/users", "", map[string]any{"username": uniqueName("x"), "password": "short"}))
	if rec.Code != 400 {
		t.Errorf("short password: status %d, want 400", rec.Code)
	}
}

func TestUsersUpdateRoleAndSelfGuards(t *testing.T) {
	s, pg := newUsersAdminServer(t)
	mgr := mkUser(t, pg, "mgr", db.UserRoleManager)
	target := mkUser(t, pg, "op", db.UserRoleOperator)

	patch := func(id int64, subject string, body any) *httptest.ResponseRecorder {
		r := actingReq("PATCH", "/api/users/"+strconv.FormatInt(id, 10), subject, body)
		r.SetPathValue("id", strconv.FormatInt(id, 10))
		return run(s.usersUpdate, r)
	}

	// Promote the target to manager.
	if rec := patch(target.ID, mgr.Username, map[string]any{"role": "manager"}); rec.Code != 200 {
		t.Fatalf("promote: status %d body %s", rec.Code, rec.Body.String())
	}
	if u, _ := pg.GetUserByID(target.ID); u == nil || u.Role != db.UserRoleManager {
		t.Fatalf("role not persisted: %+v", u)
	}

	// A manager may not change their own role or disable their own account.
	if rec := patch(mgr.ID, mgr.Username, map[string]any{"role": "operator"}); rec.Code != 409 {
		t.Errorf("self demote: status %d, want 409", rec.Code)
	}
	if rec := patch(mgr.ID, mgr.Username, map[string]any{"disabled": true}); rec.Code != 409 {
		t.Errorf("self disable: status %d, want 409", rec.Code)
	}
	if u, _ := pg.GetUserByID(mgr.ID); u == nil || u.Role != db.UserRoleManager || u.DisabledAt != nil {
		t.Fatalf("self guards mutated the actor: %+v", u)
	}
}

func TestUsersDisableRevokesSessionsAndEnable(t *testing.T) {
	s, pg := newUsersAdminServer(t)
	mgr := mkUser(t, pg, "mgr", db.UserRoleManager)
	target := mkUser(t, pg, "victim", db.UserRoleOperator)

	sess, err := pg.CreateSession(uniqueName("sid"), target.ID, time.Now().Add(time.Hour), "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	patch := func(id int64, body any) *httptest.ResponseRecorder {
		r := actingReq("PATCH", "/api/users/"+strconv.FormatInt(id, 10), mgr.Username, body)
		r.SetPathValue("id", strconv.FormatInt(id, 10))
		return run(s.usersUpdate, r)
	}

	if rec := patch(target.ID, map[string]any{"disabled": true}); rec.Code != 200 {
		t.Fatalf("disable: status %d body %s", rec.Code, rec.Body.String())
	}
	if u, _ := pg.GetUserByID(target.ID); u == nil || u.DisabledAt == nil {
		t.Fatalf("not disabled: %+v", u)
	}
	got, _ := pg.GetSession(sess.ID)
	if got == nil || got.RevokedAt == nil {
		t.Errorf("session not revoked on disable: %+v", got)
	}

	if rec := patch(target.ID, map[string]any{"disabled": false}); rec.Code != 200 {
		t.Fatalf("enable: status %d", rec.Code)
	}
	if u, _ := pg.GetUserByID(target.ID); u == nil || u.DisabledAt != nil {
		t.Errorf("not re-enabled: %+v", u)
	}
}

func TestUsersDisableLastBreakGlassRefused(t *testing.T) {
	s, pg := newUsersAdminServer(t)
	mgr := mkUser(t, pg, "mgr", db.UserRoleManager)

	bg, err := pg.GetUserByUsername(artexUsername)
	if err != nil || bg == nil {
		t.Skipf("no seeded break-glass user: %v", err)
	}
	if bg.DisabledAt != nil {
		t.Skip("seeded break-glass user is disabled in this database")
	}

	r := actingReq("PATCH", "/api/users/"+strconv.FormatInt(bg.ID, 10), mgr.Username, map[string]any{"disabled": true})
	r.SetPathValue("id", strconv.FormatInt(bg.ID, 10))
	rec := run(s.usersUpdate, r)
	if rec.Code != 409 {
		t.Fatalf("disable last break-glass: status %d body %s, want 409", rec.Code, rec.Body.String())
	}
	if u, _ := pg.GetUserByID(bg.ID); u == nil || u.DisabledAt != nil {
		t.Fatalf("break-glass user was disabled despite the guard: %+v", u)
	}
}

func TestUsersSetPasswordRevokesSessions(t *testing.T) {
	s, pg := newUsersAdminServer(t)
	target := mkUser(t, pg, "pw", db.UserRoleOperator)
	sess, err := pg.CreateSession(uniqueName("sid"), target.ID, time.Now().Add(time.Hour), "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	r := actingReq("POST", "/api/users/x/password", "", map[string]any{"password": "a brand new secret"})
	r.SetPathValue("id", strconv.FormatInt(target.ID, 10))
	rec := run(s.usersSetPassword, r)
	if rec.Code != 200 {
		t.Fatalf("set password: status %d body %s", rec.Code, rec.Body.String())
	}
	got, _ := pg.GetSession(sess.ID)
	if got == nil || got.RevokedAt == nil {
		t.Errorf("session not revoked on password reset: %+v", got)
	}

	// Too-short password is a 400.
	r = actingReq("POST", "/api/users/x/password", "", map[string]any{"password": "short"})
	r.SetPathValue("id", strconv.FormatInt(target.ID, 10))
	if rec := run(s.usersSetPassword, r); rec.Code != 400 {
		t.Errorf("short password: status %d, want 400", rec.Code)
	}
}

func TestUsersSessionsListAndRevoke(t *testing.T) {
	s, pg := newUsersAdminServer(t)
	target := mkUser(t, pg, "sess", db.UserRoleOperator)
	other := mkUser(t, pg, "other", db.UserRoleOperator)

	keep, err := pg.CreateSession(uniqueName("sid"), target.ID, time.Now().Add(time.Hour), "ua-keep", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	drop, err := pg.CreateSession(uniqueName("sid"), target.ID, time.Now().Add(time.Hour), "ua-drop", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}

	listReq := actingReq("GET", "/api/users/x/sessions", "", nil)
	listReq.SetPathValue("id", strconv.FormatInt(target.ID, 10))
	rec := run(s.usersSessions, listReq)
	if rec.Code != 200 {
		t.Fatalf("list sessions: status %d", rec.Code)
	}
	var out struct {
		Sessions []struct {
			ID     string `json:"id"`
			Active bool   `json:"active"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Sessions) != 2 {
		t.Fatalf("got %d sessions, want 2", len(out.Sessions))
	}
	for _, se := range out.Sessions {
		if !se.Active {
			t.Errorf("session %s not active", se.ID)
		}
	}

	// Revoke one; it must belong to the user in the path.
	del := func(userID int64, sid string) *httptest.ResponseRecorder {
		r := actingReq("DELETE", "/api/users/x/sessions/y", "", nil)
		r.SetPathValue("id", strconv.FormatInt(userID, 10))
		r.SetPathValue("sid", sid)
		return run(s.usersRevokeSession, r)
	}
	if rec := del(target.ID, drop.ID); rec.Code != 204 {
		t.Fatalf("revoke: status %d", rec.Code)
	}
	if got, _ := pg.GetSession(drop.ID); got == nil || got.RevokedAt == nil {
		t.Errorf("session not revoked: %+v", got)
	}
	if got, _ := pg.GetSession(keep.ID); got == nil || got.RevokedAt != nil {
		t.Errorf("wrong session revoked: %+v", got)
	}
	// Revoking under the wrong user path is a 404, and does not touch the row.
	if rec := del(other.ID, keep.ID); rec.Code != 404 {
		t.Errorf("cross-user revoke: status %d, want 404", rec.Code)
	}
	if got, _ := pg.GetSession(keep.ID); got == nil || got.RevokedAt != nil {
		t.Errorf("cross-user revoke touched the row: %+v", got)
	}
}

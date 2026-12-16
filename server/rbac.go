package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// errRoleStoreUnavailable is returned when the user store cannot be reached
// while resolving a role; callers answer 503, not "forbidden", so a database
// outage never reads as a permission denial.
var errRoleStoreUnavailable = errors.New(errDataSourceUnavailable)

// currentUserRole resolves the role of the session user on the request. It is
// self-contained — it validates the bearer token and reads the role straight
// from the users table, never from the JWT — so a role change takes effect on
// the user's very next request and the result does not depend on middleware
// order. An empty role (no token, no session, or no such user) is not an error
// and is never a manager; a store error is returned so the caller can answer
// 503 instead of denying.
func (s *Server) currentUserRole(r *http.Request) (string, error) {
	tok := extractToken(r)
	if tok == "" {
		return "", nil
	}
	claims, err := s.checkSession(tok)
	if err != nil {
		return "", errRoleStoreUnavailable
	}
	if claims == nil {
		return "", nil
	}
	store := s.sessionStore()
	if store == nil {
		return "", errRoleStoreUnavailable
	}
	u, err := store.GetUserByUsername(claims.Subject)
	if err != nil {
		return "", err
	}
	if u == nil {
		return "", nil
	}
	return u.Role, nil
}

// isManager reports whether the request's session user has the manager role.
// A store error is surfaced so the handler can answer 503.
func (s *Server) isManager(r *http.Request) (bool, error) {
	role, err := s.currentUserRole(r)
	if err != nil {
		return false, err
	}
	return role == db.UserRoleManager, nil
}

// authMe (GET /api/auth/me) returns the authenticated user's identity and role.
// It is the authoritative source the frontend reads for the current role — the
// JWT carries only the username, and the role must not be cached in the token
// (a demotion would then linger for the token's lifetime). Registered as a
// Public route (like the other /api/auth/* handlers) and validates the session
// itself.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	store := s.sessionStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	claims, err := s.checkSession(extractToken(r))
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if claims == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	u, err := store.GetUserByUsername(claims.Subject)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	email := ""
	if u.Email != nil {
		email = *u.Email
	}
	writeJSON(w, 200, map[string]any{
		"id":           strconv.FormatInt(u.ID, 10),
		"username":     u.Username,
		"display_name": u.DisplayName,
		"email":        email,
		"role":         u.Role,
	})
}

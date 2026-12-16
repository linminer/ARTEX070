package server

// User administration (manager-only). The routes are registered with
// perm.Manager, so requirePerm has already confirmed the caller is a manager
// before any handler here runs. These handlers add the self-lockout guards a
// role boundary cannot express on its own: a manager must not strip away the
// access it is using (demote or disable itself), and the last break-glass
// account must stay enabled (db.DisableUser enforces that one).

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// errNoActingUser means the session user making the request could not be
// resolved. Behind a Manager route the session is always valid, so this is a
// store inconsistency, answered 503 rather than treated as "not self".
var errNoActingUser = errors.New("acting user could not be resolved")

// actingUser resolves the user making the request from the claims requireAuth
// validated (falling back to the bearer token). It never returns a nil user
// without an error, so a caller can rely on the id for a self-comparison.
func (s *Server) actingUser(r *http.Request, pg *db.DB) (*db.User, error) {
	name := ""
	if c := requestClaims(r); c != nil {
		name = c.Subject
	} else {
		name = jwtSubject(extractToken(r), s.jwtKey)
	}
	if name == "" {
		return nil, errNoActingUser
	}
	u, err := pg.GetUserByUsername(name)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errNoActingUser
	}
	return u, nil
}

// usersList (GET /api/users) returns the full roster. PasswordHash is never
// serialized (User json:"-").
func (s *Server) usersList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

// usersCreate (POST /api/users) creates a local (password) user. SSO accounts
// are provisioned just-in-time on first sign-in, never here. The password is
// validated to the same rules as first-run setup and change-password.
func (s *Server) usersCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		Role        string `json:"role"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeErr(w, 400, "Username is required")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	role := req.Role
	if role == "" {
		role = db.UserRoleOperator
	}
	if !db.ValidUserRole(role) {
		writeErr(w, 400, "Unknown role")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	var email *string
	if e := strings.TrimSpace(req.Email); e != "" {
		email = &e
	}
	u, err := pg.CreateUser(db.NewUser{
		Username:     req.Username,
		DisplayName:  strings.TrimSpace(req.DisplayName),
		Email:        email,
		PasswordHash: string(hash),
		Source:       db.UserSourceLocal,
	})
	switch {
	case errors.Is(err, db.ErrUsernameTaken):
		writeErr(w, 409, "A user with this username already exists")
		return
	case errors.Is(err, db.ErrUserInvalid):
		writeErr(w, 400, "Username is not valid")
		return
	case err != nil:
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	// CreateUser defaults the role to operator; promote only when asked.
	if role == db.UserRoleManager {
		if _, err := pg.SetUserRole(u.ID, role); err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		u.Role = role
	}
	writeJSON(w, 201, u)
}

// usersUpdate (PATCH /api/users/{id}) changes a user's role and/or enabled
// state. Both fields are optional; whichever is present is applied. Self-guards:
// a manager cannot change its own role or disable its own account.
func (s *Server) usersUpdate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "Invalid user id")
		return
	}
	var req struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Role == nil && req.Disabled == nil {
		writeErr(w, 400, "Nothing to update")
		return
	}
	target, err := pg.GetUserByID(id)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if target == nil {
		writeErr(w, 404, "User not found")
		return
	}
	acting, err := s.actingUser(r, pg)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	self := acting.ID == target.ID

	if req.Role != nil {
		role := *req.Role
		if !db.ValidUserRole(role) {
			writeErr(w, 400, "Unknown role")
			return
		}
		if self && role != target.Role {
			writeErr(w, 409, "You cannot change your own role")
			return
		}
		if _, err := pg.SetUserRole(id, role); err != nil {
			if errors.Is(err, db.ErrUserInvalid) {
				writeErr(w, 400, "Unknown role")
				return
			}
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
	}
	if req.Disabled != nil {
		if *req.Disabled {
			if self {
				writeErr(w, 409, "You cannot disable your own account")
				return
			}
			ok, err := pg.DisableUser(id)
			switch {
			case errors.Is(err, db.ErrLastBreakGlass):
				writeErr(w, 409, "The last break-glass account cannot be disabled")
				return
			case err != nil:
				writeErr(w, 503, errDataSourceUnavailable)
				return
			case !ok:
				writeErr(w, 404, "User not found")
				return
			}
			// DisableUser revoked the user's sessions in the database; drop the
			// in-process session cache so the change takes effect at once (the
			// cache joins users on read, but a cached entry is trusted for
			// sessionRecheck without re-reading).
			s.sessCache.revokedAll()
		} else if _, err := pg.EnableUser(id); err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
	}

	updated, err := pg.GetUserByID(id)
	if err != nil || updated == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, updated)
}

// usersSetPassword (POST /api/users/{id}/password) sets a local user's
// password and signs the user out of every existing session (an admin reset is
// usually a response to a compromised or forgotten credential). An SSO account
// has no local password and is refused.
func (s *Server) usersSetPassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "Invalid user id")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	ok, err = pg.SetUserPassword(id, string(hash))
	switch {
	case errors.Is(err, db.ErrUserInvalid):
		writeErr(w, 409, "This account signs in through single sign-on and cannot have a password")
		return
	case err != nil:
		writeErr(w, 503, errDataSourceUnavailable)
		return
	case !ok:
		writeErr(w, 404, "User not found")
		return
	}
	if _, err := pg.RevokeUserSessions(id); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	s.sessCache.revokedAll()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// sessionDTO is a session row with the live/expired verdict computed for the
// console, so the frontend does not re-derive it from clocks.
type sessionDTO struct {
	db.UserSession
	Active bool `json:"active"`
}

// usersSessions (GET /api/users/{id}/sessions) lists a user's sessions, newest
// activity first, each tagged active or not.
func (s *Server) usersSessions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "Invalid user id")
		return
	}
	u, err := pg.GetUserByID(id)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		writeErr(w, 404, "User not found")
		return
	}
	sessions, err := pg.ListUserSessions(id)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	now := time.Now()
	out := make([]sessionDTO, 0, len(sessions))
	for i := range sessions {
		sess := sessions[i]
		active := sess.RevokedAt == nil && u.DisabledAt == nil && now.Before(sess.ExpiresAt)
		out = append(out, sessionDTO{UserSession: sess, Active: active})
	}
	writeJSON(w, 200, map[string]any{"sessions": out})
}

// usersRevokeSession (DELETE /api/users/{id}/sessions/{sid}) revokes one of a
// user's sessions. The session must belong to the user in the path, so a
// guessed id cannot be revoked under the wrong user.
func (s *Server) usersRevokeSession(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "Invalid user id")
		return
	}
	sid := r.PathValue("sid")
	if sid == "" {
		writeErr(w, 400, "Invalid session id")
		return
	}
	sess, err := pg.GetSession(sid)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if sess == nil || sess.UserID != id {
		writeErr(w, 404, "Session not found")
		return
	}
	if _, err := pg.RevokeSession(sid); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	s.sessCache.revoked(sid)
	w.WriteHeader(http.StatusNoContent)
}

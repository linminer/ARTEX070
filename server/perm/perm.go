// Package perm lists the permissions an API route can require.
//
// Every route is registered with one of them (Server.handle). Public routes
// answer without a session, Authenticated routes need a valid session, and
// Manager routes additionally require the session user's role to be manager.
package perm

// Perm is the permission a route needs. The zero value means "not set", and
// a route without a permission is denied.
type Perm uint8

const (
	// Public routes are served without a session (sign-in, health, ready).
	Public Perm = iota + 1
	// Authenticated routes need a valid session.
	Authenticated
	// Manager routes need a valid session whose user has the manager role —
	// the administrative / privacy surface (user admin, security settings).
	Manager
)

func (p Perm) String() string {
	switch p {
	case Public:
		return "public"
	case Authenticated:
		return "authenticated"
	case Manager:
		return "manager"
	}
	return "none"
}

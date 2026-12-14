package server

import "net/http"

// attackPaths returns the attack paths enumerated across the finding-links graph: each
// an end-to-end chain of findings (entry → objective) with its worst severity and its
// weakest link — the least-severe finding on it, i.e. the cheapest single fix that
// breaks the whole chain — plus the keystone findings that lie on the most paths
// ("fix one, break many"). Computed on read from the live graph, so it reflects every
// edge source (agent, inferred, lateral, LLM). Read-only.
func (s *Server) attackPaths(w http.ResponseWriter, r *http.Request) {
	report, err := s.m.pg.AttackPaths()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, report)
}

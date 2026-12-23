package server

import (
	"net/http"

	"github.com/Autumn-27/artex/db"
)

// listDeceptionSuspects runs the deception-suspected pass over the findings corpus and
// returns the hosts that trip a decoy/honeypot signal, each with the evidence that raised
// it. Operator-triggered, read-only, and non-destructive: it annotates for review and
// never changes or suppresses a finding. Gated on deception_detection_enabled.
//
// Returns {enabled, hosts_scanned, suspects:[{host, reasons, exclusive_hits, categories,
// finding_ids, finding_refs}]}. It calls no LLM — the signals are deterministic — so it
// runs synchronously.
func (s *Server) listDeceptionSuspects(w http.ResponseWriter, r *http.Request) {
	if !s.m.DeceptionDetectionEnabled() {
		writeErr(w, 403, "deception detection is disabled; enable deception_detection_enabled first")
		return
	}
	obs, err := s.m.pg.HostDeceptionObservations()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	suspects := db.ScoreHostDeception(obs, db.DeceptionConfig{})
	if suspects == nil {
		suspects = []db.DeceptionSignal{}
	}
	writeJSON(w, 200, map[string]any{
		"enabled":       true,
		"hosts_scanned": countDeceptionHosts(obs),
		"suspects":      suspects,
	})
}

// countDeceptionHosts counts the distinct host keys in the observation set, so the
// response can report how wide the scan was against how many it flagged.
func countDeceptionHosts(obs []db.HostFindingObs) int {
	seen := make(map[string]struct{}, len(obs))
	for _, o := range obs {
		if o.Host != "" {
			seen[o.Host] = struct{}{}
		}
	}
	return len(seen)
}

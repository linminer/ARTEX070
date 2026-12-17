package server

import (
	"log"
	"net/http"
	"time"
)

// llmRecordReclaimState is the status of the one-shot VACUUM FULL that the
// LLM-records Settings card triggers to hand pruned (dead) space back to the OS.
// Pruning deletes rows but leaves the space allocated to the table; only a
// rewrite returns it. Single-flight: at most one reclaim runs at a time.
type llmRecordReclaimState struct {
	Running      bool   `json:"running"`
	StartedAt    int64  `json:"started_at,omitempty"`   // unix seconds, 0 when never run
	FinishedAt   int64  `json:"finished_at,omitempty"`  // unix seconds of the last completion
	BeforeBytes  int64  `json:"before_bytes,omitempty"` // total table size when the last run started
	AfterBytes   int64  `json:"after_bytes,omitempty"`  // total table size when the last run finished
	CurrentBytes int64  `json:"current_bytes"`          // live total size, refreshed on every status read
	Error        string `json:"error,omitempty"`        // last run's error, empty on success
}

// startLLMRecordReclaim launches VACUUM FULL on llm_records in the background (on
// the server ctx, so it outlives the request and a shutdown cancels it). The
// bool is false when a reclaim is already running, so the caller returns 409.
func (s *Server) startLLMRecordReclaim() (llmRecordReclaimState, bool) {
	s.reclaimMu.Lock()
	if s.reclaimState.Running {
		st := s.reclaimState
		s.reclaimMu.Unlock()
		return st, false
	}
	before, _ := s.m.pg.LLMRecordsSize()
	s.reclaimState = llmRecordReclaimState{Running: true, StartedAt: time.Now().Unix(), BeforeBytes: before}
	st := s.reclaimState
	s.reclaimMu.Unlock()

	s.archiveWG.Go(func() {
		err := s.m.pg.VacuumFullLLMRecords(s.ctx)
		after, sizeErr := s.m.pg.LLMRecordsSize()
		s.reclaimMu.Lock()
		s.reclaimState.Running = false
		s.reclaimState.FinishedAt = time.Now().Unix()
		if err != nil {
			s.reclaimState.Error = err.Error()
			log.Printf("[llm-record-reclaim] VACUUM FULL llm_records failed: %v", err)
		} else {
			s.reclaimState.Error = ""
			if sizeErr == nil {
				s.reclaimState.AfterBytes = after
			}
			log.Printf("[llm-record-reclaim] VACUUM FULL llm_records done: %d -> %d bytes", s.reclaimState.BeforeBytes, after)
		}
		s.reclaimMu.Unlock()
	})
	return st, true
}

// llmRecordReclaimStatus returns the current reclaim state with CurrentBytes
// refreshed from the live table size (so the idle card can show "currently N").
func (s *Server) llmRecordReclaimStatus() llmRecordReclaimState {
	s.reclaimMu.Lock()
	st := s.reclaimState
	s.reclaimMu.Unlock()
	if s.m != nil && s.m.pg != nil {
		st.CurrentBytes, _ = s.m.pg.LLMRecordsSize()
	}
	return st
}

// reclaimLLMRecordsStart handles POST /api/settings/llm-records/reclaim (manager).
// Starts a reclaim, or returns 409 with the in-progress state if one is running.
func (s *Server) reclaimLLMRecordsStart(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	st, started := s.startLLMRecordReclaim()
	if !started {
		writeJSON(w, http.StatusConflict, st)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// reclaimLLMRecordsStatus handles GET /api/settings/llm-records/reclaim (manager).
func (s *Server) reclaimLLMRecordsStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	writeJSON(w, http.StatusOK, s.llmRecordReclaimStatus())
}

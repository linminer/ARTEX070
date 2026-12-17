package server

import (
	"log"
	"time"
)

const (
	// llmRecordRetentionSweepInterval is how often the prune sweeper runs. Retention
	// is day-grained, so hourly is plenty; a settings change is picked up next tick.
	llmRecordRetentionSweepInterval = time.Hour
	// llmRecordPruneBatchSize is how many rows one DELETE removes. Each llm_records
	// row averages well over 100 KB of TOAST, so ~1000 rows is roughly 100-150 MB per
	// commit — small enough to keep locks and WAL bounded on an 80 GB+ table.
	llmRecordPruneBatchSize = 1000
	// llmRecordPruneMaxBatchesPerSweep caps the work one sweep does, so a huge backlog
	// drains over several ticks instead of hammering the DB for an hour. 50 × 1000 =
	// up to 50k rows per sweep; at hourly ticks that far exceeds the steady-state
	// inflow, so even a lagging backlog catches up within a day or so.
	llmRecordPruneMaxBatchesPerSweep = 50
	// llmRecordPruneBatchPause lets autovacuum breathe between batches rather than
	// deleting back-to-back.
	llmRecordPruneBatchPause = 200 * time.Millisecond
)

// startLLMRecordRetentionSweeper runs the background llm_records prune loop. The
// whole feature is off while LLMRecordRetentionDays() is 0 (the default), and it is
// independent of task auto-archive — it only trims rows that would otherwise sit in
// llm_records forever (e.g. the perpetual, never-terminating tasks). Shares
// s.archiveWG/s.ctx with the archive worker so shutdown drains both.
func (s *Server) startLLMRecordRetentionSweeper() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.archiveWG.Go(func() {
		ticker := time.NewTicker(llmRecordRetentionSweepInterval)
		defer ticker.Stop()
		for {
			s.sweepLLMRecordRetentionOnce()
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// sweepLLMRecordRetentionOnce deletes aged llm_records in bounded batches, up to the
// per-sweep cap. It is a no-op when pruning is disabled. Errors are logged, never
// fatal; the window resumes on the next sweep. Stops early on shutdown or when a
// batch comes back short (the backlog is drained to within one batch).
func (s *Server) sweepLLMRecordRetentionOnce() {
	if s.ctx.Err() != nil {
		return
	}
	days := s.m.LLMRecordRetentionDays()
	if days < 1 {
		return // pruning disabled
	}
	var deleted int64
	for i := 0; i < llmRecordPruneMaxBatchesPerSweep; i++ {
		if s.ctx.Err() != nil {
			return
		}
		n, err := s.m.pg.PruneLLMRecords(days, llmRecordPruneBatchSize)
		if err != nil {
			log.Printf("[llm-record-retention] prune: %v", err)
			return
		}
		deleted += n
		if n < llmRecordPruneBatchSize {
			break // caught up: fewer than a full batch remained
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(llmRecordPruneBatchPause):
		}
	}
	if deleted > 0 {
		log.Printf("[llm-record-retention] pruned %d llm_record(s) older than %d day(s)", deleted, days)
	}
}

package server

import (
	"errors"
	"log"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

const (
	// taskRetentionSweepInterval is how often the sweeper looks for aged tasks.
	// Retention is day-grained, so hourly is plenty; a settings change is picked
	// up on the next tick.
	taskRetentionSweepInterval = time.Hour
	// taskRetentionBatchLimit caps how many tasks one sweep queues, so a large
	// backlog drains over several ticks instead of flooding the archive worker.
	taskRetentionBatchLimit = 50
)

// startTaskRetentionSweeper runs the background auto-archive loop. It reuses the
// operator archive path (QueueTaskArchive + the archive worker) and the same
// guards, so an auto-archived task is byte-for-byte a manually archived one and is
// restorable the same way. Pinned tasks are never touched, and the whole feature
// is off while TaskRetentionDays() is 0. Shares s.archiveWG/s.ctx with the archive
// worker so shutdown drains both.
func (s *Server) startTaskRetentionSweeper() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.archiveWG.Go(func() {
		ticker := time.NewTicker(taskRetentionSweepInterval)
		defer ticker.Stop()
		for {
			s.sweepTaskRetentionOnce()
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// sweepTaskRetentionOnce queues one batch of eligible tasks for archiving. It is a
// no-op when auto-archive is disabled. Errors are logged, never fatal; expected
// per-task rejections (a task that gained a dependent, or changed state between
// selection and queue) are skipped quietly and reconsidered next sweep.
func (s *Server) sweepTaskRetentionOnce() {
	if s.ctx.Err() != nil {
		return
	}
	days := s.m.TaskRetentionDays()
	if days < 1 {
		return // auto-archive disabled
	}
	ids, err := s.m.pg.TasksEligibleForAutoArchive(days, taskRetentionBatchLimit)
	if err != nil {
		log.Printf("[task-retention] select eligible: %v", err)
		return
	}
	queued := 0
	for _, id := range ids {
		if s.ctx.Err() != nil {
			return
		}
		if _, err := s.m.pg.QueueTaskArchive(id); err != nil {
			// A task that gained a dependent or changed state since selection is
			// simply skipped; QueueTaskArchive is the authority on those rules.
			if errors.Is(err, pgdb.ErrTaskArchiveDependent) ||
				errors.Is(err, pgdb.ErrTaskArchiveIneligible) ||
				errors.Is(err, pgdb.ErrTaskArchiveQueued) {
				continue
			}
			log.Printf("[task-retention] queue task %d: %v", id, err)
			continue
		}
		queued++
	}
	if queued > 0 {
		log.Printf("[task-retention] auto-archived %d task(s) idle more than %d day(s)", queued, days)
		s.notifyTaskArchiveWorker()
	}
}

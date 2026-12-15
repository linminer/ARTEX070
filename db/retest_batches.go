package db

import (
	"context"
	"database/sql"
	"time"
)

// RetestBatchMember is one finding tracked in a batch, carrying its anchored
// retest's live state so progress can be shown. Done is true once that retest
// reached a terminal state (it is no longer pending/running).
type RetestBatchMember struct {
	FindingID   int64  `json:"finding_id"`
	RetestID    int64  `json:"retest_id"`
	FindingName string `json:"finding_name"`
	Verdict     string `json:"verdict"`
	Status      string `json:"status"`
	Done        bool   `json:"done"`
}

// RetestBatch is one tracked paste-and-retest effort: the set of findings
// launched together, each anchored to the retest it launched, with per-member
// progress and a rolled-up Done/Total (Done == Total means the batch is finished
// and its tested set can be exported).
type RetestBatch struct {
	ID        int64               `json:"id"`
	Note      string              `json:"note"`
	CreatedAt time.Time           `json:"created_at"`
	Total     int                 `json:"total"`
	Done      int                 `json:"done"`
	Members   []RetestBatchMember `json:"members"`
}

// RetestBatchMemberInput is one (finding, retest) pair to record in a new batch.
type RetestBatchMemberInput struct {
	FindingID int64
	RetestID  int64
}

// retestTerminal reports whether a finding_retests status counts as finished
// (no longer pending/running) — the same split the Retesting scopes use.
func retestTerminal(status string) bool {
	switch status {
	case "completed", "failed", "stopped":
		return true
	}
	return false
}

// CreateRetestBatch records a tracked batch: the note plus one member row per
// launched finding, each anchored to the retest it launched. Returns the new
// batch id. An empty member list is a no-op returning (0, nil) — a paste that
// started nothing is not worth tracking.
func (d *DB) CreateRetestBatch(ctx context.Context, note string, members []RetestBatchMemberInput) (int64, error) {
	if len(members) == 0 {
		return 0, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO retest_batches(note) VALUES ($1) RETURNING id`, note).Scan(&id); err != nil {
		return 0, err
	}
	for _, m := range members {
		// ON CONFLICT guards the rare case of a duplicate finding id reaching the
		// batch (the paste flow de-dupes, but the PK makes it harmless either way).
		if _, err := tx.ExecContext(ctx, `INSERT INTO retest_batch_members(batch_id, finding_id, retest_id)
			VALUES ($1,$2,$3) ON CONFLICT (batch_id, finding_id) DO NOTHING`, id, m.FindingID, m.RetestID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// ListRetestBatches returns tracked batches newest first, each with its members
// and their anchored retest's live verdict/status, plus a rolled-up Done/Total.
// Members whose retest was deleted drop out (the INNER JOIN), which also lowers
// the total, so progress always reflects the retests that still exist.
func (d *DB) ListRetestBatches(ctx context.Context) ([]RetestBatch, error) {
	batches, err := queryListContext(ctx, d, func(rs *sql.Rows) (RetestBatch, error) {
		var b RetestBatch
		return b, rs.Scan(&b.ID, &b.Note, &b.CreatedAt)
	}, `SELECT id, note, created_at FROM retest_batches ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	if len(batches) == 0 {
		return []RetestBatch{}, nil
	}
	type memberRow struct {
		batchID int64
		m       RetestBatchMember
	}
	rows, err := queryListContext(ctx, d, func(rs *sql.Rows) (memberRow, error) {
		var mr memberRow
		return mr, rs.Scan(&mr.batchID, &mr.m.FindingID, &mr.m.RetestID, &mr.m.FindingName, &mr.m.Verdict, &mr.m.Status)
	}, `SELECT m.batch_id, m.finding_id, m.retest_id, COALESCE(f.name,''), r.verdict, r.status
	FROM retest_batch_members m
	JOIN finding_retests r ON r.id = m.retest_id
	LEFT JOIN findings f ON f.id = m.finding_id
	ORDER BY m.batch_id DESC, m.finding_id`)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*RetestBatch, len(batches))
	for i := range batches {
		batches[i].Members = []RetestBatchMember{}
		byID[batches[i].ID] = &batches[i]
	}
	for _, mr := range rows {
		b, ok := byID[mr.batchID]
		if !ok {
			continue
		}
		m := mr.m
		m.Done = retestTerminal(m.Status)
		if m.Done {
			b.Done++
		}
		b.Total++
		b.Members = append(b.Members, m)
	}
	return batches, nil
}

// DeleteRetestBatch removes a tracked batch; the cascade drops its membership
// rows. The retests and findings it referenced are never touched.
func (d *DB) DeleteRetestBatch(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM retest_batches WHERE id=$1`, id)
	return err
}

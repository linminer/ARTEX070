package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// WAFIR rule statuses (wafir_rules.status). Mirrors the wafir package's lifecycle
// statuses; the authoritative copy lives in the signed document, these denormalize
// it for listing/filtering.
const (
	WAFIRStatusCandidate = "candidate" // synthesized, not yet re-proved by the engine
	WAFIRStatusValidated = "validated" // re-proved against its own embedded proof (blocks it)
	WAFIRStatusRetired   = "retired"   // the underlying finding was remediated
)

// WAFIRRule is one stored WAFIR rule: the signed WAFIR 0.1 document (Document) plus
// a denormalized projection for listing and lifecycle. ID is wafir.DeriveID.
type WAFIRRule struct {
	ID                     string
	FindingID              int64
	Class                  string
	Status                 string
	Validated              bool
	TrafficHash            string
	Model                  string
	Document               json.RawMessage
	RetiredByRemediationOf string
	CreatedAt              time.Time
	UpdatedAt              time.Time
	RetiredAt              *time.Time // nil = live
}

// UpsertWAFIRRule stores a freshly synthesized rule for a finding, enforcing one
// LIVE rule per finding. It is idempotent on the rule id (same detection + same
// proof -> same id -> in-place update). A re-synthesis that produces a different
// detection (new id) replaces the finding's current live rule; a rule previously
// retired and re-synthesized identically is reactivated. The signed Document is
// stored verbatim and never mutated.
func (d *DB) UpsertWAFIRRule(r WAFIRRule) error {
	if r.ID == "" {
		return fmt.Errorf("wafir rule id is required")
	}
	if r.FindingID <= 0 {
		return fmt.Errorf("wafir rule finding_id must be positive")
	}
	if len(r.Document) == 0 || !json.Valid(r.Document) {
		return fmt.Errorf("wafir rule document must be valid JSON")
	}
	if r.Status == "" {
		r.Status = WAFIRStatusCandidate
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Drop any other live rule for this finding (a superseded detection), so the
	// partial unique index (one live rule per finding) holds after the upsert.
	if _, err := tx.Exec(`DELETE FROM wafir_rules WHERE finding_id=$1 AND retired_at IS NULL AND id<>$2`, r.FindingID, r.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO wafir_rules (id, finding_id, class, status, validated, traffic_hash, model, document)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
ON CONFLICT (id) DO UPDATE SET
    finding_id   = EXCLUDED.finding_id,
    class        = EXCLUDED.class,
    status       = EXCLUDED.status,
    validated    = EXCLUDED.validated,
    traffic_hash = EXCLUDED.traffic_hash,
    model        = EXCLUDED.model,
    document     = EXCLUDED.document,
    updated_at   = now(),
    retired_at   = NULL,
    retired_by_remediation_of = ''`,
		r.ID, r.FindingID, r.Class, r.Status, r.Validated, r.TrafficHash, r.Model, string(r.Document)); err != nil {
		return err
	}
	return tx.Commit()
}

// WAFIRRulesForFinding returns the finding's live (non-retired) rules, newest
// first. There is at most one live rule per finding, so the slice is normally 0 or
// 1 long; it is a slice for forward compatibility and uniform handling.
func (d *DB) WAFIRRulesForFinding(findingID int64) ([]WAFIRRule, error) {
	rows, err := d.Query(`
SELECT id, finding_id, class, status, validated, traffic_hash, model, document,
       retired_by_remediation_of, created_at, updated_at, retired_at
FROM wafir_rules
WHERE finding_id=$1 AND retired_at IS NULL
ORDER BY created_at DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WAFIRRule
	for rows.Next() {
		var r WAFIRRule
		var doc []byte
		if err := rows.Scan(&r.ID, &r.FindingID, &r.Class, &r.Status, &r.Validated, &r.TrafficHash,
			&r.Model, &doc, &r.RetiredByRemediationOf, &r.CreatedAt, &r.UpdatedAt, &r.RetiredAt); err != nil {
			return nil, err
		}
		r.Document = json.RawMessage(doc)
		out = append(out, r)
	}
	return out, rows.Err()
}

// AllWAFIRRules returns the live (non-retired) rules across the corpus, newest first,
// capped at limit (200 when limit <= 0). For the corpus listing / post-batch review.
func (d *DB) AllWAFIRRules(limit int) ([]WAFIRRule, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, finding_id, class, status, validated, traffic_hash, model, document,
       retired_by_remediation_of, created_at, updated_at, retired_at
FROM wafir_rules
WHERE retired_at IS NULL
ORDER BY created_at DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WAFIRRule
	for rows.Next() {
		var r WAFIRRule
		var doc []byte
		if err := rows.Scan(&r.ID, &r.FindingID, &r.Class, &r.Status, &r.Validated, &r.TrafficHash,
			&r.Model, &doc, &r.RetiredByRemediationOf, &r.CreatedAt, &r.UpdatedAt, &r.RetiredAt); err != nil {
			return nil, err
		}
		r.Document = json.RawMessage(doc)
		out = append(out, r)
	}
	return out, rows.Err()
}

// wafirExecer is satisfied by both *sql.DB and *sql.Tx, so retirement can run on its
// own or inside the retest-finish transaction (db/finding_retests.go).
type wafirExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// retireWAFIRRules marks every live rule of a finding retired, recording the
// remediation reference (the finding's ref_code) that retired it. The signed Document
// is left untouched — retirement is ARTEX-side metadata. Returns the count retired.
func retireWAFIRRules(e wafirExecer, findingID int64, remediationRef string) (int, error) {
	res, err := e.Exec(`
UPDATE wafir_rules
SET status='retired', validated=false, retired_at=now(), updated_at=now(), retired_by_remediation_of=$2
WHERE finding_id=$1 AND retired_at IS NULL`, findingID, remediationRef)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// RetireWAFIRRulesForFinding is the standalone (non-transactional) form of
// retireWAFIRRules.
func (d *DB) RetireWAFIRRulesForFinding(findingID int64, remediationRef string) (int, error) {
	return retireWAFIRRules(d, findingID, remediationRef)
}

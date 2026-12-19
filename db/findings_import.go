package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ImportedFinding carries the fields of a finding reconstructed from another
// ARTEX instance's exported summary report. report.ParsedFinding maps onto it;
// the db package does not import report, so the server translates between them.
type ImportedFinding struct {
	SourceRef           string // the source instance's reference, e.g. "ARTEX-F-000355"; "" = none
	VulnClass           string
	Name                string
	Severity            string
	Summary             string
	Evidence            string
	Status              string
	ReportState         string
	PoELevel            int
	VerificationStatus  string
	VerificationNote    string
	ConfidenceRationale string
	Counterevidence     string
	Report              string
	// WAFIR* carry an imported virtual-patch rule that travelled with the finding.
	// They are opaque to the db layer (filled by the server after it verifies the
	// signature and parses the wafir document); WAFIRDocument == "" means no rule.
	WAFIRRuleID      string
	WAFIRClass       string
	WAFIRStatus      string
	WAFIRValidated   bool
	WAFIRTrafficHash string
	WAFIRModel       string
	WAFIRDocument    string // the signed WAFIR JSON, verbatim
}

// ImportResult reports what ImportFindings did.
type ImportResult struct {
	Imported   int     // rows created
	Skipped    int     // items whose SourceRef was already imported
	WAFIRRules int     // WAFIR virtual-patch rules carried in alongside the findings
	IDs        []int64 // ids of the created findings, in input order
}

// ImportFindings creates one finding row per item under taskID, in a single
// transaction, and returns how many were created versus skipped. Imported
// findings carry no exploration node (node_id NULL) and worker='import'. An
// item whose SourceRef is already present on any finding (imported_from) is
// skipped — so re-importing the same file, or a file overlapping an earlier
// import, does not duplicate findings; items with no SourceRef always import.
// Each insert also writes the creation finding_status_events row, exactly like
// AddFinding, so the Reporting page's event log stays complete.
func (d *DB) ImportFindings(ctx context.Context, taskID int64, items []ImportedFinding) (ImportResult, error) {
	var res ImportResult
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	for _, it := range items {
		if ref := strings.TrimSpace(it.SourceRef); ref != "" {
			var exists bool
			if err := tx.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM findings WHERE imported_from = $1)`, ref).Scan(&exists); err != nil {
				return res, fmt.Errorf("dedup check: %w", err)
			}
			if exists {
				res.Skipped++
				continue
			}
		}
		// Imported findings are created on THIS instance now: created_at is the
		// local newest-first sort key, so a fresh import surfaces at the top of
		// the Findings list instead of inheriting a stale original timestamp. The
		// original discovery date remains in the report body and the source
		// reference (imported_from) as provenance.
		created := time.Now()
		var id int64
		err := tx.QueryRowContext(ctx,
			`WITH f AS (
				INSERT INTO findings
				  (task_id, node_id, vulnclass, name, severity, summary, evidence, worker,
				   status, report_state, poe_level, verification_status, verification_note,
				   confidence_rationale, counterevidence, report, imported_from, created_at, asset_ids)
				VALUES ($1, NULL, $2, $3, $4, $5, $6, 'import',
				        $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, '[]')
				RETURNING id, status
			), e AS (
				INSERT INTO finding_status_events (finding_id, from_status, to_status)
				SELECT id, NULL, status FROM f
			)
			SELECT id FROM f`,
			taskID, it.VulnClass, it.Name, it.Severity, it.Summary, it.Evidence,
			it.Status, it.ReportState, it.PoELevel, it.VerificationStatus, it.VerificationNote,
			it.ConfidenceRationale, it.Counterevidence, it.Report, strings.TrimSpace(it.SourceRef), created,
		).Scan(&id)
		if err != nil {
			return res, fmt.Errorf("insert imported finding: %w", err)
		}
		res.Imported++
		res.IDs = append(res.IDs, id)

		// Carry an imported virtual-patch rule, if one travelled with this finding.
		// The finding is brand new, so there is never an existing live rule to
		// supersede; ON CONFLICT (id) DO NOTHING keeps a re-import (or two exports
		// sharing a content-identical rule) idempotent rather than re-pointing a
		// stored rule at a different finding.
		if doc := strings.TrimSpace(it.WAFIRDocument); doc != "" && strings.TrimSpace(it.WAFIRRuleID) != "" {
			rres, err := tx.ExecContext(ctx, `
				INSERT INTO wafir_rules (id, finding_id, class, status, validated, traffic_hash, model, document)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
				ON CONFLICT (id) DO NOTHING`,
				strings.TrimSpace(it.WAFIRRuleID), id, it.WAFIRClass, it.WAFIRStatus,
				it.WAFIRValidated, it.WAFIRTrafficHash, it.WAFIRModel, doc)
			if err != nil {
				return res, fmt.Errorf("insert imported wafir rule: %w", err)
			}
			if n, _ := rres.RowsAffected(); n > 0 {
				res.WAFIRRules++
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}

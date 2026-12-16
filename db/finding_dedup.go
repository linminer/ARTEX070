package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// FindingDedupeCandidateStatuses are the triage states a finding must be in to
// take part in dedup. Only not-yet-dispositioned findings collapse: once a
// finding is resolved / fixed / false_positive / ignored / duplicate /
// risk_accepted its disposition carries meaning that silently folding it under
// another finding would lose.
var FindingDedupeCandidateStatuses = []string{
	FindingPending,
	FindingInProgress,
	FindingConfirmed,
}

// FindingDedupeResult summarizes one dedup pass.
type FindingDedupeResult struct {
	Scanned int `json:"scanned"` // fingerprintable candidate findings examined
	Groups  int `json:"groups"`  // duplicate groups collapsed (each kept one canonical + ≥1 duplicate)
	Marked  int `json:"marked"`  // findings newly marked status='duplicate'
}

// dedupFingerprint is the grouping key for a finding: a normalized vulnclass
// plus its sorted asset-id set. Returns ok=false for findings that cannot be
// fingerprinted confidently (empty vulnclass or no bound assets); those are
// never auto-collapsed, because a vulnclass alone is too coarse to prove two
// findings are the same issue.
func dedupFingerprint(vulnclass string, assetIDs []int64) (string, bool) {
	vc := strings.ToLower(strings.Join(strings.Fields(vulnclass), " "))
	if vc == "" || len(assetIDs) == 0 {
		return "", false
	}
	ids := append([]int64(nil), assetIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var b strings.Builder
	b.WriteString(vc)
	for _, id := range ids {
		b.WriteByte('|')
		b.WriteString(strconv.FormatInt(id, 10))
	}
	return b.String(), true
}

// DedupeFindings collapses cross-task duplicate findings. It groups active
// findings (FindingDedupeCandidateStatuses) that share a dedupFingerprint —
// identical normalized vulnclass and identical asset set — keeps the earliest
// (lowest id) in each group as canonical, and marks every later finding in the
// group status='duplicate' with duplicate_of set to the canonical id.
//
// The pass is operator-triggered, idempotent (marked findings leave the
// candidate set, so a second run finds nothing new), and reversible: a finding
// collapsed in error can be moved back out of 'duplicate' with the normal
// triage controls. It routes every status change through SetFindingStatusTx, so
// each transition records a finding_status_events row, mirrors onto the
// originating exploration node, reopens any goal the change invalidates, and
// registers a status-change push — identical to manual triage.
func (d *DB) DedupeFindings(ctx context.Context) (FindingDedupeResult, error) {
	var res FindingDedupeResult

	placeholders := make([]string, len(FindingDedupeCandidateStatuses))
	args := make([]any, len(FindingDedupeCandidateStatuses))
	for i, s := range FindingDedupeCandidateStatuses {
		placeholders[i] = "$" + strconv.Itoa(i+1)
		args[i] = s
	}

	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id, COALESCE(vulnclass, ''), asset_ids FROM findings
			 WHERE status IN (`+strings.Join(placeholders, ",")+`)
			 ORDER BY id`, args...)
		if err != nil {
			return err
		}
		type candidate struct {
			id        int64
			vulnclass string
			aidsJSON  []byte
		}
		// Load every candidate first and close the rows before issuing any write:
		// a single transaction can only have one query in flight on its connection.
		var all []candidate
		for rows.Next() {
			var c candidate
			if scanErr := rows.Scan(&c.id, &c.vulnclass, &c.aidsJSON); scanErr != nil {
				rows.Close()
				return scanErr
			}
			all = append(all, c)
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			rows.Close()
			return rowsErr
		}
		rows.Close()

		// First-seen (lowest-id, thanks to ORDER BY id) canonical per fingerprint.
		canonical := make(map[string]int64)
		type dup struct {
			id    int64
			canon int64
			fp    string
		}
		var dups []dup
		for _, c := range all {
			var assetIDs []int64
			_ = json.Unmarshal(c.aidsJSON, &assetIDs)
			fp, ok := dedupFingerprint(c.vulnclass, assetIDs)
			if !ok {
				continue
			}
			res.Scanned++
			if canon, seen := canonical[fp]; seen {
				dups = append(dups, dup{id: c.id, canon: canon, fp: fp})
				continue
			}
			canonical[fp] = c.id
		}

		groups := make(map[string]bool)
		changed := make([]int64, 0, len(dups))
		for _, dp := range dups {
			if _, _, didChange, _, serr := SetFindingStatusTx(ctx, tx, dp.id, FindingDuplicate); serr != nil {
				return serr
			} else if didChange {
				changed = append(changed, dp.id)
			}
			if _, uerr := tx.ExecContext(ctx,
				`UPDATE findings SET duplicate_of=$1 WHERE id=$2`, dp.canon, dp.id); uerr != nil {
				return uerr
			}
			res.Marked++
			groups[dp.fp] = true
		}
		res.Groups = len(groups)
		return syncLessonsForFindingsTx(ctx, tx, changed)
	})
	if err != nil {
		return FindingDedupeResult{}, err
	}
	return res, nil
}

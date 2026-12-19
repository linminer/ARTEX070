package db

import "strings"

// wafirCandidateSummaryMax bounds each candidate's summary carried into the synthesis
// prompt, keeping token cost bounded.
const wafirCandidateSummaryMax = 400

// wafirCandidatePoolMax caps how many eligible findings the SQL returns before the
// Go-side representability filter runs. Representability (WAFIRClassForFinding) is a
// regex decision SQL can't express, so we pull an ordered pool and filter it down.
const wafirCandidatePoolMax = 2000

// defaultWAFIRCandidates caps how many representable candidates the corpus pass
// returns when the caller gives no limit.
const defaultWAFIRCandidates = 200

// WAFIRCandidate is one finding eligible for WAFIR synthesis: proof-backed
// (verification_status='verified'), representable, and not yet carrying a live rule.
// Class is the WAFIR detection class the vulnclass mapped to.
type WAFIRCandidate struct {
	ID        int64  `json:"id"`
	RefCode   string `json:"ref_code"`
	Severity  string `json:"severity"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Summary   string `json:"summary"`
	Class     string `json:"class"`
}

// WAFIRCandidates returns the findings the corpus WAFIR pass should synthesize rules
// for: verified, with a bound proof exchange, an open disposition, a representable
// class, and no live rule yet — most-severe first, capped at limit
// (defaultWAFIRCandidates when limit <= 0). The representability filter runs in Go
// over an ordered pool, so results are the capped representable subset.
func (d *DB) WAFIRCandidates(limit int) ([]WAFIRCandidate, error) {
	if limit <= 0 {
		limit = defaultWAFIRCandidates
	}
	// Cap the caller's limit at the SQL pool size: the query returns at most
	// wafirCandidatePoolMax rows, so a larger limit can never yield more — and
	// an unbounded limit would otherwise size the allocation below arbitrarily.
	if limit > wafirCandidatePoolMax {
		limit = wafirCandidatePoolMax
	}
	const q = `
SELECT f.id, COALESCE(f.ref_code, ''), COALESCE(f.severity, ''), COALESCE(f.vulnclass, ''),
       COALESCE(f.name, ''), COALESCE(f.summary, '')
FROM findings f
WHERE f.verification_status = 'verified'
  AND COALESCE(f.status, 'pending') NOT IN ('resolved', 'fixed', 'false_positive', 'ignored', 'duplicate', 'risk_accepted')
  AND EXISTS (
        SELECT 1 FROM finding_traffic_bindings b
        WHERE b.finding_id = f.id AND b.role IN ('proof', 'verification')
      )
  AND NOT EXISTS (
        SELECT 1 FROM wafir_rules w
        WHERE w.finding_id = f.id AND w.retired_at IS NULL
      )
ORDER BY CASE lower(COALESCE(f.severity, ''))
           WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4
         END,
         f.id
LIMIT $1`
	rows, err := d.Query(q, wafirCandidatePoolMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]WAFIRCandidate, 0, limit)
	for rows.Next() {
		var c WAFIRCandidate
		if err := rows.Scan(&c.ID, &c.RefCode, &c.Severity, &c.VulnClass, &c.Name, &c.Summary); err != nil {
			return nil, err
		}
		class, ok := WAFIRClassForFinding(c.VulnClass, c.Name)
		if !ok {
			continue // not representable as a WAFIR rule (SPEC §2.5)
		}
		c.Class = class
		if len(c.Summary) > wafirCandidateSummaryMax {
			c.Summary = strings.TrimSpace(c.Summary[:wafirCandidateSummaryMax]) + "…"
		}
		out = append(out, c)
		if len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

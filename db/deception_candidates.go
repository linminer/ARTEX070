package db

// deceptionObsPoolMax caps how many (finding, host) rows the detector gathers. A finding
// linked to several assets yields one row per host; the detector dedupes a finding within
// a host. Kept generous so a large corpus is still covered, bounded so an unbounded scan
// can't blow up the allocation.
const deceptionObsPoolMax = 20000

// HostDeceptionObservations returns the verified, open findings joined to each host they
// touch, for the deception detector to score. The host key is the finding's asset's
// domain, else its IP, else its root domain; assets with none of those are skipped. A
// finding on several hosts appears under each. Capped at deceptionObsPoolMax rows.
//
// Only verified findings are considered: an unverified claim is exactly what a decoy
// produces, so scoring those would make every decoy look like one by construction. The
// signal is that a host's *confirmed* findings cannot coexist.
func (d *DB) HostDeceptionObservations() ([]HostFindingObs, error) {
	const q = `
SELECT f.id, COALESCE(f.ref_code, ''), COALESCE(f.severity, ''), COALESCE(f.vulnclass, ''),
       COALESCE(f.name, ''), COALESCE(f.summary, ''),
       lower(COALESCE(NULLIF(a.domain, ''), NULLIF(a.ip, ''), NULLIF(a.root_domain, ''), '')) AS host
FROM findings f
JOIN LATERAL jsonb_array_elements_text(COALESCE(f.asset_ids, '[]'::jsonb)) aid ON true
JOIN assets a ON a.id = aid::bigint
WHERE f.verification_status = 'verified'
  AND COALESCE(f.status, 'pending') NOT IN ('resolved', 'fixed', 'false_positive', 'ignored', 'duplicate', 'risk_accepted')
  AND lower(COALESCE(NULLIF(a.domain, ''), NULLIF(a.ip, ''), NULLIF(a.root_domain, ''), '')) <> ''
ORDER BY host, f.id
LIMIT $1`
	rows, err := d.Query(q, deceptionObsPoolMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HostFindingObs
	for rows.Next() {
		var o HostFindingObs
		if err := rows.Scan(&o.FindingID, &o.RefCode, &o.Severity, &o.VulnClass, &o.Name, &o.Summary, &o.Host); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

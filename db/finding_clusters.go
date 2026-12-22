package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Root-cause clustering, data layer (migration 0046_finding_clusters).
//
// Clustering is the semantic layer above the mechanical dedup: an LLM groups findings by
// shared ROOT CAUSE across endpoints/assets (which DedupeFindings, keyed on an identical
// asset set, cannot) and synthesizes a parent root-cause finding. This file is the
// transport-independent half — the candidate digest (ClusterCandidates), the idempotent
// persist (SaveClusters), and the readers (ClustersForCompany, ClusterMembers). The
// prompt and the LLM call live in the server layer (Phase B).
//
// Non-destructive: a cluster never changes a member's status/verdict/lifecycle; it is an
// overlay an operator confirms, splits, or dismisses.

// defaultClusterCandidates caps the digest when the caller gives no limit; the query
// orders most-severe first so the findings that most need collapsing survive the cap. The
// clusterer makes ONE reasoning-model call over the whole digest, and that model spends
// ~900 output tokens PER FINDING thinking before it emits the JSON — so the cap must stay
// within the clustering output budget (see clusterLLMMaxTokens) or the answer is truncated
// and the pass yields nothing. 25 findings (~22k tokens) fits 32768 with headroom; a caller
// that wants a wider sweep passes an explicit limit and raises the per-profile MaxTokens.
const defaultClusterCandidates = 25

// clusterExcerptMax bounds each free-text field (summary/evidence) in the digest, keeping
// the prompt's token cost bounded across hundreds of findings.
const clusterExcerptMax = 400

// minClusterSize is the smallest grouping worth a cluster: a single finding is not a
// root-cause family, so a proposal that resolves to fewer than this many free members is
// dropped rather than stored as a one-member parent.
const minClusterSize = 2

// Cluster statuses (finding_clusters.status). Mirrors the CHECK in migration 0046.
const (
	ClusterProposed  = "proposed"
	ClusterConfirmed = "confirmed"
	ClusterDismissed = "dismissed"
)

// Cluster member roles (finding_cluster_members.role).
const (
	ClusterRoleCanonical = "canonical" // the representative finding of the cluster
	ClusterRoleMember    = "member"
)

// FindingCluster is a synthesized root-cause parent: the shared defect grouping several
// findings, with aggregate narrative and blast radius. Members stay intact and navigable
// (finding_cluster_members); this is the unit a decision-maker reads.
type FindingCluster struct {
	ID                int64
	CompanyID         *int64 // nil = instance-wide (no company scope)
	Title             string
	RootCause         string
	SynthesizedReport string
	Severity          string
	BlastRadius       json.RawMessage // nil when none
	Status            string          // proposed | confirmed | dismissed
	Model             string
	CreatedAt         time.Time
	UpdatedAt         time.Time
	MemberCount       int // populated by ClustersForCompany
}

// ClusterMember is one finding in a cluster, with its role and enough identity to render
// the member list without a second query.
type ClusterMember struct {
	FindingID int64
	Role      string // canonical | member
	RefCode   string
	Severity  string
	VulnClass string
	Name      string
}

// ClusterProposal is one proposed root-cause cluster to persist: the synthesized parent
// fields plus the member finding ids (the first is the canonical representative). The
// server-half parser (Phase B) produces it from the model reply.
type ClusterProposal struct {
	Title             string
	RootCause         string
	SynthesizedReport string
	Severity          string
	BlastRadius       json.RawMessage
	MemberFindingIDs  []int64 // first = canonical
	Model             string
}

// ClusterCandidate is one finding as the clusterer sees it: enough to judge a shared root
// cause (class, name, the root-cause/evidence excerpt, the asset set) without the full
// report. Mirrors ChainCandidate.
type ClusterCandidate struct {
	ID        int64  `json:"id"`
	RefCode   string `json:"ref_code"`
	Severity  string `json:"severity"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	Assets    string `json:"assets"`
}

// ClusterCandidates returns the active, verified findings of one company (or the whole
// instance when companyID <= 0) the clusterer should consider, most-severe first and
// capped at limit (defaultClusterCandidates when limit <= 0). It reuses the findings
// filter's company + asset scoping (applyAssetScope → where), so "belongs to company C"
// matches the rest of the product exactly. Each carries truncated summary/evidence
// excerpts and a readable asset list.
func (d *DB) ClusterCandidates(companyID int64, limit int) ([]ClusterCandidate, error) {
	if limit <= 0 {
		limit = defaultClusterCandidates
	}
	f := FindingFilter{Status: "open", VerificationStatus: VerificationVerified}
	if companyID > 0 {
		f.Company = strconv.FormatInt(companyID, 10)
	}
	f, err := d.applyAssetScope(f) // resolves company + asset scope the same way ListFindingsPage does
	if err != nil {
		return nil, err
	}
	where, args := f.where()
	args = append(args, limit)
	q := fmt.Sprintf(`
SELECT f.id, COALESCE(f.ref_code, ''), COALESCE(f.severity, ''), COALESCE(f.vulnclass, ''),
       COALESCE(f.name, ''), COALESCE(f.summary, ''), COALESCE(f.evidence, ''),
       COALESCE((
         SELECT string_agg(label, ' | ')
         FROM (
           SELECT COALESCE(NULLIF(a.url, ''), NULLIF(a.domain, ''), NULLIF(a.ip, ''), a.type) AS label
           FROM assets a
           WHERE a.id IN (
             SELECT val::bigint
             FROM jsonb_array_elements_text(
               CASE WHEN jsonb_typeof(f.asset_ids) = 'array' THEN f.asset_ids ELSE '[]'::jsonb END
             ) AS val
             WHERE val ~ '^[0-9]+$'
           )
         ) s
       ), '') AS assets
FROM findings f
LEFT JOIN tasks t ON f.task_id = t.id%s
ORDER BY CASE lower(COALESCE(f.severity, ''))
           WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4
         END,
         f.id
LIMIT $%d`, where, len(args))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ClusterCandidate, 0)
	for rows.Next() {
		var c ClusterCandidate
		if err := rows.Scan(&c.ID, &c.RefCode, &c.Severity, &c.VulnClass, &c.Name, &c.Summary, &c.Evidence, &c.Assets); err != nil {
			return nil, err
		}
		c.Summary = truncateExcerpt(c.Summary, clusterExcerptMax)
		c.Evidence = truncateExcerpt(c.Evidence, clusterExcerptMax)
		out = append(out, c)
	}
	return out, rows.Err()
}

// truncateExcerpt trims s to at most n runes-worth of bytes, appending an ellipsis when
// cut. Byte-bounded (like chainCandidateSummaryMax) — the digest is advisory text, not
// something that must round-trip.
func truncateExcerpt(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.TrimSpace(s[:n]) + "…"
}

// SaveClusters persists proposed clusters for a company. It is idempotent and
// conflict-safe via the one-cluster-per-finding unique index: a member finding that is
// already in a cluster is left there (first cluster wins), and a proposal that resolves
// to fewer than minClusterSize FREE members is skipped entirely — so a re-run over an
// already-clustered corpus creates nothing, and no empty or singleton parent is ever
// written. The first free member is the canonical role. created is the net new clusters;
// members is the net new membership rows.
func (d *DB) SaveClusters(companyID int64, proposals []ClusterProposal) (created, members int, err error) {
	var companyArg any
	if companyID > 0 {
		companyArg = companyID
	}
	for _, p := range proposals {
		free, err := d.freeClusterMembers(p.MemberFindingIDs)
		if err != nil {
			return created, members, err
		}
		if len(free) < minClusterSize {
			continue // nothing new to group (all taken, or too few real findings)
		}
		title := strings.TrimSpace(p.Title)
		rootCause := strings.TrimSpace(p.RootCause)
		if title == "" || rootCause == "" {
			continue // a cluster must name its defect
		}
		var blast any
		if len(p.BlastRadius) > 0 {
			blast = []byte(p.BlastRadius)
		}
		var cid int64
		if err := d.QueryRow(`
INSERT INTO finding_clusters (company_id, title, root_cause, synthesized_report, severity, blast_radius, model)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id`,
			companyArg, title, rootCause, strings.TrimSpace(p.SynthesizedReport),
			nullIfEmpty(strings.TrimSpace(p.Severity)), blast, nullIfEmpty(strings.TrimSpace(p.Model))).Scan(&cid); err != nil {
			return created, members, err
		}
		for i, fid := range free {
			role := ClusterRoleMember
			if i == 0 {
				role = ClusterRoleCanonical
			}
			// ON CONFLICT guards the unique index against a race; a dropped row just means
			// the finding was clustered concurrently, which is the behavior we want.
			res, err := d.Exec(`
INSERT INTO finding_cluster_members (cluster_id, finding_id, role)
VALUES ($1, $2, $3)
ON CONFLICT (finding_id) DO NOTHING`, cid, fid, role)
			if err != nil {
				return created, members, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				members++
			}
		}
		created++
	}
	return created, members, nil
}

// freeClusterMembers filters a proposed member list to findings that exist and are not
// already in a cluster, preserving order (so the caller's canonical choice is kept).
func (d *DB) freeClusterMembers(ids []int64) ([]int64, error) {
	free := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, fid := range ids {
		if fid <= 0 || seen[fid] {
			continue
		}
		seen[fid] = true
		var one int
		err := d.QueryRow(`
SELECT 1 FROM findings f
WHERE f.id = $1
  AND NOT EXISTS (SELECT 1 FROM finding_cluster_members m WHERE m.finding_id = f.id)`, fid).Scan(&one)
		if err == sql.ErrNoRows {
			continue // unknown finding, or already clustered
		}
		if err != nil {
			return nil, err
		}
		free = append(free, fid)
	}
	return free, nil
}

// ClustersForCompany returns the clusters scoped to a company (or instance-wide when
// companyID <= 0), newest first, each with its member count. Dismissed clusters are
// excluded by default; pass includeDismissed to see them.
func (d *DB) ClustersForCompany(companyID int64, includeDismissed bool) ([]FindingCluster, error) {
	var (
		conds []string
		args  []any
	)
	if companyID > 0 {
		args = append(args, companyID)
		conds = append(conds, fmt.Sprintf("c.company_id = $%d", len(args)))
	} else {
		conds = append(conds, "c.company_id IS NULL")
	}
	if !includeDismissed {
		conds = append(conds, "c.status <> 'dismissed'")
	}
	q := `
SELECT c.id, c.company_id, c.title, c.root_cause, COALESCE(c.synthesized_report, ''),
       COALESCE(c.severity, ''), c.blast_radius, c.status, COALESCE(c.model, ''),
       c.created_at, c.updated_at,
       (SELECT count(*) FROM finding_cluster_members m WHERE m.cluster_id = c.id)
FROM finding_clusters c
WHERE ` + strings.Join(conds, " AND ") + `
ORDER BY c.id DESC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingCluster{}
	for rows.Next() {
		var (
			c     FindingCluster
			blast []byte
		)
		if err := rows.Scan(&c.ID, &c.CompanyID, &c.Title, &c.RootCause, &c.SynthesizedReport,
			&c.Severity, &blast, &c.Status, &c.Model, &c.CreatedAt, &c.UpdatedAt, &c.MemberCount); err != nil {
			return nil, err
		}
		if len(blast) > 0 {
			c.BlastRadius = json.RawMessage(blast)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ClusterMembers returns the findings in one cluster, canonical first then by severity,
// each with enough identity to render the member list. Empty when the cluster has none
// or does not exist.
func (d *DB) ClusterMembers(clusterID int64) ([]ClusterMember, error) {
	if clusterID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT m.finding_id, m.role, COALESCE(f.ref_code, ''), COALESCE(f.severity, ''),
       COALESCE(f.vulnclass, ''), COALESCE(f.name, '')
FROM finding_cluster_members m
JOIN findings f ON f.id = m.finding_id
WHERE m.cluster_id = $1
ORDER BY (m.role = 'canonical') DESC,
         CASE lower(COALESCE(f.severity, ''))
           WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4
         END,
         m.finding_id`, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClusterMember{}
	for rows.Next() {
		var m ClusterMember
		if err := rows.Scan(&m.FindingID, &m.Role, &m.RefCode, &m.Severity, &m.VulnClass, &m.Name); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ClusterByID reads one cluster (without its members; use ClusterMembers or
// ClusterMembersForSynthesis for those). Returns sql.ErrNoRows if no such cluster.
func (d *DB) ClusterByID(clusterID int64) (FindingCluster, error) {
	var (
		c     FindingCluster
		blast []byte
	)
	err := d.QueryRow(`
SELECT c.id, c.company_id, c.title, c.root_cause, COALESCE(c.synthesized_report, ''),
       COALESCE(c.severity, ''), c.blast_radius, c.status, COALESCE(c.model, ''),
       c.created_at, c.updated_at,
       (SELECT count(*) FROM finding_cluster_members m WHERE m.cluster_id = c.id)
FROM finding_clusters c
WHERE c.id = $1`, clusterID).Scan(&c.ID, &c.CompanyID, &c.Title, &c.RootCause, &c.SynthesizedReport,
		&c.Severity, &blast, &c.Status, &c.Model, &c.CreatedAt, &c.UpdatedAt, &c.MemberCount)
	if err != nil {
		return FindingCluster{}, err
	}
	if len(blast) > 0 {
		c.BlastRadius = json.RawMessage(blast)
	}
	return c, nil
}

// ClusterForFinding returns the active (non-dismissed) cluster a finding belongs to, with
// its members, and ok=false when the finding is in no live cluster. Used by the finding
// detail's cluster badge. The one-cluster-per-finding index means at most one row.
func (d *DB) ClusterForFinding(findingID int64) (FindingCluster, []ClusterMember, bool, error) {
	if findingID <= 0 {
		return FindingCluster{}, nil, false, nil
	}
	var (
		c     FindingCluster
		blast []byte
	)
	err := d.QueryRow(`
SELECT c.id, c.company_id, c.title, c.root_cause, COALESCE(c.synthesized_report, ''),
       COALESCE(c.severity, ''), c.blast_radius, c.status, COALESCE(c.model, ''),
       c.created_at, c.updated_at,
       (SELECT count(*) FROM finding_cluster_members m2 WHERE m2.cluster_id = c.id)
FROM finding_cluster_members m
JOIN finding_clusters c ON c.id = m.cluster_id
WHERE m.finding_id = $1 AND c.status <> 'dismissed'`, findingID).Scan(
		&c.ID, &c.CompanyID, &c.Title, &c.RootCause, &c.SynthesizedReport,
		&c.Severity, &blast, &c.Status, &c.Model, &c.CreatedAt, &c.UpdatedAt, &c.MemberCount)
	if err == sql.ErrNoRows {
		return FindingCluster{}, nil, false, nil
	}
	if err != nil {
		return FindingCluster{}, nil, false, err
	}
	if len(blast) > 0 {
		c.BlastRadius = json.RawMessage(blast)
	}
	members, err := d.ClusterMembers(c.ID)
	if err != nil {
		return FindingCluster{}, nil, false, err
	}
	return c, members, true, nil
}

// validClusterStatus reports whether s is one of the three cluster dispositions.
func validClusterStatus(s string) bool {
	switch s {
	case ClusterProposed, ClusterConfirmed, ClusterDismissed:
		return true
	}
	return false
}

// SetClusterStatus moves a cluster between proposed / confirmed / dismissed and is the
// operator's vet action (Phase D gives it a UI; the API is here). Dismissing a cluster
// also DELETES its membership rows, freeing those findings so a later clustering run can
// regroup them — the unique one-cluster-per-finding index is otherwise unconditional, so
// without this a dismissed grouping would pin its members forever. The cluster row stays
// as a tombstone (status=dismissed, no members). Returns sql.ErrNoRows if no such cluster.
func (d *DB) SetClusterStatus(clusterID int64, status string) error {
	if !validClusterStatus(status) {
		return fmt.Errorf("invalid cluster status %q", status)
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE finding_clusters SET status = $2, updated_at = now() WHERE id = $1`, clusterID, status)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if status == ClusterDismissed {
		if _, err := tx.Exec(`DELETE FROM finding_cluster_members WHERE cluster_id = $1`, clusterID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetClusterSynthesis stores the synthesized root-cause report for a cluster (Phase C):
// the aggregate narrative, an optionally refined aggregate severity (kept as-is when
// empty), and the blast-radius JSON (cleared when nil). Returns sql.ErrNoRows if no such
// cluster. Idempotent — re-synthesizing overwrites the prior narrative.
func (d *DB) SetClusterSynthesis(clusterID int64, report, severity string, blast json.RawMessage) error {
	var blastArg any
	if len(blast) > 0 {
		blastArg = []byte(blast)
	}
	res, err := d.Exec(`
UPDATE finding_clusters
   SET synthesized_report = $2,
       severity           = COALESCE(NULLIF($3, ''), severity),
       blast_radius       = $4,
       updated_at         = now()
 WHERE id = $1`, clusterID, strings.TrimSpace(report), strings.TrimSpace(severity), blastArg)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ClustersForFindings returns the CONFIRMED clusters that contain at least one of the
// given findings, each with its members restricted to that set — the grouping the
// findings-summary export leads with. Scoping the clusters to the exported findings (not
// to a company) keeps the report self-consistent whatever its scope: every member ref the
// cluster section names is a finding present in the same report. Returns the clusters
// (newest first) and a cluster-id→members map. Empty when nothing is clustered.
func (d *DB) ClustersForFindings(findingIDs []int64) ([]FindingCluster, map[int64][]ClusterMember, error) {
	if len(findingIDs) == 0 {
		return nil, nil, nil
	}
	placeholders := make([]string, len(findingIDs))
	args := make([]any, len(findingIDs))
	for i, id := range findingIDs {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	rows, err := d.Query(`
SELECT DISTINCT c.id, c.company_id, c.title, c.root_cause, COALESCE(c.synthesized_report, ''),
       COALESCE(c.severity, ''), c.blast_radius, c.status, COALESCE(c.model, ''),
       c.created_at, c.updated_at
FROM finding_clusters c
JOIN finding_cluster_members m ON m.cluster_id = c.id
WHERE c.status = 'confirmed' AND m.finding_id IN (`+strings.Join(placeholders, ",")+`)
ORDER BY c.id DESC`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var clusters []FindingCluster
	for rows.Next() {
		var (
			c     FindingCluster
			blast []byte
		)
		if err := rows.Scan(&c.ID, &c.CompanyID, &c.Title, &c.RootCause, &c.SynthesizedReport,
			&c.Severity, &blast, &c.Status, &c.Model, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, nil, err
		}
		if len(blast) > 0 {
			c.BlastRadius = json.RawMessage(blast)
		}
		clusters = append(clusters, c)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	inSet := make(map[int64]bool, len(findingIDs))
	for _, id := range findingIDs {
		inSet[id] = true
	}
	members := make(map[int64][]ClusterMember, len(clusters))
	for _, c := range clusters {
		all, err := d.ClusterMembers(c.ID)
		if err != nil {
			return nil, nil, err
		}
		var inScope []ClusterMember
		for _, m := range all {
			if inSet[m.FindingID] {
				inScope = append(inScope, m)
			}
		}
		members[c.ID] = inScope
	}
	return clusters, members, nil
}

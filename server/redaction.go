package server

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
)

// Demo-safety redaction (redacted_mode). When the operator turns the mode on,
// every read API that serves engagement data runs its response through a
// Redactor first, so no identifiable field — hostname, IP, URL, domain or email
// — leaves the server. It is a pure view transform: the helpers here copy the
// row before masking it, so stored data (and any shared in-memory row) is never
// changed. The same host maps to the same pseudonym everywhere, so attack chains
// and asset trees stay legible after redaction.

// redactionEnabled reports whether demo-safety redaction is on.
func (s *Server) redactionEnabled() bool {
	return s.m != nil && s.m.RedactedMode()
}

// redactor returns the process's Redactor, building it once with a random seed.
// A per-process seed keeps pseudonyms stable within a running server (so a demo
// is self-consistent) while making them impossible to correlate across
// deployments or reverse from the output. If the random read ever fails, a
// fixed fallback seed is used — redaction still masks, it is just reproducible.
func (s *Server) redactor() *redact.Redactor {
	s.redactorOnce.Do(func() {
		var b [32]byte
		seed := "artex-redact-fallback-seed"
		if _, err := rand.Read(b[:]); err == nil {
			seed = hex.EncodeToString(b[:])
		}
		s.redactorVal = redact.New(seed)
	})
	return s.redactorVal
}

// redactFinding returns a copy of f with every identifiable free-text field
// pseudonymized, and its traffic-evidence bindings dropped (their snapshots carry
// raw request/response URLs and headers that a text scrub cannot safely clean).
// The traffic count is kept so the UI still shows how much evidence exists. f is
// not modified.
func (s *Server) redactFinding(f *db.DBFinding) *db.DBFinding {
	if f == nil {
		return nil
	}
	r := s.redactor()
	c := *f // shallow copy; string/scalar fields are replaced below
	c.Name = r.Text(f.Name)
	c.Summary = r.Text(f.Summary)
	c.Evidence = r.Text(f.Evidence)
	c.Report = r.Text(f.Report)
	c.TaskDescription = r.Text(f.TaskDescription)
	c.Counterevidence = r.Text(f.Counterevidence)
	c.ConfidenceRationale = r.Text(f.ConfidenceRationale)
	c.VerificationNote = r.Text(f.VerificationNote)
	// Raw traffic evidence (URLs, request/response heads, bodies) cannot be made
	// safe by a text scrub, so it is removed entirely in redacted mode. The count
	// stays truthful.
	c.TrafficBindings = nil
	// The WAFIR rule embeds the raw proof request, which the text scrub cannot reach.
	c.WAFIRRuleDoc = nil
	return &c
}

// redactFindings redacts a slice of findings, preserving order.
func (s *Server) redactFindings(fs []*db.DBFinding) []*db.DBFinding {
	out := make([]*db.DBFinding, len(fs))
	for i, f := range fs {
		out[i] = s.redactFinding(f)
	}
	return out
}

// maybeRedactFindings redacts the slice only when the mode is on; otherwise it
// returns the input untouched. It is the one-line guard the handlers call.
func (s *Server) maybeRedactFindings(fs []*db.DBFinding) []*db.DBFinding {
	if !s.redactionEnabled() {
		return fs
	}
	return s.redactFindings(fs)
}

// redactAsset returns a copy of a with its network-identifying fields masked, so
// a finding's or asset tree's label renders a stable pseudonym. a is not
// modified.
func (s *Server) redactAsset(a *db.Asset) *db.Asset {
	if a == nil {
		return nil
	}
	r := s.redactor()
	c := *a
	c.URL = r.URL(a.URL)
	c.Domain = r.Host(a.Domain)
	c.RootDomain = r.Host(a.RootDomain)
	c.IP = r.IP(a.IP)
	c.CSegment = r.Text(a.CSegment)
	c.PageTitle = r.Text(a.PageTitle)
	c.AppDescription = r.Text(a.AppDescription)
	c.TaskSourceSummary = r.Text(a.TaskSourceSummary)
	if len(a.BoundDomains) > 0 {
		c.BoundDomains = make([]string, len(a.BoundDomains))
		for i, d := range a.BoundDomains {
			c.BoundDomains[i] = r.Host(d)
		}
	}
	if len(a.RecordValue) > 0 {
		c.RecordValue = make([]string, len(a.RecordValue))
		for i, v := range a.RecordValue {
			c.RecordValue[i] = r.Text(v)
		}
	}
	return &c
}

// redactAssetMap redacts an id→asset map (used to label a finding's anchored
// assets), returning a new map with redacted copies.
func (s *Server) redactAssetMap(in map[int64]*db.Asset) map[int64]*db.Asset {
	out := make(map[int64]*db.Asset, len(in))
	for id, a := range in {
		out[id] = s.redactAsset(a)
	}
	return out
}

// maybeRedactAssetMap redacts the asset map only when the mode is on.
func (s *Server) maybeRedactAssetMap(in map[int64]*db.Asset) map[int64]*db.Asset {
	if !s.redactionEnabled() {
		return in
	}
	return s.redactAssetMap(in)
}

// redactFindingDTO masks a finding DTO in place: its free-text fields and each
// anchored asset's display label, and it drops any traffic-evidence bindings.
// This is the pass used for JSON finding responses (the global list, a finding's
// detail, and a task's findings tab), which are assembled from several sources.
func (s *Server) redactFindingDTO(d *FindingDTO) {
	r := s.redactor()
	d.Name = r.Text(d.Name)
	d.Summary = r.Text(d.Summary)
	d.Evidence = r.Text(d.Evidence)
	d.Report = r.Text(d.Report)
	d.Counterevidence = r.Text(d.Counterevidence)
	d.ConfidenceRationale = r.Text(d.ConfidenceRationale)
	d.VerificationNote = r.Text(d.VerificationNote)
	d.TaskDescription = r.Text(d.TaskDescription)
	for i := range d.Assets {
		d.Assets[i].Label = r.Label(d.Assets[i].Label)
	}
	d.TrafficBindings = nil
}

// maybeRedactFindingDTOs masks every DTO in the slice when the mode is on, and
// returns the slice (masked in place) for call-site convenience.
func (s *Server) maybeRedactFindingDTOs(out []FindingDTO) []FindingDTO {
	if !s.redactionEnabled() {
		return out
	}
	for i := range out {
		s.redactFindingDTO(&out[i])
	}
	return out
}

// maybeRedactFindingDTO masks a single DTO when the mode is on.
func (s *Server) maybeRedactFindingDTO(d *FindingDTO) {
	if s.redactionEnabled() {
		s.redactFindingDTO(d)
	}
}

// redactWorklist masks the remediation worklist: a finding's name and its
// remediation guidance (Markdown that can embed hosts and URLs). Items are
// copied, not modified in place.
func (s *Server) redactWorklist(items []*db.RemediationItem) []*db.RemediationItem {
	r := s.redactor()
	out := make([]*db.RemediationItem, len(items))
	for i, it := range items {
		if it == nil {
			continue
		}
		c := *it
		c.Name = r.Text(it.Name)
		c.Remediation = r.Text(it.Remediation)
		out[i] = &c
	}
	return out
}

// maybeRedactWorklist redacts the worklist only when the mode is on.
func (s *Server) maybeRedactWorklist(items []*db.RemediationItem) []*db.RemediationItem {
	if !s.redactionEnabled() {
		return items
	}
	return s.redactWorklist(items)
}

// redactFindingGroups masks the task-group list: a group's task name and
// description can name the engagement target. The counts and status are left
// intact. The slice is masked in place and returned.
func (s *Server) redactFindingGroups(groups []db.FindingGroup) []db.FindingGroup {
	r := s.redactor()
	for i := range groups {
		groups[i].TaskName = r.Text(groups[i].TaskName)
		groups[i].TaskDescription = r.Text(groups[i].TaskDescription)
	}
	return groups
}

// maybeRedactFindingGroups redacts the group list only when the mode is on.
func (s *Server) maybeRedactFindingGroups(groups []db.FindingGroup) []db.FindingGroup {
	if !s.redactionEnabled() {
		return groups
	}
	return s.redactFindingGroups(groups)
}

// redactAssetTree masks the "by asset" tree. Only each node's display label
// carries an identifier; the keys are opaque id-based strings, so the tree's
// shape is preserved. The tree is masked in place.
func (s *Server) redactAssetTree(tree *db.FindingAssetTree) *db.FindingAssetTree {
	if tree == nil {
		return tree
	}
	r := s.redactor()
	for i := range tree.Nodes {
		tree.Nodes[i].Label = r.Label(tree.Nodes[i].Label)
	}
	return tree
}

// maybeRedactAssetTree redacts the asset tree only when the mode is on.
func (s *Server) maybeRedactAssetTree(tree *db.FindingAssetTree) *db.FindingAssetTree {
	if !s.redactionEnabled() {
		return tree
	}
	return s.redactAssetTree(tree)
}

// redactRetest returns a copy of a retest row with its identifiable free-text
// masked: the agent session's Summary and Evidence, the operator Notes, and any
// Error line are LLM/operator text that can name the target (host, IP, URL,
// domain, email) — exactly what the finding's own fields are masked for. The
// Snapshot is never loaded onto a history row, so there is nothing else to
// scrub. rt is not modified.
func (s *Server) redactRetest(rt *db.FindingRetest) *db.FindingRetest {
	if rt == nil {
		return nil
	}
	r := s.redactor()
	c := *rt
	c.Summary = r.Text(rt.Summary)
	c.Evidence = r.Text(rt.Evidence)
	c.Notes = r.Text(rt.Notes)
	c.Error = r.Text(rt.Error)
	return &c
}

// redactRetests masks a finding's retest history, preserving order.
func (s *Server) redactRetests(items []*db.FindingRetest) []*db.FindingRetest {
	out := make([]*db.FindingRetest, len(items))
	for i, it := range items {
		out[i] = s.redactRetest(it)
	}
	return out
}

// maybeRedactRetests redacts the retest history only when the mode is on.
func (s *Server) maybeRedactRetests(items []*db.FindingRetest) []*db.FindingRetest {
	if !s.redactionEnabled() {
		return items
	}
	return s.redactRetests(items)
}

// redactRetestList masks the global Retesting list rows in place: each row
// carries the finding's Name, which can name the target. The ref code, vuln
// class, severity and status are opaque or taxonomic and left intact. The slice
// is returned for call-site convenience.
func (s *Server) redactRetestList(out []retestListDTO) []retestListDTO {
	r := s.redactor()
	for i := range out {
		out[i].FindingName = r.Text(out[i].FindingName)
	}
	return out
}

// maybeRedactRetestList redacts the global Retesting list only when the mode is on.
func (s *Server) maybeRedactRetestList(out []retestListDTO) []retestListDTO {
	if !s.redactionEnabled() {
		return out
	}
	return s.redactRetestList(out)
}

// redactResolveItems masks the paste-and-retest preview rows in place: a matched
// finding's Name can name the target. The ref code and vuln class are opaque or
// taxonomic and left intact. The slice is returned for call-site convenience.
func (s *Server) redactResolveItems(items []db.RetestResolveItem) []db.RetestResolveItem {
	r := s.redactor()
	for i := range items {
		items[i].Name = r.Text(items[i].Name)
	}
	return items
}

// maybeRedactResolveItems redacts the resolve preview only when the mode is on.
func (s *Server) maybeRedactResolveItems(items []db.RetestResolveItem) []db.RetestResolveItem {
	if !s.redactionEnabled() {
		return items
	}
	return s.redactResolveItems(items)
}

// redactRetestBatches masks each tracked-batch member's finding Name in place:
// the name can name the target, like it does on the other retest surfaces. The
// ref code, verdict, status and progress are opaque or derived and left intact.
func (s *Server) redactRetestBatches(out []retestBatchDTO) []retestBatchDTO {
	r := s.redactor()
	for i := range out {
		for j := range out[i].Members {
			out[i].Members[j].FindingName = r.Text(out[i].Members[j].FindingName)
		}
	}
	return out
}

// maybeRedactRetestBatches redacts the tracked batches only when the mode is on.
func (s *Server) maybeRedactRetestBatches(out []retestBatchDTO) []retestBatchDTO {
	if !s.redactionEnabled() {
		return out
	}
	return s.redactRetestBatches(out)
}

package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDeleteFinding verifies that deleting a finding removes both the findings
// row and its originating exploration node (kind='finding').
func TestValidFindingReportState(t *testing.T) {
	for _, s := range []string{
		FindingReportNone, FindingReportSubmitted, FindingReportAccepted,
		FindingReportRejected, FindingReportDuplicate,
	} {
		if !ValidFindingReportState(s) {
			t.Fatalf("%q should be valid", s)
		}
	}
	for _, s := range []string{"", "confirmed", "pending", "SUBMITTED", "submitted "} {
		if ValidFindingReportState(s) {
			t.Fatalf("%q should be invalid", s)
		}
	}
	if ValidFindingStatus(FindingReportSubmitted) {
		t.Fatal("submitted must not be a triage status")
	}
}

func TestDeleteFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("delete finding test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	// seed a finding node in the task's exploration graph, then a findings row on it
	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "reflected XSS", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	n, err := d.DeleteFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("DeleteFinding rows: want 1, got %d", n)
	}
	if f, _ := d.GetFinding(fid); f != nil {
		t.Fatalf("finding row should be gone, got %+v", f)
	}
	var cnt int
	d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("originating finding node should be deleted, still %d", cnt)
	}

	// deleting a non-existent finding is a no-op (0 rows), not an error
	if n, err := d.DeleteFinding(fid); err != nil || n != 0 {
		t.Fatalf("re-delete: want (0,nil), got (%d,%v)", n, err)
	}
}

// TestDeleteFindings verifies the bulk wrapper deletes each existing finding
// (row + originating node), skips ids with no matching finding, and returns the
// ids actually deleted in input order.
func TestDeleteFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("bulk delete findings test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	seed := func(name string) (int64, int64) {
		nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": name, "severity": "high"}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		fid, err := d.AddFinding(tk.ID, nodeID, name, "cls", "high", "summary", "poc", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return fid, nodeID
	}
	f1, n1 := seed("one")
	f2, n2 := seed("two")
	f3, n3 := seed("three")

	// Delete f1 and f3 plus a bogus id; f2 stays. The bogus id is skipped, not errored.
	deleted, err := d.DeleteFindings([]int64{f1, 999999999, f3})
	if err != nil {
		t.Fatal(err)
	}
	if want := []int64{f1, f3}; !slices.Equal(deleted, want) {
		t.Fatalf("deleted ids: want %v, got %v", want, deleted)
	}
	for _, fid := range []int64{f1, f3} {
		if f, _ := d.GetFinding(fid); f != nil {
			t.Fatalf("finding %d should be gone, got %+v", fid, f)
		}
	}
	if f, _ := d.GetFinding(f2); f == nil {
		t.Fatalf("finding %d should remain", f2)
	}
	for _, nid := range []int64{n1, n3} {
		var cnt int
		d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, nid).Scan(&cnt)
		if cnt != 0 {
			t.Fatalf("originating node %d should be deleted, still %d", nid, cnt)
		}
	}
	var cnt int
	d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, n2).Scan(&cnt)
	if cnt != 1 {
		t.Fatalf("node %d for surviving finding should remain, got %d", n2, cnt)
	}

	// empty input is a no-op returning no ids
	if got, err := d.DeleteFindings(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty: want (0,nil), got (%v,%v)", got, err)
	}
}

func TestSetFindingStatusMirrorsNodePayload(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("finding status node sync", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "reflected XSS", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(fid)

	n, err := d.SetFindingStatus(fid, FindingFalsePositive)
	if err != nil || n != 1 {
		t.Fatalf("SetFindingStatus: n=%d err=%v", n, err)
	}

	var status, state string
	var payload []byte
	if err := d.QueryRow(`SELECT f.status, n.payload, n.state
		FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
		WHERE f.id=$1`, fid).Scan(&status, &payload, &state); err != nil {
		t.Fatal(err)
	}
	if status != FindingFalsePositive {
		t.Fatalf("findings.status=%q", status)
	}
	if state != "confirmed" {
		t.Fatalf("node state changed: %q", state)
	}
	var p map[string]any
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["status"] != FindingFalsePositive {
		t.Fatalf("payload status=%v payload=%s", p["status"], payload)
	}

	if _, found, _, err := d.SetFindingStatusWithNotify(context.Background(), fid, FindingConfirmed); err != nil || !found {
		t.Fatalf("SetFindingStatusWithNotify: found=%v err=%v", found, err)
	}
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["status"] != FindingConfirmed {
		t.Fatalf("tx path payload status=%v", p["status"])
	}
}

func TestFindingReportState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	tk, err := d.CreateTask("finding report state", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "reflected XSS", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.AddFinding(tk.ID, 0, "XSS", "other", "low", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN ($1,$2)`, fid, second)
		_, _ = d.DeleteFinding(fid)
		_, _ = d.DeleteFinding(second)
	})

	one, err := d.GetFinding(fid)
	if err != nil || one == nil || one.ReportState != FindingReportNone {
		t.Fatalf("new finding report_state: %+v err=%v", one, err)
	}

	n, err := d.SetFindingReportState(fid, FindingReportSubmitted)
	if err != nil || n != 1 {
		t.Fatalf("SetFindingReportState: n=%d err=%v", n, err)
	}
	one, _ = d.GetFinding(fid)
	if one.ReportState != FindingReportSubmitted {
		t.Fatalf("report_state=%q", one.ReportState)
	}
	if one.Status != FindingPending {
		t.Fatalf("triage status changed: %q", one.Status)
	}

	var payload []byte
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["report_state"] != FindingReportSubmitted {
		t.Fatalf("payload report_state=%v", p["report_state"])
	}

	listed, total, err := d.ListFindingsPage(FindingFilter{TaskID: fmt.Sprintf("%d", tk.ID), ReportState: FindingReportSubmitted}, 1, 20)
	if err != nil || total != 1 || len(listed) != 1 || listed[0].ID != fid {
		t.Fatalf("filter submitted: total=%d listed=%d err=%v", total, len(listed), err)
	}

	st, err := d.FindingStats()
	if err != nil || st.Submitted < 1 {
		t.Fatalf("stats submitted undercount: %+v err=%v", st, err)
	}

	const missingID = int64(999999999)
	results, err := d.SetFindingReportStates(context.Background(), []int64{fid, second, missingID}, FindingReportAccepted)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 {
		t.Fatalf("want 3 results, got %d", len(results))
	}
	if !results[0].Found || !results[0].Changed || results[0].From != FindingReportSubmitted {
		t.Fatalf("first: %+v", results[0])
	}
	if !results[1].Found || !results[1].Changed || results[1].From != FindingReportNone {
		t.Fatalf("second: %+v", results[1])
	}
	if results[2].Found || results[2].Changed {
		t.Fatalf("missing: %+v", results[2])
	}

	again, err := d.SetFindingReportStates(context.Background(), []int64{fid}, FindingReportAccepted)
	if err != nil || len(again) != 1 || again[0].Changed {
		t.Fatalf("noop batch: %v %v", again, err)
	}

	var events int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id IN ($1,$2)`, fid, second).Scan(&events); err != nil || events != 0 {
		t.Fatalf("report_state must not write notification_events: %d (%v)", events, err)
	}

	one, _ = d.GetFinding(fid)
	if one.Status != FindingPending {
		t.Fatalf("bulk report_state mutated triage: %q", one.Status)
	}
	if one.ReportState != FindingReportAccepted {
		t.Fatalf("bulk report_state=%q", one.ReportState)
	}

	// Safety guard: a bulk move to "none" must not un-submit a finding already
	// past "none"; it is kept unchanged and reported as blocked.
	guard, err := d.SetFindingReportStates(context.Background(), []int64{fid}, FindingReportNone)
	if err != nil || len(guard) != 1 {
		t.Fatalf("guard batch: %v %v", guard, err)
	}
	if guard[0].Changed || !guard[0].Blocked || guard[0].From != FindingReportAccepted {
		t.Fatalf("un-submit must be blocked, not applied: %+v", guard[0])
	}
	if one, _ = d.GetFinding(fid); one.ReportState != FindingReportAccepted {
		t.Fatalf("blocked un-submit still changed state to %q", one.ReportState)
	}

	st, err = d.FindingStats()
	if err != nil || st.Accepted < 2 {
		t.Fatalf("stats accepted undercount: %+v err=%v", st, err)
	}
}

// TestFindingsPageAndStats exercises ListFindingsPage (filter/sort/paging) and
// FindingStats against the live dev PG. It tags its rows with a unique vulnclass
// so assertions are isolated from any pre-existing data, and cleans up after.
func TestFindingsPageAndStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	const vc = "__test_vc_pagination__"
	// clean any leftovers from a prior aborted run, and clean up on exit
	cleanup := func() { _, _ = d.Exec(`DELETE FROM findings WHERE vulnclass=$1`, vc) }
	cleanup()
	defer cleanup()

	// Seed 6 findings under the marker vulnclass: 1 critical, 3 high, 2 low; 2 pending.
	// The critical row carries a name to verify round-trip.
	seed := []struct {
		sev, status, name string
	}{
		{"critical", "pending", "Critical Vulnerability Title"},
		{"high", "resolved", ""},
		{"high", "resolved", ""},
		{"high", "pending", ""},
		{"low", "resolved", ""},
		{"low", "resolved", ""},
	}
	var ids []int64
	for i, s := range seed {
		id, err := d.AddFinding(0, 0, vc, s.name, s.sev, "summary", "poc", "tester", nil)
		if err != nil {
			t.Fatalf("AddFinding[%d]: %v", i, err)
		}
		if _, err := d.SetFindingStatus(id, s.status); err != nil {
			t.Fatalf("SetFindingStatus[%d]: %v", i, err)
		}
		ids = append(ids, id)
	}

	// Filter by our vulnclass → exactly the 6 seeded rows, paged 2 per page.
	p1, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Sort: "severity"}, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if total != 6 {
		t.Fatalf("total: want 6, got %d", total)
	}
	if len(p1) != 2 {
		t.Fatalf("page1 size: want 2, got %d", len(p1))
	}
	// severity sort → critical first (with its name round-tripped), then high.
	if p1[0].Severity != "critical" {
		t.Fatalf("severity sort: want critical first, got %q", p1[0].Severity)
	}
	if p1[0].Name != "Critical Vulnerability Title" {
		t.Fatalf("name round-trip: want Critical Vulnerability Title, got %q", p1[0].Name)
	}
	if p1[1].Severity != "high" {
		t.Fatalf("severity sort: want high second, got %q", p1[1].Severity)
	}

	// Combined filter: vulnclass + status=pending → 2 rows.
	pend, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Status: FindingPending}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(pend) != 2 {
		t.Fatalf("pending filter: want 2/2, got %d/%d", total, len(pend))
	}

	// Combined filter: vulnclass + severity=high → 3 rows.
	_, total, err = d.ListFindingsPage(FindingFilter{VulnClass: vc, Severity: "high"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 {
		t.Fatalf("high filter: want 3, got %d", total)
	}

	// Stat-tile preset "open" (status NOT IN fixed,resolved) → the 2 pending rows
	// (critical + high); the 4 resolved rows drop out. This is what the severity
	// tiles count, so clicking a severity tile reconciles with its number.
	_, total, err = d.ListFindingsPage(FindingFilter{VulnClass: vc, Status: "open"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("open preset: want 2, got %d", total)
	}

	// Stat-tile preset "remediated" (status IN fixed,resolved) → the 4 resolved
	// rows; matches the Fixed / Resolved tile.
	_, total, err = d.ListFindingsPage(FindingFilter{VulnClass: vc, Status: "remediated"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 {
		t.Fatalf("remediated preset: want 4, got %d", total)
	}

	// Severity tile preset: severity=critical + open → the single open critical row.
	_, total, err = d.ListFindingsPage(FindingFilter{VulnClass: vc, Severity: "critical", Status: "open"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("critical+open preset: want 1, got %d", total)
	}

	// Stats: whole-table, so assert our contribution is reflected (>=) and the
	// marker vulnclass is present.
	st, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	if st.Critical < 1 {
		t.Fatalf("stats critical undercount: %+v", st)
	}
	// Severity tiles count OPEN findings only (status not fixed/resolved). Of the 6
	// seeded rows only the critical and one high are open; the 2 resolved high and 2
	// resolved low drop out of their severity counts and into Resolved instead.
	if st.Total < 6 || st.High < 1 || st.Pending < 2 {
		t.Fatalf("stats undercount: %+v", st)
	}
	if st.Resolved < 4 {
		t.Fatalf("stats resolved undercount (want >=4 from seed): %+v", st)
	}
	if !slices.Contains(st.VulnClasses, vc) {
		t.Fatalf("stats vulnclasses missing %q", vc)
	}

	// Closing a finding out must move it from its severity tile to Resolved 1:1.
	// ids[3] is the still-open ("pending") high from the seed.
	before, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(ids[3], FindingResolved); err != nil {
		t.Fatal(err)
	}
	after, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	if after.High != before.High-1 {
		t.Fatalf("resolving an open high must drop High by 1: before=%d after=%d", before.High, after.High)
	}
	if after.Resolved != before.Resolved+1 {
		t.Fatalf("resolving must raise Resolved by 1: before=%d after=%d", before.Resolved, after.Resolved)
	}

	// GetFinding: single-row fetch round-trips id/name/severity.
	one, err := d.GetFinding(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if one == nil || one.ID != ids[0] || one.Severity != "critical" || one.Name != "Critical Vulnerability Title" {
		t.Fatalf("GetFinding mismatch: %+v", one)
	}
	if one.ReportState != FindingReportNone {
		t.Fatalf("new finding report_state should be none, got %q", one.ReportState)
	}
	if one.Report != "" {
		t.Fatalf("new finding report should be empty, got %q", one.Report)
	}
	// report column round-trips through GetFinding.
	if _, err := d.Exec(`UPDATE findings SET report=$1 WHERE id=$2`, "# Report\nBody", ids[0]); err != nil {
		t.Fatal(err)
	}
	if one, _ = d.GetFinding(ids[0]); one.Report != "# Report\nBody" {
		t.Fatalf("report not read back: %q", one.Report)
	}
	for _, test := range []struct {
		name  string
		query string
		want  int
	}{
		{name: "name", query: "Critical Vulnerability Title", want: 1},
		{name: "summary", query: "summary", want: 6},
		{name: "evidence", query: "poc", want: 6},
		{name: "report", query: "Body", want: 1},
		{name: "case insensitive vulnclass", query: strings.ToUpper(vc), want: 6},
	} {
		t.Run("query_"+test.name, func(t *testing.T) {
			matches, searchTotal, searchErr := d.ListFindingsPage(
				FindingFilter{VulnClass: vc, Query: test.query}, 1, 20,
			)
			if searchErr != nil || searchTotal != test.want || len(matches) != test.want {
				t.Fatalf("query %q: len=%d total=%d err=%v, want %d", test.query, len(matches), searchTotal, searchErr, test.want)
			}
		})
	}
	if _, err := d.Exec(`UPDATE findings SET name=$1 WHERE id=$2`, "literal %_ marker", ids[1]); err != nil {
		t.Fatal(err)
	}
	matches, searchTotal, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Query: "%_"}, 1, 20)
	if err != nil || searchTotal != 1 || len(matches) != 1 || matches[0].ID != ids[1] {
		t.Fatalf("query wildcards must be literal: matches=%+v total=%d err=%v", matches, searchTotal, err)
	}
	// ref_code is searchable: a finding's full ARTEX-F-###### code matches only its own row.
	ref := FindingRefCode(ids[0])
	if m, total, rErr := d.ListFindingsPage(FindingFilter{VulnClass: vc, Query: ref}, 1, 20); rErr != nil || total != 1 || len(m) != 1 || m[0].ID != ids[0] {
		t.Fatalf("ref_code search %q: matches=%d total=%d err=%v, want finding %d", ref, len(m), total, rErr, ids[0])
	}
	if miss, err := d.GetFinding(-1); err != nil || miss != nil {
		t.Fatalf("GetFinding(-1): want nil,nil got %+v,%v", miss, err)
	}

	// SetFindingSeverity: standalone row updates; 0 rows for unknown id.
	if n, err := d.SetFindingSeverity(ids[0], "high"); err != nil || n != 1 {
		t.Fatalf("SetFindingSeverity: want 1,nil got %d,%v", n, err)
	}
	one, _ = d.GetFinding(ids[0])
	if one.Severity != "high" {
		t.Fatalf("severity not updated: %q", one.Severity)
	}
	if n, err := d.SetFindingSeverity(-1, "low"); err != nil || n != 0 {
		t.Fatalf("SetFindingSeverity(-1): want 0,nil got %d,%v", n, err)
	}
}

// TestFindingsPageRetestVerdictFilter verifies the RetestVerdict filter selects
// findings by their MOST RECENT completed retest: "reproduced" (still vulnerable)
// and "fixed", ignoring inconclusive/running/never-retested, and honouring the
// latest outcome when a finding was retested more than once.
func TestFindingsPageRetestVerdictFilter(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	const vc = "__test_vc_retest_filter__"
	// Deleting the findings cascades to finding_retests (ON DELETE CASCADE).
	cleanup := func() { _, _ = d.Exec(`DELETE FROM findings WHERE vulnclass=$1`, vc) }
	cleanup()
	defer cleanup()

	mk := func(name string) int64 {
		id, aErr := d.AddFinding(0, 0, vc, name, "high", "summary", "poc", "tester", nil)
		if aErr != nil {
			t.Fatalf("AddFinding %s: %v", name, aErr)
		}
		return id
	}
	// order spaces finished_at apart so "latest completed" is deterministic.
	retest := func(findingID int64, status, verdict string, order int) {
		if _, rErr := d.Exec(`INSERT INTO finding_retests(finding_id, status, verdict, snapshot, finished_at)
			VALUES ($1,$2,$3,'{}'::jsonb, now() + ($4 * interval '1 second'))`, findingID, status, verdict, order); rErr != nil {
			t.Fatalf("insert retest: %v", rErr)
		}
	}

	stillVuln := mk("still-vuln")
	retest(stillVuln, "completed", "reproduced", 1)

	fixed := mk("fixed")
	retest(fixed, "completed", "fixed", 1)

	// Older fixed, newer reproduced → latest wins → counts as reproduced.
	flipped := mk("flipped")
	retest(flipped, "completed", "fixed", 1)
	retest(flipped, "completed", "reproduced", 2)

	inconclusive := mk("inconclusive")
	retest(inconclusive, "completed", "inconclusive", 1)

	// A running (not completed) retest must not match either verdict.
	running := mk("running")
	retest(running, "running", "", 1)

	_ = mk("never-retested")

	// reproduced → the two whose latest completed retest reproduced the finding.
	repro, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, RetestVerdict: "reproduced"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("reproduced total: want 2, got %d", total)
	}
	got := map[int64]bool{}
	for _, f := range repro {
		got[f.ID] = true
	}
	if !got[stillVuln] || !got[flipped] {
		t.Fatalf("reproduced set: want {stillVuln,flipped}, got %v", got)
	}

	// fixed → only the finding whose latest completed retest is fixed (flipped's
	// latest is reproduced, so it is excluded here).
	fx, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, RetestVerdict: "fixed"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(fx) != 1 || fx[0].ID != fixed {
		t.Fatalf("fixed filter: want 1 row (fixed id=%d), got total=%d rows=%d", fixed, total, len(fx))
	}
}

func TestListFindingsPageUsesStableIDTieBreaker(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	vc := fmt.Sprintf("__test_finding_stable_page_%d__", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM findings WHERE vulnclass=$1`, vc)
	ids := make([]int64, 0, 7)
	for i := range 7 {
		id, addErr := d.AddFinding(0, 0, vc, "", SeverityHigh, fmt.Sprintf("finding %d", i), "", "test", nil)
		if addErr != nil {
			t.Fatalf("AddFinding[%d]: %v", i, addErr)
		}
		ids = append(ids, id)
	}
	sharedCreatedAt := time.Date(2026, time.August, 21, 8, 30, 0, 0, time.UTC)
	if _, err := d.Exec(`UPDATE findings SET created_at=$1 WHERE vulnclass=$2`, sharedCreatedAt, vc); err != nil {
		t.Fatal(err)
	}

	want := make([]int64, len(ids))
	for i := range ids {
		want[i] = ids[len(ids)-1-i]
	}
	for _, sort := range []string{"time", "severity"} {
		t.Run(sort, func(t *testing.T) {
			var got []int64
			for page := 1; page <= 3; page++ {
				items, total, pageErr := d.ListFindingsPage(FindingFilter{VulnClass: vc, Sort: sort}, page, 3)
				if pageErr != nil {
					t.Fatal(pageErr)
				}
				if total != len(ids) {
					t.Fatalf("page %d total=%d, want %d", page, total, len(ids))
				}
				for _, item := range items {
					got = append(got, item.ID)
				}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("same-timestamp pagination was unstable: got=%v want=%v", got, want)
			}
		})
	}
}

func TestFindingGroupsAndUnassignedPaging(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	vc := fmt.Sprintf("__test_finding_groups_%d__", time.Now().UnixNano())
	cleanupFindings := func() { _, _ = d.Exec(`DELETE FROM findings WHERE vulnclass=$1`, vc) }
	defer cleanupFindings()

	taskA, err := d.CreateTask("group A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskA.ID)
	taskB, err := d.CreateTask("group B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskB.ID)

	seed := []struct {
		taskID   int64
		severity string
		status   string
	}{
		{taskA.ID, SeverityCritical, FindingPending},
		{taskA.ID, SeverityHigh, FindingResolved},
		{taskB.ID, SeverityLow, FindingPending},
		{0, SeverityMedium, FindingPending},
	}
	for i, item := range seed {
		id, addErr := d.AddFinding(item.taskID, 0, vc, "", item.severity, fmt.Sprintf("summary %d", i), "", "test", nil)
		if addErr != nil {
			t.Fatalf("AddFinding[%d]: %v", i, addErr)
		}
		if _, setErr := d.SetFindingStatus(id, item.status); setErr != nil {
			t.Fatalf("SetFindingStatus[%d]: %v", i, setErr)
		}
	}
	matchedGroups, matchedGroupTotal, matchedFindingTotal, err := d.ListFindingGroups(
		FindingFilter{VulnClass: vc, Query: "summary 0"}, 1, 10,
	)
	if err != nil || matchedGroupTotal != 1 || matchedFindingTotal != 1 || len(matchedGroups) != 1 ||
		matchedGroups[0].TaskID == nil || *matchedGroups[0].TaskID != taskA.ID {
		t.Fatalf("query-filtered groups: %+v groups=%d findings=%d err=%v",
			matchedGroups, matchedGroupTotal, matchedFindingTotal, err)
	}
	// Retained findings from deleted tasks join the same bucket as findings that
	// were created without any task.
	if err := d.DeleteTask(taskB.ID); err != nil {
		t.Fatal(err)
	}

	page, groupTotal, findingTotal, err := d.ListFindingGroups(FindingFilter{VulnClass: vc, Sort: "severity"}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || groupTotal != 2 || findingTotal != 4 {
		t.Fatalf("page totals: items=%d groups=%d findings=%d", len(page), groupTotal, findingTotal)
	}
	groups, _, _, err := d.ListFindingGroups(FindingFilter{VulnClass: vc}, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	var live, unassigned *FindingGroup
	for i := range groups {
		if groups[i].TaskID == nil {
			unassigned = &groups[i]
		} else if *groups[i].TaskID == taskA.ID {
			live = &groups[i]
		}
	}
	if live == nil || live.Count != 2 || live.Critical != 1 || live.High != 1 || live.TaskDescription != "group A" {
		t.Fatalf("live group mismatch: %+v", live)
	}
	if unassigned == nil || unassigned.Count != 2 || unassigned.Medium != 1 || unassigned.Low != 1 {
		t.Fatalf("unassigned group mismatch: %+v", unassigned)
	}
	groupForTask := func(items []FindingGroup, taskID int64) *FindingGroup {
		for i := range items {
			if items[i].TaskID != nil && *items[i].TaskID == taskID {
				return &items[i]
			}
		}
		return nil
	}
	if err := d.SetPaused(taskA.ID, true); err != nil {
		t.Fatal(err)
	}
	groups, _, _, err = d.ListFindingGroups(FindingFilter{VulnClass: vc}, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if group := groupForTask(groups, taskA.ID); group == nil || group.TaskStatus != "paused" {
		t.Fatalf("paused task group status mismatch: %+v", groups)
	}
	if err := d.SetPaused(taskA.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.Enqueue(taskA.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	groups, _, _, err = d.ListFindingGroups(FindingFilter{VulnClass: vc}, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if group := groupForTask(groups, taskA.ID); group == nil || group.TaskStatus != "queued" {
		t.Fatalf("queued task group status mismatch: %+v", groups)
	}
	if err := d.SetStatus(taskA.ID, "done"); err != nil {
		t.Fatal(err)
	}
	groups, _, _, err = d.ListFindingGroups(FindingFilter{VulnClass: vc}, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if group := groupForTask(groups, taskA.ID); group == nil || group.TaskStatus != "done" {
		t.Fatalf("terminal task status must win over queued flag: %+v", groups)
	}

	orphans, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, TaskID: FindingUnassignedTask}, 1, 10)
	if err != nil || total != 2 || len(orphans) != 2 {
		t.Fatalf("unassigned page: len=%d total=%d err=%v", len(orphans), total, err)
	}
	maxPage := int(^uint(0) >> 1)
	farFindings, farTotal, err := d.ListFindingsPage(FindingFilter{VulnClass: vc}, maxPage, 200)
	if err != nil || farTotal != len(seed) || len(farFindings) != 0 {
		t.Fatalf("far finding page: len=%d total=%d err=%v", len(farFindings), farTotal, err)
	}
	farGroups, farGroupTotal, farFindingTotal, err := d.ListFindingGroups(FindingFilter{VulnClass: vc}, maxPage, 100)
	if err != nil || farGroupTotal != 2 || farFindingTotal != len(seed) || len(farGroups) != 0 {
		t.Fatalf("far group page: len=%d groups=%d findings=%d err=%v",
			len(farGroups), farGroupTotal, farFindingTotal, err)
	}
	filtered, filteredGroups, filteredFindings, err := d.ListFindingGroups(
		FindingFilter{VulnClass: vc, Status: FindingResolved}, 1, 10,
	)
	if err != nil || filteredGroups != 1 || filteredFindings != 1 || len(filtered) != 1 || filtered[0].High != 1 {
		t.Fatalf("filtered groups: %+v groups=%d findings=%d err=%v", filtered, filteredGroups, filteredFindings, err)
	}
}

func TestAddFindingFollowUpIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTask("finding follow-up", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("follow-up-%d.example.test", time.Now().UnixNano()),
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)

	store := d.Exploration(task.ExplorationID)
	findingNodeID, err := store.AddNode(KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, findingNodeID, "test", "source", SeverityHigh, "source", "", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(findingID)

	auditInput := Activity{Worker: "system", Kind: "text", Summary: "Manually submitted vulnerability deep-exploitation intent", Detail: "Verify exploitability and build an evidence chain"}
	intentID, audit, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "Verify exploitability and build an evidence chain", auditInput)
	if err != nil {
		t.Fatal(err)
	}
	secondID, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "Go deeper via another path", Activity{
		Worker: "system", Kind: "text", Summary: "Manually submitted vulnerability deep-exploitation intent", Detail: "Go deeper via another path",
	})
	if err != nil {
		t.Fatal(err)
	}
	if secondID == intentID {
		t.Fatal("repeated follow-up submissions must create distinct intents")
	}
	expectedAuditSummary := fmt.Sprintf("%s #%d", auditInput.Summary, intentID)
	if audit.ID <= 0 || audit.NodeID == nil || *audit.NodeID != intentID || audit.CreatedAt.IsZero() || audit.Summary != expectedAuditSummary {
		t.Fatalf("persisted audit mismatch: %+v", audit)
	}
	node, err := store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("GetNode: node=%+v err=%v", node, err)
	}
	if node.Kind != KindIntent || node.Priority != 10 || node.State != "open" || node.Origin != "human" {
		t.Fatalf("follow-up intent metadata: %+v", node)
	}
	var anchorCount, edgeCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, intentID, assetID).Scan(&anchorCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_edges
		WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`,
		task.ExplorationID, findingNodeID, RelDerivedFrom, intentID).Scan(&edgeCount); err != nil {
		t.Fatal(err)
	}
	if anchorCount != 1 || edgeCount != 1 {
		t.Fatalf("follow-up lineage: anchors=%d edges=%d", anchorCount, edgeCount)
	}
	var persistedAuditCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM activity
		WHERE id=$1 AND exploration_id=$2 AND node_id=$3 AND worker='system' AND summary=$4`,
		audit.ID, task.ExplorationID, intentID, expectedAuditSummary).Scan(&persistedAuditCount); err != nil {
		t.Fatal(err)
	}
	if persistedAuditCount != 1 {
		t.Fatalf("atomic audit count=%d, want 1", persistedAuditCount)
	}

	var nodesBefore, activitiesBefore int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodesBefore); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, task.ExplorationID).Scan(&activitiesBefore); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "must roll back", Activity{
		Worker: "system", Kind: "text", Summary: "invalid audit", Metadata: json.RawMessage(`{`),
	}); err == nil {
		t.Fatal("invalid activity metadata should fail the transaction")
	}
	var nodesAfter, activitiesAfter int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodesAfter); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, task.ExplorationID).Scan(&activitiesAfter); err != nil {
		t.Fatal(err)
	}
	if nodesAfter != nodesBefore || activitiesAfter != activitiesBefore {
		t.Fatalf("activity failure did not roll back graph: nodes %d->%d activities %d->%d",
			nodesBefore, nodesAfter, activitiesBefore, activitiesAfter)
	}

	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, findingNodeID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "should fail", auditInput); !errors.Is(err, ErrFindingOriginUnavailable) {
		t.Fatalf("missing source node: want ErrFindingOriginUnavailable, got %v", err)
	}
}

// TestValidAffectedParty covers the affected-party value validator (pure, no DB).
func TestValidAffectedParty(t *testing.T) {
	for _, s := range []string{AffectedPartySelf, AffectedPartyExternal, AffectedPartyUnknown} {
		if !ValidAffectedParty(s) {
			t.Errorf("ValidAffectedParty(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "customer", "third_party", "SELF", "none"} {
		if ValidAffectedParty(s) {
			t.Errorf("ValidAffectedParty(%q) = true, want false", s)
		}
	}
}

// TestFindingAffectedParty exercises the default, the single + bulk setters, and
// the findings-page filter against the live dev PG. Rows are tagged with a unique
// vulnclass so assertions are isolated from pre-existing data.
func TestFindingAffectedParty(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	const vc = "__test_vc_affected_party__"
	cleanup := func() { _, _ = d.Exec(`DELETE FROM findings WHERE vulnclass=$1`, vc) }
	cleanup()
	defer cleanup()

	ids := make([]int64, 3)
	for i := range ids {
		id, aerr := d.AddFinding(0, 0, vc, "", "low", "sum", "ev", "worker", nil)
		if aerr != nil {
			t.Fatalf("AddFinding: %v", aerr)
		}
		ids[i] = id
	}

	// Default is 'unknown'.
	if f, gerr := d.GetFinding(ids[0]); gerr != nil || f == nil || f.AffectedParty != AffectedPartyUnknown {
		t.Fatalf("default affected_party = %v (err=%v), want %q", f, gerr, AffectedPartyUnknown)
	}

	// Single setter.
	if n, serr := d.SetFindingAffectedParty(ids[0], AffectedPartySelf); serr != nil || n != 1 {
		t.Fatalf("SetFindingAffectedParty = %d (err=%v), want 1", n, serr)
	}
	if f, _ := d.GetFinding(ids[0]); f.AffectedParty != AffectedPartySelf {
		t.Fatalf("after set, affected_party = %q, want %q", f.AffectedParty, AffectedPartySelf)
	}
	// Unknown id → 0 rows affected.
	if n, _ := d.SetFindingAffectedParty(999999999, AffectedPartySelf); n != 0 {
		t.Fatalf("SetFindingAffectedParty(missing) = %d, want 0", n)
	}

	// Bulk setter on the other two.
	res, berr := d.SetFindingAffectedParties(context.Background(), []int64{ids[1], ids[2], 999999999}, AffectedPartyExternal)
	if berr != nil {
		t.Fatalf("SetFindingAffectedParties: %v", berr)
	}
	var changed, missing int
	for _, r := range res {
		if r.Changed {
			changed++
		}
		if !r.Found {
			missing++
		}
	}
	if changed != 2 || missing != 1 {
		t.Fatalf("bulk result changed=%d missing=%d, want 2/1", changed, missing)
	}

	// Filter by affected party.
	ext, total, ferr := d.ListFindingsPage(FindingFilter{VulnClass: vc, AffectedParty: AffectedPartyExternal}, 1, 50)
	if ferr != nil || total != 2 || len(ext) != 2 {
		t.Fatalf("filter external: total=%d len=%d err=%v, want 2", total, len(ext), ferr)
	}
	self, total, ferr := d.ListFindingsPage(FindingFilter{VulnClass: vc, AffectedParty: AffectedPartySelf}, 1, 50)
	if ferr != nil || total != 1 || len(self) != 1 {
		t.Fatalf("filter self: total=%d len=%d err=%v, want 1", total, len(self), ferr)
	}
	// No affected-party filter → all three.
	all, total, ferr := d.ListFindingsPage(FindingFilter{VulnClass: vc}, 1, 50)
	if ferr != nil || total != 3 || len(all) != 3 {
		t.Fatalf("no filter: total=%d len=%d err=%v, want 3", total, len(all), ferr)
	}
}

package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func retestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "retest-test", "test vulnerability", "high", "original summary", "original evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = d.DeleteFinding(fid)
		d.Close()
	})
	return d, fid
}

func TestRetestAtomicDeduplicationAndHistory(t *testing.T) {
	d, fid := retestDB(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	ids := make([]int64, 0, 8)
	for range 8 {
		wg.Go(func() {
			r, c, created, err := d.CreateFindingRetest(t.Context(), fid, "  fixed in v2  ")
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			ids = append(ids, r.ID)
			if created {
				createdCount++
				if c == nil {
					t.Error("created without conversation")
				}
			}
		})
	}
	wg.Wait()
	if createdCount != 1 || len(ids) != 8 {
		t.Fatalf("created=%d ids=%v", createdCount, ids)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatal("duplicate active retests", ids)
		}
	}
	rows, err := d.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 {
		t.Fatalf("history=%v err=%v", rows, err)
	}
	r := rows[0]
	if r.Snapshot != nil {
		t.Fatal("history leaks large snapshot")
	}
	ctx := t.Context()
	full, err := d.FindingRetestForConversation(ctx, *r.ConversationID)
	if err != nil || !strings.Contains(string(full.Snapshot), "original evidence") {
		t.Fatalf("snapshot=%+v err=%v", full, err)
	}
	var messages int
	if err := d.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='user'`, *r.ConversationID).Scan(&messages); err != nil || messages != 1 {
		t.Fatalf("messages=%d err=%v", messages, err)
	}
	_, _ = d.Exec(`UPDATE findings SET evidence='changed evidence' WHERE id=$1`, fid)
	full, err = d.FindingRetestForConversation(ctx, *r.ConversationID)
	if err != nil || strings.Contains(string(full.Snapshot), "changed evidence") {
		t.Fatal("snapshot changed", err)
	}
	if err = d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "summary", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("pending accepted result", err)
	}
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatalf("start=%t %v", ok, err)
	}
	if err := d.RecordFindingRetestResult(ctx, 0, "fixed", "summary", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("unscoped write accepted", err)
	}
	for range 2 {
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "fix verification passed", "control works normally, original trigger condition no longer applies"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "reproduced", "different", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("overwrote staged result", err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "summary", "proof"); !errors.Is(err, ErrRetestNotRunning) {
		t.Fatal("overwrote sealed result", err)
	}
	f, _ := d.GetFinding(fid)
	if f.Status != FindingFixed || f.Evidence != "changed evidence" || f.Report != "" {
		t.Fatal("fixed retest did not update only triage", f)
	}
	// CreateFindingRetest now refuses a fixed/resolved finding (it has reached the
	// retest goal). Re-open it — as a triage revert of a premature "fixed" would —
	// so the second-retest path (history accumulation, verdict-less finish = failed)
	// is still exercised here.
	if _, err := d.Exec(`UPDATE findings SET status=$1 WHERE id=$2`, FindingConfirmed, fid); err != nil {
		t.Fatalf("re-open finding: %v", err)
	}
	next, _, created, err := d.CreateFindingRetest(ctx, fid, "second")
	if err != nil || !created || next.ID == r.ID {
		t.Fatalf("new history=%+v created=%t err=%v", next, created, err)
	}
	if err := d.FinishFindingRetest(next.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.ListFindingRetests(fid)
	if len(rows) != 2 || rows[0].Status != "failed" || rows[0].Error == "" || rows[1].Verdict != "fixed" {
		t.Fatal("missing verdict treated as successful", rows)
	}
}

func TestRetestDeletionAndRestart(t *testing.T) {
	d, fid := retestDB(t)
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteConversation(c.ID); err != nil {
		t.Fatal(err)
	}
	rows, _ := d.ListFindingRetests(fid)
	if len(rows) != 1 || rows[0].ConversationID != nil || rows[0].Status != "stopped" {
		t.Fatal(rows)
	}
	next, c2, created, err := d.CreateFindingRetest(t.Context(), fid, "restart")
	if err != nil || !created {
		t.Fatal("deleted session blocks retry", err)
	}
	if ok, err := d.StartFindingRetest(t.Context(), next.ID); err != nil || !ok {
		t.Fatal(err)
	}
	if err := d.RecoverFindingRetests(); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(next.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	full, _ := d.FindingRetestForConversation(t.Context(), c2.ID)
	if full.Status != "stopped" || full.FinishedAt == nil {
		t.Fatal("restart result overwritten", full)
	}
	if _, err := d.DeleteFinding(fid); err != nil {
		t.Fatal(err)
	}
	var count int
	_ = d.QueryRow(`SELECT count(*) FROM finding_retests WHERE id IN ($1,$2)`, r.ID, next.ID).Scan(&count)
	if count != 0 {
		t.Fatal("finding deletion did not cascade")
	}
	_ = d.DeleteConversation(c2.ID)
}

func TestRetestValidationAndRollback(t *testing.T) {
	d, fid := retestDB(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := d.CreateFindingRetest(ctx, fid, ""); err == nil {
		t.Fatal("cancelled creation succeeded")
	}
	for _, args := range [][3]string{{"unknown", "summary", "proof"}, {"fixed", " ", "proof"}, {"fixed", "summary", ""}, {"fixed", strings.Repeat("x", 16001), "proof"}} {
		if err := d.RecordFindingRetestResult(t.Context(), 0, args[0], args[1], args[2]); err == nil {
			t.Fatal("bad result accepted", args[0])
		}
	}
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "snapshot")
	if err != nil {
		t.Fatal(err)
	}
	full, err := d.FindingRetestForConversation(t.Context(), c.ID)
	var snap map[string]json.RawMessage
	if err != nil || json.Unmarshal(full.Snapshot, &snap) != nil || len(snap["finding"]) == 0 {
		t.Fatal("invalid snapshot", err)
	}
	if r.Notes != "snapshot" {
		t.Fatal("notes lost")
	}
}

func TestRetestFixedTriageOnlyAfterSuccessfulCompletion(t *testing.T) {
	for _, tc := range []struct{ verdict, terminal, want string }{
		{"fixed", "completed", FindingFixed},
		{"fixed", "failed", FindingInProgress},
		{"fixed", "stopped", FindingInProgress},
		{"reproduced", "completed", FindingInProgress},
		{"inconclusive", "completed", FindingInProgress},
		{"", "completed", FindingInProgress},
	} {
		t.Run(tc.verdict+"/"+tc.terminal, func(t *testing.T) {
			d, fid := retestDB(t)
			if _, err := d.SetFindingStatus(fid, FindingInProgress); err != nil {
				t.Fatal(err)
			}
			r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "check triage")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
				t.Fatal(err)
			}
			if tc.verdict != "" {
				if err := d.RecordFindingRetestResult(t.Context(), c.ID, tc.verdict, "summary", "proof"); err != nil {
					t.Fatal(err)
				}
			}
			f, err := d.GetFinding(fid)
			if err != nil || f.Status != FindingInProgress {
				t.Fatal("staged verdict changed triage", err, f)
			}
			if err := d.FinishFindingRetest(r.ID, tc.terminal, ""); err != nil {
				t.Fatal(err)
			}
			f, err = d.GetFinding(fid)
			if err != nil || f.Status != tc.want || f.Evidence != "original evidence" {
				t.Fatalf("finding=%+v err=%v want=%s", f, err, tc.want)
			}
			// Re-delivering completion must not undo a later user decision.
			if _, err := d.SetFindingStatus(fid, FindingIgnored); err != nil {
				t.Fatal(err)
			}
			if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
				t.Fatal(err)
			}
			f, err = d.GetFinding(fid)
			if err != nil || f.Status != FindingIgnored {
				t.Fatal("replayed completion overwrote triage", err, f)
			}
		})
	}
}

// A retest must never inherit its finding's task target gate: even for a finding
// on a gated task, the retest conversation is created with target_gate=false, so
// re-verification is not blocked on TARGET_APPROVAL_PENDING at scale.
func TestCreateFindingRetestNeverGatesOnTargetApproval(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer d.Close()
	gateOn := true
	task, err := d.CreateTaskWithOptions("retest gate task", "goal", TaskCreateOptions{TargetGate: &gateOn})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if !task.TargetGate {
		t.Fatalf("precondition: task should be gated, got target_gate=%v", task.TargetGate)
	}
	fid, err := d.AddFinding(task.ID, 0, "retest-test", "gated finding", "high", "s", "e", "worker", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = d.DeleteFinding(fid)
		_ = d.DeleteTask(task.ID)
	})
	_, conv, created, err := d.CreateFindingRetest(t.Context(), fid, "")
	if err != nil || !created || conv == nil {
		t.Fatalf("create retest: created=%v conv=%v err=%v", created, conv, err)
	}
	if conv.TargetGate {
		t.Fatal("retest conversation inherited the task target gate; retests must never gate")
	}
}

// A finding that is already fixed or resolved has reached the retest goal, so
// CreateFindingRetest must refuse to launch a new retest for it (and create nothing).
func TestCreateFindingRetestSkipsRemediatedFindings(t *testing.T) {
	for _, status := range []string{FindingFixed, FindingResolved} {
		t.Run(status, func(t *testing.T) {
			d, fid := retestDB(t)
			if _, err := d.SetFindingStatus(fid, status); err != nil {
				t.Fatalf("set status %s: %v", status, err)
			}
			r, conv, created, err := d.CreateFindingRetest(t.Context(), fid, "")
			if !errors.Is(err, ErrFindingRemediated) {
				t.Fatalf("want ErrFindingRemediated, got err=%v created=%v", err, created)
			}
			if created || r != nil || conv != nil {
				t.Fatalf("remediated finding produced a retest: created=%v r=%v conv=%v", created, r, conv)
			}
			var n int
			if err := d.QueryRow(`SELECT count(*) FROM finding_retests WHERE finding_id=$1`, fid).Scan(&n); err != nil || n != 0 {
				t.Fatalf("expected no retest rows, got %d (err=%v)", n, err)
			}
		})
	}
}

// TestRetestRetiresWAFIRRule verifies the Phase 2 retirement hook: a completed
// retest with verdict "fixed" retires the finding's live WAFIR rule in the same
// transaction as the status transition, stamping the finding's ref_code as the
// remediation that retired it. Any other verdict leaves the rule live.
func TestRetestRetiresWAFIRRule(t *testing.T) {
	for _, tc := range []struct {
		name        string
		verdict     string
		wantRetired bool
	}{
		{"fixed retires", "fixed", true},
		{"reproduced keeps", "reproduced", false},
		{"inconclusive keeps", "inconclusive", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, fid := retestDB(t)
			if _, err := d.SetFindingStatus(fid, FindingInProgress); err != nil {
				t.Fatal(err)
			}
			rule := WAFIRRule{
				ID:          "wafir-retiretest01",
				FindingID:   fid,
				Class:       "sqli",
				Status:      WAFIRStatusValidated,
				Validated:   true,
				TrafficHash: "sha256:" + strings.Repeat("a", 64),
				Model:       "test",
				Document:    json.RawMessage(`{"id":"wafir-retiretest01"}`),
			}
			if err := d.UpsertWAFIRRule(rule); err != nil {
				t.Fatalf("seed rule: %v", err)
			}
			if live, err := d.WAFIRRulesForFinding(fid); err != nil || len(live) != 1 {
				t.Fatalf("precondition: want 1 live rule, got %d (err=%v)", len(live), err)
			}

			r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "retire check")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
				t.Fatal(err)
			}
			if err := d.RecordFindingRetestResult(t.Context(), c.ID, tc.verdict, "summary", "proof"); err != nil {
				t.Fatal(err)
			}
			if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
				t.Fatal(err)
			}

			live, err := d.WAFIRRulesForFinding(fid)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantRetired {
				if len(live) != 0 {
					t.Fatalf("rule not retired after a fixed verdict: %d still live", len(live))
				}
				var status, ref string
				if err := d.QueryRow(`SELECT status, retired_by_remediation_of FROM wafir_rules WHERE id=$1`, rule.ID).Scan(&status, &ref); err != nil {
					t.Fatal(err)
				}
				if status != WAFIRStatusRetired {
					t.Fatalf("retired rule status = %q, want %q", status, WAFIRStatusRetired)
				}
				if ref != FindingRefCode(fid) {
					t.Fatalf("retired_by_remediation_of = %q, want finding ref_code %q", ref, FindingRefCode(fid))
				}
			} else if len(live) != 1 {
				t.Fatalf("verdict %q wrongly affected the rule: %d live, want 1", tc.verdict, len(live))
			}
		})
	}
}

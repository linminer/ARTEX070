package db

import (
	"context"
	"testing"
	"time"
)

// TestFindingStatusEventsRecorded verifies the append-only status-event log that
// the Reporting page reads from: a creation event on AddFinding, one event per
// real transition through SetFindingStatusTx, and no event for an idempotent re-set.
// All assertions are scoped to the finding's own id, so this is safe against any
// residue in the shared test database.
func TestFindingStatusEventsRecorded(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	ctx := context.Background()

	id, err := d.AddFinding(0, 0, "vc", "name", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFinding(id)
		d.Close()
	})

	events := func() []struct {
		from *string
		to   string
	} {
		rows, err := d.Query(`SELECT from_status, to_status FROM finding_status_events WHERE finding_id=$1 ORDER BY id`, id)
		if err != nil {
			t.Fatalf("query events: %v", err)
		}
		defer rows.Close()
		var out []struct {
			from *string
			to   string
		}
		for rows.Next() {
			var e struct {
				from *string
				to   string
			}
			if err := rows.Scan(&e.from, &e.to); err != nil {
				t.Fatalf("scan event: %v", err)
			}
			out = append(out, e)
		}
		return out
	}

	// Creation event: from NULL, to 'pending'.
	ev := events()
	if len(ev) != 1 {
		t.Fatalf("after AddFinding: want 1 event, got %d: %+v", len(ev), ev)
	}
	if ev[0].from != nil || ev[0].to != FindingPending {
		t.Fatalf("creation event = (from=%v, to=%q), want (nil, pending)", ev[0].from, ev[0].to)
	}

	// Real transition pending -> confirmed: one appended event.
	if _, found, _, err := d.SetFindingStatusWithNotify(ctx, id, FindingConfirmed); err != nil || !found {
		t.Fatalf("set confirmed: found=%v err=%v", found, err)
	}
	ev = events()
	if len(ev) != 2 {
		t.Fatalf("after confirm: want 2 events, got %d: %+v", len(ev), ev)
	}
	if ev[1].from == nil || *ev[1].from != FindingPending || ev[1].to != FindingConfirmed {
		t.Fatalf("transition event = (from=%v, to=%q), want (pending, confirmed)", ev[1].from, ev[1].to)
	}

	// Idempotent re-set to the same status: no new event.
	if _, found, _, err := d.SetFindingStatusWithNotify(ctx, id, FindingConfirmed); err != nil || !found {
		t.Fatalf("re-set confirmed: found=%v err=%v", found, err)
	}
	if ev := events(); len(ev) != 2 {
		t.Fatalf("after no-op re-set: want 2 events, got %d", len(ev))
	}

	// Another real transition confirmed -> resolved.
	if _, found, _, err := d.SetFindingStatusWithNotify(ctx, id, FindingResolved); err != nil || !found {
		t.Fatalf("set resolved: found=%v err=%v", found, err)
	}
	if ev := events(); len(ev) != 3 || ev[2].to != FindingResolved {
		t.Fatalf("after resolve: want 3 events ending in resolved, got %+v", ev)
	}
}

// TestReportingOverviewAggregation builds a known dataset backdated into a past
// window and asserts the windowed series. Because the data sits in a past window
// and the shared test DB's other findings are created at now(), the windowed
// metrics (discovered/resolved/fixed/MTTR) see only this test's rows, and the
// backlog math is checked via a bucket-to-bucket delta (scoped to this test's
// events), so no global table wipe is needed.
func TestReportingOverviewAggregation(t *testing.T) {
	// Isolated scratch DB: the overview is a global, point-in-time aggregate, so
	// run it against a DB that holds only this test's findings rather than the
	// shared one (where residue from other tests perturbs the backlog buckets).
	_, d := openScratch(t, "reporting")
	ctx := context.Background()
	now := time.Now().UTC()

	backdate := func(id int64, ts time.Time) {
		if _, err := d.Exec(`UPDATE findings SET created_at=$2 WHERE id=$1`, id, ts); err != nil {
			t.Fatalf("backdate finding: %v", err)
		}
		if _, err := d.Exec(`UPDATE finding_status_events SET changed_at=$2 WHERE finding_id=$1 AND from_status IS NULL`, id, ts); err != nil {
			t.Fatalf("backdate creation event: %v", err)
		}
	}
	mkFinding := func(sev string, created time.Time) int64 {
		id, err := d.AddFinding(0, 0, "vc", "name", sev, "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatalf("AddFinding: %v", err)
		}
		backdate(id, created)
		return id
	}
	setAt := func(id int64, status string, ts time.Time) {
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, id, status); err != nil || !found {
			t.Fatalf("set %s: found=%v err=%v", status, found, err)
		}
		if _, err := d.Exec(`UPDATE finding_status_events SET changed_at=$2
			WHERE id=(SELECT max(id) FROM finding_status_events WHERE finding_id=$1)`, id, ts); err != nil {
			t.Fatalf("backdate event: %v", err)
		}
	}
	day := func(daysAgo int) time.Time { return now.AddDate(0, 0, -daysAgo) }

	// f1 critical: discovered 50d ago, confirmed 49d, resolved 45d (MTTR 5 days).
	f1 := mkFinding(SeverityCritical, day(50))
	setAt(f1, FindingConfirmed, day(49))
	setAt(f1, FindingResolved, day(45))
	// f2 high: discovered 48d ago, confirmed 47d, stays open.
	f2 := mkFinding(SeverityHigh, day(48))
	setAt(f2, FindingConfirmed, day(47))
	// f3 medium: discovered 46d ago, fixed 44d.
	f3 := mkFinding(SeverityMedium, day(46))
	setAt(f3, FindingFixed, day(44))

	ov, err := d.ReportingOverview(ctx, day(55), day(40), "day")
	if err != nil {
		t.Fatalf("ReportingOverview: %v", err)
	}

	if ov.DiscoveredInRange != 3 {
		t.Errorf("DiscoveredInRange = %d, want 3", ov.DiscoveredInRange)
	}
	if ov.ResolvedInRange != 1 {
		t.Errorf("ResolvedInRange = %d, want 1", ov.ResolvedInRange)
	}
	if ov.FixedInRange != 1 {
		t.Errorf("FixedInRange = %d, want 1", ov.FixedInRange)
	}
	// MTTR: only f1 resolved in window; created 50d ago, resolved 45d ago = 5 days = 120h.
	if ov.MTTRHours == nil {
		t.Fatalf("MTTRHours = nil, want ~120")
	}
	if got := *ov.MTTRHours; got < 119 || got > 121 {
		t.Errorf("MTTRHours = %.2f, want ~120", got)
	}

	// Discovered series by severity (windowed → only this test's rows).
	var dc, dh, dm int
	for _, b := range ov.Discovered {
		dc += b.Critical
		dh += b.High
		dm += b.Medium
	}
	if dc != 1 || dh != 1 || dm != 1 {
		t.Errorf("discovered by sev = crit %d / high %d / med %d, want 1/1/1", dc, dh, dm)
	}

	// Backlog delta across f1's resolution day: resolving a critical drops critical
	// backlog by 1, so end-of-day backlog the day BEFORE resolution is 1 higher than
	// on the resolution day. This delta is scoped to this test's event, so residue in
	// the shared DB (which only inflates the absolute level) cancels out.
	byDay := map[string]SeverityBucket{}
	for _, b := range ov.Backlog {
		byDay[b.Bucket.Format("2006-01-02")] = b
	}
	resDay := normalizeBucketStart(day(45), "day").Format("2006-01-02")
	prevDay := normalizeBucketStart(day(46), "day").Format("2006-01-02")
	rb, ok1 := byDay[resDay]
	pb, ok2 := byDay[prevDay]
	if !ok1 || !ok2 {
		t.Fatalf("missing backlog buckets for %s / %s", prevDay, resDay)
	}
	if diff := pb.Critical - rb.Critical; diff != 1 {
		t.Errorf("critical backlog drop across resolution = %d, want 1 (prev=%d res=%d)", diff, pb.Critical, rb.Critical)
	}

	// Retest/other series should at least be dense across the window (one row per day).
	if len(ov.Discovered) != len(ov.Backlog) || len(ov.Backlog) != len(ov.Resolutions) {
		t.Errorf("series lengths differ: disc %d backlog %d res %d",
			len(ov.Discovered), len(ov.Backlog), len(ov.Resolutions))
	}
	_ = f2
	_ = f3
}

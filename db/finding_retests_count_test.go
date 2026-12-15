package db

import (
	"context"
	"testing"
	"time"
)

// RetestListItem.RetestCount is the finding's all-time retest total, counted
// across every finding_retests row for it and independent of the page's scope
// and verdict filters — so each of a finding's rows reports the same total, and
// hiding some rows by verdict does not change it. Scoped to this test's own
// finding, so residue in the shared test DB cannot affect the assertions.
func TestListFindingRetestsRetestCount(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	ctx := context.Background()

	fid, err := d.AddFinding(0, 0, "vc", "count-me", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFinding(fid) }) // cascades to finding_retests

	fin := time.Now().UTC().Add(-time.Hour)
	insertRetestRow(t, d, fid, "completed", "reproduced", &fin)
	insertRetestRow(t, d, fid, "completed", "fixed", &fin)
	insertRetestRow(t, d, fid, "completed", "inconclusive", &fin)

	// All three rows visible: every one reports the finding's total of 3.
	items, _, err := d.ListFindingRetestsPage(ctx, RetestScopeAll, RetestSortQueue, false, nil, false, 1, 1000)
	if err != nil {
		t.Fatalf("ListFindingRetestsPage: %v", err)
	}
	seen := 0
	for _, it := range items {
		if it.FindingID != fid {
			continue
		}
		seen++
		if it.RetestCount != 3 {
			t.Fatalf("RetestCount=%d on a visible row, want 3", it.RetestCount)
		}
	}
	if seen != 3 {
		t.Fatalf("saw %d of this finding's retests, want 3", seen)
	}

	// Hide the inconclusive verdict: that row drops from the list, but the total
	// stays 3 on the rows that remain — the count ignores the view's filters.
	filtered, _, err := d.ListFindingRetestsPage(ctx, RetestScopeAll, RetestSortQueue, false, []string{"inconclusive"}, false, 1, 1000)
	if err != nil {
		t.Fatalf("ListFindingRetestsPage (filtered): %v", err)
	}
	kept := 0
	for _, it := range filtered {
		if it.FindingID != fid {
			continue
		}
		kept++
		if it.RetestCount != 3 {
			t.Fatalf("RetestCount=%d with a verdict hidden, want 3 (filter-independent)", it.RetestCount)
		}
	}
	if kept != 2 {
		t.Fatalf("saw %d rows after hiding inconclusive, want 2", kept)
	}
}

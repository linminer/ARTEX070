package db

import (
	"testing"
)

// TestListFindingRetestsPageSort verifies every whitelisted sort column and
// direction produces valid SQL and the expected relative ordering. It seeds
// three findings of distinct severity, runs one retest on each, then asserts the
// order among just those rows (the global list may hold others from the shared
// test DB, so assertions filter to the seeded finding ids).
func TestListFindingRetestsPageSort(t *testing.T) {
	d, highID := retestDB(t)
	ctx := t.Context()

	critID, err := d.AddFinding(0, 0, "retest-sort-crit", "test vulnerability", "critical", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	lowID, err := d.AddFinding(0, 0, "retest-sort-low", "test vulnerability", "low", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []int64{critID, lowID} {
			_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
			_, _ = d.DeleteFinding(id)
		}
	})

	// One completed retest per finding (reproduced so none flips to fixed).
	for _, id := range []int64{highID, critID, lowID} {
		runRetest(t, d, id, "reproduced", "still exploitable", "completed")
	}

	mine := map[int64]string{critID: "critical", highID: "high", lowID: "low"}

	// orderedSeverities calls the page with the given sort and returns the
	// severity of each seeded row, in the order the query returned them.
	orderedSeverities := func(sort RetestSort, asc bool) []string {
		t.Helper()
		items, _, err := d.ListFindingRetestsPage(ctx, RetestScopeAll, sort, asc, nil, false, 1, 500)
		if err != nil {
			t.Fatalf("list sort=%s asc=%v: %v", sort, asc, err)
		}
		out := []string{}
		for _, it := range items {
			if sev, ok := mine[it.FindingID]; ok {
				out = append(out, sev)
			}
		}
		return out
	}

	equal := func(got, want []string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	if got := orderedSeverities(RetestSortSeverity, false); !equal(got, []string{"critical", "high", "low"}) {
		t.Errorf("severity desc = %v, want [critical high low]", got)
	}
	if got := orderedSeverities(RetestSortSeverity, true); !equal(got, []string{"low", "high", "critical"}) {
		t.Errorf("severity asc = %v, want [low high critical]", got)
	}

	// The other sort columns need only compile to valid SQL and return all three.
	for _, sort := range []RetestSort{RetestSortStarted, RetestSortFinding, RetestSortRetest} {
		for _, asc := range []bool{true, false} {
			if got := orderedSeverities(sort, asc); len(got) != 3 {
				t.Errorf("sort=%s asc=%v returned %d of 3 seeded rows", sort, asc, len(got))
			}
		}
	}

	// Finding asc must order by ascending finding id.
	items, _, err := d.ListFindingRetestsPage(ctx, RetestScopeAll, RetestSortFinding, true, nil, false, 1, 500)
	if err != nil {
		t.Fatal(err)
	}
	var prev int64 = -1
	for _, it := range items {
		if _, ok := mine[it.FindingID]; !ok {
			continue
		}
		if prev >= 0 && it.FindingID < prev {
			t.Errorf("finding asc not ascending: %d after %d", it.FindingID, prev)
		}
		prev = it.FindingID
	}
}

// TestListFindingRetestsPageOpenFindings verifies the openFindings filter hides
// retests of remediated findings (status fixed/resolved) while keeping those of
// still-open findings. It seeds two findings — one left open, one each for the
// fixed and resolved dispositions — runs one retest on each, then asserts which
// seeded rows appear with the filter off versus on. Assertions filter to the
// seeded finding ids, since the shared test DB may hold unrelated rows.
func TestListFindingRetestsPageOpenFindings(t *testing.T) {
	d, openID := retestDB(t) // retestDB's finding stays open (status pending)
	ctx := t.Context()

	fixedID, err := d.AddFinding(0, 0, "retest-open-fixed", "test vulnerability", "high", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	resolvedID, err := d.AddFinding(0, 0, "retest-open-resolved", "test vulnerability", "high", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []int64{fixedID, resolvedID} {
			_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
			_, _ = d.DeleteFinding(id)
		}
	})

	// One reproduced retest per finding, so the row's own verdict never hides it —
	// the only thing that moves these rows is the finding-status filter.
	for _, id := range []int64{openID, fixedID, resolvedID} {
		runRetest(t, d, id, "reproduced", "still exploitable", "completed")
	}
	if _, err := d.SetFindingStatus(fixedID, FindingFixed); err != nil {
		t.Fatalf("set fixed: %v", err)
	}
	if _, err := d.SetFindingStatus(resolvedID, FindingResolved); err != nil {
		t.Fatalf("set resolved: %v", err)
	}

	mine := map[int64]bool{openID: true, fixedID: true, resolvedID: true}
	seededPresent := func(openFindings bool) map[int64]bool {
		t.Helper()
		items, _, err := d.ListFindingRetestsPage(ctx, RetestScopeAll, RetestSortQueue, false, nil, openFindings, 1, 500)
		if err != nil {
			t.Fatalf("list openFindings=%v: %v", openFindings, err)
		}
		got := map[int64]bool{}
		for _, it := range items {
			if mine[it.FindingID] {
				got[it.FindingID] = true
			}
		}
		return got
	}

	// Filter off: all three seeded rows present.
	if got := seededPresent(false); !got[openID] || !got[fixedID] || !got[resolvedID] {
		t.Errorf("openFindings=false: want all three seeded rows, got %v", got)
	}
	// Filter on: only the open finding's retest survives; fixed and resolved drop.
	got := seededPresent(true)
	if !got[openID] {
		t.Errorf("openFindings=true: open finding's retest should remain, got %v", got)
	}
	if got[fixedID] {
		t.Errorf("openFindings=true: fixed finding's retest should be hidden")
	}
	if got[resolvedID] {
		t.Errorf("openFindings=true: resolved finding's retest should be hidden")
	}
}

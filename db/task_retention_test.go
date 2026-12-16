package db

import "testing"

// TestTasksEligibleForAutoArchive checks the auto-archive pre-filter: only
// terminal, aged-past-the-window, unpinned, not-already-archived tasks are
// returned. Membership assertions (not exact-set) keep it robust against any
// other rows the shared test DB may hold.
func TestTasksEligibleForAutoArchive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	mk := func(desc string) int64 {
		tk, err := d.CreateTask(desc, "goal", nil, 0, 0)
		if err != nil {
			t.Fatalf("CreateTask(%s): %v", desc, err)
		}
		return tk.ID
	}
	exec := func(q string, args ...any) {
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	aged := mk("aged terminal")       // eligible
	recent := mk("recent terminal")   // too new
	pinned := mk("aged but pinned")   // excluded (pinned)
	running := mk("aged but running") // excluded (not terminal)

	// aged: done, completed long ago so it sorts first regardless of other rows.
	exec(`UPDATE tasks SET status='done', completed_at=now()-make_interval(days => 3650) WHERE id=$1`, aged)
	// recent: done but completed just now.
	exec(`UPDATE tasks SET status='done', completed_at=now() WHERE id=$1`, recent)
	// pinned: aged terminal but pinned → must be skipped.
	exec(`UPDATE tasks SET status='done', completed_at=now()-make_interval(days => 3650), pinned_at=now() WHERE id=$1`, pinned)
	// running: aged wall-clock but non-terminal, no completed_at.
	exec(`UPDATE tasks SET status='running', completed_at=NULL WHERE id=$1`, running)

	ids, err := d.TasksEligibleForAutoArchive(7, 1000)
	if err != nil {
		t.Fatal(err)
	}
	has := func(id int64) bool {
		for _, v := range ids {
			if v == id {
				return true
			}
		}
		return false
	}
	if !has(aged) {
		t.Errorf("aged terminal task %d should be eligible; got %v", aged, ids)
	}
	for name, id := range map[string]int64{"recent": recent, "pinned": pinned, "running": running} {
		if has(id) {
			t.Errorf("%s task %d must not be eligible; got %v", name, id, ids)
		}
	}

	// days < 1 disables the sweep entirely.
	if got, err := d.TasksEligibleForAutoArchive(0, 1000); err != nil || got != nil {
		t.Fatalf("days=0 should return (nil,nil); got (%v,%v)", got, err)
	}
}

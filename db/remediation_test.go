package db

import (
	"strings"
	"testing"
)

func seedRemFinding(t *testing.T, d *DB, taskID, explorationID int64, vulnclass, name, severity, report string) int64 {
	t.Helper()
	es := d.Exploration(explorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": name}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(taskID, nodeID, vulnclass, name, severity, "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if report != "" {
		// Setting report recomputes the generated remediation column.
		if _, err := d.Exec(`UPDATE findings SET report=$1 WHERE id=$2`, report, fid); err != nil {
			t.Fatal(err)
		}
	}
	return fid
}

func TestRemediationWorklist(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("rem test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	const rem = "## Overview\n\nx\n\n## Remediation\n\n1. Revoke now.\n2. Rotate keys.\n\n### Verify\n\nre-run\n\n## References\n\n- CWE"
	hi := seedRemFinding(t, d, tk.ID, tk.ExplorationID, "RCE", "command injection", "high", rem)
	crit := seedRemFinding(t, d, tk.ID, tk.ExplorationID, "working credential", "leaked creds", "critical", rem)
	// No remediation section -> excluded from the worklist.
	_ = seedRemFinding(t, d, tk.ID, tk.ExplorationID, "XSS", "reflected", "low", "## Overview\n\nno fix section here")
	med := seedRemFinding(t, d, tk.ID, tk.ExplorationID, "CORS misconfiguration", "cors", "medium", rem)

	items, err := d.RemediationWorklist()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("want 3 items (only findings with remediation), got %d", len(items))
	}
	// Ordered by severity: critical, high, medium.
	if items[0].ID != crit || items[1].ID != hi || items[2].ID != med {
		t.Errorf("severity order = %d,%d,%d; want %d,%d,%d", items[0].ID, items[1].ID, items[2].ID, crit, hi, med)
	}
	// Remediation body: heading stripped, deeper sub-heading kept, next section excluded.
	r := items[0].Remediation
	if !strings.HasPrefix(r, "1. Revoke now.") {
		t.Errorf("remediation should start at the list, got %q", r)
	}
	if !strings.Contains(r, "### Verify") {
		t.Errorf("remediation should keep the deeper sub-heading, got %q", r)
	}
	if strings.Contains(r, "References") || strings.Contains(r, "CWE") {
		t.Errorf("remediation leaked the next section, got %q", r)
	}
	// Categories are derived (the creds finding is working_credentials).
	if len(items[1].Categories) == 0 {
		t.Errorf("expected categories on the rce finding")
	}
	found := false
	for _, c := range items[0].Categories {
		if c == "working_credentials" {
			found = true
		}
	}
	if !found {
		t.Errorf("creds finding should carry working_credentials category, got %v", items[0].Categories)
	}
}

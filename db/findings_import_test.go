package db

import (
	"strings"
	"testing"
)

// TestImportFindingsPersistsWAFIR verifies that a WAFIR rule carried on an imported
// finding is persisted in the same transaction and linked to the newly created
// finding, and that the rules counter reflects it. A finding without a rule imports
// without one.
func TestImportFindingsPersistsWAFIR(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("import-wafir-holder", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	// Imported findings are not cascaded by DeleteTask (node_id is NULL), so clean
	// them explicitly by their source ref; their wafir_rules rows cascade on delete.
	// Pre-clear too, so a re-run against a reused throwaway pg starts from a clean
	// dedup slate.
	clearImported := func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE imported_from IN ('ARTEX-F-900001','ARTEX-F-900002')`)
	}
	clearImported()
	t.Cleanup(func() {
		clearImported()
		_ = d.DeleteTask(taskID)
	})

	items := []ImportedFinding{
		{
			SourceRef:        "ARTEX-F-900001",
			VulnClass:        "sql injection",
			Name:             "SQLi with rule",
			Severity:         "high",
			Summary:          "carries a rule",
			Status:           FindingConfirmed,
			WAFIRRuleID:      "wafir-import000001",
			WAFIRClass:       "sqli",
			WAFIRStatus:      WAFIRStatusValidated,
			WAFIRValidated:   true,
			WAFIRTrafficHash: "sha256:" + strings.Repeat("b", 64),
			WAFIRModel:       "imported",
			WAFIRDocument:    `{"id":"wafir-import000001"}`,
		},
		{
			SourceRef: "ARTEX-F-900002",
			VulnClass: "broken access control",
			Name:      "IDOR without rule",
			Severity:  "medium",
			Summary:   "no rule",
			Status:    FindingPending,
		},
	}

	res, err := d.ImportFindings(t.Context(), taskID, items)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if res.Imported != 2 {
		t.Fatalf("imported = %d, want 2", res.Imported)
	}
	if res.WAFIRRules != 1 {
		t.Fatalf("wafir rules persisted = %d, want 1", res.WAFIRRules)
	}

	// The rule is linked to the first created finding and is live.
	firstID := res.IDs[0]
	live, err := d.WAFIRRulesForFinding(firstID)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 {
		t.Fatalf("live rules on imported finding = %d, want 1", len(live))
	}
	if live[0].ID != "wafir-import000001" || live[0].Class != "sqli" || !live[0].Validated {
		t.Fatalf("persisted rule = %+v", live[0])
	}

	// Re-importing the same file is idempotent: the finding is deduped by SourceRef,
	// so no second rule is inserted.
	res2, err := d.ImportFindings(t.Context(), taskID, items)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Imported != 0 || res2.WAFIRRules != 0 {
		t.Fatalf("re-import not idempotent: imported=%d wafir=%d", res2.Imported, res2.WAFIRRules)
	}
}

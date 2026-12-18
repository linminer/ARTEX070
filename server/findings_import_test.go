package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newImportServer builds a Server wired to the shared test database with a
// task-capable Manager, as importFindings needs (it calls CreateTaskWithOptions
// and ImportFindings).
func newImportServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	t.Cleanup(func() { pg.Close() })
	return s, pg
}

var importTestSeq atomic.Int64

// uniqueRef returns a source reference unlikely to collide with another test's
// rows in the shared database, so the dedup test is deterministic.
func uniqueRef() string {
	return fmt.Sprintf("ARTEX-F-TEST-%d-%d", time.Now().UnixNano(), importTestSeq.Add(1))
}

// summaryDoc builds a minimal valid "Vulnerability Findings Summary Report" with
// one finding per ref (empty ref = a finding with no **Reference** bullet).
func summaryDoc(refs ...string) string {
	var b bytes.Buffer
	b.WriteString("# Vulnerability Findings Summary Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: 2026-12-14 17:50:13\n- **Total findings**: %d\n\n", len(refs))
	b.WriteString("## Summary\n\n| Severity | Count |\n| --- | --- |\n| High | 1 |\n\n")
	b.WriteString("## Vulnerability Details\n\n")
	for i, ref := range refs {
		fmt.Fprintf(&b, "### %d. [HIGH] finding %d\n\n", i+1, i+1)
		if ref != "" {
			fmt.Fprintf(&b, "- **Reference**: %s\n", ref)
		}
		b.WriteString("- **Class**: test class\n- **Status**: confirmed\n- **PoE level**: 2\n- **Verification**: Verified\n\n")
		b.WriteString("A summary sentence.\n\n")
		b.WriteString("**Evidence:**\n\n```\nGET /x\n```\n\n")
		b.WriteString("**Detailed report:**\n\n## Overview\n\nBody.\n\n---\n\n")
	}
	return b.String()
}

type namedFile struct{ name, content string }

func importRequest(t *testing.T, files ...namedFile) *http.Request {
	t.Helper()
	return importRequestScoped(t, 0, files...)
}

// importRequestScoped is importRequest with an optional company_id form field
// (0 = omit it, i.e. an unassigned import).
func importRequestScoped(t *testing.T, companyID int64, files ...namedFile) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, f := range files {
		fw, err := mw.CreateFormFile("file", f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(fw, f.content); err != nil {
			t.Fatal(err)
		}
	}
	if companyID > 0 {
		if err := mw.WriteField("company_id", fmt.Sprintf("%d", companyID)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/exploration/findings/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func doImport(t *testing.T, s *Server, files ...namedFile) (int, importFindingsResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.importFindings(rec, importRequest(t, files...))
	var resp importFindingsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec.Code, resp
}

func cleanupTask(t *testing.T, pg *db.DB, taskID int64) {
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM finding_status_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, taskID)
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
	})
}

func TestImportFindingsCreatesTaskAndFindings(t *testing.T) {
	s, pg := newImportServer(t)
	ref := uniqueRef()
	doc := summaryDoc(ref, "") // one referenced + one unreferenced finding

	code, resp := doImport(t, s,
		namedFile{"my-export.md", doc},
		namedFile{"attack-paths.md", "## 1. critical path — 2 hop(s)\n\nnot a summary\n"},
	)
	if code != http.StatusOK {
		t.Fatalf("status = %d, body = %+v", code, resp)
	}
	cleanupTask(t, pg, resp.TaskID)

	if resp.Imported != 2 {
		t.Errorf("imported = %d, want 2", resp.Imported)
	}
	if resp.Files != 1 {
		t.Errorf("files = %d, want 1 (one summary report parsed)", resp.Files)
	}
	if len(resp.Rejected) != 1 {
		t.Errorf("rejected = %v, want the attack-paths file", resp.Rejected)
	}
	if resp.TaskName != "Imported — my-export" {
		t.Errorf("task name = %q", resp.TaskName)
	}

	// The findings exist under the new task with the parsed fields and provenance.
	rows, err := pg.Query(`SELECT vulnclass, severity, status, poe_level, verification_status, report, imported_from, worker FROM findings WHERE task_id=$1 ORDER BY id`, resp.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got int
	sawRef := false
	for rows.Next() {
		var vulnclass, severity, status, verif, report, importedFrom, worker string
		var poe int
		if err := rows.Scan(&vulnclass, &severity, &status, &poe, &verif, &report, &importedFrom, &worker); err != nil {
			t.Fatal(err)
		}
		got++
		if severity != "high" || status != db.FindingConfirmed || poe != 2 || verif != db.VerificationVerified {
			t.Errorf("finding fields wrong: sev=%s status=%s poe=%d verif=%s", severity, status, poe, verif)
		}
		if worker != "import" {
			t.Errorf("worker = %q, want import", worker)
		}
		if report == "" {
			t.Errorf("detailed report not stored")
		}
		if importedFrom == ref {
			sawRef = true
		}
	}
	if got != 2 {
		t.Errorf("found %d findings under the task, want 2", got)
	}
	if !sawRef {
		t.Errorf("imported_from provenance not stored for %s", ref)
	}
}

func TestImportFindingsDedup(t *testing.T) {
	s, pg := newImportServer(t)
	r1, r2 := uniqueRef(), uniqueRef()
	doc := summaryDoc(r1, r2) // both findings referenced

	code, first := doImport(t, s, namedFile{"export.md", doc})
	if code != http.StatusOK {
		t.Fatalf("first import status = %d", code)
	}
	cleanupTask(t, pg, first.TaskID)
	if first.Imported != 2 || first.Skipped != 0 {
		t.Fatalf("first import: imported=%d skipped=%d, want 2/0", first.Imported, first.Skipped)
	}

	// Re-importing the same file skips both as already-imported.
	code, second := doImport(t, s, namedFile{"export.md", doc})
	if code != http.StatusOK {
		t.Fatalf("second import status = %d", code)
	}
	cleanupTask(t, pg, second.TaskID)
	if second.Imported != 0 || second.Skipped != 2 {
		t.Errorf("second import: imported=%d skipped=%d, want 0/2", second.Imported, second.Skipped)
	}
}

func TestImportFindingsRejectsNonSummary(t *testing.T) {
	s, _ := newImportServer(t)
	code, resp := doImport(t, s, namedFile{"remediation.md", "## some finding (ARTEX-F-000001)\n\nnot a summary report\n"})
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; resp=%+v", code, resp)
	}
}

func TestImportFindingsNoFiles(t *testing.T) {
	s, _ := newImportServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/exploration/findings/import", bytes.NewReader(nil))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=none")
	s.importFindings(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// TestImportFindingsScopesToCompany verifies an import with a company_id attributes
// the holder task to that company (a task_scope company row), which is what makes the
// assetless imported findings appear in that company's scoped Findings view.
func TestImportFindingsScopesToCompany(t *testing.T) {
	s, pg := newImportServer(t)
	companyID, _, err := pg.Companies().UpsertCompany(fmt.Sprintf("Import Co %d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(companyID) })

	rec := httptest.NewRecorder()
	s.importFindings(rec, importRequestScoped(t, companyID, namedFile{"export.md", summaryDoc(uniqueRef())}))
	var resp importFindingsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%+v", rec.Code, resp)
	}
	cleanupTask(t, pg, resp.TaskID)

	if resp.CompanyID != companyID {
		t.Errorf("response company_id = %d, want %d", resp.CompanyID, companyID)
	}
	var scoped bool
	if err := pg.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2)`,
		resp.TaskID, companyID).Scan(&scoped); err != nil {
		t.Fatal(err)
	}
	if !scoped {
		t.Errorf("no task_scope company row for task %d company %d", resp.TaskID, companyID)
	}
}

// TestImportFindingsUnknownCompany rejects an import scoped to a non-existent company
// (and, because task creation is one transaction, leaves no orphan holder task).
func TestImportFindingsUnknownCompany(t *testing.T) {
	s, _ := newImportServer(t)
	rec := httptest.NewRecorder()
	s.importFindings(rec, importRequestScoped(t, 999999999, namedFile{"export.md", summaryDoc(uniqueRef())}))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for an unknown company", rec.Code)
	}
}

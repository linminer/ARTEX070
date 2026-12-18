package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// Import limits. The largest real-world summary export seen is ~2.3 MiB; 25 MiB
// per file and 64 MiB per request leave generous headroom while bounding memory.
const (
	maxImportFileBytes  = 25 << 20
	maxImportTotalBytes = 64 << 20
)

type importFindingsResponse struct {
	TaskID    int64    `json:"task_id"`
	TaskName  string   `json:"task_name"`
	CompanyID int64    `json:"company_id,omitempty"` // the company the holder task was scoped to, 0 = unassigned
	Files     int      `json:"files"`                // summary reports parsed
	Imported  int      `json:"imported"`             // findings created
	Skipped   int      `json:"skipped"`              // findings skipped as already-imported duplicates
	Rejected  []string `json:"rejected,omitempty"`   // filenames that were not findings-summary exports
	Warnings  []string `json:"warnings,omitempty"`   // non-fatal per-block parse warnings
}

// importFindings ingests one or more exported "Vulnerability Findings Summary
// Report" .md files from another ARTEX instance, creating a new task to hold
// their findings. POST /api/exploration/findings/import, multipart field
// "file" (repeatable). Files that are not findings-summary exports (attack-
// paths, remediation, unrelated docs) are rejected individually and listed in
// the response; the import proceeds with whatever parsed.
func (s *Server) importFindings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxImportTotalBytes+(1<<20))
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "the upload is too large")
			return
		}
		writeErr(w, 400, "failed to parse the upload: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()

	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "no files uploaded (form field \"file\")")
		return
	}

	var (
		items    []db.ImportedFinding
		rejected []string
		warnings []string
		names    []string
		total    int64
	)
	for _, hdr := range files {
		total += hdr.Size
		if total > maxImportTotalBytes {
			writeErr(w, http.StatusRequestEntityTooLarge, "the upload is too large")
			return
		}
		name := filepath.Base(hdr.Filename)
		if hdr.Size > maxImportFileBytes {
			rejected = append(rejected, name+" (too large)")
			continue
		}
		f, err := hdr.Open()
		if err != nil {
			writeErr(w, 500, "failed to read "+name+": "+err.Error())
			return
		}
		data, err := io.ReadAll(io.LimitReader(f, maxImportFileBytes+1))
		_ = f.Close()
		if err != nil {
			writeErr(w, 500, "failed to read "+name+": "+err.Error())
			return
		}
		imp, err := report.ParseFindingsSummary(string(data))
		if err != nil {
			rejected = append(rejected, name)
			continue
		}
		names = append(names, name)
		for _, wmsg := range imp.Warnings {
			warnings = append(warnings, name+": "+wmsg)
		}
		for _, pf := range imp.Findings {
			items = append(items, toImportedFinding(pf))
		}
	}

	if len(items) == 0 {
		msg := "no findings were parsed from the upload"
		if len(rejected) > 0 {
			msg = "no importable findings — these are not Vulnerability Findings Summary Report exports: " + strings.Join(rejected, ", ")
		}
		writeErr(w, 400, msg)
		return
	}

	// Optional target company: attribute the holder task — and so its imported
	// findings — to a company, so they appear in that company's scoped Findings
	// view rather than only the unassigned/all view. Absent or empty = unassigned,
	// exactly as before.
	var companyIDs []int64
	if v := strings.TrimSpace(r.FormValue("company_id")); v != "" {
		cid, perr := strconv.ParseInt(v, 10, 64)
		if perr != nil || cid <= 0 {
			writeErr(w, 400, "invalid company_id")
			return
		}
		companyIDs = []int64{cid}
	}

	desc := importTaskName(names)
	coverageOff := false
	// The holder task never runs an agent, so its company scope must not raise a
	// target-approval gate (the default is ON for a scoped task); force it off.
	gateOff := false
	task, err := s.m.CreateTaskWithOptions(desc, "", db.TaskCreateOptions{
		Name:            desc,
		CoverageEnabled: &coverageOff,
		CompanyIDs:      companyIDs,
		TargetGate:      &gateOff,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "the selected company does not exist")
			return
		}
		writeErr(w, 500, "failed to create the import task: "+err.Error())
		return
	}
	// taskFromPG formats the numeric id as a decimal string; parse it back for
	// the findings insert, which keys on the BIGINT task id.
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		writeErr(w, 500, "unexpected task id: "+task.ID)
		return
	}
	res, err := s.m.pg.ImportFindings(r.Context(), taskID, items)
	if err != nil {
		writeErr(w, 500, "failed to import findings: "+err.Error())
		return
	}

	var companyID int64
	if len(companyIDs) > 0 {
		companyID = companyIDs[0]
	}
	writeJSON(w, 200, importFindingsResponse{
		TaskID:    taskID,
		TaskName:  desc,
		CompanyID: companyID,
		Files:     len(names),
		Imported:  res.Imported,
		Skipped:   res.Skipped,
		Rejected:  rejected,
		Warnings:  warnings,
	})
}

// toImportedFinding translates a parsed finding into the db insert struct.
func toImportedFinding(pf report.ParsedFinding) db.ImportedFinding {
	return db.ImportedFinding{
		SourceRef:           pf.SourceRef,
		VulnClass:           pf.VulnClass,
		Name:                pf.Name,
		Severity:            pf.Severity,
		Summary:             pf.Summary,
		Evidence:            pf.Evidence,
		Status:              pf.Status,
		ReportState:         pf.ReportState,
		PoELevel:            pf.PoELevel,
		VerificationStatus:  pf.VerificationStatus,
		VerificationNote:    pf.VerificationNote,
		ConfidenceRationale: pf.ConfidenceRationale,
		Counterevidence:     pf.Counterevidence,
		Report:              pf.Report,
	}
}

// importTaskName names the holder task after the uploaded file(s).
func importTaskName(names []string) string {
	switch len(names) {
	case 0:
		return "Imported findings"
	case 1:
		return "Imported — " + strings.TrimSuffix(names[0], ".md")
	default:
		return fmt.Sprintf("Imported — %d files", len(names))
	}
}

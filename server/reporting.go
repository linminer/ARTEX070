package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// registerReporting wires the executive Reporting page's read-only data endpoint.
func (s *Server) registerReporting(mux *apiMux) {
	s.handle(mux, "GET /api/reporting/overview", perm.Authenticated, s.reportingOverview)
}

// reportingOverview returns findings/fixes activity aggregated over a time window.
//
// Query params:
//
//	days   int    lookback window in days (default 90, min 1, max 1825). Ignored if from/to given.
//	from   RFC3339 or YYYY-MM-DD   explicit window start (optional)
//	to     RFC3339 or YYYY-MM-DD   explicit window end (optional; default now)
//	bucket day|week|month          series granularity (default: chosen from the window length)
func (s *Server) reportingOverview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := time.Now().UTC()

	end := now
	if v := q.Get("to"); v != "" {
		if t, ok := parseReportTime(v); ok {
			end = t
		}
	}

	var start time.Time
	if v := q.Get("from"); v != "" {
		if t, ok := parseReportTime(v); ok {
			start = t
		}
	}
	if start.IsZero() {
		days := 90
		if v := q.Get("days"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 1825 {
				days = n
			}
		}
		start = end.AddDate(0, 0, -days)
	}

	bucket := q.Get("bucket")
	switch bucket {
	case "day", "week", "month":
		// explicit
	default:
		// Auto: keep the series to a readable number of points.
		span := end.Sub(start)
		switch {
		case span <= 32*24*time.Hour:
			bucket = "day"
		case span <= 180*24*time.Hour:
			bucket = "week"
		default:
			bucket = "month"
		}
	}

	ov, err := s.m.pg.ReportingOverview(r.Context(), start, end, bucket)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ov)
}

// parseReportTime accepts RFC3339 or a plain YYYY-MM-DD date (interpreted as UTC midnight).
func parseReportTime(v string) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

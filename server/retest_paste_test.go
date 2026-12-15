package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// extractFindingRefs is a pure scan of pasted text: it pulls ARTEX-F- codes and
// bare numbers out of arbitrary surrounding text, de-duplicated case-insensitively
// in first-seen order, without splitting a ref code's numeric suffix into a second
// token.
func TestExtractFindingRefs(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"codes and bare numbers in order, deduped", "ARTEX-F-000123, 161, ARTEX-F-000123, 42", []string{"ARTEX-F-000123", "161", "42"}},
		{"ref code is case-insensitively deduped", "artex-f-7 ARTEX-F-7", []string{"artex-f-7"}},
		{"ref code is not also emitted as a bare number", "ARTEX-F-000123", []string{"ARTEX-F-000123"}},
		{"pulls refs out of messy surrounding text", "hi\nARTEX-F-99\nrow: 100\n", []string{"ARTEX-F-99", "100"}},
		{"no references", "no ids here", []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractFindingRefs(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("extractFindingRefs(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// The batch launch validates the request before touching the database: malformed
// JSON, over-long notes and an empty (or all-non-positive) id list are client
// errors. A well-formed request then reaches the DB guard, which 503s with no DB.
func TestBatchStartRetestsValidation(t *testing.T) {
	s := &Server{m: &Manager{}}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", `{`, http.StatusBadRequest},
		{"empty ids", `{"finding_ids":[]}`, http.StatusBadRequest},
		{"non-positive ids", `{"finding_ids":[0,-3]}`, http.StatusBadRequest},
		{"notes too long", `{"finding_ids":[1],"notes":"` + strings.Repeat("x", 4001) + `"}`, http.StatusBadRequest},
		{"valid request, no DB", `{"finding_ids":[1]}`, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/retests/batch", strings.NewReader(tc.body))
			s.batchStartRetests(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

// The resolve endpoint decodes before touching the database, so malformed JSON is a
// client error and a well-formed request reaches the DB guard (503 with no DB).
func TestResolveRetestRefsValidation(t *testing.T) {
	s := &Server{m: &Manager{}}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", `{`, http.StatusBadRequest},
		{"valid request, no DB", `{"text":"ARTEX-F-1"}`, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/retests/resolve", strings.NewReader(tc.body))
			s.resolveRetestRefs(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

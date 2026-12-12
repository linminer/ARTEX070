package db

import (
	"fmt"
	"testing"
)

// TestFindingRefCode locks the Go helper to the same format as the SQL generated
// column findings.ref_code ('ARTEX-F-' || lpad(id::text, 6, '0')): zero-padded to
// six digits, growing past that for larger ids.
func TestFindingRefCode(t *testing.T) {
	cases := []struct {
		id   int64
		want string
	}{
		{1, "ARTEX-F-000001"},
		{123, "ARTEX-F-000123"},
		{999999, "ARTEX-F-999999"},
		{1000000, "ARTEX-F-1000000"},
	}
	for _, c := range cases {
		if got := FindingRefCode(c.id); got != c.want {
			t.Errorf("FindingRefCode(%d) = %q, want %q", c.id, got, c.want)
		}
		// Mirror the SQL lpad semantics directly as a cross-check.
		if want := "ARTEX-F-" + lpad(fmt.Sprint(c.id), 6); FindingRefCode(c.id) != want {
			t.Errorf("FindingRefCode(%d) = %q, want %q (lpad mirror)", c.id, FindingRefCode(c.id), want)
		}
	}
}

// lpad mirrors Postgres lpad(s, n, '0') for the ref-code test only.
func lpad(s string, n int) string {
	for len(s) < n {
		s = "0" + s
	}
	return s
}

package server

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// truncateForContext caps the proof-traffic head/body text surfaced to the
// retester. The tricky case is a byte cap landing inside a multi-byte rune: the
// result must stay valid UTF-8 so it serializes cleanly into the tool payload.
func TestTruncateForContext(t *testing.T) {
	if got := truncateForContext("hello", 10); got != "hello" {
		t.Fatalf("under cap should be unchanged, got %q", got)
	}
	if got := truncateForContext("", 10); got != "" {
		t.Fatalf("empty should stay empty, got %q", got)
	}
	if got := truncateForContext("exactly-ten", len("exactly-ten")); got != "exactly-ten" {
		t.Fatalf("at cap should be unchanged, got %q", got)
	}

	long := strings.Repeat("a", 100)
	got := truncateForContext(long, 10)
	if !strings.HasPrefix(got, strings.Repeat("a", 10)) {
		t.Fatalf("over cap should keep the first 10 bytes, got %q", got)
	}
	if !strings.Contains(got, "truncated") {
		t.Fatalf("over cap should carry a truncation marker, got %q", got)
	}

	// "é" is two bytes; a cap of 5 lands in the middle of the third rune. The
	// partial trailing rune must be dropped, not emitted as invalid UTF-8.
	multibyte := strings.Repeat("é", 10) // 20 bytes
	got = truncateForContext(multibyte, 5)
	if !utf8.ValidString(got) {
		t.Fatalf("mid-rune truncation produced invalid UTF-8: %q", got)
	}
	if !strings.HasPrefix(got, "éé") {
		t.Fatalf("mid-rune truncation should keep the two whole runes, got %q", got)
	}
}

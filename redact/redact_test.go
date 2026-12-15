package redact

import (
	"regexp"
	"strings"
	"testing"
)

// Every pseudonym the package emits must match one of these shapes, so a leak of
// an un-redacted identifier shows up as a shape mismatch in the tests below.
var (
	hostShape  = regexp.MustCompile(`^host-[0-9a-f]{8}$`)
	ipShape    = regexp.MustCompile(`^ip-[0-9a-f]{8}$`)
	emailShape = regexp.MustCompile(`^user-[0-9a-f]{8}@redacted\.invalid$`)
	urlShape   = regexp.MustCompile(`^url-[0-9a-f]{8}$`)
)

func TestHostDeterministicAndConsistent(t *testing.T) {
	r := New("seed-1")
	a := r.Host("api.example.com")
	b := r.Host("api.example.com")
	if a != b {
		t.Fatalf("same host mapped to different labels: %q vs %q", a, b)
	}
	if !hostShape.MatchString(a) {
		t.Fatalf("host label has wrong shape: %q", a)
	}
	// Distinct hosts must map to distinct labels so relationships stay legible.
	if other := r.Host("db.example.com"); other == a {
		t.Fatalf("distinct hosts collided: both %q", a)
	}
	// A second Redactor with the same seed reproduces the mapping.
	if same := New("seed-1").Host("api.example.com"); same != a {
		t.Fatalf("same seed produced different label: %q vs %q", same, a)
	}
	// A different seed must change the mapping.
	if diff := New("seed-2").Host("api.example.com"); diff == a {
		t.Fatalf("different seed produced the same label: %q", diff)
	}
}

func TestHostNormalization(t *testing.T) {
	r := New("s")
	base := r.Host("api.example.com")
	for _, variant := range []string{"API.EXAMPLE.COM", "  api.example.com  ", "api.example.com."} {
		if got := r.Host(variant); got != base {
			t.Errorf("Host(%q) = %q, want %q (normalization)", variant, got, base)
		}
	}
}

func TestHostIPLiteralRoutesToIP(t *testing.T) {
	r := New("s")
	// An IP written where a host is expected must mask as an IP, consistently
	// with the same value handed to IP directly.
	if r.Host("10.0.0.5") != r.IP("10.0.0.5") {
		t.Fatalf("Host and IP disagree on an IP literal")
	}
	if !ipShape.MatchString(r.Host("10.0.0.5")) {
		t.Fatalf("IP literal via Host has wrong shape: %q", r.Host("10.0.0.5"))
	}
}

func TestIP(t *testing.T) {
	r := New("s")
	v4 := r.IP("192.168.1.10")
	if !ipShape.MatchString(v4) {
		t.Fatalf("ipv4 label wrong shape: %q", v4)
	}
	if r.IP("192.168.1.10") != v4 {
		t.Fatalf("ipv4 not consistent")
	}
	if r.IP("192.168.1.11") == v4 {
		t.Fatalf("distinct ipv4 collided")
	}
	// Canonicalization: equivalent spellings of an IPv6 map together.
	if r.IP("2001:db8::1") != r.IP("2001:0db8:0000:0000:0000:0000:0000:0001") {
		t.Fatalf("equivalent IPv6 spellings mapped differently")
	}
	if !ipShape.MatchString(r.IP("2001:db8::1")) {
		t.Fatalf("ipv6 label wrong shape: %q", r.IP("2001:db8::1"))
	}
}

func TestEmail(t *testing.T) {
	r := New("s")
	e := r.Email("Alice@Corp.com")
	if !emailShape.MatchString(e) {
		t.Fatalf("email label wrong shape: %q", e)
	}
	// Case-insensitive consistency.
	if r.Email("alice@corp.com") != e {
		t.Fatalf("email not normalized/consistent")
	}
	if r.Email("bob@corp.com") == e {
		t.Fatalf("distinct emails collided")
	}
	if strings.Contains(e, "corp.com") || strings.Contains(e, "alice") {
		t.Fatalf("email label leaked the original: %q", e)
	}
}

func TestURL(t *testing.T) {
	r := New("s")
	got := r.URL("https://admin.example.com:8443/users/42?token=secret#frag")
	if strings.Contains(got, "example.com") {
		t.Fatalf("URL leaked host: %q", got)
	}
	if !strings.HasPrefix(got, "https://host-") {
		t.Fatalf("URL did not keep scheme / mask host: %q", got)
	}
	if !strings.Contains(got, ":8443") {
		t.Fatalf("URL dropped the port: %q", got)
	}
	// The host component must match the bare-host mapping, so a URL and a bare
	// hostname for the same host stay linked.
	if !strings.Contains(got, r.Host("admin.example.com")) {
		t.Fatalf("URL host does not match bare Host() mapping: %q", got)
	}
	// Userinfo must never survive.
	withUser := r.URL("http://user:pass@secret.example.com/")
	if strings.Contains(withUser, "user") || strings.Contains(withUser, "pass") || strings.Contains(withUser, "example.com") {
		t.Fatalf("URL leaked userinfo/host: %q", withUser)
	}
}

// TestURLMalformedEscapeNoRecursion is a regression test for the redacted-mode
// crash: a run the scanner matches as a URL but that net/url refuses to parse a
// host for (an invalid %-escape, ubiquitous in injection-payload evidence) used
// to send URL back into Text and recurse without bound, overflowing the stack
// and killing the process. It must now terminate and mask the run opaquely,
// through both the direct URL entry point and embedded in free text, and stay
// idempotent. If the recursion regresses, this test crashes the whole `go test`
// run with a stack-overflow fatal error rather than failing cleanly — that is
// the signal.
func TestURLMalformedEscapeNoRecursion(t *testing.T) {
	r := New("seed-x")
	// An invalid %-escape in the PATH makes url.Parse return an error, which is
	// exactly the run the scanner matched as a URL — the crash trigger. (A bad
	// escape in the query string is tolerated by net/url and parses normally, so
	// it never reaches this fallback and is not a crash risk.)
	for _, bad := range []string{
		"http://x/%zz",
		"https://evil.test/login/%",
		"http://10.0.0.5/path%GG/../%",
	} {
		got := r.URL(bad)
		if !urlShape.MatchString(got) {
			t.Fatalf("malformed URL %q not masked to a url- pseudonym: %q", bad, got)
		}
		// Same input -> same pseudonym (deterministic), and masking the output
		// again is a no-op (idempotent), so Text never diverges on re-scrub.
		if again := r.URL(bad); again != got {
			t.Fatalf("malformed URL mask not deterministic: %q vs %q", got, again)
		}
		if remask := r.URL(got); remask != got {
			t.Fatalf("url- pseudonym not idempotent under URL: %q -> %q", got, remask)
		}
	}

	// Embedded in free text: Text dispatches the run to URL, which must mask it
	// without recursing, leave the surrounding prose intact, and stay idempotent.
	// The %ZZ escape is invalid, so net/url refuses a host and the fallback fires.
	in := "payload fired at https://victim.test/q=%ZZ-OR-1=1 during the run"
	out := r.Text(in)
	if strings.Contains(out, "victim.test") {
		t.Fatalf("Text leaked the malformed-URL host: %q", out)
	}
	if !urlShape.MatchString(strings.TrimSuffix(strings.TrimPrefix(out, "payload fired at "), " during the run")) {
		t.Fatalf("Text did not mask the malformed URL to a url- pseudonym: %q", out)
	}
	if !strings.HasPrefix(out, "payload fired at ") || !strings.HasSuffix(out, " during the run") {
		t.Fatalf("Text mangled the surrounding prose: %q", out)
	}
	if twice := r.Text(out); twice != out {
		t.Fatalf("Text not idempotent on malformed-URL input: %q vs %q", out, twice)
	}
}

func TestTextScrubsEveryFieldType(t *testing.T) {
	r := New("s")
	in := "SQLi at https://shop.example.com/cart found by scanner; " +
		"pivoted to 10.0.0.5 and host db.internal.corp; contact ops@example.org for retest."
	out := r.Text(in)
	for _, leak := range []string{"shop.example.com", "example.com", "10.0.0.5", "db.internal.corp", "ops@example.org", "example.org"} {
		if strings.Contains(out, leak) {
			t.Errorf("Text leaked %q in: %q", leak, out)
		}
	}
	// Non-identifier prose is preserved.
	for _, keep := range []string{"SQLi at", "found by scanner", "pivoted to", "for retest."} {
		if !strings.Contains(out, keep) {
			t.Errorf("Text dropped prose %q in: %q", keep, out)
		}
	}
}

func TestTextConsistentAcrossOccurrences(t *testing.T) {
	r := New("s")
	// The same host in two places (a two-hop chain) must map to the same label,
	// and two different hosts must stay distinct — this is what keeps a chain
	// legible after redaction.
	out := r.Text("chain: a.example.com -> b.example.com -> a.example.com")
	labelA := r.Host("a.example.com")
	labelB := r.Host("b.example.com")
	if strings.Count(out, labelA) != 2 {
		t.Fatalf("host a.example.com not mapped consistently twice: %q", out)
	}
	if !strings.Contains(out, labelB) || labelA == labelB {
		t.Fatalf("two hosts should stay distinct: %q", out)
	}
}

func TestIdempotence(t *testing.T) {
	r := New("s")
	cases := []string{
		"api.example.com",
		"10.0.0.5",
		"2001:db8::1",
		"admin@example.com",
		"https://x.example.com:8443/p?q=1",
		"mixed https://a.example.com and 1.2.3.4 and user@b.example.org text",
	}
	for _, c := range cases {
		once := r.Text(c)
		twice := r.Text(once)
		if once != twice {
			t.Errorf("Text not idempotent for %q: once=%q twice=%q", c, once, twice)
		}
	}
	// The individual primitives are idempotent on their own output too.
	if h := r.Host("api.example.com"); r.Host(h) != h {
		t.Errorf("Host not idempotent: %q -> %q", h, r.Host(h))
	}
	if ip := r.IP("10.0.0.5"); r.IP(ip) != ip {
		t.Errorf("IP not idempotent: %q -> %q", ip, r.IP(ip))
	}
	if e := r.Email("a@b.com"); r.Email(e) != e {
		t.Errorf("Email not idempotent: %q -> %q", e, r.Email(e))
	}
}

func TestTextLeavesFilenamesAlone(t *testing.T) {
	r := New("s")
	in := "see report.md and config.json; open index.html; edit server.go"
	out := r.Text(in)
	if out != in {
		t.Fatalf("filenames were altered: %q -> %q", in, out)
	}
}

func TestTextLeavesNonAddressColonsAlone(t *testing.T) {
	r := New("s")
	in := "ratio 3:2 at time 12:30:45 is fine"
	if out := r.Text(in); out != in {
		t.Fatalf("non-address colon text altered: %q -> %q", in, out)
	}
}

func TestEmptyAndNoopInputs(t *testing.T) {
	r := New("s")
	if r.Host("") != "" || r.IP("") != "" || r.Email("") != "" || r.URL("") != "" || r.Text("") != "" {
		t.Fatalf("empty input should pass through unchanged")
	}
	if got := r.Text("no identifiers here, just words."); got != "no identifiers here, just words." {
		t.Fatalf("plain prose altered: %q", got)
	}
}

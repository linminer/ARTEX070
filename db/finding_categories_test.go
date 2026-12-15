package db

import (
	"reflect"
	"testing"
)

func TestFindingCategoriesFor(t *testing.T) {
	cases := []struct {
		vulnClass string
		name      string
		want      []string
	}{
		{"Remote Code Execution", "", []string{"rce"}},
		{"os command injection", "shell via ping param", []string{"rce"}},
		{"SSTI", "Server-Side Template Injection in search", []string{"rce"}},
		{"web shell uploaded", "", []string{"rce"}},
		// "rce" is a word-boundary token: bounded forms match...
		{"RCE", "deserialization-rce in /api", []string{"rce"}},
		{"Java deserialization (RCE)", "", []string{"rce"}},
		{"rce: command exec via upload", "", []string{"rce"}},
		// ...but "rce" inside an unrelated word must NOT (the bug this fixes).
		{"Information disclosure", "source map exposes code", nil},
		{"Broken access control", "unbound SourceAccount parameter", nil},
		{"Missing rate limiting", "OTP brute-force accepted", nil},
		{"Resource exhaustion", "unbounded upload", nil},
		{"lateral movement", "pivot to internal host", []string{"pivot"}},
		{"Pivoting", "lateral-movement via SMB", []string{"pivot"}},
		{"RCE used to pivot", "default credential reused for lateral movement", []string{"rce", "pivot", "working_credentials"}},
		{"Default credentials", "admin:admin accepted", []string{"working_credentials"}},
		{"credential stuffing", "", []string{"working_credentials"}},
		{"Data exfiltration", "bulk export of PII", []string{"exfiltration"}},
		{"data leak", "", []string{"exfiltration"}},
		{"Security misconfiguration", "verbose error disclosure", []string{"misconfiguration"}},
		{"CORS misconfiguration", "", []string{"misconfiguration"}},
		{"Insecure default configuration", "", []string{"misconfiguration"}},
		// secret_exposure: the GitHub/OSINT exposure vulnclasses (hyphenated) that
		// previously matched nothing, plus the type's natural-language forms.
		{"exposed-credentials", "Public GitHub repo commits a live AWS access key", []string{"secret_exposure"}},
		{"exposed-credential", "", []string{"secret_exposure"}},
		{"Hardcoded secret", "source-disclosed HMAC key accepted", []string{"secret_exposure"}},
		{"Sensitive Credential/Secret Exposure", "", []string{"secret_exposure"}},
		// Co-badges with working_credentials when a finding is both an exposed secret
		// and a confirmed-working one; taxonomy order puts working_credentials first.
		{"Hardcoded secret / default credential accepted", "", []string{"working_credentials", "secret_exposure"}},
		// The spaced form stays working_credentials only: the hyphenated vulnclass is
		// what secret_exposure owns, so the two filters never silently double-count.
		{"exposed credential", "admin:admin", []string{"working_credentials"}},
		// data_exposure: the non-secret OSINT exposure vulnclass (PII/internal data).
		{"exposed-sensitive-information", "Public repo publishes internal screening data", []string{"data_exposure"}},
		{"Sensitive Information Exposure", "", []string{"data_exposure"}},
		{"Sensitive information disclosure / missing authentication", "", []string{"data_exposure"}},
		// (Generic "Information disclosure" / "source map exposes code" stays nil — see
		// the case above; data_exposure keys on the "sensitive" phrasing, not bare
		// "information disclosure".)
		{"SQL Injection", "union-based", nil}, // not in the taxonomy
		{"", "", nil},
	}
	for _, c := range cases {
		got := FindingCategoriesFor(c.vulnClass, c.name)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("FindingCategoriesFor(%q, %q) = %v, want %v", c.vulnClass, c.name, got, c.want)
		}
	}
}

// The exfiltration category must recognise exactly what IsExfiltrationFinding does,
// since the two share exfiltrationTokens and are shown as one badge/filter.
func TestExfiltrationCategoryMatchesLegacyDetector(t *testing.T) {
	samples := []struct{ vc, name string }{
		{"Data exfiltration", "bulk export"},
		{"exfil pipe", ""},
		{"data theft", "via curl"},
		{"SQL Injection", "union"},
		{"RCE", ""},
	}
	for _, s := range samples {
		legacy := IsExfiltrationFinding(s.vc, s.name)
		var viaTaxonomy bool
		for _, k := range FindingCategoriesFor(s.vc, s.name) {
			if k == "exfiltration" {
				viaTaxonomy = true
			}
		}
		if legacy != viaTaxonomy {
			t.Errorf("exfiltration mismatch for (%q,%q): legacy=%v taxonomy=%v", s.vc, s.name, legacy, viaTaxonomy)
		}
	}
}

func TestNormalizeFindingCategory(t *testing.T) {
	cases := map[string]string{
		"rce":                     "rce",
		"RCE":                     "rce",
		"  Working_Credentials  ": "working_credentials",
		"exfiltration":            "exfiltration",
		"pivot":                   "pivot",
		"nonsense":                "",
		"":                        "",
		"all":                     "", // the UI's "any category" sentinel is not a real key
	}
	for in, want := range cases {
		if got := NormalizeFindingCategory(in); got != want {
			t.Errorf("NormalizeFindingCategory(%q) = %q, want %q", in, got, want)
		}
	}
}

// FindingCategoryTokens backs the filter SQL; an unknown key must yield no tokens so
// the filter adds no condition (rather than matching everything or erroring).
func TestFindingCategoryTokens(t *testing.T) {
	if got := FindingCategoryTokens("rce"); len(got) == 0 {
		t.Error("rce should have tokens")
	}
	if got := FindingCategoryTokens("nope"); got != nil {
		t.Errorf("unknown key tokens = %v, want nil", got)
	}
}

// FindingCategoryWordTokens backs the filter's word-boundary regex. "rce" lives here (not
// in Tokens) so the badge and the filter agree that it matches only as a whole word.
func TestFindingCategoryWordTokens(t *testing.T) {
	got := FindingCategoryWordTokens("rce")
	if !reflect.DeepEqual(got, []string{"rce"}) {
		t.Errorf("rce word tokens = %v, want [rce]", got)
	}
	// "rce" must NOT also be a substring token, or the LIKE branch would re-introduce
	// the mid-word false positives the regex branch exists to prevent.
	for _, tok := range FindingCategoryTokens("rce") {
		if tok == "rce" {
			t.Error(`"rce" must not be a substring token; it is a word token`)
		}
	}
	if got := FindingCategoryWordTokens("exfiltration"); got != nil {
		t.Errorf("exfiltration word tokens = %v, want nil", got)
	}
}

package db

import (
	"regexp"
	"strings"
)

// WAFIR representability mapping.
//
// A finding's vulnclass is free text (no enum), so whether it can become a WAFIR
// rule — and which WAFIR class it is — is decided here by matching the vulnclass+name
// against an ordered token table. Only injection-style vulnerabilities expressible
// as a match on attacker-controlled request content are representable (WAFIR SPEC
// §2.5); IDOR/BOLA, access control, auth/session, business logic and SSRF-by-URL
// are deliberately absent and map to no class.
//
// The returned class strings MUST stay in step with wafir.RepresentableClasses; a
// test (wafir_class_test.go) asserts every value here is representable.
type wafirClassRule struct {
	class      string   // the WAFIR detection class
	tokens     []string // case-insensitive substring tokens
	wordTokens []string // short tokens matched only at word boundaries (e.g. "xss")
}

// wafirClassTable is ordered most-specific first: the first rule that matches wins,
// so "os command injection" maps to command_injection before the generic rce rule
// can catch it. Tokens are lowercase; matching lowercases the haystack.
var wafirClassTable = []wafirClassRule{
	{class: "xss", tokens: []string{"cross-site scripting", "cross site scripting"}, wordTokens: []string{"xss"}},
	{class: "sqli", tokens: []string{"sql injection", "sql-injection", "sqli"}, wordTokens: []string{"sqli"}},
	{class: "command_injection", tokens: []string{"os command injection", "command injection", "shell injection", "cmd injection"}},
	{class: "ssti", tokens: []string{"server-side template injection", "template injection"}, wordTokens: []string{"ssti"}},
	{class: "code_injection", tokens: []string{"code injection", "expression language injection", "el injection", "php injection", "deserialization"}},
	{class: "path_traversal", tokens: []string{"path traversal", "directory traversal", "path-traversal", "directory-traversal"}},
	{class: "lfi", tokens: []string{"local file inclusion", "local-file-inclusion"}, wordTokens: []string{"lfi"}},
	{class: "rfi", tokens: []string{"remote file inclusion", "remote-file-inclusion"}, wordTokens: []string{"rfi"}},
	{class: "header_injection", tokens: []string{"header injection", "crlf injection", "response splitting", "host header injection"}},
	{class: "rce", tokens: []string{"remote code execution", "arbitrary code execution", "arbitrary command execution"}, wordTokens: []string{"rce"}},
}

// wafirClassWordRE compiles the word-boundary matcher for each class that has
// wordTokens, so short tokens like "rce"/"xss" don't fire inside unrelated words
// ("souRCE", "XSSer"). Built once, same approach as finding_categories.
var wafirClassWordRE = func() map[string]*regexp.Regexp {
	m := make(map[string]*regexp.Regexp)
	for _, r := range wafirClassTable {
		if len(r.wordTokens) == 0 {
			continue
		}
		quoted := make([]string, len(r.wordTokens))
		for i, t := range r.wordTokens {
			quoted[i] = regexp.QuoteMeta(t)
		}
		m[r.class] = regexp.MustCompile(`\b(?:` + strings.Join(quoted, "|") + `)\b`)
	}
	return m
}()

func (r wafirClassRule) matches(hay string) bool {
	for _, tok := range r.tokens {
		if strings.Contains(hay, tok) {
			return true
		}
	}
	if re := wafirClassWordRE[r.class]; re != nil && re.MatchString(hay) {
		return true
	}
	return false
}

// WAFIRClassForFinding maps a finding's free-text vulnclass + name to a WAFIR
// detection class. ok is false when the finding is not representable as a WAFIR rule
// (no request-content match expresses it), in which case no rule should be
// synthesized.
func WAFIRClassForFinding(vulnClass, name string) (class string, ok bool) {
	hay := strings.ToLower(vulnClass + " " + name)
	for _, r := range wafirClassTable {
		if r.matches(hay) {
			return r.class, true
		}
	}
	return "", false
}

// WAFIRRepresentable reports whether a finding's class is representable as a WAFIR
// rule. Convenience wrapper over WAFIRClassForFinding for filtering.
func WAFIRRepresentable(vulnClass, name string) bool {
	_, ok := WAFIRClassForFinding(vulnClass, name)
	return ok
}

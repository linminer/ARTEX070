package db

import (
	"testing"

	"github.com/Autumn-27/artex/wafir"
)

func TestWAFIRClassForFinding(t *testing.T) {
	representable := []struct {
		vulnClass string
		name      string
		want      string
	}{
		{"Reflected Cross-Site Scripting", "", "xss"},
		{"xss", "Stored XSS in comment field", "xss"},
		{"SQL Injection", "", "sqli"},
		{"blind sqli", "", "sqli"},
		{"OS Command Injection", "", "command_injection"},
		{"Server-Side Template Injection (SSTI)", "", "ssti"},
		{"code injection", "PHP code injection via unserialize", "code_injection"},
		{"insecure deserialization", "", "code_injection"},
		{"Path Traversal", "", "path_traversal"},
		{"directory traversal", "", "path_traversal"},
		{"Local File Inclusion", "", "lfi"},
		{"Remote File Inclusion", "", "rfi"},
		{"HTTP Response Splitting", "CRLF injection in redirect", "header_injection"},
		{"Remote Code Execution", "", "rce"},
	}
	for _, tc := range representable {
		got, ok := WAFIRClassForFinding(tc.vulnClass, tc.name)
		if !ok {
			t.Errorf("WAFIRClassForFinding(%q,%q): expected representable, got not", tc.vulnClass, tc.name)
			continue
		}
		if got != tc.want {
			t.Errorf("WAFIRClassForFinding(%q,%q) = %q, want %q", tc.vulnClass, tc.name, got, tc.want)
		}
	}

	notRepresentable := []struct{ vulnClass, name string }{
		{"IDOR", "Insecure direct object reference on /api/users/{id}"},
		{"Broken Access Control", ""},
		{"Broken Authentication", ""},
		{"CSRF", "Cross-site request forgery on password change"},
		{"CORS misconfiguration", ""},
		{"SSRF", "Server-side request forgery to internal metadata"},
		{"Business Logic", "Price manipulation at checkout"},
		{"Information Disclosure", "Source map exposed"},
		{"", ""},
	}
	for _, tc := range notRepresentable {
		if got, ok := WAFIRClassForFinding(tc.vulnClass, tc.name); ok {
			t.Errorf("WAFIRClassForFinding(%q,%q): expected NOT representable, got %q", tc.vulnClass, tc.name, got)
		}
	}
}

// TestWAFIRClassTableInSyncWithWafir guards that every class this mapping can emit is
// actually representable per the wafir package, so the two never drift.
func TestWAFIRClassTableInSyncWithWafir(t *testing.T) {
	for _, r := range wafirClassTable {
		if !wafir.Representable(r.class) {
			t.Errorf("wafirClassTable emits class %q which is not in wafir.RepresentableClasses", r.class)
		}
	}
	// Short word-boundary tokens must not fire inside unrelated words.
	for _, fp := range []struct{ vulnClass, name string }{
		{"resource exhaustion", ""},   // "rce" substring in "resource"
		{"CSS injection", ""},         // "xss" not present; must not match xss
		{"classification bypass", ""}, // "sqli"/"lfi" substrings guarded
	} {
		if cls, ok := WAFIRClassForFinding(fp.vulnClass, fp.name); ok {
			t.Errorf("WAFIRClassForFinding(%q,%q) falsely matched %q (word-boundary leak)", fp.vulnClass, fp.name, cls)
		}
	}
}

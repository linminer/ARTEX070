package db

import "testing"

func TestIsExfiltrationFinding(t *testing.T) {
	cases := []struct {
		vulnClass, name string
		want            bool
	}{
		{"exfiltration", "", true},
		{"Exfiltration", "Bulk user export", true},  // case-insensitive
		{"data exfiltration", "", true},             // substring of "exfil"
		{"exfil", "", true},                         // short form
		{"", "Data leak via verbose error", true},   // matched on name
		{"info", "customer data theft", true},       // "data theft" token
		{"idor", "", false},                         // unrelated class
		{"sqli", "UNION-based injection", false},    // unrelated
		{"", "", false},                             // empty
		{"filesystem", "profile viewer", false},     // "fil" in filesystem must NOT match "exfil"
	}
	for _, c := range cases {
		if got := IsExfiltrationFinding(c.vulnClass, c.name); got != c.want {
			t.Errorf("IsExfiltrationFinding(%q, %q) = %v, want %v", c.vulnClass, c.name, got, c.want)
		}
	}
}

package db

import "strings"

// exfiltrationTokens are the lowercased substrings that mark a finding as a data
// exfiltration issue. Kept deliberately broad: "exfil" already covers
// "exfiltration", "data exfil", "data exfiltration" and the like.
//
// This one list is the single source of truth for recognising exfiltration
// findings: the per-finding badge (IsExfiltrationFinding) and the Findings-page
// category filter (FindingFilter.where, which builds a LIKE per token) both
// derive from it, so the badge and the filter can never disagree.
var exfiltrationTokens = []string{"exfil", "data leak", "data theft"}

// IsExfiltrationFinding reports whether a finding's vulnerability class or name
// marks it as a data-exfiltration issue. Like IsCORSFinding, the finding's class
// is the canonical signal (the name is also checked so a precise title still
// categorises when the class is terse); task categories are not part of this
// decision.
func IsExfiltrationFinding(vulnClass, name string) bool {
	hay := strings.ToLower(vulnClass + " " + name)
	for _, tok := range exfiltrationTokens {
		if strings.Contains(hay, tok) {
			return true
		}
	}
	return false
}

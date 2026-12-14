package db

import "strings"

// FindingCategory is one entry in the finding-category taxonomy: a stable key, an
// English label (the frontend translates it), and the lowercased substrings that mark
// a finding's vulnclass/name as belonging to the category.
//
// FindingCategoryList is the single source of truth: the per-finding category badges
// (FindingCategoriesFor) and the Findings-page category filter (FindingFilter.Category,
// via FindingCategoryTokens) both derive from the same token lists, so a badge and the
// filter can never disagree.
type FindingCategory struct {
	Key    string
	Label  string
	Tokens []string
}

// FindingCategoryList is the ordered taxonomy. A finding may match several categories;
// the order here is the order badges render in. Add a category by adding a row —
// nothing else changes. Keep token lists specific: categories are auto-assigned from
// the vulnclass/name with no human in the loop, so a loose token mislabels silently.
var FindingCategoryList = []FindingCategory{
	{
		Key:   "rce",
		Label: "Remote code execution",
		Tokens: []string{
			"rce", "remote code execution", "command injection", "os command injection",
			"code injection", "arbitrary code execution", "arbitrary command execution",
			"webshell", "web shell", "server-side template injection", "ssti",
		},
	},
	{
		Key:    "pivot",
		Label:  "Pivot",
		Tokens: []string{"pivot", "lateral movement", "lateral-movement"},
	},
	{
		Key:   "working_credentials",
		Label: "Working credentials",
		Tokens: []string{
			"working credential", "valid credential", "credential stuffing",
			"default credential", "leaked credential", "exposed credential",
			"hardcoded credential", "reused credential", "credential reuse",
		},
	},
	{
		// Reuses exfiltrationTokens so this category and IsExfiltrationFinding (the
		// original exfiltration badge) recognise exactly the same findings.
		Key:    "exfiltration",
		Label:  "Data exfiltration",
		Tokens: exfiltrationTokens,
	},
	{
		// Broad by nature; "misconfig" already covers "misconfiguration",
		// "misconfigured", and the common prefixed forms (CORS/TLS/SSL/security
		// misconfiguration), so keep the rest of the list tight to avoid over-labeling.
		Key:    "misconfiguration",
		Label:  "Misconfiguration",
		Tokens: []string{"misconfig", "insecure configuration", "insecure default"},
	},
}

// findingCategoryByKey indexes the taxonomy for O(1) lookup and validation.
var findingCategoryByKey = func() map[string]FindingCategory {
	m := make(map[string]FindingCategory, len(FindingCategoryList))
	for _, c := range FindingCategoryList {
		m[c.Key] = c
	}
	return m
}()

// matches reports whether vulnclass+name contains any of the category's tokens
// (case-insensitive substring), the same signal IsExfiltrationFinding uses.
func (c FindingCategory) matches(vulnClass, name string) bool {
	hay := strings.ToLower(vulnClass + " " + name)
	for _, tok := range c.Tokens {
		if strings.Contains(hay, tok) {
			return true
		}
	}
	return false
}

// FindingCategoriesFor returns the keys of every taxonomy category whose tokens match
// the finding's class/name, in taxonomy order (empty when none match). This is the
// auto-labeler behind the per-finding category badges.
func FindingCategoriesFor(vulnClass, name string) []string {
	var keys []string
	for _, c := range FindingCategoryList {
		if c.matches(vulnClass, name) {
			keys = append(keys, c.Key)
		}
	}
	return keys
}

// NormalizeFindingCategory returns the canonical key when s names a taxonomy category,
// else "". Used to validate the Findings-page filter: an unknown value means "no
// category filter", matching the prior behaviour where only "exfiltration" was
// recognised.
func NormalizeFindingCategory(s string) string {
	key := strings.TrimSpace(strings.ToLower(s))
	if _, ok := findingCategoryByKey[key]; ok {
		return key
	}
	return ""
}

// FindingCategoryTokens returns the match tokens for a category key (nil when the key
// is unknown), for the Findings filter's LIKE construction.
func FindingCategoryTokens(key string) []string {
	return findingCategoryByKey[key].Tokens
}

// FindingCategoryLabel returns the English label for a category key, or the key
// itself when unknown. The frontend (web/src/lib/finding-categories.ts) localizes
// these; this server-side form is for payloads that surface the taxonomy as text
// (e.g. the attack-path graph node labels).
func FindingCategoryLabel(key string) string {
	if c, ok := findingCategoryByKey[key]; ok {
		return c.Label
	}
	return key
}

package db

import (
	"regexp"
	"strings"
)

// FindingCategory is one entry in the finding-category taxonomy: a stable key, an
// English label (the frontend translates it), and the lowercased patterns that mark a
// finding's vulnclass/name as belonging to the category. Tokens match as case-insensitive
// substrings; WordTokens match only on word boundaries (for short tokens that would
// otherwise match inside unrelated words — e.g. "rce" inside "source"/"force"/"resource").
//
// FindingCategoryList is the single source of truth: the per-finding category badges
// (FindingCategoriesFor) and the Findings-page category filter (FindingFilter.Category,
// via FindingCategoryTokens / FindingCategoryWordTokens) both derive from the same lists,
// so a badge and the filter can never disagree.
type FindingCategory struct {
	Key        string
	Label      string
	Tokens     []string
	WordTokens []string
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
			"remote code execution", "command injection", "os command injection",
			"code injection", "arbitrary code execution", "arbitrary command execution",
			"webshell", "web shell", "server-side template injection", "ssti",
		},
		// "rce" on its own is a word-boundary token: as a bare substring it matched
		// "souRCE", "foRCE", "resouRCE", "commeRCE" and mislabeled ~66 findings. The
		// boundary form still catches "RCE", "(RCE)", "deserialization-rce", "rce:".
		WordTokens: []string{"rce"},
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
		// A secret/credential/key visible where it should not be — GitHub/OSINT
		// scanning of public source is the common source, but this is a type badge
		// (like rce/pivot), not a provenance tag, so it fires wherever the signal
		// appears (in-app source-disclosed keys included). Kept distinct from
		// working_credentials, which is about a credential that *works*; the two
		// co-badge when a finding is both. Tokens stay specific to the exposure
		// channel: the GitHub findings carry the hyphenated vulnclass
		// "exposed-credentials" (and names like "exposed secret", "source-disclosed
		// <X> key"), which the spaced working_credentials tokens miss, so these
		// findings currently match no category at all.
		Key:   "secret_exposure",
		Label: "Exposed secret",
		Tokens: []string{
			"exposed-credential", "exposed secret", "exposed secrets",
			"leaked secret", "leaked secrets", "hardcoded secret",
			"secret disclosure", "credential disclosure",
			"secret exposure", "credential exposure",
			"exposed api key", "leaked api key", "hardcoded api key",
			"exposed access key", "leaked access key",
			"source-disclosed",
		},
	},
	{
		// The non-secret half of the GitHub/OSINT exposure work: PII and internal data
		// published where it should not be (vulnclass "exposed-sensitive-information",
		// ~the same volume as exposed-credentials). Sibling to secret_exposure — that
		// one is keys/credentials, this is the data itself. Distinct from exfiltration,
		// which is data pulled OUT during a test, not data left exposed in public. Tokens
		// stay on the "sensitive information/data" phrasing so generic "information
		// disclosure" (e.g. a source map) is NOT swept in.
		Key:   "data_exposure",
		Label: "Exposed data",
		Tokens: []string{
			"exposed-sensitive-information", "exposed sensitive information",
			"exposed sensitive data", "sensitive information exposure",
			"sensitive data exposure", "sensitive information disclosure",
			"sensitive data disclosure", "exposed pii", "leaked pii",
			"pii exposure", "pii disclosure",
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

// findingCategoryWordRE holds the compiled word-boundary matcher for each category that
// has WordTokens (keyed by category key). Built once; Go's \b must stay in step with the
// Postgres \y boundaries the filter SQL uses (see FindingCategoryWordTokens), so the badge
// and the filter never drift.
var findingCategoryWordRE = func() map[string]*regexp.Regexp {
	m := make(map[string]*regexp.Regexp, len(FindingCategoryList))
	for _, c := range FindingCategoryList {
		if len(c.WordTokens) == 0 {
			continue
		}
		quoted := make([]string, len(c.WordTokens))
		for i, t := range c.WordTokens {
			quoted[i] = regexp.QuoteMeta(t)
		}
		// Tokens are already lowercase and matches() lowercases the haystack, so no
		// case-insensitive flag is needed.
		m[c.Key] = regexp.MustCompile(`\b(?:` + strings.Join(quoted, "|") + `)\b`)
	}
	return m
}()

// matches reports whether vulnclass+name contains any of the category's substring Tokens
// (the same signal IsExfiltrationFinding uses) or any of its WordTokens at a word boundary.
func (c FindingCategory) matches(vulnClass, name string) bool {
	hay := strings.ToLower(vulnClass + " " + name)
	for _, tok := range c.Tokens {
		if strings.Contains(hay, tok) {
			return true
		}
	}
	if re := findingCategoryWordRE[c.Key]; re != nil && re.MatchString(hay) {
		return true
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

// FindingCategoryTokens returns the substring match tokens for a category key (nil when
// the key is unknown), for the Findings filter's LIKE construction.
func FindingCategoryTokens(key string) []string {
	return findingCategoryByKey[key].Tokens
}

// FindingCategoryWordTokens returns the word-boundary match tokens for a category key (nil
// when the key is unknown or the category has none), for the Findings filter's regex (~)
// construction. These match only as whole words; the filter wraps them in Postgres \y word
// boundaries so the SQL agrees with matches()' Go \b boundaries.
func FindingCategoryWordTokens(key string) []string {
	return findingCategoryByKey[key].WordTokens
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

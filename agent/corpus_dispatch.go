package agent

import (
	"fmt"
	"strconv"
	"strings"
)

// Dispatch-time corpus annotation (design: docs/corpus-advisor-design.md, Phase C).
//
// Phase A informs the worker once it has been dispatched; Phase B lets it pull
// judgment on demand. Phase C informs the PLANNER at the scheduling seam: when an
// intent is created (add_intent) against assets the corpus already has findings on,
// a compact `corpus_priors` pointer is stored on the intent payload, so the planner
// can anchor the new direction to the existing finding, lower its priority, or drop
// it — the scheduling decision, made once, before a worker is ever spawned.
//
// Deterministic by design: the annotation is a DB retrieval (corpusFindingsForAssets),
// not an LLM call, so the batched add_intent path stays fast and side-effect-free.
// The LLM judgment layer is the on-demand ask_corpus tool (Phase B), not this seam.
//
// Injection-safe: the intent payload is rendered into the worker system prompt
// (renderIntentTask) OUTSIDE the data envelope, so this annotation carries only
// finding ids and sanitized class tokens — never target-derived free text. The
// worker gets the full, data-enveloped detail from the Phase A launch block, and
// can pull more via ask_corpus / list_findings.

// corpusPriorsRefCap bounds how many finding refs the pointer lists.
const corpusPriorsRefCap = corpusBriefCap

// corpusPriorsSignal returns the dispatch-time annotation for an intent on assetIDs,
// or "" when the feature is off, there is no asset key, or the corpus has nothing.
func (t *ToolSet) corpusPriorsSignal(assetIDs []int64) string {
	if !corpusBriefEnabled() {
		return ""
	}
	return formatCorpusPriorsSignal(t.corpusFindingsForAssets(assetIDs))
}

// formatCorpusPriorsSignal builds the injection-safe pointer string from retrieved
// prior findings. Pure (no DB) so it is unit-testable. Empty input yields "".
func formatCorpusPriorsSignal(items []corpusBriefItem) string {
	if len(items) == 0 {
		return ""
	}
	refs := make([]string, 0, len(items))
	for _, it := range items {
		if len(refs) >= corpusPriorsRefCap {
			break
		}
		ref := "#" + strconv.FormatInt(it.FindingID, 10)
		if cls := sanitizeClassToken(it.Class); cls != "" {
			ref += "[" + cls + "]"
		}
		refs = append(refs, ref)
	}
	noun := "finding"
	if len(items) != 1 {
		noun += "s"
	}
	return fmt.Sprintf(
		"%d prior %s already recorded by other tasks on these assets (%s). Verify/extend rather than rediscover: anchor this intent to the matching finding (parent_ids) or lower its priority if it only re-tests one.",
		len(items), noun, strings.Join(refs, " "))
}

// sanitizeClassToken reduces a finding's vuln class to a safe token for the system
// prompt: lowercased, non-alphanumerics collapsed to "_", capped. Reuses the same
// normalization as the finding fingerprint so the token matches what dedup uses.
func sanitizeClassToken(s string) string {
	tok := normalizeFingerprintToken(s)
	const maxLen = 24
	if len(tok) > maxLen {
		tok = tok[:maxLen]
	}
	return tok
}

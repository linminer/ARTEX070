package db

import (
	"fmt"
	"strings"
)

// Attack-path chaining (slice 6): backend eval harness, scoring half.
//
// The LLM reasoner (slice 5) can be pointed at any configured backend via its
// profile_id, which raises the obvious question the operator asked for: which model is
// actually better at finding real chains? This file answers it. An operator supplies a
// set of known-good chain edges (ground truth) for an engagement, each backend is run
// dry over the same candidate digest, and its proposals are graded against that truth —
// precision (did it avoid inventing chains?), recall (did it find the real ones?), and
// F1. The provider-agnostic LLM call and the dry-run itself live in the server layer;
// this half is the transport-independent grader so it can be unit-tested with canned
// edges, with a thin DB wrapper that resolves finding references first.

// GroundTruthEdge is one known-good chain edge an operator supplies to grade a backend
// against. From and To are finding references (a numeric id or an ARTEX-F-xxxxxx ref
// code), in attack direction (From enables/pivots-to/escalates-into To). Kind, when
// set, requires a matching proposal to carry that same kind; left empty it matches any
// kind, so an operator can grade direction-only or direction+kind per edge.
type GroundTruthEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind,omitempty"`
}

// ChainEvalScore is one backend's grade against a ground-truth edge set. Matched,
// Missed, and Spurious carry readable "from -> to" labels so an operator can see
// exactly which chains a model got right, failed to find, or invented. Precision,
// Recall, and F1 are in 0..1 (0 when undefined, e.g. no proposals at all).
type ChainEvalScore struct {
	Proposed       int      `json:"proposed"`
	GroundTruth    int      `json:"ground_truth"`
	TruePositives  int      `json:"true_positives"`
	FalsePositives int      `json:"false_positives"`
	FalseNegatives int      `json:"false_negatives"`
	Precision      float64  `json:"precision"`
	Recall         float64  `json:"recall"`
	F1             float64  `json:"f1"`
	Matched        []string `json:"matched"`
	Missed         []string `json:"missed"`
	Spurious       []string `json:"spurious"`
}

// chainEdge is a direction-resolved edge for grading: from/to are finding ids, kind is
// the edge kind, requireKind marks a truth edge that must match on kind, and label is a
// readable rendering for the score's Matched/Missed/Spurious lists.
type chainEdge struct {
	from, to    int64
	kind        string
	requireKind bool
	label       string
}

// dedupEdges collapses edges identical in direction and kind, keeping the first label.
// A truth edge's requireKind participates in the key so a loose and a strict edge over
// the same pair stay distinct.
func dedupEdges(edges []chainEdge) []chainEdge {
	seen := make(map[[4]any]bool, len(edges))
	out := make([]chainEdge, 0, len(edges))
	for _, e := range edges {
		key := [4]any{e.from, e.to, strings.ToLower(e.kind), e.requireKind}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}

func ratio(num, den int) float64 {
	if den <= 0 {
		return 0
	}
	return float64(num) / float64(den)
}

// scoreChainEdges is the pure grader: each truth edge is matched to at most one
// proposed edge with the same direction (and, where the truth edge requires it, the
// same kind). Matched truth edges are true positives, unmatched truth edges are false
// negatives (misses), and leftover proposals are false positives (spurious). Both
// sides are deduplicated first. It is DB-independent so it can be unit-tested directly.
func scoreChainEdges(proposed, truth []chainEdge) ChainEvalScore {
	proposed = dedupEdges(proposed)
	truth = dedupEdges(truth)

	used := make([]bool, len(proposed))
	score := ChainEvalScore{Proposed: len(proposed), GroundTruth: len(truth)}

	for _, t := range truth {
		matched := -1
		for i, p := range proposed {
			if used[i] {
				continue
			}
			if p.from == t.from && p.to == t.to && (!t.requireKind || strings.EqualFold(p.kind, t.kind)) {
				matched = i
				break
			}
		}
		if matched >= 0 {
			used[matched] = true
			score.TruePositives++
			score.Matched = append(score.Matched, t.label)
		} else {
			score.FalseNegatives++
			score.Missed = append(score.Missed, t.label)
		}
	}
	for i, p := range proposed {
		if !used[i] {
			score.FalsePositives++
			score.Spurious = append(score.Spurious, p.label)
		}
	}

	score.Precision = ratio(score.TruePositives, score.TruePositives+score.FalsePositives)
	score.Recall = ratio(score.TruePositives, score.TruePositives+score.FalseNegatives)
	if score.Precision+score.Recall > 0 {
		score.F1 = 2 * score.Precision * score.Recall / (score.Precision + score.Recall)
	}
	return score
}

// ScoreChainProposals resolves a backend's proposals and an operator's ground-truth
// edges to finding ids and grades the proposals with scoreChainEdges. A proposal whose
// endpoints are unknown or identical is dropped (it could never be a real edge, so it
// is not even counted as spurious — the same rule SaveLLMChainLinks applies). A
// ground-truth edge that names an unresolvable finding is skipped rather than counted
// as an impossible-to-hit miss; the returned score's GroundTruth reflects only the
// edges that could be graded. Labels use the operator's own ref strings so the report
// reads in the terms the operator supplied.
func (d *DB) ScoreChainProposals(proposed []ChainProposal, truth []GroundTruthEdge) (ChainEvalScore, error) {
	pe := make([]chainEdge, 0, len(proposed))
	for _, p := range proposed {
		from, err := d.FindingIDByRef(p.FromRef)
		if err != nil {
			return ChainEvalScore{}, err
		}
		to, err := d.FindingIDByRef(p.ToRef)
		if err != nil {
			return ChainEvalScore{}, err
		}
		if from == 0 || to == 0 || from == to {
			continue
		}
		pe = append(pe, chainEdge{
			from:  from,
			to:    to,
			kind:  strings.ToLower(strings.TrimSpace(p.Kind)),
			label: fmt.Sprintf("%s -> %s", p.FromRef, p.ToRef),
		})
	}

	te := make([]chainEdge, 0, len(truth))
	for _, g := range truth {
		from, err := d.FindingIDByRef(g.From)
		if err != nil {
			return ChainEvalScore{}, err
		}
		to, err := d.FindingIDByRef(g.To)
		if err != nil {
			return ChainEvalScore{}, err
		}
		if from == 0 || to == 0 || from == to {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(g.Kind))
		label := fmt.Sprintf("%s -> %s", g.From, g.To)
		if kind != "" {
			label += " (" + kind + ")"
		}
		te = append(te, chainEdge{
			from:        from,
			to:          to,
			kind:        kind,
			requireKind: kind != "",
			label:       label,
		})
	}

	return scoreChainEdges(pe, te), nil
}

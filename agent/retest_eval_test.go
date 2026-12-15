package agent

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// --- pure grader tests (no DB, no network, no LLM) ---

func TestScoreVerdicts(t *testing.T) {
	p := func(name string, want, got Verdict) verdictPair {
		return verdictPair{name: name, want: want, got: got}
	}

	t.Run("perfect agreement", func(t *testing.T) {
		got := scoreVerdicts([]verdictPair{
			p("a", VerdictFixed, VerdictFixed),
			p("b", VerdictReproduced, VerdictReproduced),
			p("c", VerdictInconclusive, VerdictInconclusive),
		})
		if got.Scored != 3 || got.Correct != 3 || got.Errored != 0 {
			t.Fatalf("scored/correct/errored = %d/%d/%d, want 3/3/0", got.Scored, got.Correct, got.Errored)
		}
		if got.Accuracy != 1 {
			t.Errorf("accuracy = %.2f, want 1", got.Accuracy)
		}
		for _, cls := range RetestVerdictClasses {
			cs := got.PerClass[cls]
			if cs.Precision != 1 || cs.Recall != 1 || cs.F1 != 1 {
				t.Errorf("%s P/R/F1 = %.2f/%.2f/%.2f, want 1/1/1", cls, cs.Precision, cs.Recall, cs.F1)
			}
		}
		if len(got.Disagreements) != 0 {
			t.Errorf("want no disagreements, got %v", got.Disagreements)
		}
	})

	t.Run("confusion is recorded want->got", func(t *testing.T) {
		got := scoreVerdicts([]verdictPair{
			p("a", VerdictFixed, VerdictInconclusive), // the policy-relevant failure mode
			p("b", VerdictFixed, VerdictFixed),
			p("c", VerdictInconclusive, VerdictFixed), // the dangerous failure mode (false fix)
		})
		if got.Confusion[VerdictFixed][VerdictInconclusive] != 1 {
			t.Errorf("confusion[fixed][inconclusive] = %d, want 1", got.Confusion[VerdictFixed][VerdictInconclusive])
		}
		if got.Confusion[VerdictFixed][VerdictFixed] != 1 {
			t.Errorf("confusion[fixed][fixed] = %d, want 1", got.Confusion[VerdictFixed][VerdictFixed])
		}
		if got.Confusion[VerdictInconclusive][VerdictFixed] != 1 {
			t.Errorf("confusion[inconclusive][fixed] = %d, want 1", got.Confusion[VerdictInconclusive][VerdictFixed])
		}
		// fixed class: TP=1 (b), FN=1 (a mislabeled inconclusive), FP=1 (c predicted fixed).
		cs := got.PerClass[VerdictFixed]
		if cs.TruePositives != 1 || cs.FalseNegatives != 1 || cs.FalsePositives != 1 {
			t.Errorf("fixed tp/fn/fp = %d/%d/%d, want 1/1/1", cs.TruePositives, cs.FalseNegatives, cs.FalsePositives)
		}
		if cs.Precision != 0.5 || cs.Recall != 0.5 {
			t.Errorf("fixed P/R = %.2f/%.2f, want 0.5/0.5", cs.Precision, cs.Recall)
		}
		if got.Accuracy != 1.0/3 {
			t.Errorf("accuracy = %.3f, want 0.333", got.Accuracy)
		}
	})

	t.Run("errored run excluded from accuracy, surfaced as disagreement", func(t *testing.T) {
		got := scoreVerdicts([]verdictPair{
			p("a", VerdictFixed, VerdictFixed),
			{name: "b", want: VerdictReproduced, err: "provider timeout"},
		})
		if got.Total != 2 || got.Scored != 1 || got.Correct != 1 || got.Errored != 1 {
			t.Fatalf("total/scored/correct/errored = %d/%d/%d/%d, want 2/1/1/1",
				got.Total, got.Scored, got.Correct, got.Errored)
		}
		if got.Accuracy != 1 {
			t.Errorf("accuracy = %.2f, want 1 (errored case excluded from denominator)", got.Accuracy)
		}
		if len(got.Disagreements) != 1 || got.Disagreements[0].Err == "" {
			t.Errorf("errored case should be a disagreement with Err set, got %+v", got.Disagreements)
		}
	})

	t.Run("empty input is zero, not NaN", func(t *testing.T) {
		got := scoreVerdicts(nil)
		if got.Accuracy != 0 || got.Scored != 0 {
			t.Errorf("empty: accuracy/scored = %.2f/%d, want 0/0", got.Accuracy, got.Scored)
		}
	})
}

func TestParseVerdict(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    Verdict
		wantErr bool
	}{
		{"footer", "Lots of reasoning here.\n\nVERDICT: fixed", VerdictFixed, false},
		{"footer with backticks", "analysis...\nVERDICT: `inconclusive`", VerdictInconclusive, false},
		{"footer with trailing period", "VERDICT: reproduced.", VerdictReproduced, false},
		{"last verdict wins over one named in reasoning", "I first thought reproduced.\nVERDICT: fixed", VerdictFixed, false},
		{"bare word reply", "fixed", VerdictFixed, false},
		{"bare word mixed case", "Inconclusive", VerdictInconclusive, false},
		{"no verdict", "I could not determine anything useful.", "", true},
		{"empty", "   ", "", true},
		{"invalid verdict word after marker falls through to error", "VERDICT: maybe", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseVerdict(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("want error, got verdict %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// --- fixture loading ---

const retestFixtureDir = "testdata/retest_eval"

func TestLoadRetestCases(t *testing.T) {
	cases, err := LoadRetestCases(retestFixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 6 {
		t.Fatalf("want at least 6 fixtures, got %d", len(cases))
	}
	// Every verdict class must be represented so the harness exercises the whole
	// confusion matrix, including the two policy-critical classes.
	seen := map[Verdict]int{}
	for _, c := range cases {
		if !c.Want.Valid() {
			t.Errorf("fixture %q has invalid want %q", c.Name, c.Want)
		}
		if strings.TrimSpace(c.Observations) == "" {
			t.Errorf("fixture %q has empty observations", c.Name)
		}
		seen[c.Want]++
	}
	for _, cls := range RetestVerdictClasses {
		if seen[cls] == 0 {
			t.Errorf("no fixture with want=%q; every class should be covered", cls)
		}
	}
}

// --- end-to-end harness over the real fixtures with a scripted backend ---

// scriptedVerdict is a replay VerdictFunc keyed by case name: it stands in for a backend
// whose decision on each fixture is known, so the harness can be exercised offline
// without a live LLM. A name not in the map errors, exactly as a real backend failure
// would, so the errored path is covered too.
func scriptedVerdict(replies map[string]Verdict) VerdictFunc {
	return func(_ context.Context, c RetestCase) (Verdict, error) {
		v, ok := replies[c.Name]
		if !ok {
			return "", context.Canceled // arbitrary non-nil error to exercise the Errored path
		}
		return v, nil
	}
}

func TestEvalRetestVerdicts_ScriptedBackend(t *testing.T) {
	cases, err := LoadRetestCases(retestFixtureDir)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("oracle backend scores perfectly", func(t *testing.T) {
		replies := make(map[string]Verdict, len(cases))
		for _, c := range cases {
			replies[c.Name] = c.Want
		}
		score, err := EvalRetestVerdicts(context.Background(), cases, scriptedVerdict(replies))
		if err != nil {
			t.Fatal(err)
		}
		if score.Total != len(cases) || score.Correct != len(cases) || score.Accuracy != 1 {
			t.Fatalf("oracle: total/correct/accuracy = %d/%d/%.2f, want %d/%d/1",
				score.Total, score.Correct, score.Accuracy, len(cases), len(cases))
		}
	})

	t.Run("a wrong verdict and a backend error are both surfaced", func(t *testing.T) {
		replies := make(map[string]Verdict, len(cases))
		var flipped, dropped string
		for i, c := range cases {
			switch i {
			case 0:
				// Flip one case to the opposite verdict to force a disagreement.
				flipped = c.Name
				if c.Want == VerdictFixed {
					replies[c.Name] = VerdictInconclusive
				} else {
					replies[c.Name] = VerdictFixed
				}
			case 1:
				// Omit one so the backend "errors" on it.
				dropped = c.Name
			default:
				replies[c.Name] = c.Want
			}
		}
		score, err := EvalRetestVerdicts(context.Background(), cases, scriptedVerdict(replies))
		if err != nil {
			t.Fatal(err)
		}
		if score.Errored != 1 {
			t.Errorf("errored = %d, want 1", score.Errored)
		}
		if score.Scored != len(cases)-1 {
			t.Errorf("scored = %d, want %d", score.Scored, len(cases)-1)
		}
		if score.Correct != len(cases)-2 {
			t.Errorf("correct = %d, want %d", score.Correct, len(cases)-2)
		}
		var sawFlip, sawDrop bool
		for _, d := range score.Disagreements {
			if d.Case == flipped && d.Err == "" {
				sawFlip = true
			}
			if d.Case == dropped && d.Err != "" {
				sawDrop = true
			}
		}
		if !sawFlip {
			t.Errorf("flipped case %q not surfaced as a verdict disagreement", flipped)
		}
		if !sawDrop {
			t.Errorf("dropped case %q not surfaced as an errored disagreement", dropped)
		}
	})
}

// --- end-to-end through the provider seam, offline, with a mock llm.Provider ---

// mockProvider is a minimal llm.Provider that returns a canned reply chosen by matching
// the finding reference embedded in the user prompt. It proves ProviderVerdictFunc's
// whole path — prompt build, provider call, verdict parse — runs with no real network.
type mockProvider struct {
	// repliesByRef maps a finding reference (e.g. ARTEX-F-000101) to the raw model reply.
	repliesByRef map[string]string
	gotSystem    string
}

func (m *mockProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if len(req.System) > 0 {
		m.gotSystem = req.System[0]
	}
	user := ""
	if len(req.Messages) > 0 {
		user = req.Messages[0].Text()
	}
	reply := "VERDICT: inconclusive" // default if no ref matches
	for ref, r := range m.repliesByRef {
		if ref != "" && strings.Contains(user, ref) {
			reply = r
			break
		}
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}
	return msg, "stop", llm.Usage{}, nil
}

func (m *mockProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(_ func(llm.StreamEvent, error) bool) {}
}

func TestProviderVerdictFunc_OfflineMock(t *testing.T) {
	cases, err := LoadRetestCases(retestFixtureDir)
	if err != nil {
		t.Fatal(err)
	}

	// A mock backend that reaches the correct verdict on every fixture, returning the
	// kind of prose-plus-footer reply a real retester would, so ParseVerdict is exercised.
	replies := make(map[string]string, len(cases))
	for _, c := range cases {
		if c.Finding.Ref == "" {
			t.Fatalf("fixture %q needs a finding ref for the mock to key on", c.Name)
		}
		replies[c.Finding.Ref] = "Argued the opposite case along all five axes.\n\nVERDICT: " + string(c.Want)
	}
	prov := &mockProvider{repliesByRef: replies}

	vf := ProviderVerdictFunc(prov, RetesterDefaultPrompt, 0)
	score, err := EvalRetestVerdicts(context.Background(), cases, vf)
	if err != nil {
		t.Fatal(err)
	}
	if score.Accuracy != 1 {
		t.Fatalf("mock oracle via provider seam: accuracy = %.2f, want 1 (disagreements: %+v)",
			score.Accuracy, score.Disagreements)
	}
	if score.Errored != 0 {
		t.Errorf("errored = %d, want 0", score.Errored)
	}
	// The retester's own instructions must reach the backend as the system prompt.
	if m := prov; !strings.Contains(m.gotSystem, "vulnerability retest") {
		t.Errorf("system prompt not passed through to provider; got %q", truncate(m.gotSystem, 60))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

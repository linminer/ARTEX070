package wafir

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/gowebpki/jcs"
)

// ProducerVersion is stamped into provenance.generator_version by NewRule.
const ProducerVersion = "0.1.0"

// NewInput is what a producer supplies to synthesize a rule from a confirmed finding: the
// portable Detection (the match derived from the exploit, not the literal payload), the
// proof Exploit, and the finding/lifecycle metadata. Derived fields (id, traffic_hash,
// created_at) are computed here, not supplied.
type NewInput struct {
	Detection  Detection
	Exploit    Exploit
	FindingRef string
	Producer   string // producing instance id, e.g. an ARTEX instance label
	Generator  string // tool name, e.g. "artex"
	Model      string // optional model id that synthesized the detection
	Severity   string
	Confidence string
}

// NewRule assembles a candidate rule and fills every derived field. It does not validate
// against the engine (call RunValidation) and does not sign (call Sign): a fresh rule is a
// candidate until both are done.
func NewRule(in NewInput) (*Rule, error) {
	r := &Rule{
		Schema:        SchemaURL,
		FormatVersion: FormatVersion,
		Detection:     in.Detection,
		Source: Source{
			FindingRef:       in.FindingRef,
			ProducerInstance: in.Producer,
			Exploit:          in.Exploit,
		},
		Lifecycle: Lifecycle{
			Kind:       KindVirtualPatch,
			Severity:   in.Severity,
			Confidence: in.Confidence,
			CreatedAt:  nowRFC3339(),
			Status:     StatusCandidate,
		},
		Provenance: Provenance{
			Generator:        in.Generator,
			GeneratorVersion: ProducerVersion,
			Model:            in.Model,
		},
	}

	th, err := TrafficHash(&in.Exploit.Request)
	if err != nil {
		return nil, err
	}
	r.Source.Exploit.TrafficHash = th

	id, err := DeriveID(r)
	if err != nil {
		return nil, err
	}
	r.ID = id
	return r, nil
}

// TrafficHash is the "sha256:"-prefixed hash of the canonical (JCS) proof request. It lets
// a consumer confirm the embedded proof was not altered after the rule was signed.
func TrafficHash(req *ProofRequest) (string, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	canon, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// RunValidation evaluates the rule against its own embedded proof request in the reference
// engine and fills the Validation block: the true-positive result (did it block the proof)
// and the engine identity. Benign/false-positive and bypass evidence are supplied by the
// caller via the returned Validation (the producer owns the benign corpus); the true
// positive is computed here because it is deterministic from the rule and its proof.
//
// RunValidation sets status to validated only if the rule blocked its proof; otherwise it
// leaves the rule a candidate (a rule that cannot block its own exploit is not enforceable).
func RunValidation(r *Rule) error {
	dec, err := Evaluate(r, &r.Source.Exploit.Request)
	if err != nil {
		return err
	}
	proofHash, err := TrafficHash(&r.Source.Exploit.Request)
	if err != nil {
		return err
	}
	r.Validation = &Validation{
		Engine:        EngineName,
		EngineVersion: EngineVersion,
		TruePositive: TruePositive{
			Blocked:   dec.Blocked,
			ProofHash: proofHash,
		},
		ValidatedAt: nowRFC3339(),
	}
	if dec.Blocked {
		r.Lifecycle.Status = StatusValidated
	}
	return nil
}

// SignRule derives/refreshes the id and signs in one step, the normal producer finish.
func SignRule(r *Rule, priv ed25519.PrivateKey, publicKeyID string) error {
	id, err := DeriveID(r)
	if err != nil {
		return err
	}
	r.ID = id
	if err := Sign(r, priv, publicKeyID); err != nil {
		return err
	}
	if err := Validate(r); err != nil {
		return fmt.Errorf("wafir: produced rule failed self-validation: %w", err)
	}
	return nil
}

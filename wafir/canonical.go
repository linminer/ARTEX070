package wafir

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/gowebpki/jcs"
)

// CanonicalJSON returns the RFC 8785 (JCS) canonical serialization of the rule with the
// signature value cleared. This is the exact byte sequence that Sign signs and Verify
// checks, so two producers that agree on the content produce byte-identical input.
func CanonicalJSON(r *Rule) ([]byte, error) {
	clone := *r
	if clone.Provenance.Signature != nil {
		sig := *clone.Provenance.Signature
		sig.Value = ""
		clone.Provenance.Signature = &sig
	}
	raw, err := json.Marshal(&clone)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

// canonicalIdentity is the JCS canonical form of {detection, source}: the content that
// uniquely identifies a rule (the exploit and the match derived from it), from which the
// stable id is hashed so the same exploit yields the same id across producers.
func canonicalIdentity(r *Rule) ([]byte, error) {
	raw, err := json.Marshal(struct {
		Detection Detection `json:"detection"`
		Source    Source    `json:"source"`
	}{r.Detection, r.Source})
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

// DeriveID computes the stable id: "wafir-" + the first 12 hex of sha256 over the
// canonical identity. Deterministic and producer-independent.
func DeriveID(r *Rule) (string, error) {
	c, err := canonicalIdentity(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return "wafir-" + hex.EncodeToString(sum[:])[:12], nil
}

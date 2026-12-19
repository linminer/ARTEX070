package wafir

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"time"
)

// Sign signs the rule's canonical form (RFC 8785 JCS, signature value cleared) with an
// ed25519 private key and writes provenance.signature. publicKeyID is an opaque label a
// consumer uses to locate the matching public key out of band (WAFIR carries no key
// distribution of its own — trust in the key is the deploying org's policy).
func Sign(r *Rule, priv ed25519.PrivateKey, publicKeyID string) error {
	r.Provenance.Signature = &Signature{
		Algorithm:   "ed25519",
		PublicKeyID: publicKeyID,
		Value:       "",
	}
	canon, err := CanonicalJSON(r)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, canon)
	r.Provenance.Signature.Value = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// Verify checks the ed25519 signature over the rule's canonical form. A missing signature
// is an error: a consumer that enforces rules MUST verify, and "unsigned" is not "valid".
// Verifying establishes integrity and authorship only; it does not establish that the rule
// actually blocks the exploit — for that a consumer re-runs Evaluate against the proof.
func Verify(r *Rule, pub ed25519.PublicKey) error {
	sig := r.Provenance.Signature
	if sig == nil {
		return fmt.Errorf("wafir: rule is unsigned")
	}
	if sig.Algorithm != "ed25519" {
		return fmt.Errorf("wafir: unsupported signature algorithm %q", sig.Algorithm)
	}
	raw, err := base64.StdEncoding.DecodeString(sig.Value)
	if err != nil {
		return fmt.Errorf("wafir: signature value is not valid base64: %w", err)
	}
	canon, err := CanonicalJSON(r)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canon, raw) {
		return fmt.Errorf("wafir: signature verification failed")
	}
	return nil
}

// nowRFC3339 is the producer's clock, indirected for deterministic tests.
var nowRFC3339 = func() string { return time.Now().UTC().Format(time.RFC3339) }

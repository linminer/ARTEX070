package wafir

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
)

var (
	reID   = regexp.MustCompile(`^wafir-[0-9a-f]{8,}$`)
	reHash = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Parse unmarshals and structurally validates a WAFIR document. Unknown fields are
// rejected (the schema is additionalProperties:false), so a document carrying a field
// this version does not know is refused rather than silently ignored.
func Parse(data []byte) (*Rule, error) {
	var r Rule
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("wafir: parse: %w", err)
	}
	if err := Validate(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Validate checks a rule against the structural rules of WAFIR 0.1. It mirrors the JSON
// Schema; the schema file is the normative artifact for non-Go consumers and the two are
// held in sync by the conformance vectors.
func Validate(r *Rule) error {
	if r.FormatVersion != FormatVersion {
		return fmt.Errorf("wafir: unsupported format_version %q (this implementation is %q)", r.FormatVersion, FormatVersion)
	}
	if !reID.MatchString(r.ID) {
		return fmt.Errorf("wafir: id %q does not match ^wafir-[0-9a-f]{8,}$", r.ID)
	}
	if err := validateDetection(&r.Detection); err != nil {
		return err
	}
	if err := validateSource(&r.Source); err != nil {
		return err
	}
	if r.Validation != nil {
		if err := validateValidation(r.Validation); err != nil {
			return err
		}
	}
	if r.Lifecycle.Kind != KindVirtualPatch {
		return fmt.Errorf("wafir: lifecycle.kind must be %q", KindVirtualPatch)
	}
	if !inSet(r.Lifecycle.Status, Statuses) {
		return fmt.Errorf("wafir: lifecycle.status %q invalid", r.Lifecycle.Status)
	}
	if r.Provenance.Generator == "" {
		return fmt.Errorf("wafir: provenance.generator is required")
	}
	if sig := r.Provenance.Signature; sig != nil {
		if sig.Algorithm != "ed25519" && sig.Algorithm != "ecdsa-p256" {
			return fmt.Errorf("wafir: provenance.signature.algorithm %q invalid", sig.Algorithm)
		}
		if sig.PublicKeyID == "" || sig.Value == "" {
			return fmt.Errorf("wafir: provenance.signature requires public_key_id and value")
		}
	}
	for k := range r.Targets {
		if !reVendorKey.MatchString(k) {
			return fmt.Errorf("wafir: targets key %q must match ^x-[a-z0-9_]+$", k)
		}
	}
	return nil
}

var reVendorKey = regexp.MustCompile(`^x-[a-z0-9_]+$`)

func validateDetection(d *Detection) error {
	if d.Class == "" {
		return fmt.Errorf("wafir: detection.class is required")
	}
	if !inSet(d.MatchLocation, MatchLocations) {
		return fmt.Errorf("wafir: detection.match_location %q invalid", d.MatchLocation)
	}
	if !inSet(d.Operator, Operators) {
		return fmt.Errorf("wafir: detection.operator %q invalid", d.Operator)
	}
	if d.Pattern == "" {
		return fmt.Errorf("wafir: detection.pattern is required")
	}
	if !inSet(d.Action, Actions) {
		return fmt.Errorf("wafir: detection.action %q invalid", d.Action)
	}
	for _, t := range d.Transformations {
		if !inSet(t, Transformations) {
			return fmt.Errorf("wafir: detection.transformations contains invalid %q", t)
		}
	}
	if d.Scope != nil {
		if d.Scope.PathMatch != "" && !inSet(d.Scope.PathMatch, PathMatches) {
			return fmt.Errorf("wafir: detection.scope.path_match %q invalid", d.Scope.PathMatch)
		}
		if d.Scope.Method != "" && !inSet(d.Scope.Method, Methods) {
			return fmt.Errorf("wafir: detection.scope.method %q invalid", d.Scope.Method)
		}
	}
	return nil
}

func validateSource(s *Source) error {
	if s.Exploit.Request.Method == "" || s.Exploit.Request.URL == "" {
		return fmt.Errorf("wafir: source.exploit.request requires method and url")
	}
	if !reHash.MatchString(s.Exploit.TrafficHash) {
		return fmt.Errorf("wafir: source.exploit.traffic_hash must match ^sha256:[0-9a-f]{64}$")
	}
	return nil
}

func validateValidation(v *Validation) error {
	if v.Engine == "" {
		return fmt.Errorf("wafir: validation.engine is required")
	}
	if v.ValidatedAt == "" {
		return fmt.Errorf("wafir: validation.validated_at is required")
	}
	if v.TruePositive.ProofHash != "" && !reHash.MatchString(v.TruePositive.ProofHash) {
		return fmt.Errorf("wafir: validation.true_positive.proof_hash malformed")
	}
	if v.FalsePositive.Blocked < 0 || v.FalsePositive.BenignSamples < 0 {
		return fmt.Errorf("wafir: validation.false_positive counts must be non-negative")
	}
	if v.FalsePositive.Rate < 0 || v.FalsePositive.Rate > 1 {
		return fmt.Errorf("wafir: validation.false_positive.rate must be in [0,1]")
	}
	return nil
}

func inSet(v string, set []string) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

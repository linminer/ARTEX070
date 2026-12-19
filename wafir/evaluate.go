package wafir

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// Decision is the result of evaluating a request against a rule.
type Decision struct {
	Blocked     bool   // the rule interrupted the transaction
	Status      int    // HTTP status the interruption would return (0 if not blocked)
	RuleID      int    // the SecRule id that fired (0 if none)
	Interrupted string // raw interruption action, for diagnostics
}

// EngineName and EngineVersion identify the reference evaluator recorded in a Validation.
const (
	EngineName    = "coraza"
	EngineVersion = "v3.8.2"
)

// Evaluate compiles the rule to SecLang and runs an HTTP request through Coraza, the
// reference engine. It is the conformance oracle: a WAFIR implementation in any language
// is conforming for a vector iff its own engine agrees with this function's Blocked result.
//
// A consumer uses Evaluate with Source.Exploit.Request as the request to re-prove a rule
// before enforcing it (inert-until-validated): a rule that no longer blocks its own proof
// is not trustworthy regardless of its signature.
func Evaluate(r *Rule, req *ProofRequest) (*Decision, error) {
	seclang, err := ToSecLang(r)
	if err != nil {
		return nil, err
	}
	return evaluateSecLang(seclang, req)
}

func evaluateSecLang(seclang string, req *ProofRequest) (*Decision, error) {
	directives := "SecRuleEngine On\nSecRequestBodyAccess On\n" + seclang
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("wafir: compile rule: %w", err)
	}

	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	uri := req.URL
	if u, perr := url.Parse(req.URL); perr == nil && u.IsAbs() {
		uri = u.RequestURI()
	}
	method := req.Method
	if method == "" {
		method = "GET"
	}
	tx.ProcessURI(uri, method, "HTTP/1.1")

	for k, v := range req.Headers {
		tx.AddRequestHeader(k, v)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return decisionFrom(it), nil
	}

	if req.BodyB64 != "" {
		body, berr := base64.StdEncoding.DecodeString(req.BodyB64)
		if berr != nil {
			return nil, fmt.Errorf("wafir: body_b64 is not valid base64: %w", berr)
		}
		if _, _, werr := tx.WriteRequestBody(body); werr != nil {
			return nil, fmt.Errorf("wafir: write request body: %w", werr)
		}
	}
	// Always finalize the request-body phase (phase 2), even with no body: WAFIR rules
	// evaluate in phase 2 (so ARGS_POST is available), and phase-2 rules — including those
	// that only read the query or headers — never fire until this phase is processed.
	if it, perr := tx.ProcessRequestBody(); perr != nil {
		return nil, fmt.Errorf("wafir: process request body: %w", perr)
	} else if it != nil {
		return decisionFrom(it), nil
	}

	if it := tx.Interruption(); it != nil {
		return decisionFrom(it), nil
	}
	return &Decision{Blocked: false}, nil
}

func decisionFrom(it *types.Interruption) *Decision {
	return &Decision{
		Blocked:     true,
		Status:      it.Status,
		RuleID:      it.RuleID,
		Interrupted: strings.ToLower(it.Action),
	}
}

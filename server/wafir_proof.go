package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wafir"
)

// wafirMaxProofBody caps the proof request body embedded in a WAFIR rule. A larger
// body is dropped (the detection still matches on method/URL/query/headers); the
// rule stays portable and small.
const wafirMaxProofBody = 64 * 1024

// wafirRedactedReqHeaders are request headers stripped from the embedded proof: the
// victim's own credentials and session, which a portable, signed, shareable rule
// must not carry. A WAF inspects the request regardless of these, so dropping them
// does not weaken the re-proof. Hop-by-hop headers are dropped too (they describe
// one connection, not the attack).
var wafirRedactedReqHeaders = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"authentication":       true,
	"cookie":               true,
	"x-api-key":            true,
	"api-key":              true,
	"x-auth-token":         true,
	"x-amz-security-token": true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
	// hop-by-hop / transport
	"connection":        true,
	"proxy-connection":  true,
	"keep-alive":        true,
	"te":                true,
	"trailer":           true,
	"transfer-encoding": true,
	"upgrade":           true,
	"content-length":    true,
}

// buildWAFIRProof assembles the WAFIR Exploit (proof request + response signal) for
// a finding from its bound proof traffic — the same evidence the verifier and the
// replay tier read. It prefers a binding with role "proof", falling back to
// "verification". Sensitive request headers are redacted. The returned snapshot is
// the chosen proof snapshot (for the caller's scope/metadata).
func (s *Server) buildWAFIRProof(ctx context.Context, findingID int64) (wafir.Exploit, db.TrafficEvidenceSnapshot, error) {
	var zero wafir.Exploit
	var zeroSnap db.TrafficEvidenceSnapshot
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return zero, zeroSnap, err
	}
	if ft == nil {
		return zero, zeroSnap, fmt.Errorf("finding %d has no bound traffic", findingID)
	}
	var snap db.TrafficEvidenceSnapshot
	found := false
	for _, want := range []string{"proof", "verification"} {
		for _, b := range ft.Bindings {
			if b.Role == want {
				snap = b.Snapshot
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		return zero, zeroSnap, fmt.Errorf("finding %d has no proof or verification traffic bound", findingID)
	}
	if strings.TrimSpace(snap.URL) == "" {
		return zero, zeroSnap, fmt.Errorf("proof snapshot for finding %d has no URL", findingID)
	}

	method := strings.TrimSpace(snap.Method)
	if method == "" {
		method = http.MethodGet
	}

	pr := wafir.ProofRequest{
		Method:  method,
		URL:     snap.URL,
		Headers: redactProofHeaders(parseHeadHeaders(snap.ReqHead)),
	}
	if snap.ReqLen > 0 && snap.ReqLen <= wafirMaxProofBody {
		if f, length, err := s.evidenceStore().OpenBody(snap, "request"); err == nil {
			raw, rerr := io.ReadAll(io.LimitReader(f, wafirMaxProofBody+1))
			f.Close()
			if rerr == nil && int64(len(raw)) == length && int64(len(raw)) == snap.ReqLen {
				pr.BodyB64 = base64.StdEncoding.EncodeToString(raw)
			}
		}
	}

	ex := wafir.Exploit{Request: pr}
	if snap.Status != 0 {
		ex.ResponseSignal = &wafir.ResponseSignal{Status: snap.Status}
	}
	return ex, snap, nil
}

// redactProofHeaders flattens parsed request headers to the WAFIR map form, dropping
// credential/session and hop-by-hop headers (wafirRedactedReqHeaders). Multi-valued
// headers are joined with ", ".
func redactProofHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for name, vals := range h {
		if wafirRedactedReqHeaders[strings.ToLower(name)] {
			continue
		}
		if len(vals) == 0 {
			continue
		}
		out[name] = strings.Join(vals, ", ")
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

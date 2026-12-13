package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

// Replay-first retest tier (off by default).
//
// Before the agentic retester runs, this tier tries a cheap byte-replay of a
// finding's recorded proof request and compares the live response against the one
// captured when the finding was proven. It is deliberately one-directional: a
// byte-for-byte match (same status, body length and body hash) seals a
// "reproduced" verdict; ANYTHING else — ineligible evidence, a changed response,
// an unreachable host, any uncertainty — returns no verdict so the caller
// escalates to the full agentic retest. The tier therefore never declares a
// finding "fixed"; only the agent can do that. A false "still vulnerable" at
// worst wastes a human's recheck, whereas a false "fixed" would hide a live hole,
// so the asymmetry is intentional.
//
// v1 scope is narrow because the evidence store keeps only head blocks (not
// bodies): a request body cannot be reconstructed, so only a single bodyless
// GET/HEAD proof is eligible. Everything else is the agent's job.

// replayMaxBody caps how much of a live response the tier reads to hash. A larger
// body escalates rather than being read unbounded.
const replayMaxBody = 16 << 20 // 16 MiB

// replayTimeout bounds a single proof-request replay.
const replayTimeout = 30 * time.Second

// replayHopHeaders are connection-scoped request headers that must not be copied
// from the recorded head onto the replay request; the transport owns them.
var replayHopHeaders = map[string]bool{
	"host":              true, // net/http sets it from the URL
	"content-length":    true, // bodyless replay; the transport sets it
	"connection":        true,
	"proxy-connection":  true,
	"keep-alive":        true,
	"transfer-encoding": true,
	"te":                true,
	"trailer":           true,
	"upgrade":           true,
}

// replayRetestEnabled reports whether the replay-first tier is on. Off by default;
// ARTEX_RETEST_REPLAY=1/true/on/yes turns it on. When off, every retest runs the
// agentic path exactly as before.
func replayRetestEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RETEST_REPLAY"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// tryReplayRetest attempts to confirm a finding still reproduces by byte-replaying
// its single bodyless HTTP proof request. It returns hit=true ONLY on a
// byte-for-byte match with the recorded response (same status, length and body
// hash) — a conservative "still reproduces" with a ready summary/evidence to seal.
// Any other outcome returns hit=false so the caller runs the agentic retest.
//
// ctx must already carry the retest's target scope (intercept.WithTargetScope) so
// the send uses the same egress gate and pinned dialer as agent traffic.
func (s *Server) tryReplayRetest(ctx context.Context, r *db.FindingRetest) (hit bool, summary, evidence string) {
	snap, eligible := s.replayProofSnapshot(ctx, r.FindingID)
	if !eligible {
		return false, "", ""
	}
	u, err := url.Parse(strings.TrimSpace(snap.URL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false, "", ""
	}
	return replayAndMatch(ctx, replayClient(ctx), snap, u)
}

// replayAndMatch sends the reconstructed proof request with client and reports a
// byte-for-byte match with the recorded response. Split from tryReplayRetest (and
// taking the client explicitly) so the send-and-assert path is testable without a
// database: tryReplayRetest handles only the DB load and URL validation.
func replayAndMatch(ctx context.Context, client *http.Client, snap db.TrafficEvidenceSnapshot, u *url.URL) (hit bool, summary, evidence string) {
	req, err := buildReplayRequest(ctx, snap, u)
	if err != nil {
		return false, "", ""
	}
	resp, err := egress.Do(egress.Current(), ctx, u, func() (*http.Response, error) { return client.Do(req) })
	if err != nil || resp == nil {
		return false, "", "" // unreachable / gate-denied / error → let the agent decide
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, replayMaxBody+1))
	if err != nil || int64(len(body)) > replayMaxBody {
		return false, "", ""
	}
	if !proofReproduced(snap, resp.StatusCode, body) {
		return false, "", "" // changed / fixed / uncertain → escalate to the agent
	}
	sum := sha256.Sum256(body)
	summary = "[replay] Byte-replay of the recorded proof request reproduced the original response — the finding still reproduces."
	evidence = fmt.Sprintf(`Replay-first retest tier (ARTEX_RETEST_REPLAY) — verdict: reproduced.

Proof request replayed: %s %s
Proof snapshot:         %s (bodyless)

Live response:   status %d, %d bytes, sha256 %s
Recorded proof:  status %d, %d bytes, sha256 %s

The live status, body length and body hash matched the recorded proof byte-for-byte, so the vulnerability still reproduces. This tier never concludes "fixed": any change in the response (status, length or content) escalates to the full agentic retest instead.`,
		snap.Method, snap.URL, snap.ID,
		resp.StatusCode, int64(len(body)), hex.EncodeToString(sum[:]),
		snap.Status, snap.RespLen, snap.RespHash)
	return true, summary, evidence
}

// proofReproduced reports whether a live response matches the recorded proof
// byte-for-byte: identical status, body length and body sha256. An empty recorded
// hash never matches. This is the ONLY path to a "reproduced" verdict, so it is
// deliberately strict — a changed or fixed endpoint fails it and escalates to the
// agentic retest rather than being mislabelled as still vulnerable.
func proofReproduced(snap db.TrafficEvidenceSnapshot, status int, body []byte) bool {
	if snap.RespHash == "" || status != snap.Status || int64(len(body)) != snap.RespLen {
		return false
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]) == snap.RespHash
}

// replayProofSnapshot returns the finding's proof snapshot when it is eligible for
// replay, else eligible=false. v1 eligibility is deliberately narrow: exactly one
// binding with role "proof", a GET/HEAD request (safe and idempotent), and no
// request body (ReqLen==0) — the evidence store keeps only head blocks, so a
// body-bearing request cannot be byte-replayed from it.
func (s *Server) replayProofSnapshot(ctx context.Context, findingID int64) (db.TrafficEvidenceSnapshot, bool) {
	var zero db.TrafficEvidenceSnapshot
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil || ft == nil {
		return zero, false
	}
	var proofs []db.TrafficEvidenceSnapshot
	for _, b := range ft.Bindings {
		if b.Role == "proof" {
			proofs = append(proofs, b.Snapshot)
		}
	}
	if len(proofs) != 1 {
		return zero, false // zero, or a multi-step proof → agent
	}
	snap := proofs[0]
	switch strings.ToUpper(strings.TrimSpace(snap.Method)) {
	case http.MethodGet, http.MethodHead:
	default:
		return zero, false
	}
	if snap.ReqLen != 0 {
		return zero, false // a request body we cannot reconstruct from the head
	}
	if strings.TrimSpace(snap.URL) == "" {
		return zero, false
	}
	return snap, true
}

// buildReplayRequest reconstructs the proof request from the recorded head. Only a
// bodyless GET/HEAD reaches here (see replayProofSnapshot), so it carries the
// recorded headers (minus hop-by-hop and Host) and no body.
func buildReplayRequest(ctx context.Context, snap db.TrafficEvidenceSnapshot, u *url.URL) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(strings.TrimSpace(snap.Method)), u.String(), nil)
	if err != nil {
		return nil, err
	}
	for name, vals := range parseHeadHeaders(snap.ReqHead) {
		if replayHopHeaders[strings.ToLower(name)] {
			continue
		}
		for _, v := range vals {
			req.Header.Add(name, v)
		}
	}
	return req, nil
}

// parseHeadHeaders extracts the headers from a recorded request head block. The
// first line is the request line (ignored — method and URL come from the snapshot
// fields); the rest are "Key: Value" pairs until a blank line. Tolerant of LF or
// CRLF line endings.
func parseHeadHeaders(head string) http.Header {
	out := http.Header{}
	for i, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		if i == 0 {
			continue // request line
		}
		if strings.TrimSpace(line) == "" {
			break
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		name := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(line[:idx]))
		out.Add(name, strings.TrimSpace(line[idx+1:]))
	}
	return out
}

// replayClient builds the egress-governed HTTP client for a replay send: the
// target-pinned dialer of the retest's scope (so it honours the same gate as agent
// traffic), compression disabled so the body bytes match the recorded hash, and no
// redirect following — the recorded proof is a single exchange, and not following
// means no un-gated redirect hop can leave the target.
func replayClient(ctx context.Context) *http.Client {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	tr := &http.Transport{
		DialContext:         intercept.PinnedDialer("retest_replay", scoped),
		DisableCompression:  true, // keep the body as sent, so sha256 matches the recorded proof
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       replayTimeout,
	}
}

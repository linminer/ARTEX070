package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"bytes"
	"fmt"
	"io"
	"log"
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
// Eligibility is a single-request proof: exactly one binding with role "proof".
// The request body is reconstructed from the evidence store (which keeps the exact
// recorded bytes, content-addressed and hash-verified), so a body-bearing proof of
// ANY method is replayable, capped at replayMaxReqBody — a larger body escalates to
// the agent rather than being replayed. A multi-step proof is still the agent's job.
// Replaying a state-changing method (POST/PUT/…) re-sends the recorded exploit; this
// is the same request the agentic retest would re-run, under the same egress scope,
// target gate and stealth cadence, and the tier still only ever seals "reproduced".

// replayMaxBody caps how much of a live response the tier reads to hash. A larger
// body escalates rather than being read unbounded.
const replayMaxBody = 16 << 20 // 16 MiB

// replayMaxReqBody caps the recorded request body the tier will reconstruct and
// replay. A proof request larger than this (a big upload PoC) escalates to the
// agent instead of being byte-replayed.
const replayMaxReqBody = 1 << 20 // 1 MiB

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
	// Reconstruct the recorded request body (if any) from the evidence store. A body
	// we cannot load in full is a miss, so a partial proof is never sent.
	var reqBody []byte
	if snap.ReqLen > 0 {
		b, ok := s.openReplayReqBody(snap)
		if !ok {
			return false, "", ""
		}
		reqBody = b
	}
	return replayAndMatch(ctx, replayClient(ctx), snap, u, reqBody)
}

// openReplayReqBody loads the exact recorded request body from the evidence store,
// up to replayMaxReqBody. OpenBody verifies the file against the snapshot's hash and
// length, so the bytes returned are byte-for-byte the proof request's body. Reports
// false (escalate to the agent) when the body is oversized, missing, or short.
func (s *Server) openReplayReqBody(snap db.TrafficEvidenceSnapshot) ([]byte, bool) {
	if snap.ReqLen > replayMaxReqBody {
		return nil, false
	}
	f, length, err := s.evidenceStore().OpenBody(snap, "request")
	if err != nil {
		return nil, false
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, replayMaxReqBody+1))
	if err != nil || int64(len(body)) != length || int64(len(body)) != snap.ReqLen {
		return nil, false
	}
	return body, true
}

// tryReplaySeal runs the replay-first tier for a pending retest conversation and,
// on a byte-for-byte reproduction, claims and seals the row as a replay-confirmed
// "reproduced" verdict — returning true so the caller skips the agentic retest. It
// returns false (leaving the row 'pending') on anything else: not a retest
// conversation, not pending, ineligible evidence, a changed/unreachable response,
// or a cancelled context. The row only leaves 'pending' on a confirmed hit, so a
// miss escalates cleanly to the agentic path with the row untouched.
//
// This is phase 1 of runRetestConversation: it runs under the replaySem pool, NOT
// the agentic retestSem, so a cheap confirmation never occupies a scarce LLM slot.
func (s *Server) tryReplaySeal(ctx context.Context, c *db.Conversation) bool {
	if c.AgentKey != db.FindingRetestAgentKey {
		return false
	}
	// Load without the run cancellation so the state read is stable; the replay send
	// below uses ctx so a stop aborts it.
	r, err := s.m.pg.FindingRetestForConversation(context.Background(), c.ID)
	if err != nil || r == nil || r.Status != "pending" || ctx.Err() != nil {
		return false
	}
	// Mirror the agent turn's target scope (gate + pinned dialer) for the send.
	rctx := intercept.WithTargetScope(ctx, intercept.TargetScope{ConversationID: c.ID,
		Enabled: func() bool { return c.TargetGate }, WaitBound: intercept.DefaultTargetWaitBound,
		Interceptor: s.m.interceptor})
	hit, summary, evidence := s.tryReplayRetest(rctx, r)
	if !hit {
		return false
	}
	// Confirmed reproduction: claim the row (pending→running) and seal it.
	started, err := s.m.pg.StartFindingRetest(ctx, r.ID)
	if err != nil || !started {
		return false // lost the row to a concurrent actor or a DB error; let phase 2 handle it
	}
	if err := s.m.pg.RecordFindingRetestResult(ctx, c.ID, "reproduced", summary, evidence); err != nil {
		// Claimed the row but could not record the verdict: seal it failed so it does
		// not strand in 'running'. A rare DB error; the operator can retest.
		log.Printf("[conv %d] replay seal: %v", c.ID, err)
		s.finishRetest(r.ID, "failed", "replay verdict could not be recorded; please retest")
		return true
	}
	_ = s.m.pg.SetFindingRetestKind(ctx, c.ID, "replay")
	_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text",
		Summary: "Replay tier: the recorded proof request reproduced the original response — still vulnerable.", Detail: evidence})
	s.finishRetest(r.ID, "completed", "")
	return true
}

// replayAndMatch sends the reconstructed proof request with client and reports a
// byte-for-byte match with the recorded response. Split from tryReplayRetest (and
// taking the client explicitly) so the send-and-assert path is testable without a
// database: tryReplayRetest handles only the DB load and URL validation.
func replayAndMatch(ctx context.Context, client *http.Client, snap db.TrafficEvidenceSnapshot, u *url.URL, reqBody []byte) (hit bool, summary, evidence string) {
	req, err := buildReplayRequest(ctx, snap, u, reqBody)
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
// replay, else eligible=false. Eligibility is a single-request proof: exactly one
// binding with role "proof", a URL, a method, and a request body within
// replayMaxReqBody (the body itself is loaded from the evidence store at send time).
// A body larger than the cap, or a multi-step proof (0 or >1 proof bindings),
// escalates to the agent. Method is NOT restricted — a recorded POST/PUT proof is
// replayed byte-for-byte, the same request the agent would re-run.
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
	if strings.TrimSpace(snap.Method) == "" || strings.TrimSpace(snap.URL) == "" {
		return zero, false
	}
	if snap.ReqLen < 0 || snap.ReqLen > replayMaxReqBody {
		return zero, false // oversized body → let the agent handle it
	}
	return snap, true
}

// buildReplayRequest reconstructs the proof request from the recorded head and the
// recorded request body (reqBody, empty for a bodyless proof). It carries the
// recorded headers minus hop-by-hop and Host (the transport sets Content-Length from
// the body). GetBody is set so the transport can rewind the body on a retry/redirect.
func buildReplayRequest(ctx context.Context, snap db.TrafficEvidenceSnapshot, u *url.URL, reqBody []byte) (*http.Request, error) {
	var body io.Reader
	if len(reqBody) > 0 {
		body = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(strings.TrimSpace(snap.Method)), u.String(), body)
	if err != nil {
		return nil, err
	}
	if len(reqBody) > 0 {
		req.ContentLength = int64(len(reqBody))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(reqBody)), nil }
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

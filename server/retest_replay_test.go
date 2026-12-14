package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// noFollowClient mirrors replayClient's redirect policy without the pinned dialer,
// so tests can reach an httptest server directly.
func noFollowClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestReplayRetestEnabled(t *testing.T) {
	for _, v := range []string{"1", "true", "on", "YES", " On "} {
		t.Setenv("ARTEX_RETEST_REPLAY", v)
		if !replayRetestEnabled() {
			t.Errorf("%q should enable the tier", v)
		}
	}
	for _, v := range []string{"", "0", "false", "off", "nope"} {
		t.Setenv("ARTEX_RETEST_REPLAY", v)
		if replayRetestEnabled() {
			t.Errorf("%q should leave the tier off (default)", v)
		}
	}
}

func TestReplayConcurrencyLimit(t *testing.T) {
	t.Setenv("ARTEX_REPLAY_CONCURRENCY", "")
	if got := replayConcurrencyLimit(); got != 16 {
		t.Fatalf("default replay concurrency = %d, want 16", got)
	}
	// The replay pool must default larger than the agentic pool: cheap confirmations
	// run in parallel instead of queueing behind the scarce agentic retest slots.
	t.Setenv("ARTEX_RETEST_CONCURRENCY", "")
	if replayConcurrencyLimit() <= retestConcurrencyLimit() {
		t.Fatalf("replay pool (%d) must default larger than the agentic pool (%d)",
			replayConcurrencyLimit(), retestConcurrencyLimit())
	}
	for in, want := range map[string]int{"1": 1, "32": 32, "64": 64} {
		t.Setenv("ARTEX_REPLAY_CONCURRENCY", in)
		if got := replayConcurrencyLimit(); got != want {
			t.Errorf("ARTEX_REPLAY_CONCURRENCY=%q → %d, want %d", in, got, want)
		}
	}
	for _, bad := range []string{"0", "-5", "abc", " "} {
		t.Setenv("ARTEX_REPLAY_CONCURRENCY", bad)
		if got := replayConcurrencyLimit(); got != 16 {
			t.Errorf("ARTEX_REPLAY_CONCURRENCY=%q → %d, want fallback 16", bad, got)
		}
	}
}

func TestParseHeadHeaders(t *testing.T) {
	head := "GET /p?q=1 HTTP/1.1\nHost: h\nX-A: 1\nX-B: two words\n\nAfter-Blank: ignored\n"
	h := parseHeadHeaders(head)
	if h.Get("Host") != "h" || h.Get("X-A") != "1" || h.Get("X-B") != "two words" {
		t.Fatalf("headers not parsed: %#v", h)
	}
	if h.Get("After-Blank") != "" {
		t.Fatal("content after the blank line must be ignored")
	}
	// CRLF endings and a malformed line.
	h2 := parseHeadHeaders("GET / HTTP/1.1\r\nX-A: 1\r\nnocolon\r\nX-C: 3\r\n")
	if h2.Get("X-A") != "1" || h2.Get("X-C") != "3" {
		t.Fatalf("CRLF parse failed: %#v", h2)
	}
}

func TestBuildReplayRequest(t *testing.T) {
	snap := db.TrafficEvidenceSnapshot{
		Method:  "GET",
		URL:     "https://target.example/x?q=1",
		ReqHead: "GET /x?q=1 HTTP/1.1\r\nHost: target.example\r\nUser-Agent: ArtexProof\r\nCookie: s=abc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
	}
	u, _ := url.Parse(snap.URL)
	req, err := buildReplayRequest(context.Background(), snap, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "GET" || req.URL.String() != snap.URL || req.Body != nil {
		t.Fatalf("unexpected request: %s %s body=%v", req.Method, req.URL, req.Body)
	}
	if req.Header.Get("User-Agent") != "ArtexProof" || req.Header.Get("Cookie") != "s=abc" {
		t.Fatalf("recorded headers dropped: %#v", req.Header)
	}
	// Hop-by-hop and Host must not be copied from the head onto the request.
	if req.Header.Get("Content-Length") != "" || req.Header.Get("Connection") != "" || req.Header.Get("Host") != "" {
		t.Fatalf("hop-by-hop/Host headers leaked: %#v", req.Header)
	}
}

func TestBuildReplayRequestWithBody(t *testing.T) {
	reqBody := []byte(`{"id":42,"q":"' OR 1=1--"}`)
	snap := db.TrafficEvidenceSnapshot{
		Method:  "POST",
		URL:     "https://target.example/api/search",
		ReqLen:  int64(len(reqBody)),
		ReqHead: "POST /api/search HTTP/1.1\r\nHost: target.example\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n",
	}
	u, _ := url.Parse(snap.URL)
	req, err := buildReplayRequest(context.Background(), snap, u, reqBody)
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "POST" {
		t.Fatalf("method = %q, want POST", req.Method)
	}
	if req.ContentLength != int64(len(reqBody)) {
		t.Fatalf("ContentLength = %d, want %d", req.ContentLength, len(reqBody))
	}
	if req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("recorded Content-Type dropped: %#v", req.Header)
	}
	// The recorded Content-Length header is hop-by-hop and must not be copied; the
	// transport derives it from the body we attached.
	if req.Header.Get("Content-Length") != "" {
		t.Fatalf("recorded Content-Length leaked: %#v", req.Header)
	}
	// Body must be readable, and GetBody must rewind to the same bytes for a retry.
	got, _ := io.ReadAll(req.Body)
	if string(got) != string(reqBody) {
		t.Fatalf("body = %q, want %q", got, reqBody)
	}
	rb, err := req.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	got2, _ := io.ReadAll(rb)
	if string(got2) != string(reqBody) {
		t.Fatalf("GetBody rewind = %q, want %q", got2, reqBody)
	}
}

func TestProofReproduced(t *testing.T) {
	body := []byte("leaked-row-42\n")
	snap := db.TrafficEvidenceSnapshot{Status: 200, RespLen: int64(len(body)), RespHash: sha(body)}

	if !proofReproduced(snap, 200, body) {
		t.Fatal("identical status/len/hash must match")
	}
	if proofReproduced(snap, 500, body) {
		t.Fatal("status change must not match")
	}
	if proofReproduced(snap, 200, []byte("leaked-row-42")) { // one byte shorter
		t.Fatal("length change must not match")
	}
	if proofReproduced(snap, 200, []byte("patched-now!!\n")) { // same length, different bytes
		t.Fatal("body change at equal length must not match (hash differs)")
	}
	if proofReproduced(db.TrafficEvidenceSnapshot{Status: 200, RespLen: 0, RespHash: ""}, 200, nil) {
		t.Fatal("an empty recorded hash must never match")
	}
}

func TestReplayAndMatchHit(t *testing.T) {
	body := []byte("still-leaking-secret\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	snap := db.TrafficEvidenceSnapshot{Method: "GET", URL: srv.URL + "/x", Status: 200, RespLen: int64(len(body)), RespHash: sha(body)}
	u, _ := url.Parse(snap.URL)

	hit, summary, evidence := replayAndMatch(context.Background(), noFollowClient(), snap, u, nil)
	if !hit {
		t.Fatal("identical live response should be a reproduced hit")
	}
	if summary == "" || evidence == "" {
		t.Fatal("a hit must carry a non-empty summary and evidence to seal")
	}
}

// A body-bearing POST proof: the server reproduces the recorded response only when
// it receives the exact recorded request body, proving the body was replayed.
func TestReplayAndMatchHitWithBody(t *testing.T) {
	reqBody := []byte(`{"q":"' OR 1=1--"}`)
	proof := []byte("row: admin\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || string(got) != string(reqBody) {
			w.WriteHeader(400) // wrong method/body → not a reproduction
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write(proof)
	}))
	defer srv.Close()
	snap := db.TrafficEvidenceSnapshot{
		Method: "POST", URL: srv.URL + "/api", ReqLen: int64(len(reqBody)),
		ReqHead: "POST /api HTTP/1.1\r\nContent-Type: application/json\r\n\r\n",
		Status:  200, RespLen: int64(len(proof)), RespHash: sha(proof),
	}
	u, _ := url.Parse(snap.URL)
	hit, _, _ := replayAndMatch(context.Background(), noFollowClient(), snap, u, reqBody)
	if !hit {
		t.Fatal("replaying the recorded POST body should reproduce the response (hit)")
	}
	// Without the body the server answers 400, so the tier must NOT report a hit.
	if hit, _, _ := replayAndMatch(context.Background(), noFollowClient(), snap, u, nil); hit {
		t.Fatal("a POST proof replayed without its body must not report reproduced")
	}
}

func TestReplayAndMatchEscalatesOnChange(t *testing.T) {
	proof := []byte("secret-v1\n")
	snap := db.TrafficEvidenceSnapshot{Method: "GET", Status: 200, RespLen: int64(len(proof)), RespHash: sha(proof)}

	cases := map[string]http.HandlerFunc{
		"status change": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403); _, _ = w.Write(proof) },
		"body change": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("patched!!\n"))
		},
		"empty body": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) },
	}
	for name, h := range cases {
		srv := httptest.NewServer(h)
		snap.URL = srv.URL + "/x"
		u, _ := url.Parse(snap.URL)
		hit, _, _ := replayAndMatch(context.Background(), noFollowClient(), snap, u, nil)
		srv.Close()
		if hit {
			t.Errorf("%s: a changed response must escalate (hit=false), not report reproduced", name)
		}
	}
}

func TestReplayAndMatchDoesNotFollowRedirects(t *testing.T) {
	// /a returns a 302 with its own small body; /b (the redirect target) returns a
	// different 200 body. The recorded proof is the 302 itself. A hit proves the
	// client compared the immediate 302 and did not follow to /b.
	body302 := []byte("moved\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/b")
		w.WriteHeader(302)
		_, _ = w.Write(body302)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("elsewhere\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	snap := db.TrafficEvidenceSnapshot{Method: "GET", URL: srv.URL + "/a", Status: 302, RespLen: int64(len(body302)), RespHash: sha(body302)}
	u, _ := url.Parse(snap.URL)
	hit, _, _ := replayAndMatch(context.Background(), noFollowClient(), snap, u, nil)
	if !hit {
		t.Fatal("the recorded 302 should match the immediate response; the client must not follow the redirect")
	}
}

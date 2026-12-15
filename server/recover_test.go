package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

// authGet issues an authenticated GET through the given handler chain.
func authGet(h http.Handler, tok, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// A handler panic becomes a 500 with the app's JSON error shape, the panic value
// never leaks to the client, and the server keeps serving later requests — one
// bad request must not take the process down. Routes go through handlerFor, the
// same chain Handler builds, so recoverPanic is exercised as the outermost layer.
func TestPanicBecomes500AndServerSurvives(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	s.handle(mux, "GET /api/boom", perm.Authenticated, func(http.ResponseWriter, *http.Request) {
		panic("kaboom secret internals")
	})
	healthyHits := 0
	s.handle(mux, "GET /api/ok", perm.Authenticated, func(w http.ResponseWriter, _ *http.Request) {
		healthyHits++
		w.WriteHeader(204)
	})
	h := s.handlerFor(mux)

	// The panic must not propagate out of ServeHTTP; recoverPanic turns it into 500.
	rec := authGet(h, tok, "/api/boom")
	if rec.Code != 500 {
		t.Fatalf("panic route: status=%d, want 500", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("panic route body not JSON: %v (%q)", err, rec.Body.String())
	}
	if _, ok := body["error"]; !ok {
		t.Errorf("panic route body missing \"error\" field: %v", body)
	}
	if got, _ := body["error"].(string); got == "kaboom secret internals" {
		t.Errorf("panic value leaked to client: %q", got)
	}

	// After a panic the same handler keeps serving subsequent requests.
	for i := 0; i < 2; i++ {
		rec := authGet(h, tok, "/api/ok")
		if rec.Code != 204 {
			t.Fatalf("healthy route after panic: status=%d, want 204", rec.Code)
		}
	}
	if healthyHits != 2 {
		t.Errorf("healthy handler ran %d times, want 2", healthyHits)
	}
}

// Once the response has begun (streaming / SSE), a clean 500 is impossible, so
// recoverPanic logs and re-panics with http.ErrAbortHandler to drop the
// connection rather than corrupting the already-sent stream. The status already
// written to the client is left intact.
func TestPanicAfterResponseStartedAborts(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	s.handle(mux, "GET /api/stream", perm.Authenticated, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write([]byte("data: partial\n\n"))
		panic("mid-stream failure")
	})
	h := s.handlerFor(mux)

	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/stream", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	func() {
		defer func() {
			if got := recover(); got != http.ErrAbortHandler {
				t.Fatalf("streaming panic: recovered %v, want http.ErrAbortHandler", got)
			}
		}()
		h.ServeHTTP(rec, r)
	}()
	if rec.Code != 200 {
		t.Errorf("streaming panic rewrote the already-sent status to %d, want 200", rec.Code)
	}
}

package server

import (
	"log"
	"net/http"
	"runtime/debug"
)

// recoverPanic is the outermost middleware in the handler chain. A panic in any
// handler would otherwise bubble up to net/http, which drops that one
// connection — but a panic reached during process start-up work, or one that is
// mishandled, has in the past taken the whole server down in a restart loop.
// Converting a handler panic into a logged 500 keeps a single bad request from
// affecting any other, and never leaks the panic value or stack to the client.
//
// Once the response has begun (a streaming / SSE endpoint has written headers or
// bytes), a clean 500 is no longer possible without corrupting the stream, so we
// log and re-panic with http.ErrAbortHandler, which net/http recognises as a
// request to abort the connection quietly without logging a crash.
func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pw := &panicWriter{ResponseWriter: w}
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			// net/http uses ErrAbortHandler to abort a connection on purpose;
			// let its own machinery handle it rather than turning it into a 500.
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			log.Printf("[panic] %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
			if pw.wrote {
				// Headers/bytes are already on the wire: we cannot write a clean
				// 500. Abort the connection instead of corrupting the response.
				panic(http.ErrAbortHandler)
			}
			writeErr(pw, http.StatusInternalServerError, "internal server error")
		}()
		next.ServeHTTP(pw, r)
	})
}

// panicWriter records whether the response has begun so recoverPanic can tell a
// pre-write panic (recoverable to a 500) from one during streaming (not). It
// forwards Flush so SSE endpoints keep working through the wrapper.
type panicWriter struct {
	http.ResponseWriter
	wrote bool
}

func (p *panicWriter) WriteHeader(code int) {
	p.wrote = true
	p.ResponseWriter.WriteHeader(code)
}

func (p *panicWriter) Write(b []byte) (int, error) {
	p.wrote = true
	return p.ResponseWriter.Write(b)
}

func (p *panicWriter) Flush() {
	// A Flush commits the response even with no explicit Write/WriteHeader.
	p.wrote = true
	if f, ok := p.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (p *panicWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

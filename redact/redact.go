// Package redact produces deterministic, consistent pseudonyms for the
// identifiable fields in engagement data — hostnames, IP addresses, URLs,
// domains and email addresses — so the platform can demo live findings without
// exposing real targets.
//
// It is a pure view transform: it never mutates stored data and never reveals
// the original values. The mapping is deterministic and consistent for the life
// of a Redactor (keyed by its seed): the same host maps to the same label every
// time, so relationships stay legible — a kill-chain across two hosts still
// shows two distinct masked hosts — while the real identities are hidden. The
// seed makes the mapping unguessable from the pseudonyms alone (the hash is
// one-way, and a per-deployment random seed defeats a dictionary attack over
// candidate hostnames).
//
// The package has no dependency on the rest of the codebase so it stays pure and
// testable in isolation.
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Redactor maps identifiable values to stable pseudonyms keyed by a seed.
// The zero value is not usable; construct one with New.
type Redactor struct {
	seed []byte
}

// New returns a Redactor keyed by seed. Two Redactors with the same seed produce
// identical pseudonyms; different seeds produce unrelated ones. For a demo the
// seed is typically a per-process random value, so pseudonyms are stable within
// a running session but cannot be correlated across deployments.
func New(seed string) *Redactor {
	return &Redactor{seed: []byte(seed)}
}

// tokenLen is the number of hex characters in a pseudonym's stable suffix. 8 hex
// = 32 bits of HMAC output, enough that collisions across the thousands of hosts
// in a large engagement stay negligible.
const tokenLen = 8

var (
	hostPseudo  = regexp.MustCompile(`^host-[0-9a-f]{8}$`)
	ipPseudo    = regexp.MustCompile(`^ip-[0-9a-f]{8}$`)
	emailPseudo = regexp.MustCompile(`^user-[0-9a-f]{8}@redacted\.invalid$`)
	urlPseudo   = regexp.MustCompile(`^url-[0-9a-f]{8}$`)
)

// token derives the stable suffix for a value within a kind. kind namespaces the
// space (so a host and an IP that happen to share text get unrelated tokens) and
// is folded into the HMAC input, never revealed.
func (r *Redactor) token(kind, value string) string {
	mac := hmac.New(sha256.New, r.seed)
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum)[:tokenLen]
}

// Host returns the stable pseudonym for a hostname or domain, e.g.
// "host-3f9ac2b1". An IP literal is routed to IP so an address written where a
// host is expected still masks consistently. Already-redacted input and the
// empty string pass through unchanged, which makes Host idempotent.
func (r *Redactor) Host(host string) string {
	h := normalizeHost(host)
	if h == "" {
		return host
	}
	if hostPseudo.MatchString(h) {
		return h
	}
	if ip := net.ParseIP(h); ip != nil {
		return r.IP(h)
	}
	return "host-" + r.token("host", h)
}

// Domain is an alias for Host: a domain is masked through the same space as a
// hostname, so a root domain and its subdomains map to distinct, stable labels.
func (r *Redactor) Domain(domain string) string { return r.Host(domain) }

// IP returns the stable pseudonym for an IPv4 or IPv6 address, e.g. "ip-7a2c91e0".
// A value that does not parse as an IP is treated as a host instead, so callers
// can hand IP or host fields through either method safely. Already-redacted input
// and the empty string pass through unchanged (idempotent).
func (r *Redactor) IP(ip string) string {
	s := strings.TrimSpace(ip)
	if s == "" {
		return ip
	}
	if ipPseudo.MatchString(s) {
		return s
	}
	parsed := net.ParseIP(s)
	if parsed == nil {
		// Not an address after all — mask it as a host so nothing leaks.
		if hostPseudo.MatchString(s) {
			return s
		}
		return "host-" + r.token("host", strings.ToLower(s))
	}
	return "ip-" + r.token("ip", parsed.String())
}

// Email returns the stable pseudonym for an email address, e.g.
// "user-9d4f1a2b@redacted.invalid". The real local part and domain are dropped
// entirely; the token is derived from the whole address, so the same address
// always maps to the same user. Already-redacted input and the empty string pass
// through unchanged (idempotent).
func (r *Redactor) Email(email string) string {
	s := strings.TrimSpace(email)
	if s == "" {
		return email
	}
	if emailPseudo.MatchString(s) {
		return s
	}
	return "user-" + r.token("email", strings.ToLower(s)) + "@redacted.invalid"
}

// URL returns a pseudonymized URL: the scheme and port are kept (they reveal no
// identity), the host is masked through Host, any userinfo is dropped, and the
// path, query and fragment are scrubbed through Text so embedded identifiers do
// not leak. A value the scanner matched as a URL but that net/url cannot give a
// host (e.g. an invalid %-escape in an injection payload) is masked as a single
// opaque pseudonym instead: scrubbing it as free text would re-match the same
// run as a URL and recurse without bound, overflowing the stack.
func (r *Redactor) URL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return raw
	}
	if urlPseudo.MatchString(s) {
		return s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		// Do NOT fall back to r.Text(s): Text's scanner would re-match this
		// run as a URL and call back into URL on the identical string, an
		// unbounded URL<->Text recursion that overflows the stack and crashes
		// the process. Mask the whole run as one stable, opaque pseudonym. It
		// carries no ".", "@", ":" or scheme, so the scanner never re-matches
		// it and scrubbing stays idempotent.
		return "url-" + r.token("url", s)
	}
	host := u.Hostname()
	port := u.Port()
	masked := r.Host(host)
	if port != "" {
		masked = net.JoinHostPort(masked, port)
	}
	out := masked
	if u.Scheme != "" {
		out = u.Scheme + "://" + masked
	} else if strings.HasPrefix(s, "//") {
		out = "//" + masked
	}
	if u.EscapedPath() != "" {
		out += r.Text(u.EscapedPath())
	}
	if u.RawQuery != "" {
		out += "?" + r.Text(u.RawQuery)
	}
	if u.Fragment != "" {
		out += "#" + r.Text(u.EscapedFragment())
	}
	return out
}

// Label scrubs a pre-formatted display label (e.g. "GET https://host/path" or
// "10.0.0.5:443") by passing it through Text. It is the convenience entry point
// for asset labels, where the original typed fields are no longer available.
func (r *Redactor) Label(label string) string { return r.Text(label) }

// The combined scanner for Text. Branch order encodes precedence at a shared
// start position (Go's regexp prefers the earlier alternative): a URL is matched
// before the email or host inside it, an email before its bare domain, an IP
// before a host-shaped run of digits. Pseudonyms the Redactor emits contain no
// dot and no "@" in their host forms, so they are never re-matched; the email
// pseudonym is re-matched but returned unchanged by Email, keeping Text
// idempotent.
var scanner = regexp.MustCompile(strings.Join([]string{
	`https?://[^\s<>"'` + "`" + `)\]}]+`,                                  // URL
	`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`,                    // email
	`(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`,                          // IPv6 (validated in dispatch)
	`(?:\d{1,3}\.){3}\d{1,3}`,                                             // IPv4 (validated in dispatch)
	`(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}`, // FQDN
}, "|"))

// fileExt holds last-label values that look like a domain's TLD but are almost
// always a filename extension in report prose (e.g. "report.md", "index.html").
// A FQDN match whose final label is one of these is left untouched, to avoid
// turning document and code references into pseudonyms. It is a heuristic: the
// cost of a miss is over-redaction of a path segment, never a leak.
var fileExt = map[string]bool{
	"md": true, "txt": true, "html": true, "htm": true, "json": true, "yaml": true,
	"yml": true, "xml": true, "csv": true, "pdf": true, "png": true, "jpg": true,
	"jpeg": true, "gif": true, "svg": true, "css": true, "js": true, "ts": true,
	"tsx": true, "jsx": true, "go": true, "py": true, "sh": true, "rb": true,
	"php": true, "asp": true, "jsp": true, "sql": true, "log": true, "zip": true,
	"tar": true, "gz": true, "exe": true, "dll": true, "env": true, "lock": true,
	"toml": true, "ini": true, "conf": true, "cfg": true, "mjs": true, "cjs": true,
}

// Text scrubs free text, replacing every embedded URL, email address, IP address
// and fully-qualified hostname with its stable pseudonym while leaving the rest
// of the text intact. It is deterministic and idempotent: scrubbing already-
// scrubbed text yields the same text.
func (r *Redactor) Text(s string) string {
	if s == "" {
		return s
	}
	return scanner.ReplaceAllStringFunc(s, func(m string) string {
		switch {
		case strings.HasPrefix(m, "http://"), strings.HasPrefix(m, "https://"):
			return r.URL(m)
		case strings.Contains(m, "@"):
			return r.Email(m)
		case looksIPv4(m):
			return r.IP(m)
		case strings.Contains(m, ":"):
			// IPv6 candidate: mask only when it truly parses as an address,
			// so colon-bearing non-addresses (times, ratios) are left alone.
			if net.ParseIP(m) != nil {
				return r.IP(m)
			}
			return m
		default:
			// FQDN candidate. Skip filename-like matches so document and code
			// references are not mistaken for hosts.
			if ext := lastLabel(m); fileExt[strings.ToLower(ext)] {
				return m
			}
			return r.Host(m)
		}
	})
}

// normalizeHost lowercases a host and strips surrounding space and a trailing
// root dot, so "Example.COM." and "example.com" map to the same pseudonym.
func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

// looksIPv4 reports whether m is four dotted decimal octets in 0..255.
func looksIPv4(m string) bool {
	parts := strings.Split(m, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// lastLabel returns the text after the final dot (the apparent TLD / extension).
func lastLabel(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}

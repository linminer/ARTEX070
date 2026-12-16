package server

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

const testJWTKey = "0123456789abcdef0123456789abcdef"

func testServer() *Server { return &Server{jwtKey: []byte(testJWTKey)} }

func mustHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return string(h)
}

// --- RSA / id_token helpers -------------------------------------------------

func newTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return k
}

// jwksFor builds a one-key JWKS document for a public key under kid.
func jwksFor(kid string, pub *rsa.PublicKey) string {
	eb := encodeExp(pub.E)
	doc := map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": kid, "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(eb),
	}}}
	b, _ := json.Marshal(doc)
	return string(b)
}

// big encodes an exponent as a big-endian byte slice (65537 -> 0x010001).
func encodeExp(e int) []byte {
	var out []byte
	for e > 0 {
		out = append([]byte{byte(e & 0xff)}, out...)
		e >>= 8
	}
	return out
}

type idTokenOpts struct {
	iss, aud, nonce, oid, sub, tid, preferred, email, name string
	kid                                                    string
	exp                                                    time.Time
	alg                                                    jwt.SigningMethod
}

func signIDToken(t *testing.T, key *rsa.PrivateKey, o idTokenOpts) string {
	t.Helper()
	if o.alg == nil {
		o.alg = jwt.SigningMethodRS256
	}
	if o.exp.IsZero() {
		o.exp = time.Now().Add(time.Hour)
	}
	claims := jwt.MapClaims{
		"iss":   o.iss,
		"aud":   o.aud,
		"exp":   o.exp.Unix(),
		"iat":   time.Now().Add(-time.Minute).Unix(),
		"nonce": o.nonce,
	}
	for k, v := range map[string]string{
		"oid": o.oid, "sub": o.sub, "tid": o.tid,
		"preferred_username": o.preferred, "email": o.email, "name": o.name,
	} {
		if v != "" {
			claims[k] = v
		}
	}
	tok := jwt.NewWithClaims(o.alg, claims)
	if o.kid != "" {
		tok.Header["kid"] = o.kid
	}
	var signed string
	var err error
	if o.alg == jwt.SigningMethodHS256 {
		signed, err = tok.SignedString([]byte("not-the-rsa-key"))
	} else {
		signed, err = tok.SignedString(key)
	}
	if err != nil {
		t.Fatalf("sign id_token: %v", err)
	}
	return signed
}

func metaFor(kid string, pub *rsa.PublicKey, issuer string) *oidcMeta {
	return &oidcMeta{
		disco: oidcDiscovery{Issuer: issuer, AuthorizationEndpoint: "https://e/authorize", TokenEndpoint: "https://e/token", JWKSURI: "https://e/jwks"},
		keys:  map[string]*rsa.PublicKey{kid: pub},
		exp:   time.Now().Add(time.Hour),
	}
}

// --- validateIDToken --------------------------------------------------------

func TestValidateIDToken(t *testing.T) {
	key := newTestRSAKey(t)
	const kid, iss, clientID, nonce = "k1", "https://login.microsoftonline.com/tid/v2.0", "client-abc", "nonce-123"
	meta := metaFor(kid, &key.PublicKey, iss)
	cfg := oidcConfig{ClientID: clientID}

	base := idTokenOpts{iss: iss, aud: clientID, nonce: nonce, oid: "oid-1", kid: kid}

	t.Run("happy", func(t *testing.T) {
		claims, err := validateIDToken(cfg, meta, signIDToken(t, key, base), nonce)
		if err != nil {
			t.Fatalf("validate: %v", err)
		}
		if claims.OID != "oid-1" {
			t.Fatalf("oid=%q", claims.OID)
		}
	})

	cases := []struct {
		name  string
		mut   func(o *idTokenOpts)
		nonce string
	}{
		{"wrong audience", func(o *idTokenOpts) { o.aud = "someone-else" }, nonce},
		{"wrong issuer", func(o *idTokenOpts) { o.iss = "https://evil/v2.0" }, nonce},
		{"expired", func(o *idTokenOpts) { o.exp = time.Now().Add(-time.Minute) }, nonce},
		{"unknown kid", func(o *idTokenOpts) { o.kid = "other" }, nonce},
		{"wrong alg (HS256)", func(o *idTokenOpts) { o.alg = jwt.SigningMethodHS256 }, nonce},
		{"nonce mismatch", func(_ *idTokenOpts) {}, "a-different-nonce"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := base
			c.mut(&o)
			if _, err := validateIDToken(cfg, meta, signIDToken(t, key, o), c.nonce); err == nil {
				t.Fatalf("expected rejection for %s", c.name)
			}
		})
	}

	t.Run("signed by a different key", func(t *testing.T) {
		other := newTestRSAKey(t)
		if _, err := validateIDToken(cfg, meta, signIDToken(t, other, base), nonce); err == nil {
			t.Fatal("expected rejection of a token signed by an unknown key")
		}
	})
}

// --- state cookie -----------------------------------------------------------

func TestOIDCStateCookieRoundTrip(t *testing.T) {
	s := testServer()
	st := &oidcState{State: "st1", Nonce: "no1", CodeVerifier: "ver1", RedirectURI: "https://h/cb", ReturnTo: "/x"}
	tok, err := s.signOIDCState(st)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	got, ok := s.parseOIDCState(tok)
	if !ok {
		t.Fatal("parse failed on a fresh token")
	}
	if got.State != "st1" || got.Nonce != "no1" || got.CodeVerifier != "ver1" || got.ReturnTo != "/x" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	t.Run("tampered", func(t *testing.T) {
		bad := tok[:len(tok)-2] + func() string {
			if tok[len(tok)-1] == 'A' {
				return "BB"
			}
			return "AA"
		}()
		if _, ok := s.parseOIDCState(bad); ok {
			t.Fatal("accepted a tampered cookie")
		}
	})

	t.Run("wrong signing key", func(t *testing.T) {
		other := &Server{jwtKey: []byte("ffffffffffffffffffffffffffffffff")}
		if _, ok := other.parseOIDCState(tok); ok {
			t.Fatal("accepted a cookie signed with a different key")
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		// A session token (different audience) must not pass as a state cookie.
		other := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
			Audience:  jwt.ClaimStrings{"artex-api"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		})
		raw, _ := other.SignedString(s.jwtKey)
		if _, ok := s.parseOIDCState(raw); ok {
			t.Fatal("accepted a token with the wrong audience")
		}
	})

	t.Run("expired", func(t *testing.T) {
		defer func() { oidcNow = time.Now }()
		oidcNow = func() time.Time { return time.Now().Add(-2 * oidcStateTTL) }
		expiredTok, _ := s.signOIDCState(&oidcState{State: "s"})
		oidcNow = time.Now
		if _, ok := s.parseOIDCState(expiredTok); ok {
			t.Fatal("accepted an expired cookie")
		}
	})
}

// --- helpers ----------------------------------------------------------------

func TestPKCEChallenge(t *testing.T) {
	// Known RFC 7636 appendix-B vector.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const want = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := pkceChallenge(verifier); got != want {
		t.Fatalf("pkceChallenge = %q, want %q", got, want)
	}
}

func TestOIDCSubject(t *testing.T) {
	if got := oidcSubject(&idTokenClaims{OID: "o"}); got != "oid:o" {
		t.Fatalf("oid: got %q", got)
	}
	c := &idTokenClaims{}
	c.Subject = "s"
	if got := oidcSubject(c); got != "sub:s" {
		t.Fatalf("sub fallback: got %q", got)
	}
	if got := oidcSubject(&idTokenClaims{}); got != "" {
		t.Fatalf("empty: got %q", got)
	}
}

func TestOIDCUsername(t *testing.T) {
	if got := oidcUsername(&idTokenClaims{PreferredUsername: "alice@corp"}, "oid:1"); got != "alice@corp" {
		t.Fatalf("preferred: %q", got)
	}
	if got := oidcUsername(&idTokenClaims{Email: "bob@corp"}, "oid:1"); got != "bob@corp" {
		t.Fatalf("email fallback: %q", got)
	}
	got := oidcUsername(&idTokenClaims{}, "oid:xyz")
	if !strings.HasPrefix(got, "entra-") {
		t.Fatalf("synthetic fallback: %q", got)
	}
	// Control characters are stripped (CutUsername), so a would-be-invalid name
	// falls through to the next candidate.
	if got := oidcUsername(&idTokenClaims{PreferredUsername: "\x00\x01", Email: "ok@corp"}, "oid:1"); got != "ok@corp" {
		t.Fatalf("control-char preferred should fall through to email, got %q", got)
	}
}

func TestOIDCSanitizeReturn(t *testing.T) {
	keep := []string{"/tasks", "/findings?x=1", "/a/b/c"}
	for _, p := range keep {
		if got := oidcSanitizeReturn(p); got != p {
			t.Fatalf("sanitize(%q)=%q, want kept", p, got)
		}
	}
	drop := []string{"", "tasks", "//evil.com", "https://evil.com", "/ok#frag", "\\x"}
	for _, p := range drop {
		got := oidcSanitizeReturn(p)
		if got == p && p != "" {
			t.Fatalf("sanitize(%q)=%q, expected it stripped or emptied", p, got)
		}
	}
	if got := oidcSanitizeReturn("/ok#frag"); got != "/ok" {
		t.Fatalf("fragment not stripped: %q", got)
	}
}

func TestRSAKeyFromJWK(t *testing.T) {
	key := newTestRSAKey(t)
	n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(encodeExp(key.PublicKey.E))
	pub, err := rsaKeyFromJWK(n, e)
	if err != nil {
		t.Fatalf("rsaKeyFromJWK: %v", err)
	}
	if pub.N.Cmp(key.PublicKey.N) != 0 || pub.E != key.PublicKey.E {
		t.Fatal("reconstructed key does not match")
	}
}

func TestRequestOrigin(t *testing.T) {
	r := httptest.NewRequest("GET", "http://host.example/api/auth/oidc/start", nil)
	r.Host = "host.example"
	if got := requestOrigin(r); got != "http://host.example" {
		t.Fatalf("plain origin: %q", got)
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "public.example, internal")
	if got := requestOrigin(r); got != "https://public.example" {
		t.Fatalf("forwarded origin: %q", got)
	}
}

// --- discovery + exchange over httptest -------------------------------------

func TestFetchOIDCMetaAndExchange(t *testing.T) {
	key := newTestRSAKey(t)
	const kid = "kid-1"
	var tokenCalls int
	mux := http.NewServeMux()
	var issuer string
	srv := httptest.NewServer(mux)
	defer srv.Close()
	issuer = srv.URL + "/tenant/v2.0"
	mux.HandleFunc("/tenant/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(oidcDiscovery{
			Issuer:                issuer,
			AuthorizationEndpoint: srv.URL + "/authorize",
			TokenEndpoint:         srv.URL + "/token",
			JWKSURI:               srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, jwksFor(kid, &key.PublicKey))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		tokenCalls++
		if err := r.ParseForm(); err != nil || r.Form.Get("code") == "" || r.Form.Get("code_verifier") == "" {
			http.Error(w, "bad", 400)
			return
		}
		idt := signIDToken(t, key, idTokenOpts{iss: issuer, aud: "client-1", nonce: "n", oid: "o1", kid: kid})
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idt})
	})

	defer func() { oidcAuthorityBase = "https://login.microsoftonline.com" }()
	oidcAuthorityBase = srv.URL
	oidcResetMetaCache()
	defer oidcResetMetaCache()

	cfg := oidcConfig{TenantID: "tenant", ClientID: "client-1", ClientSecret: "sec", Enabled: true}
	meta, err := fetchOIDCMeta(t.Context(), cfg)
	if err != nil {
		t.Fatalf("fetchOIDCMeta: %v", err)
	}
	if meta.disco.Issuer != issuer || len(meta.keys) != 1 {
		t.Fatalf("bad meta: %+v", meta.disco)
	}
	// Cache hit: a second fetch does not re-request.
	if _, err := fetchOIDCMeta(t.Context(), cfg); err != nil {
		t.Fatalf("second fetch: %v", err)
	}

	idt, err := oidcExchangeCode(t.Context(), cfg, meta, "the-code", "verifier", "https://h/cb")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if _, err := validateIDToken(cfg, meta, idt, "n"); err != nil {
		t.Fatalf("validate exchanged token: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("token endpoint called %d times", tokenCalls)
	}
}

// --- handler early-exit redirects (no PG) -----------------------------------

func redirectLocation(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusFound {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	return w.Header().Get("Location")
}

func TestOIDCStartUnavailableWithoutDB(t *testing.T) {
	s := testServer() // s.m is nil → oidcDB() nil
	w := httptest.NewRecorder()
	s.oidcStart(w, httptest.NewRequest("GET", "/api/auth/oidc/start", nil))
	if loc := redirectLocation(t, w); loc != "/login#oidc_error=unavailable" {
		t.Fatalf("location=%q", loc)
	}
}

func TestOIDCCallbackNoCookie(t *testing.T) {
	s := testServer()
	w := httptest.NewRecorder()
	s.oidcCallback(w, httptest.NewRequest("GET", "/api/auth/oidc/callback?code=x&state=y", nil))
	if loc := redirectLocation(t, w); loc != "/login#oidc_error=state" {
		t.Fatalf("location=%q", loc)
	}
}

func TestOIDCCallbackStateMismatch(t *testing.T) {
	s := testServer()
	cookie, err := s.signOIDCState(&oidcState{State: "real-state", Nonce: "n"})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	r := httptest.NewRequest("GET", "/api/auth/oidc/callback?code=x&state=forged-state", nil)
	r.AddCookie(&http.Cookie{Name: oidcCookieName, Value: cookie})
	w := httptest.NewRecorder()
	s.oidcCallback(w, r)
	if loc := redirectLocation(t, w); loc != "/login#oidc_error=state" {
		t.Fatalf("location=%q", loc)
	}
	// The one-shot cookie is cleared regardless.
	if !strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), " "), oidcCookieName+"=;") {
		t.Fatal("state cookie was not cleared")
	}
}

func TestOIDCCallbackProviderError(t *testing.T) {
	s := testServer()
	cookie, _ := s.signOIDCState(&oidcState{State: "s", Nonce: "n"})
	r := httptest.NewRequest("GET", "/api/auth/oidc/callback?error=access_denied&error_description=no", nil)
	r.AddCookie(&http.Cookie{Name: oidcCookieName, Value: cookie})
	w := httptest.NewRecorder()
	s.oidcCallback(w, r)
	if loc := redirectLocation(t, w); loc != "/login#oidc_error=provider" {
		t.Fatalf("location=%q", loc)
	}
}

// ============================================================================
// PG-backed integration tests. These exercise the settings store, JIT
// provisioning and the enforce-SSO login gate against Postgres; they SKIP when
// no database is available (CI provides one).
// ============================================================================

// setOIDCSettings writes the provider config directly, bypassing the handler.
func setOIDCSettings(t *testing.T, s *Server, c oidcConfig) {
	t.Helper()
	pairs := map[string]string{
		oidcTenantKey:       c.TenantID,
		oidcClientIDKey:     c.ClientID,
		oidcClientSecretKey: c.ClientSecret,
		oidcEnabledKey:      boolSetting(c.Enabled),
		oidcEnforceKey:      boolSetting(c.Enforce),
	}
	for k, v := range pairs {
		if err := s.m.pg.SetSetting(k, v); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	t.Cleanup(func() {
		for k := range pairs {
			_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
	})
}

func TestOIDCResolveUserJIT(t *testing.T) {
	s, _ := sessionTestServer(t)
	claims := &idTokenClaims{OID: "object-id-9", PreferredUsername: "jit-user@corp", Name: "JIT User", Email: "jit@corp"}
	subject := oidcSubject(claims)
	t.Cleanup(func() {
		if u, _ := s.m.pg.GetUserByIdentity(oidcProviderID, subject); u != nil {
			_, _ = s.m.pg.Exec(`DELETE FROM user_identities WHERE user_id=$1`, u.ID)
			_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID)
		}
	})

	u, err := s.oidcResolveUser(s.m.pg, claims)
	if err != nil {
		t.Fatalf("first resolve (JIT create): %v", err)
	}
	if u.Source != db.UserSourceOIDC {
		t.Fatalf("source=%q, want oidc", u.Source)
	}
	if u.Role != db.UserRoleOperator {
		t.Fatalf("role=%q, want operator", u.Role)
	}
	if u.PasswordHash != "" {
		t.Fatal("JIT user must have no local password")
	}

	// A second sign-in with the same identity reuses the account, never dupes.
	again, err := s.oidcResolveUser(s.m.pg, claims)
	if err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	if again.ID != u.ID {
		t.Fatalf("second resolve made a new user: %d != %d", again.ID, u.ID)
	}
}

// A JIT username that collides with an existing local account must NOT take it
// over: a distinct user is created and linked by identity.
func TestOIDCResolveUserNoTakeover(t *testing.T) {
	s, _ := sessionTestServer(t)
	local, err := s.m.pg.CreateUser(db.NewUser{Username: "victim", DisplayName: "Local Victim", Source: db.UserSourceLocal})
	if err != nil {
		t.Fatalf("create local: %v", err)
	}
	claims := &idTokenClaims{OID: "attacker-oid", PreferredUsername: "victim"}
	subject := oidcSubject(claims)
	t.Cleanup(func() {
		if u, _ := s.m.pg.GetUserByIdentity(oidcProviderID, subject); u != nil {
			_, _ = s.m.pg.Exec(`DELETE FROM user_identities WHERE user_id=$1`, u.ID)
			_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID)
		}
		_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, local.ID)
	})

	u, err := s.oidcResolveUser(s.m.pg, claims)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if u.ID == local.ID {
		t.Fatal("OIDC sign-in took over the pre-existing local account")
	}
	if u.Username == "victim" {
		t.Fatalf("expected a disambiguated username, got %q", u.Username)
	}
}

func TestOIDCConfigValidation(t *testing.T) {
	s, _ := sessionTestServer(t)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'oidc.%'`)
	})

	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.putOIDCConfig(w, httptest.NewRequest("PUT", "/api/settings/oidc", strings.NewReader(body)))
		return w
	}

	if w := put(`{"enabled":true}`); w.Code != 400 {
		t.Fatalf("enable without creds: status=%d body=%s", w.Code, w.Body.String())
	}
	if w := put(`{"tenant_id":"t","client_id":"c","client_secret":"s"}`); w.Code != 200 {
		t.Fatalf("set creds: status=%d body=%s", w.Code, w.Body.String())
	}
	if w := put(`{"enabled":true}`); w.Code != 200 {
		t.Fatalf("enable with creds: status=%d body=%s", w.Code, w.Body.String())
	}
	// Secret is write-only.
	w := httptest.NewRecorder()
	s.getOIDCConfig(w, httptest.NewRequest("GET", "/api/settings/oidc", nil))
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if got["client_secret_set"] != true {
		t.Fatalf("client_secret_set=%v", got["client_secret_set"])
	}
	if _, leaked := got["client_secret"]; leaked {
		t.Fatal("the client secret was returned to the client")
	}
}

// The enforce-SSO gate blocks a non-break-glass password login but always lets
// a break-glass account through.
func TestOIDCEnforceLoginGate(t *testing.T) {
	s, _ := sessionTestServer(t)
	setOIDCSettings(t, s, oidcConfig{TenantID: "t", ClientID: "c", ClientSecret: "s", Enabled: true, Enforce: true})

	// Break-glass ARTEX still signs in.
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	r.RemoteAddr = "192.0.2.9:1"
	w := httptest.NewRecorder()
	s.authLogin(w, r)
	if w.Code != 200 {
		t.Fatalf("break-glass login blocked: status=%d body=%s", w.Code, w.Body.String())
	}

	// A non-break-glass local user with a password is refused while enforced.
	u, err := s.m.pg.CreateUser(db.NewUser{Username: "localpwd", Source: db.UserSourceLocal})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	if _, err := s.m.pg.SetUserPassword(u.ID, mustHash(t, "another-strong-pass")); err != nil {
		t.Fatalf("set password: %v", err)
	}
	r2 := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"localpwd","password":"another-strong-pass"}`))
	r2.RemoteAddr = "192.0.2.9:2"
	w2 := httptest.NewRecorder()
	s.authLogin(w2, r2)
	if w2.Code != 403 {
		t.Fatalf("enforced non-break-glass login: status=%d body=%s (want 403)", w2.Code, w2.Body.String())
	}
}

package server

// Microsoft Entra (Azure AD) OpenID Connect sign-in.
//
// Flow (Authorization Code + PKCE, confidential client):
//
//	GET /api/auth/oidc/start     → 302 to Entra's authorize endpoint
//	GET /api/auth/oidc/callback  → exchange code, validate id_token, issue session
//
// The transient per-request secrets (state, nonce, PKCE verifier, the exact
// redirect_uri, and where to land afterwards) are kept in a short-lived,
// signed, HttpOnly cookie rather than a server-side table — so nothing has to
// be reaped and the flow works across replicas. The cookie is signed with the
// same HS256 key as session tokens, under a distinct audience, so it can't be
// confused with a session and can't be forged by the browser.
//
// There is no local password for an SSO account: after a valid id_token the
// user is looked up by (provider, subject) only — never by username or email,
// so an Entra identity can never take over a pre-existing local account. An
// unknown identity is provisioned just-in-time as an operator (migration 0041
// defaults the role column to 'operator').
//
// The API reads the session only from the Authorization header (extractToken),
// and the server cannot write the SPA's localStorage, so the callback can't
// return JSON. It redirects to /login with the freshly minted token in the URL
// *fragment* (never the query — a fragment is not sent to the server and does
// not leak into logs or the Referer header); the login page stores it and
// navigates on.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Autumn-27/artex/db"
)

// Settings keys (settings table). oidc.client_secret is registered in
// db/secrets.go so it is stored encrypted at rest.
const (
	oidcEnabledKey      = "oidc.enabled"
	oidcEnforceKey      = "oidc.enforce"
	oidcTenantKey       = "oidc.tenant_id"
	oidcClientIDKey     = "oidc.client_id"
	oidcClientSecretKey = "oidc.client_secret"

	// oidcProviderID is the user_identities.provider_id for Entra sign-ins.
	// A constant, not the tenant: a single-tenant deployment has one provider,
	// and keeping it stable means re-pointing the tenant never orphans links.
	oidcProviderID = "entra"

	oidcScopes        = "openid profile email"
	oidcStateTTL      = 10 * time.Minute
	oidcCookieName    = "artex_oidc"
	oidcCookiePath    = "/api/auth/oidc/"
	oidcStateAudience = "artex-oidc-state"
	oidcCallbackPath  = "/api/auth/oidc/callback"
	oidcMetaTTL       = time.Hour
)

// Overridable in tests. authorityBase is the Entra host; httpClient and now
// are seams for the discovery/token calls and token validation.
var (
	oidcAuthorityBase = "https://login.microsoftonline.com"
	oidcHTTPClient    = &http.Client{Timeout: 15 * time.Second}
	oidcNow           = time.Now
)

// oidcConfig is the stored provider configuration.
type oidcConfig struct {
	Enabled      bool
	Enforce      bool
	TenantID     string
	ClientID     string
	ClientSecret string
}

// ready reports whether sign-in can actually be attempted: enabled and every
// credential present. Enforce without ready must never lock everyone out, so
// callers gate on ready(), not Enabled alone.
func (c oidcConfig) ready() bool {
	return c.Enabled && c.TenantID != "" && c.ClientID != "" && c.ClientSecret != ""
}

func (c oidcConfig) authority() string {
	return oidcAuthorityBase + "/" + url.PathEscape(c.TenantID)
}

func (c oidcConfig) discoveryURL() string {
	return c.authority() + "/v2.0/.well-known/openid-configuration"
}

// loadOIDCConfig reads the provider configuration. A read error is returned
// (so a handler answers 503 rather than silently treating the provider as
// off); a missing key is simply unset.
func loadOIDCConfig(d *db.DB) (oidcConfig, error) {
	get := func(k string) (string, error) {
		v, _, err := d.GetSetting(k)
		return v, err
	}
	var c oidcConfig
	for _, kv := range []struct {
		key string
		dst *string
	}{
		{oidcTenantKey, &c.TenantID},
		{oidcClientIDKey, &c.ClientID},
		{oidcClientSecretKey, &c.ClientSecret},
	} {
		v, err := get(kv.key)
		if err != nil {
			return oidcConfig{}, err
		}
		*kv.dst = strings.TrimSpace(v)
	}
	// The secret is kept verbatim (it may legitimately have surrounding
	// characters); only its presence matters.
	if sec, _, err := d.GetSetting(oidcClientSecretKey); err == nil {
		c.ClientSecret = sec
	} else {
		return oidcConfig{}, err
	}
	for _, kv := range []struct {
		key string
		dst *bool
	}{
		{oidcEnabledKey, &c.Enabled},
		{oidcEnforceKey, &c.Enforce},
	} {
		v, err := get(kv.key)
		if err != nil {
			return oidcConfig{}, err
		}
		*kv.dst = v == "1"
	}
	return c, nil
}

// oidcDB returns the Postgres handle, or nil when there is none.
func (s *Server) oidcDB() *db.DB {
	if s.m != nil {
		return s.m.pg
	}
	return nil
}

// --- discovery + JWKS -------------------------------------------------------

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	Issuer                string `json:"issuer"`
}

type oidcMeta struct {
	disco oidcDiscovery
	keys  map[string]*rsa.PublicKey // by kid
	exp   time.Time
}

var (
	oidcMetaMu    sync.Mutex
	oidcMetaCache = map[string]*oidcMeta{}
)

// oidcResetMetaCache clears the discovery/JWKS cache (tests).
func oidcResetMetaCache() {
	oidcMetaMu.Lock()
	oidcMetaCache = map[string]*oidcMeta{}
	oidcMetaMu.Unlock()
}

// fetchOIDCMeta returns the provider's discovery document and signing keys,
// cached per tenant for oidcMetaTTL.
func fetchOIDCMeta(ctx context.Context, c oidcConfig) (*oidcMeta, error) {
	key := c.discoveryURL()
	oidcMetaMu.Lock()
	if m, ok := oidcMetaCache[key]; ok && oidcNow().Before(m.exp) {
		oidcMetaMu.Unlock()
		return m, nil
	}
	oidcMetaMu.Unlock()

	var disco oidcDiscovery
	if err := oidcGetJSON(ctx, key, &disco); err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	if disco.Issuer == "" || disco.AuthorizationEndpoint == "" || disco.TokenEndpoint == "" || disco.JWKSURI == "" {
		return nil, errors.New("oidc discovery document is incomplete")
	}
	keys, err := fetchJWKS(ctx, disco.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("oidc jwks: %w", err)
	}
	m := &oidcMeta{disco: disco, keys: keys, exp: oidcNow().Add(oidcMetaTTL)}
	oidcMetaMu.Lock()
	oidcMetaCache[key] = m
	oidcMetaMu.Unlock()
	return m, nil
}

func fetchJWKS(ctx context.Context, uri string) (map[string]*rsa.PublicKey, error) {
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := oidcGetJSON(ctx, uri, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		pub, err := rsaKeyFromJWK(k.N, k.E)
		if err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("no usable RSA signing keys")
	}
	return out, nil
}

func rsaKeyFromJWK(nStr, eStr string) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, err
	}
	eb, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, err
	}
	if len(nb) == 0 || len(eb) == 0 {
		return nil, errors.New("empty RSA parameter")
	}
	e := 0
	for _, b := range eb {
		e = e<<8 | int(b)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil
}

func oidcGetJSON(ctx context.Context, uri string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", uri, resp.StatusCode)
	}
	return json.Unmarshal(body, dst)
}

// --- signed state cookie ----------------------------------------------------

type oidcState struct {
	State        string `json:"st"`
	Nonce        string `json:"no"`
	CodeVerifier string `json:"cv"`
	RedirectURI  string `json:"ru"`
	ReturnTo     string `json:"rt"`
	jwt.RegisteredClaims
}

func (s *Server) signOIDCState(st *oidcState) (string, error) {
	now := oidcNow()
	st.RegisteredClaims = jwt.RegisteredClaims{
		Audience:  jwt.ClaimStrings{oidcStateAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(oidcStateTTL)),
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, st).SignedString(s.jwtKey)
}

func (s *Server) parseOIDCState(tok string) (*oidcState, bool) {
	st := &oidcState{}
	t, err := jwt.ParseWithClaims(tok, st, func(*jwt.Token) (any, error) {
		return s.jwtKey, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(), jwt.WithAudience(oidcStateAudience))
	if err != nil || !t.Valid {
		return nil, false
	}
	return st, true
}

func (s *Server) setOIDCStateCookie(w http.ResponseWriter, secure bool, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcCookieName,
		Value:    value,
		Path:     oidcCookiePath,
		MaxAge:   int(oidcStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		// Lax so the cookie rides along on the top-level GET navigation back
		// from Entra, but not on cross-site subrequests.
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearOIDCStateCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcCookieName, Value: "", Path: oidcCookiePath,
		MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}

// --- request helpers --------------------------------------------------------

// requestScheme / requestHost derive the public origin, honouring a reverse
// proxy's forwarded headers (the app is usually fronted by one).
func requestScheme(r *http.Request) string {
	if p := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); p != "" {
		if i := strings.IndexByte(p, ','); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		return p
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func requestHost(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); h != "" {
		if i := strings.IndexByte(h, ','); i >= 0 {
			h = strings.TrimSpace(h[:i])
		}
		return h
	}
	return r.Host
}

func requestOrigin(r *http.Request) string {
	return requestScheme(r) + "://" + requestHost(r)
}

func oidcRandToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// oidcSanitizeReturn keeps only a safe in-app path (same rule as the
// frontend's sanitizeReturnPath): a single leading slash, no scheme or host,
// no fragment. Anything else returns "" (land on the default page).
func oidcSanitizeReturn(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") ||
		strings.ContainsAny(p, "\\") {
		return ""
	}
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	return p
}

// oidcRedirectErr sends the browser back to the login page with a short,
// non-sensitive error code in the fragment. The code is for the UI only; the
// cause is logged server-side.
func oidcRedirectErr(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login#oidc_error="+url.QueryEscape(code), http.StatusFound)
}

// --- handlers ---------------------------------------------------------------

// oidcStart (GET /api/auth/oidc/start) begins the Authorization Code + PKCE
// flow: it mints state/nonce/verifier, stores them in the signed cookie, and
// redirects to Entra.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	d := s.oidcDB()
	if d == nil {
		oidcRedirectErr(w, r, "unavailable")
		return
	}
	cfg, err := loadOIDCConfig(d)
	if err != nil {
		log.Printf("[oidc] start: load config: %v", err)
		oidcRedirectErr(w, r, "unavailable")
		return
	}
	if !cfg.ready() {
		oidcRedirectErr(w, r, "disabled")
		return
	}
	meta, err := fetchOIDCMeta(r.Context(), cfg)
	if err != nil {
		log.Printf("[oidc] start: discovery: %v", err)
		oidcRedirectErr(w, r, "discovery")
		return
	}
	state, err1 := oidcRandToken(24)
	nonce, err2 := oidcRandToken(24)
	verifier, err3 := oidcRandToken(48)
	if err1 != nil || err2 != nil || err3 != nil {
		oidcRedirectErr(w, r, "unavailable")
		return
	}
	redirectURI := requestOrigin(r) + oidcCallbackPath
	st := &oidcState{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		ReturnTo:     oidcSanitizeReturn(r.URL.Query().Get("returnTo")),
	}
	cookie, err := s.signOIDCState(st)
	if err != nil {
		log.Printf("[oidc] start: sign state: %v", err)
		oidcRedirectErr(w, r, "unavailable")
		return
	}
	s.setOIDCStateCookie(w, requestScheme(r) == "https", cookie)

	q := url.Values{
		"client_id":             {cfg.ClientID},
		"response_type":         {"code"},
		"response_mode":         {"query"},
		"redirect_uri":          {redirectURI},
		"scope":                 {oidcScopes},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {pkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, meta.disco.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
}

// oidcCallback (GET /api/auth/oidc/callback) completes the flow.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	secure := requestScheme(r) == "https"
	cookie, cerr := r.Cookie(oidcCookieName)
	s.clearOIDCStateCookie(w, secure) // one-shot: always drop it
	if cerr != nil {
		oidcRedirectErr(w, r, "state")
		return
	}
	st, ok := s.parseOIDCState(cookie.Value)
	if !ok {
		oidcRedirectErr(w, r, "state")
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		log.Printf("[oidc] callback: provider error: %s (%s)", e, q.Get("error_description"))
		oidcRedirectErr(w, r, "provider")
		return
	}
	// CSRF: the state echoed by Entra must match the one bound to this browser.
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(st.State)) != 1 {
		oidcRedirectErr(w, r, "state")
		return
	}
	code := q.Get("code")
	if code == "" {
		oidcRedirectErr(w, r, "state")
		return
	}
	d := s.oidcDB()
	if d == nil {
		oidcRedirectErr(w, r, "unavailable")
		return
	}
	cfg, err := loadOIDCConfig(d)
	if err != nil {
		log.Printf("[oidc] callback: load config: %v", err)
		oidcRedirectErr(w, r, "unavailable")
		return
	}
	if !cfg.ready() {
		oidcRedirectErr(w, r, "disabled")
		return
	}
	meta, err := fetchOIDCMeta(r.Context(), cfg)
	if err != nil {
		log.Printf("[oidc] callback: discovery: %v", err)
		oidcRedirectErr(w, r, "discovery")
		return
	}
	idToken, err := oidcExchangeCode(r.Context(), cfg, meta, code, st.CodeVerifier, st.RedirectURI)
	if err != nil {
		log.Printf("[oidc] callback: code exchange: %v", err)
		oidcRedirectErr(w, r, "exchange")
		return
	}
	claims, err := validateIDToken(cfg, meta, idToken, st.Nonce)
	if err != nil {
		log.Printf("[oidc] callback: id_token: %v", err)
		oidcRedirectErr(w, r, "token")
		return
	}
	user, err := s.oidcResolveUser(d, claims)
	if err != nil {
		if errors.Is(err, errAccountDisabled) {
			oidcRedirectErr(w, r, "disabled_account")
			return
		}
		log.Printf("[oidc] callback: provision: %v", err)
		oidcRedirectErr(w, r, "provision")
		return
	}
	tok, err := s.issueSession(r, user, s.pwdVersion.Load())
	if err != nil {
		if errors.Is(err, errAccountDisabled) {
			oidcRedirectErr(w, r, "disabled_account")
			return
		}
		log.Printf("[oidc] callback: issue session: %v", err)
		oidcRedirectErr(w, r, "session")
		return
	}
	dest := "/login#token=" + url.QueryEscape(tok)
	if st.ReturnTo != "" {
		dest += "&returnTo=" + url.QueryEscape(st.ReturnTo)
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

func oidcExchangeCode(ctx context.Context, cfg oidcConfig, meta *oidcMeta, code, verifier, redirectURI string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
		"code_verifier": {verifier},
		"scope":         {oidcScopes},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.disco.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		// Surface Entra's error code (not the whole body) for diagnosis.
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return "", fmt.Errorf("token endpoint status %d (%s)", resp.StatusCode, e.Error)
	}
	var tr struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", err
	}
	if tr.IDToken == "" {
		return "", errors.New("token response had no id_token")
	}
	return tr.IDToken, nil
}

type idTokenClaims struct {
	OID               string `json:"oid"`
	TID               string `json:"tid"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	Name              string `json:"name"`
	Nonce             string `json:"nonce"`
	jwt.RegisteredClaims
}

// validateIDToken verifies the signature (RS256 against the provider's JWKS),
// issuer (the concrete value from discovery — Entra always issues the
// GUID-form issuer even when the tenant was configured by domain), audience
// (our client id), expiry, and the nonce bound to this browser.
func validateIDToken(cfg oidcConfig, meta *oidcMeta, raw, nonce string) (*idTokenClaims, error) {
	claims := &idTokenClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k := meta.keys[kid]
		if k == nil {
			return nil, fmt.Errorf("unknown signing key %q", kid)
		}
		return k, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(meta.disco.Issuer),
		jwt.WithAudience(cfg.ClientID),
		jwt.WithTimeFunc(oidcNow))
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return nil, errors.New("nonce mismatch")
	}
	return claims, nil
}

// oidcSubject is the stable, immutable identifier for the Entra user. oid is
// the per-tenant object id and never changes; sub is a per-app pairwise id and
// is the fallback. The two are namespaced so they can't collide.
func oidcSubject(c *idTokenClaims) string {
	if c.OID != "" {
		return "oid:" + c.OID
	}
	if c.Subject != "" {
		return "sub:" + c.Subject
	}
	return ""
}

// oidcResolveUser maps a validated id_token to a user: an existing linked
// identity, or a just-in-time operator. The lookup is by (provider, subject)
// only — never by username or email — so an Entra login can never assume a
// pre-existing local account.
func (s *Server) oidcResolveUser(d *db.DB, c *idTokenClaims) (*db.User, error) {
	subject := oidcSubject(c)
	if subject == "" {
		return nil, errors.New("id_token has no subject")
	}
	if u, err := d.GetUserByIdentity(oidcProviderID, subject); err != nil {
		return nil, err
	} else if u != nil {
		if u.DisabledAt != nil {
			return nil, errAccountDisabled
		}
		return u, nil
	}

	username := oidcUsername(c, subject)
	display := strings.TrimSpace(c.Name)
	if display == "" {
		display = username
	}
	var emailPtr *string
	if e := strings.TrimSpace(c.Email); e != "" {
		emailPtr = &e
	}
	nu := db.NewUser{Username: username, DisplayName: display, Email: emailPtr, Source: db.UserSourceOIDC}
	created, err := d.CreateUser(nu)
	if errors.Is(err, db.ErrUsernameTaken) {
		// The desired name belongs to another account. Auth is by identity, not
		// name, so disambiguate deterministically and carry on.
		nu.Username = username + "#" + oidcShortHash(subject)
		created, err = d.CreateUser(nu)
	}
	if err != nil {
		return nil, err
	}
	if err := d.LinkIdentity(created.ID, oidcProviderID, subject); err != nil {
		if errors.Is(err, db.ErrIdentityLinked) {
			// A concurrent callback linked it first; use the winner.
			return d.GetUserByIdentity(oidcProviderID, subject)
		}
		return nil, err
	}
	return created, nil
}

// oidcUsername derives a login name from the token. preferred_username is the
// human-readable UPN; email is the fallback; the namespaced subject is the
// last resort so a name always exists.
func oidcUsername(c *idTokenClaims, subject string) string {
	for _, cand := range []string{c.PreferredUsername, c.Email} {
		if name := db.CutUsername(cand); name != "" {
			return name
		}
	}
	return "entra-" + oidcShortHash(subject)
}

func oidcShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])[:8]
}

// --- manager-only configuration API ----------------------------------------

// getOIDCConfig (GET /api/settings/oidc, manager) returns the provider config
// for the admin UI. The client secret itself is never returned — only whether
// one is stored. The redirect URI the admin must register in Entra is computed
// from the current request origin.
func (s *Server) getOIDCConfig(w http.ResponseWriter, r *http.Request) {
	d := s.pg(w)
	if d == nil {
		return
	}
	cfg, err := loadOIDCConfig(d)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{
		"enabled":           cfg.Enabled,
		"enforce":           cfg.Enforce,
		"tenant_id":         cfg.TenantID,
		"client_id":         cfg.ClientID,
		"client_secret_set": cfg.ClientSecret != "",
		"redirect_uri":      requestOrigin(r) + oidcCallbackPath,
	})
}

// putOIDCConfig (PUT /api/settings/oidc, manager) updates the provider config.
// Every field is optional (omit = keep). The client secret follows the same
// null=keep / ""=clear / value=set convention as the search API keys. Enabling
// is refused unless the resulting config is complete, so enforce can never
// strand everyone behind a half-configured provider.
func (s *Server) putOIDCConfig(w http.ResponseWriter, r *http.Request) {
	d := s.pg(w)
	if d == nil {
		return
	}
	var req struct {
		Enabled      *bool   `json:"enabled"`
		Enforce      *bool   `json:"enforce"`
		TenantID     *string `json:"tenant_id"`
		ClientID     *string `json:"client_id"`
		ClientSecret *string `json:"client_secret"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	cur, err := loadOIDCConfig(d)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	// Overlay the request onto the current config to validate the end state.
	next := cur
	if req.TenantID != nil {
		next.TenantID = strings.TrimSpace(*req.TenantID)
	}
	if req.ClientID != nil {
		next.ClientID = strings.TrimSpace(*req.ClientID)
	}
	if req.ClientSecret != nil {
		next.ClientSecret = *req.ClientSecret
	}
	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.Enforce != nil {
		next.Enforce = *req.Enforce
	}
	if next.Enabled && !next.ready() {
		writeErr(w, 400, "Tenant ID, client ID and a client secret are all required before single sign-on can be enabled")
		return
	}
	if next.Enforce && !next.Enabled {
		writeErr(w, 400, "Single sign-on must be enabled before it can be enforced")
		return
	}
	// Persist only the fields that were sent.
	set := func(key, val string) bool {
		if err := d.SetSetting(key, val); err != nil {
			writeErr(w, 500, err.Error())
			return false
		}
		return true
	}
	if req.TenantID != nil && !set(oidcTenantKey, next.TenantID) {
		return
	}
	if req.ClientID != nil && !set(oidcClientIDKey, next.ClientID) {
		return
	}
	if req.ClientSecret != nil && !set(oidcClientSecretKey, next.ClientSecret) {
		return
	}
	if req.Enabled != nil && !set(oidcEnabledKey, boolSetting(next.Enabled)) {
		return
	}
	if req.Enforce != nil && !set(oidcEnforceKey, boolSetting(next.Enforce)) {
		return
	}
	writeJSON(w, 200, map[string]any{
		"enabled":           next.Enabled,
		"enforce":           next.Enforce,
		"tenant_id":         next.TenantID,
		"client_id":         next.ClientID,
		"client_secret_set": next.ClientSecret != "",
		"redirect_uri":      requestOrigin(r) + oidcCallbackPath,
	})
}

// testOIDCConfig (POST /api/settings/oidc/test, manager) checks that the
// configured tenant resolves and its discovery document is reachable, so the
// admin can verify the tenant before enabling sign-in. It does not need the
// provider to be enabled, and it reveals no secret.
func (s *Server) testOIDCConfig(w http.ResponseWriter, r *http.Request) {
	d := s.pg(w)
	if d == nil {
		return
	}
	cfg, err := loadOIDCConfig(d)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if cfg.TenantID == "" {
		writeErr(w, 400, "Set a tenant ID first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	oidcResetMetaCache()
	meta, err := fetchOIDCMeta(ctx, cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "Could not reach the tenant's OpenID configuration. Check the tenant ID."})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "issuer": meta.disco.Issuer})
}

func boolSetting(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

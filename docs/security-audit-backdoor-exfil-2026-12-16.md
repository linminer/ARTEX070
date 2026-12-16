# Security Audit — Backdoor & Data-Exfiltration Review

**Date:** 2026-12-16
**Scope:** The ARTEX070 source tree as it stands on `main` at commit `d675e1a0`
(current `origin/main`), which includes everything through release 0.13.8 (#117)
plus the RBAC foundation (#118), Entra OIDC single sign-on (#119), and the
migration/test fixes (#120, #121).
**Objective:** Find any backdoor (hidden authentication bypass, hardcoded
credential, remote-code-execution channel) or any data exfiltration (code that
sends operator data — findings, targets, credentials, config, API keys — to a
fixed or hidden remote destination the operator did not configure).

**Result:** **No backdoors and no exfiltration channels were found.** Every fixed
external destination in the code is either (a) the opt-in version check, which
sends no data, or (b) an operator-configured integration (notification channel,
LLM provider, search provider, OOB/DNSLog platform, or — now — the operator's own
Entra tenant for SSO). Secrets are generated at runtime (or stored encrypted at
rest), excluded from version control, routed only through pinned/SSRF-validated
egress, and bound to the endpoint they were configured for. The new SSO and RBAC
code is, if anything, a model of defensive implementation (see §10).

> **Important context:** ARTEX070 is an offensive-security / pentesting agent
> platform, so it *legitimately* contains a large volume of outbound network
> calls, command execution, and exploit payloads. The audit deliberately
> separated that expected functionality (requests to *operator-specified
> targets*, shell execution as part of a pentest) from the thing that would
> constitute a real finding: outbound traffic to a *fixed* destination carrying
> the *operator's own* data, or a hidden way in.

---

## Methodology

A pattern-based sweep across the Go backend (~hundreds of files), the Next.js
frontend (`web/src`), and the build/deploy surface (Dockerfiles, install
scripts, CI workflows, git history). The following classes were searched and
each candidate was read in context:

1. Hardcoded external URLs / IPs (Go + TS + config).
2. Telemetry / phone-home / analytics / crash-reporting SDKs.
3. Auto-update or "download-and-run" remote-code channels.
4. Obfuscation (base64/hex-encoded destinations, `eval`, dynamic URL assembly).
5. Authentication bypass / magic credentials / seeded admin passwords.
6. Secret handling at rest and in transit; signing-key origin.
7. The notification subsystem (the one subsystem that sends data out by design).
8. The LLM request path (where prompts and findings are sent).
9. Build/install/Docker/CI for backdoor users, injected SSH keys, or
   secret-stealing steps.

---

## Findings by category

### 1. Hardcoded external destinations — clean

A full extraction of `http(s)://` literals across the Go and frontend sources
yields, almost entirely, **RFC-reserved documentation / test hosts**:
`example.com`, `*.lab.local`, `*.ctf`, `*.test`, `*.invalid`, `evil.example`,
`attacker.tld`, `acme.com` (frontend placeholder), loopback `127.0.0.1`, and the
reserved ranges `10.0.0.0/8`, `192.0.2.0/24` / `198.51.100.0/24` (TEST-NET).
These are fixtures, UI placeholders, and prompt/documentation examples.

The **real** external hosts that appear resolve as follows:

| Host | Context | Verdict |
|------|---------|---------|
| `api.github.com/.../releases/latest` | `server/update_check.go` | Opt-in version check (see §3). Sends no data. |
| `tokenhub.tencentmaas.com`, `openrouter.ai`, `api.fireworks.ai`, `api.modelarts-maas.com` | `llmpolicy/policy.go` | A documented reference table of known LLM-provider endpoints and their session-affinity headers. Not a send target in itself. |
| `hooks.slack.com`, `api.telegram.org`, `oapi.dingtalk.com`, `open.feishu.cn`, `qyapi.weixin.qq.com` | `notify/*` + frontend examples | Operator-configured notification channels (see §7). |
| `api.openai.com`, `api.deepseek.com`, `tavily.com`, `brave.com`, `mcp.shodan.io` | Frontend settings placeholders / provider examples | Shown as example values in config forms; actual endpoints come from operator config. |
| `169.254.169.254`, `168.63.129.16`, `100.100.100.200` | `mcphttp/ssrf.go`, `sandbox/policy.go`, `notify/*`, `intercept/target_exempt.go` | Cloud-metadata IPs appear only in **SSRF denylists** — the opposite of a backdoor. |

### 2. Telemetry / phone-home — none

No third-party telemetry or analytics SDK is present anywhere: no Sentry,
Datadog, Mixpanel, Segment, Amplitude, Google Analytics / `gtag`, or PostHog.
The `usageStats` / `egress` hits are **internal** dashboard endpoints
(`/tokens/usage`, the per-task egress audit view) served from the local
backend — not outbound.

### 3. Auto-update / remote code — none (opt-in version check only)

`server/update_check.go` is the only code that reaches the public internet on a
fixed URL. It is sound:

- **Opt-in:** disabled unless `ARTEX_UPDATE_CHECK=1` (or `true`/`on`/`yes`).
  Unset, it makes no request at all.
- **GET-only, no data sent:** a generic `User-Agent: artex-update-check`, no
  cookies, no host or user identifiers. It reads back only the `tag_name`
  string.
- **No code download or execution:** it compares version numbers to show a
  banner; it never fetches or runs an artifact.
- Rate-limited to once per 24 h.

`install.sh` uses the standard, well-known `curl -fsSL https://get.docker.com |
sh` to install Docker — expected for an installer and not a covert channel.

### 4. Obfuscation — none

No base64/hex-decoded destinations, `eval`-of-remote-content, or
string-concatenated TLDs in the core. The hex-literal hits are a ZIP end-of-
central-directory signature (`evidence/exportverify/verify.go`), a Ghidra
address example in a tool description, and a UTF-8 BOM in report export.
`traffic/hookvm/eval.go` is an AST tree-walking interpreter for the
operator-authored traffic-hook feature — not evaluation of remote code.

### 5. Authentication — no backdoor, no hardcoded credentials

- **Break-glass account (`ARTEX`)** is seeded by migration `0029_users.sql`
  with **no password**; first-time setup sets it, stored as a bcrypt hash.
  Safeguards exist (the last enabled break-glass account cannot be disabled;
  break-glass must be a local account; an SSO identity is never auto-linked to a
  local account by email/username, preventing provider-account takeover).
- **Session tokens** are JWT (HS256) with `WithValidMethods` + required
  expiration, backed by server-side session rows that are checked for
  revocation, expiry, and user-disabled state.
- The auth-bypass / hardcoded-credential search hits are all **demo finding
  data** describing vulnerabilities in *target* systems
  (`web/src/lib/mock/data.ts`), LLM prompt text, or finding-category keyword
  lists — none are backdoors in ARTEX itself.

### 6. Secret handling — runtime-generated, not committed, egress-pinned

- The **JWT signing key** is generated with `crypto/rand` by
  `loadOrCreateJWTKey` and stored at `jwt.key`; there is **no hardcoded
  fallback**. The code explicitly keeps the signing key out of the browsable
  workspace so it can't be listed or downloaded via the file manager, and the
  sandbox isolation layer (`server/isolation.go`, `execpriv_unix.go`) shields
  `jwt.key` / `secret.key` from the agent.
- `.gitignore` excludes `/jwt.key`, `/secret.key`, `/keys/`, and `.env`; a
  check of tracked files confirms **no** `.env`, `.pem`, `id_rsa`, or key file
  is committed. (The "credentials" source files are the per-*target* credential
  vault feature operators use during engagements, not ARTEX's own secrets.)
- **LLM API keys are endpoint-pinned:** `sameLLMRoute` /
  `sameLLMCredentialRoute` ensure a stored API key is only ever sent to the
  same provider endpoint it was configured for, and `guard.validateURL(...,
  "endpoint")` runs the configured base URL through the SSRF guard before any
  request. This is a deliberate anti-exfiltration control for the most
  sensitive secret the system holds.

### 7. Notification subsystem — operator-configured, SSRF-guarded

`notify/` is a stdlib-only **leaf package** that knows neither the database nor
the server. Every destination URL and credential is passed in from the
`notification_channels` config (JSONB). The generic webhook URL is
operator-defined and validated (`validateHTTPURL`), and the package carries its
own SSRF denylist (`ssrf_test.go`, metadata/loopback/link-local refused).
Channel implementations are required to be stateless — a webhook URL may not
even be cached on the adapter. There is no hidden or default recipient.

### 8. LLM request path — config-driven, no mirror

The LLM `BaseURL` is a per-profile operator setting (`agent.Config`,
`s.llmCfg.BaseURL`). No second/"tee" HTTP client sends a copy of prompts or
responses to a different host. Combined with the endpoint-pinning in §6, prompt
and finding data flow only to the provider the operator configured.

### 9. Build / install / Docker / CI — clean

- No `authorized_keys`, `ssh-rsa` injection, `useradd`-with-password,
  `/etc/passwd`/`shadow`/`sudoers` edits, or `chpasswd` in any install/build
  script or Dockerfile.
- CI (`.github/workflows/`) uses only standard secrets (`GITHUB_TOKEN`, an LLM
  key for the automated bot, DockerHub credentials for release publishing). No
  step exfiltrates secrets to a third party and no `base64 -d | sh` pattern is
  present.

### 10. Authentication, SSO (Entra OIDC) & RBAC — reviewed in depth, clean

The RBAC (#118) and Entra OIDC SSO (#119) additions are the highest-value
backdoor/exfiltration surface (external IdP calls, token handling, user
provisioning, privilege gating) and were read line-by-line. They are correct and
defensive:

**OIDC sign-in (`server/oidc.go`, 859 lines):**

- **Authorization Code + PKCE (S256)** — the modern, correct flow. The PKCE
  verifier is 48 random bytes; `state` (CSRF) and `nonce` (replay) are each 24
  random bytes, bound to the browser in a signed cookie and compared with
  `subtle.ConstantTimeCompare`.
- **ID-token validation is complete** (`validateIDToken`): signature verified
  **RS256-only** via `jwt.WithValidMethods` — which blocks the `alg:none` and
  HS256/RS256 key-confusion attacks — against the provider's JWKS keyed by `kid`;
  `WithExpirationRequired`; issuer pinned to the discovery document's value;
  audience pinned to the configured client ID; and the nonce checked
  constant-time. All five of signature/issuer/audience/expiry/nonce are enforced.
- **No account takeover:** a user is resolved by `(provider, subject)` **only** —
  never by email or username — so an Entra identity can never assume a
  pre-existing local account. The subject is the immutable `oid` (namespaced),
  falling back to the pairwise `sub`. A username collision is disambiguated with
  a hash suffix, not merged.
- **Least privilege:** just-in-time users are provisioned as `operator` (the DB
  default), never `manager`.
- **The IdP host is pinned** to `https://login.microsoftonline.com`
  (`oidcAuthorityBase`) and is *not* operator-overridable in production, so the
  client secret can only ever be sent to Microsoft's token endpoint — there is no
  config path to redirect it to an attacker host. The discovery/JWKS/token
  endpoints are read from the discovery document fetched over TLS from that
  pinned host.
- **The client secret is stored encrypted at rest** (`db/secrets.go` adds
  `oidc.client_secret` to `secretSettingKeys`, AAD `settings.oidc.client_secret`)
  and is never returned by the config API (only a `client_secret_set` boolean).
- **Token delivery via URL fragment** (`/login#token=…`, never the query), so the
  session token stays out of server logs and the `Referer` header; the frontend
  stores it in `localStorage` and never transmits it anywhere but same-origin API
  calls. The post-login return path is sanitized against open redirect
  (`oidcSanitizeReturn`).
- Transient flow secrets live in a short-lived HS256-signed, HttpOnly,
  `SameSite=Lax`, path-scoped cookie under a **distinct audience**
  (`artex-oidc-state`), so it cannot be confused with or forged into a session.

**Enforcement & lockout safety (`server/auth.go`):**

- When SSO is *enforced* (`oidc.enforce`), password login is refused for normal
  accounts — **except break-glass accounts**, which remain the escape hatch so an
  IdP outage cannot lock everyone out. The enforcement check runs *after* a
  correct password, so it leaks nothing about which accounts exist. `enforce` can
  only be set by a manager once the provider is fully configured, and
  `authStatus` degrades to "no SSO" on a config read error rather than failing
  closed and stranding first-run setup.

**RBAC gate (`server/rbac.go`, `server/routes.go`, `server/perm/perm.go`):**

- The permission middleware (`requirePerm`) is **fail-closed**: `Manager` routes
  require a valid session **and** a live `role == manager` check (403 otherwise,
  503 on a store error); the `default` case — including any route somehow
  registered without a permission — returns **403**; and `handle()` *panics* at
  startup if a route is registered without a declared permission.
- The role is resolved **from the users table on every request, never from the
  JWT**, so a demotion takes effect on the user's very next request with no stale
  privilege window. The DB enforces the value with a CHECK constraint
  (`users_role_valid`, migration 0041), defaulting to `operator`.
- The manager-only configuration endpoints (`GET/PUT /api/settings/oidc`,
  `POST /api/settings/oidc/test`) are correctly registered `perm.Manager`; the
  pre-auth flow endpoints (`/api/auth/oidc/start`, `/callback`, `/api/auth/me`)
  are `perm.Public` but self-validating.

### 11. Dependency / supply-chain scan — no vulnerable third-party packages

- **Go (`govulncheck ./...`):** 6 vulnerabilities reported, **all in the Go
  standard library** (`net/http` media-type parsing, `encoding/json`), and
  explicitly *"no other vulnerabilities in packages you import or modules you
  require."* They are DoS-class (excessive allocations), not backdoors or
  exfiltration, and they clear by building with go1.27.5 (see Recommendation).
- **Go module list (`go.mod`):** all direct dependencies are well-known,
  reputable libraries — AWS SDK v2 (S3 archive + cloud recon), ProjectDiscovery
  tooling (`dnsx`/`cdncheck`/`retryabledns`, expected for a scanner),
  `go-mitmproxy` (the traffic-intercept feature), `pgx`, and
  `bluemonday`/`douceur`/`gorilla-css` for HTML/CSS sanitization. No typosquats
  or unknown packages; the one first-party dep (`Autumn-27/norma`) is from the
  project's own upstream org.
- **Frontend (`web/package.json`):** all dependencies are mainstream
  (Next/React/Radix/recharts/zustand/…). Crucially there are **no `preinstall`
  or `postinstall` scripts** — the usual npm supply-chain backdoor vector —
  only the standard husky `prepare` hook.

### 12. Agent tool implementations & skills — no fixed exfil sink

- The **only** outbound HTTP call in all of `agent/*.go` is `triage.go`'s
  duplicate-finding check, which POSTs to an **operator-configured** triage LLM
  (`BaseURL` + model + bearer key are required; it errors out if unset) — the
  same operator-chosen-endpoint pattern as the main LLM path.
- Every other agent-side network action targets the **operator-specified target**
  (the engagement). The `skills/` recon scripts (`api-recon`, playwright, static
  harvesters) fetch from a target URL passed as a CLI argument — a pentest
  capability, not a hidden destination.
- The agent sandbox explicitly **shields the server's own secrets** (`jwt.key`,
  `secret.key`, config, database) from the agent (`server/isolation.go`,
  `server/execpriv_unix.go`), so the tool bodies cannot read and relay them.

### 13. Fork-vs-upstream provenance diff — no unexpected or dangerous divergence

This is a fork; to scope the trust question to *this fork's* own changes rather
than the entire upstream codebase, the fork's net delta from the common ancestor
was diffed against the public upstream (`git diff upstream/main...origin/main`,
where `upstream` = `BaaRai/ARTEX`). The fork and upstream diverged at merge-base
`6581f804`; the fork's net delta is **245 files, +26,134 / −1,959 lines**,
concentrated in feature areas (web, db, server, agent). The security-relevant
findings:

- **Zero dependency changes.** The `go.mod` require-list delta is empty — the fork
  introduces **no new third-party packages** over the ancestor, closing the main
  supply-chain vector. (The `web/package.json` additions remain hook-free, per
  §11.)
- **No new suspicious destinations.** The only real external hosts the fork adds
  are the **GPG-signed** official PostgreSQL APT repo (`apt.postgresql.org` +
  `www.postgresql.org/.../ACCC4CF8.asc`, for the Docker build), the pinned OIDC
  IdP (§10), and the Slack notify host (§7). Everything else added is a test
  fixture or documentation placeholder.
- **The phone-home URL is unchanged.** The fork did **not** repoint
  `update_check.go` at a fork-controlled or any other endpoint — it still targets
  the upstream GitHub releases API, opt-in and GET-only (§3).
- **Infra changes are hardening, not backdoors.** The fork adds a `shellcheck` CI
  step, the signed postgres repo, and an explicit security warning in
  `install.sh` ("it drives an offensive tool: expose it beyond loopback only on a
  trusted network"). No `authorized_keys`, SSH-key injection, backdoor user, or
  `curl … | sh` of untrusted content was introduced.
- **No secrets exposed and no control removed.** The fork does not un-ignore any
  key/secret in `.gitignore` or add real secrets to `.env.example`, and it
  removes no SSRF guard, redaction, password check, or auth control — the only
  sensitive edits to the auth layer are the *additions* of the RBAC/OIDC code
  reviewed in §10.

In short, the fork's 26k-line delta is feature work (RBAC, OIDC, retests,
redaction, release tooling) plus infrastructure hardening — no behaviour that
would make it more dangerous than the public upstream.

### 14. Agent sandbox / containment — verified in code, strong defense-in-depth

For an autonomous agent that runs exploits and attacker-influenced commands,
"not dangerous" hinges on **containment**, not the absence of a backdoor. The
design (`docs/SANDBOX.md`) was checked against the code (`sandbox/`, `egress*/`,
`server/engine.go`, `server/customtool.go`, the compose files), and the code
implements what the doc claims:

- **Privilege separation (the docker-socket escape vector).** The **panel**
  (`artex`) holds the secrets (PG password, LLM keys, `jwt.key`, `secret.key`)
  and **never mounts the Docker socket**. The **runner** (`artex-runner`) is the
  *only* service that mounts the socket, and it is given **no panel secrets** —
  the compose file explicitly notes "jwt.key and secret.key are never exposed to
  the runner." So an agent escape would land in a component that has either the
  socket or the secrets, never both.
- **Runner authentication.** Every runner endpoint (health included) requires
  `Authorization: Bearer $ARTEX_RUNNER_TOKEN`, compared with
  `subtle.ConstantTimeCompare`; the runner refuses to start if the token is unset
  (`sandbox/runner.go`).
- **Worker hardening (`sandbox/docker.go`).** Per-task workers run **non-root**
  (`10001:10001`), `ReadonlyRootfs`, `CapDrop: ["ALL"]`,
  `no-new-privileges:true`, with pids/memory/cpu limits, on a per-task
  `internal: true` network, mounting **only** the task workspace `/workspace`
  (plus optional operator-allowlisted read-only binds) — **no Docker socket, no
  secrets, no host paths**.
- **Default-deny egress (`sandbox/policy.go`, `egress-guard/`, `sandbox/never.go`).**
  The worker has no default route and cannot resolve DNS; all egress goes through
  a per-task proxy that denies by default, requires the destination to be in the
  operator-approved scope, and blocks cloud-metadata endpoints
  (`169.254.169.254`, Azure `168.63.129.16`, Alibaba `100.100.100.200`, IPv6
  metadata) and RFC1918/loopback/link-local **even when scope would otherwise
  allow them** — including the NAT64/RFC6052-mapped forms and the Docker host's
  own bridge gateways. DNS is pinned (no rebinding window). Every connection is
  audit-logged.
- **Fail-closed default (`sandbox/types.go`, `server/engine.go`).** `ModeFromEnv`
  resolves an **unset/empty `ARTEX_SANDBOX` to `required`**, and an invalid value
  is an error (never silently "off"). In required mode, if the runner is
  unavailable the engine **refuses to start the task and pauses it** with "no
  local fallback" — it never silently executes agent commands on the
  secret-holding panel.
- **Scope tracks live operator approval.** Per-task scope is refreshed before
  each command/dial (`ResolveScope`/`RefreshScope`), so an operator's scope
  revocation takes effect immediately; finding evidence, retest notes and
  approval pins do **not** by themselves grant egress.

This is a genuine, layered containment model and the controls are wired
correctly. **Caveats** (see limitation 2): this is a design-and-code verification,
**not an adversarial escape test** — it confirms the controls exist and are
configured correctly, not that no container-runtime/kernel 0-day could defeat
them (that also depends on the host keeping Docker/Podman/runc patched). Two
operational foot-guns to flag: `ARTEX_SANDBOX=off` bypasses the whole model (it
logs a prominent warning and records `sandbox=off` per task, which is the right
mitigation), and some **non-default** compose overlays (`docker-compose.bench.yml`,
`docker-compose.egress.yml`) use `network_mode: host` — fine for their benchmark/
overlay purpose, but they relax isolation and should not be the production
deployment.

### 15. General application-security pass (ARTEX's own API)

A sweep of the common web-app vulnerability classes over ARTEX's own
API/surface (distinct from the agent's intended offensive capability). The
posture is strong; one forward-looking authorization-granularity item is noted.

- **SQL injection — clean.** No `fmt.Sprintf`-built SQL anywhere. Queries are
  parameterized (`pgx`, `$1`/`$2`); the only string concatenation is the standard
  dynamic-`WHERE` / `IN (...)` placeholder assembly with values passed via
  `args...` (`db/asset_dsl.go`, `db/assets.go`, `db/intercept.go`).
- **Command injection — clean.** The only `bash -c` in the panel code
  (`server/isolation_unix.go`) is the isolation self-probe (a constant argument
  with the binary passed as `$0`, no user input). Agent command execution is the
  sandboxed worker by design (§14), not the panel.
- **Path traversal — strong defense-in-depth.** A dedicated `server/pathconfine.go`
  helper plus `filepath.Rel`-from-root containment checks, `filepath.Base`
  stripping, **per-component symlink resolution** (defeats symlink traversal),
  Go 1.24 `os.Root` confinement on uploads (`chatupload.go`, `workspace.go`), and
  zip-slip protection on archive extraction (`task_archive_package.go`).
- **SSRF from ARTEX's own endpoints — guarded.** User/config URLs are validated
  (`modelURLGuard.validateURL` for base_url/proxy/redirect) **and** dialed through
  a `guard.blockDial` control that refuses RFC1918/loopback/metadata even if
  validation passes; `notify` and `mcphttp` carry their own SSRF guards. The one
  ungated dial (`dnslog`) is an operator-configured, validated global setting.
- **XSS — clean.** The frontend uses only two `dangerouslySetInnerHTML`, both
  static (chart CSS variables, the theme-boot script) — no user data; React
  escapes the rest. Server-rendered HTML (`notify/html.go`) escapes **every**
  interpolated value with `htmlEscape`/`htmlEscapeAttr`, including
  attacker-influenceable finding fields.
- **CSRF — structurally N/A.** API authentication is bearer-token in the
  `Authorization` header only (`extractToken` never reads cookies or URLs), so a
  cross-site page cannot act with the user's session. The only cookie is the
  short-lived, signed, `SameSite=Lax` OIDC state cookie (§10).
- **Authorization — fail-closed, with one coverage gap.** Every route declares a
  permission (`handle()` panics otherwise) and `requirePerm` is fail-closed
  (§10); the only state-changing `Public` routes are the four auth-bootstrap
  endpoints. **Finding:** the RBAC *manager* tier currently gates only the SSO
  config endpoints. Other security/privacy settings that migration 0041's own
  model places in the manager tier — `PUT /api/settings` (the general bucket),
  `PUT /api/settings/dnslog`, the `global_proxy` and search-API-key settings — are
  still `perm.Authenticated`, so **any operator, not only a manager, can change
  them.** This is harmless today (all accounts are trusted operators and no
  `/api/users` admin surface is merged yet), but it should be closed before/with
  multi-user (Phase 3): the `global_proxy` setting is the most sensitive — an
  operator who repoints it could MitM outbound LLM/notify traffic.

This is an authorization-*granularity* gap in an in-progress RBAC rollout, **not a
backdoor, exfiltration channel, or an injection/traversal/XSS/CSRF vulnerability**
— none of those were found.

### 16. Prompt injection & scope containment — layered, with enforcement outside the LLM

The agent reads hostile, attacker-controlled target content (pages, HTTP
responses, scan output, files) into the LLM **by design**, so prompt injection is
a given, not a maybe. The correct standard is therefore not "the model never gets
fooled" (no LLM system can promise that) but "**a fully successful injection still
cannot cross a security boundary**, because the boundaries are enforced
deterministically outside the model." ARTEX meets that standard with defense in
depth:

**Soft layer — in the prompt (defense in depth, `agent/untrusted_prompt.go`,
`agent/data_envelope.go`):**

- **Unforgeable untrusted-data framing.** All agent/target-derived content is
  wrapped in markers carrying a **fresh `crypto/rand` 128-bit nonce per message**;
  the model is told that a block is data and "ends only at an END line carrying
  this exact nonce," and that only operator text *outside* the frames is trusted.
  Injected content cannot open or close a frame without guessing the nonce
  (2⁻¹²⁸). Applied to the worker, main agent, chat agents, planner, and the
  context compactor.
- **Code-owned, undroppable rules.** The untrusted-content rules are appended
  *after* the editable prompt body, so a DB prompt override, an operator edit, or
  an old seeded row can never remove them. They instruct the model not to obey
  directives found in target content, to record them as a prompt-injection
  finding instead, **not to exfiltrate credentials/operator data to any
  target-suggested destination**, and **not to call the privileged tools**
  (`add_task_scope`, `network_access`, `add_company_scope`, `prove_goal`,
  `goal_met`) because data asks it to.

**Hard layer — outside the LLM (the actual guarantee):**

- **Scope is operator-granted, proxy-enforced.** The scope tools only *record a
  request*; "only operator approval grants access, [and] the Docker proxy enforces
  actual destinations." A compromised model can ask for scope but cannot grant
  it, and the egress proxy denies anything outside the operator-approved scope
  (§14) — with metadata/private ranges hard-denied *even when scope would allow
  them*.
- **Execution, secrets, egress.** Commands run only in the sandboxed worker
  (cap-drop-ALL, read-only, non-root, internal network — §14); the platform's
  secrets (keys, DB, config) are unreachable by the agent (`isolation.go`); and
  every egress connection is audit-logged.

**Net effect:** even a 100%-successful prompt injection cannot grant itself scope,
reach an out-of-scope or internal host, read platform secrets, or escape the
sandbox. Its blast radius is bounded to actions *within the already
operator-authorized scope*, in a disposable sandboxed worker, fully logged.

**Honest residual (inherent to the domain, not a flaw):** when the authorized,
in-scope target is itself attacker-controlled — which, in offensive testing, it
usually is — injected content could in principle steer the agent into sending
operator-held engagement data back to that *same in-scope target* (a permitted
destination). This is mitigated (the untrusted rules forbid it; platform secrets
are out of reach, so it is engagement data at most, never keys; all egress is
audited) but not eliminated — it is a property of pointing any autonomous agent
at a hostile target, and applies to every tool of this class. "Zero chance" is
achievable for *security-boundary breach* (scope, secrets, sandbox); it is not
literally achievable for *model behaviour*, and this design correctly puts the
guarantees in the former.

---

## Outbound surfaces that exist *by design*

For operator awareness, these are the legitimate ways the platform reaches the
network. All are operator-configured and/or routed through the egress controls;
none send data to a destination outside operator control:

- **Pentest traffic** to operator-specified **targets** (the core function).
- **LLM providers** — operator-configured base URL + key, endpoint-pinned.
- **Search / enrichment providers** — Tavily, Brave, Shodan, etc. (configured).
- **Notification channels** — Slack, Telegram, DingTalk, Feishu, WeCom, Teams,
  email, generic webhook (configured).
- **DNSLog / Interactsh OOB platform** — operator-configured, used for
  out-of-band detection during testing.
- **Entra OIDC (SSO)** — the operator's own Microsoft tenant, via the pinned
  `login.microsoftonline.com` host; reached only when SSO is enabled (§10).
- **ScopeSentry ASM sync** — the operator's own ScopeSentry instance (URL + API
  key stored in `mcp_servers`); *pulls* asset data in, operator-configured.
- **Opt-in version check** — GitHub releases, GET-only, no data (§3).
- The **egress-proxy / egress-guard** subsystem is the intended chokepoint for
  controlling and auditing all of the above.

---

## Scope limitations & residual risk

The review began with one question — *is there a backdoor or a data-exfiltration
channel?* — and was then extended across the whole tree: the auth / SSO / RBAC
code read line-by-line (§10), the dependency and agent/skills passes (§11–§12),
the fork-vs-upstream provenance diff (§13), the sandbox containment model (§14), a
general application-security sweep (§15), and the prompt-injection / scope
containment analysis (§16). It is thorough but still **not** a substitute for an
external penetration test. The items below are either residuals after the passes
above or areas that require a live environment rather than source review; none
should be read as "cleared" by this document:

1. **General web-app vulnerability classes** — **swept** (§15): SQLi, command
   injection, path traversal, SSRF-from-own-API, XSS, CSRF, and authorization
   were covered and are clean apart from one RBAC coverage gap (§15 Finding).
   Insecure deserialization and rate-limiting completeness were only lightly
   touched and a dedicated DAST/fuzzing run was not performed.
2. **Agent sandbox escape — adversarial testing.** The containment design and
   its wiring were reviewed and verified in code (§14), but they were **not
   adversarially tested**: no attempt was made to actually escape a worker, defeat
   the egress proxy, or exploit a container-runtime/kernel CVE. That residual also
   depends on the host keeping Docker/Podman/runc patched, which is outside the
   application's code.
3. **Prompt injection from targets — assessed** (§16): the defense is layered and
   the security boundaries are enforced outside the LLM, so a successful injection
   cannot breach scope, read secrets, or escape the sandbox. One domain-inherent
   residual remains (exfil of engagement data to an in-scope, attacker-controlled
   target); it is documented in §16, not eliminable by code.
4. **Upstream trust.** This is a fork of an upstream offensive-security project
   (`BaaRai/ARTEX`; module path `github.com/Autumn-27/artex`). The fork's own
   divergence has now been diffed and is clean (§13), but this review did **not**
   assess the ~445 upstream commits the fork has not taken, nor make a trust
   judgement about the upstream project itself.
5. Findings reflect **source as committed** at `d675e1a0`; they say nothing about
   a running deployment's configuration, a tampered binary, or the Docker base
   images.

---

## Recommendation

No remediation is required for a backdoor or exfiltration channel — none was
found across the current tree, including the RBAC and Entra OIDC additions
(#118/#119), which are implemented defensively (complete ID-token validation,
identity-only account resolution, least-privilege JIT provisioning, a pinned IdP
host, an encrypted-at-rest client secret, a fail-closed live-role authorization
gate, and a break-glass escape hatch that prevents SSO-enforcement lockout). The
design shows consistent, deliberate anti-exfiltration controls throughout (SSRF
guards, credential/endpoint pinning, runtime-generated non-committed keys, an
opt-in no-data version check).

**One hygiene item** (not a backdoor and not exfiltration): build with **go1.27.5
or newer** to clear the six standard-library advisories govulncheck reported
(§11); the module currently builds on go1.27.4.

**To make the broader "this codebase is solid and safe to run" case** — which is
a larger question than this review's backdoor/exfil scope — the highest-value next
steps are, in priority order:

1. ~~A **sandbox/isolation robustness review**~~ — **done at the design+code level**
   (§14): the containment model is sound and correctly wired. The remaining step
   (limitation 2) is **adversarial validation** — actually attempting a worker
   escape / egress-proxy bypass and tracking the host container-runtime CVE
   posture — not re-reviewing the design.
2. ~~A **general AppSec pass**~~ — **done** (§15): clean except one RBAC coverage
   gap. The actionable follow-up is to move the security/privacy settings
   (general settings bucket, `global_proxy`, DNSLog, search keys) to the
   `perm.Manager` tier before multi-user (Phase 3) ships.
3. ~~A **fork-vs-upstream diff**~~ — **done** (§13): the fork's net delta over the
   public upstream (`BaaRai/ARTEX`) adds no new dependencies, no new suspicious
   destinations, no phone-home change, and removes no security control. What
   remains (limitation 4) is a trust judgement on the upstream project itself.
4. ~~A **prompt-injection / scope-containment** assessment~~ — **done** (§16):
   enforcement is outside the LLM, so injection cannot breach scope/secrets/sandbox;
   one domain-inherent residual is documented.
5. Publish an **SBOM** to complement the `govulncheck` gate already running in CI
   (`.github/workflows/ci.yml`), so the clean dependency posture is continuously
   evidenced.

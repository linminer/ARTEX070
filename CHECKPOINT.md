# ARTEX070 — Next Checkpoint Ideas

Improvement ideas captured while deploying the `fix/english-output-and-worker-recovery` branch.
None of these are started; this is a backlog with enough context and code pointers to pick each one up cold.

---

## 1. Make the UI bind address a prompted install setting

**Problem.** The shipped default binds the UI to loopback only, so a fresh install is unreachable from
anywhere but the host itself. A new operator has to discover that and hand-edit `.env` before they can
reach the console from their LAN.

- `docker-compose.yml` publishes with `"${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"`.
- `cmd/artex/main.go` defaults `-addr` to `127.0.0.1:8787`.
- Workaround in use on this host: `ARTEX_BIND_ADDR=0.0.0.0` in `.env`.

**Proposed.** Add a prompt to `install.sh` — "Which interface should the web UI listen on?" with choices
like *localhost only (most secure)* / *all interfaces (LAN access)* / *custom IP* — and write the answer to
`.env` as `ARTEX_BIND_ADDR`. Keep `127.0.0.1` as the safe default so nobody is exposed by accident, and
print a one-line warning when they pick `0.0.0.0` (the console has no auth gate in front of it on the LAN).

**Effort.** Small. One prompt + one `.env` write; no code changes to the server.

---

## 2. One-click data backup / export from the UI

**Problem.** `pg_dump` works, but almost no operator will know to run it, where the volume lives, or how to
restore it. The knowledge graph (findings, assets, tasks) is the valuable output of a run and there is no
in-product way to get it out.

- Structured data lives in Postgres; artifacts live on disk under `/app/data` (see item 5).
- There is already archive machinery to build on: `db/task_archives.go` produces format-v3 bundles that
  pair the DB rows with their artifacts, and `archivestore/s3.go` can push cold tasks to object storage.

**Proposed.** A **Backup / Export** action in the UI that streams a downloadable bundle:
- *Data only* — a `pg_dump` (custom format) of the knowledge graph, for quick portability.
- *Full* — DB + referenced artifacts, reusing the format-v3 bundle path so export/restore stay symmetric.

Run it as a background job with progress, and offer the matching **Restore / Import** on the other side so a
dump is actually round-trippable from the UI, not just producible.

**Effort.** Medium. The bundle format and S3 plumbing exist; the work is a server endpoint that invokes them,
a job/progress wrapper, and the download/upload UI.

---

## 3. Selectable, randomized operating cadence (stealth / default / aggressive)

**Problem.** The engine's pacing is fixed, which is both easy to fingerprint behaviorally (regular timing is
a detection signal) and inflexible — some engagements want to stay quiet, others want to finish fast.

- Today the engine runs a fixed worker pool (`workers=3`) and drives intents at a steady rate.

**Proposed.** A UI-selected **operating mode** that tunes concurrency *and* timing jitter together:
- **Stealthy** — low concurrency, randomized delays between actions (jittered, non-uniform inter-action
  gaps rather than a fixed tick), optional quiet windows. Goal: look less like an automated scanner.
- **Default** — current behavior.
- **Aggressive** — higher concurrency (more simultaneous workers/intents), minimal delay. Goal: speed.

Implement the randomness as a jitter layer in front of intent dispatch (e.g. sample each delay from a
distribution rather than a constant), and expose max-concurrency + jitter bounds as the mode's parameters so
the three presets are just named parameter sets. Make it changeable mid-run, not only at task start.

**Effort.** Medium. Needs a scheduling/jitter layer around intent dispatch, a concurrency knob wired to the
worker pool, and a settings surface. The behavioral-realism tuning (what timing actually evades detection) is
the open research part.

---

## 4. Cost- and capability-aware LLM routing

**Problem.** The LLM layer currently fails *over* a priority chain, but it doesn't choose *the right model
for the job*. Hard reasoning steps and trivial steps get the same model, so you either overpay on easy work
or under-power the hard work.

- `llmpool` selects by `Priority` (a failover order), `llmpolicy` / `llmrec` govern selection/recording,
  and `agentcore` is the SDK that actually runs a session.
- Model credentials/profiles live in `llm_profiles` (encrypted at rest).

**Proposed.** Let each profile carry **capability** and **cost** tags (e.g. `tier: frontier|balanced|cheap`,
plus a relative cost weight), set in the UI. Then add a router that picks a model per step based on the
step's difficulty:
- Delegate hard problems (deep planning, tricky exploitation reasoning, compaction of large context) to the
  expensive/capable tier.
- Delegate simple, high-volume steps (routine tool-call formatting, short classifications) to the cheap tier.

Difficulty can start heuristic (intent type, prompt size, retry count — a step that just failed on a cheap
model escalates to a stronger one) and get smarter later. Keep the existing priority chain as the
failover *within* a chosen tier, so this layers on top rather than replacing it.

**Effort.** Medium–large. Schema additions to `llm_profiles` (tags/cost), a routing function consulted at
session start, and the difficulty signal. Escalate-on-failure is a cheap, high-value first slice.

---

## 5. Why findings live in the DB but artifacts live on the filesystem (answered — keep as-is)

**Question raised.** Why split storage — knowledge in Postgres, artifacts on disk — instead of one store?

**Answer: the split is intentional and correct; this is the standard metadata-in-DB / blobs-on-storage
pattern, not an oversight.**

- The **knowledge graph** (facts, assets, findings, tasks) is small, structured, and *queried* — joins,
  indexes, transactions, foreign keys, concurrent updates from workers. That is exactly what a relational DB
  is for.
- **Artifacts** (raw command output, captured pcaps, and especially *extracted container rootfs* — which can
  be gigabytes) are large, opaque blobs that are written once and read rarely. Putting those in Postgres
  causes table/TOAST bloat, balloons every `pg_dump`, pressures shared buffers, and slows backups — all to
  store bytes the DB never needs to look inside. The filesystem (and `archivestore/s3.go` for cold storage)
  handles them far better, and the DB just keeps the pointer.

**So: no change to the model.** The worthwhile follow-ups are about making the existing split *cleaner*, not
merging the stores:
- Default artifact storage to object storage (S3-compatible) for durability, with the local filesystem as a
  cache — the `archivestore` layer already exists to build on.
- Surface artifact size/location per finding in the UI so operators can see disk usage and prune.
- Make artifact retention configurable (the extracted rootfs trees are the main disk hog, and they're what
  forced unisolated mode on this deploy — see the deployment memo).

**Effort.** Small to surface sizes; medium to make S3 the default with a local cache.

---

*Related: the deployment wiring for this host (unisolated dev mode, shared secret keys, data restored from a
dump) is recorded separately in session memory, not here.*

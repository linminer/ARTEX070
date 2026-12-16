import type { CurrentUser } from "./auth";

// Capability checks gate privileged, globally-scoped actions. ARTEX is
// single-user today — every session is the "operator" with full rights — so
// these return true. When multi-user + SSO lands, tighten them HERE, in one
// place, to the manager/admin role, and keep each in lockstep with the
// server-side permission on the matching endpoint (the UI gate hides the
// control; the API gate is the real boundary).

// canRegenerateAttackPaths gates the global attack-path inference backfill
// (POST /exploration/attack-path/infer). That pass rewrites source='inferred'
// links across every finding and changes what all operators see on the Attack
// Paths page and each finding's Attack path tab, so in a multi-user model it
// belongs to the manager tier — the same tier as redacted mode.
export function canRegenerateAttackPaths(_user: CurrentUser | null): boolean {
  return true;
}

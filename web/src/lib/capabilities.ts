import type { CurrentUser } from "./auth";

// Capability checks gate privileged, globally-scoped actions. ARTEX is
// single-user today — every session is the "operator" with full rights — so
// these return true. When multi-user + SSO lands, tighten them HERE, in one
// place, to the manager/admin role, and keep each in lockstep with the
// server-side permission on the matching endpoint (the UI gate hides the
// control; the API gate is the real boundary).

// canRegenerateAttackPaths gates the global attack-path inference backfill
// (POST /exploration/attack-path/infer). It is a reversible, idempotent
// operational action, so it stays available to every operator. (Kept here as a
// capability so the policy has one home if it ever moves to the manager tier.)
export function canRegenerateAttackPaths(_user: CurrentUser | null): boolean {
  return true;
}

// canManageSecuritySettings gates the administrative privacy / retention
// surface — redacted mode and the auto-archive retention window today, SSO
// configuration in phase 2. Only a manager may change these; operators see the
// current value read-only. The matching server-side boundary is the
// manager-only check in PUT /api/settings (the UI guard only hides the control).
export function canManageSecuritySettings(user: CurrentUser | null): boolean {
  return user?.role === "manager";
}

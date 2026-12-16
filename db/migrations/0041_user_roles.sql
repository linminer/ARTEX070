-- Phase 1 of multi-user RBAC: a coarse role on each user.
--
-- Two tiers only (operator, manager). operator is today's behaviour — full
-- operational access. manager adds the administrative/privacy surface: user
-- administration, and security/privacy settings (redacted mode, SSO config,
-- retention policy). The role is the authoritative source checked server-side
-- on every manager-tier request (never the JWT, so a demotion takes effect at
-- once); the frontend capability guards only hide controls.
--
-- Default operator so every existing and JIT-provisioned account keeps working
-- unchanged. The seeded break-glass account administers the instance, so it is
-- promoted to manager — otherwise no one could reach the manager surface.
ALTER TABLE users
	ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'operator'
	CONSTRAINT users_role_valid CHECK (role IN ('operator', 'manager'));

UPDATE users SET role = 'manager' WHERE is_break_glass;

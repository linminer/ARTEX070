"use client";

import * as React from "react";

import { KeyRound } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { SsoConfig } from "@/lib/types";

// SsoCard configures Microsoft Entra (Azure AD) single sign-on: tenant, client
// id, client secret, and the enable / enforce switches. It is manager-only —
// the server gates GET/PUT /api/settings/oidc to the manager role, so operators
// get a read-only hint and the card never calls the API for them. The client
// secret is write-only: the server returns only whether one is stored, and the
// field is left blank (= keep the stored secret) unless the admin types a new
// one. Enabling is validated server-side against a complete config, and
// enforce can only be set once enabled, so the toggle can never strand everyone
// behind a half-configured provider.
export function SsoCard({ canManage = true }: { canManage?: boolean }) {
  const [cfg, setCfg] = React.useState<SsoConfig | null>(null);
  const [loading, setLoading] = React.useState(canManage);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [form, setForm] = React.useState({
    tenant_id: "",
    client_id: "",
    client_secret: "",
    enabled: false,
    enforce: false,
  });

  const seed = React.useCallback((c: SsoConfig) => {
    setCfg(c);
    setForm({
      tenant_id: c.tenant_id,
      client_id: c.client_id,
      client_secret: "", // write-only; blank means keep the stored one
      enabled: c.enabled,
      enforce: c.enforce,
    });
  }, []);

  React.useEffect(() => {
    if (!canManage) return;
    let live = true;
    api
      .ssoConfig()
      .then((c) => {
        if (live) seed(c);
      })
      .catch((e) => {
        if (live) toast.error(t("Failed to load single sign-on settings: {error}", { error: (e as Error).message }));
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [canManage, seed]);

  const patch = (p: Partial<typeof form>) => setForm((f) => ({ ...f, ...p }));

  const save = () => {
    setSaving(true);
    api
      .setSsoConfig({
        tenant_id: form.tenant_id.trim(),
        client_id: form.client_id.trim(),
        enabled: form.enabled,
        enforce: form.enforce,
        // Only send the secret when the admin typed one; blank keeps the stored value.
        ...(form.client_secret !== "" ? { client_secret: form.client_secret } : {}),
      })
      .then((c) => {
        seed(c);
        toast.success(t("Single sign-on settings saved."));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  const test = () => {
    setTesting(true);
    api
      .testSsoConfig()
      .then((r) => {
        if (r.ok) toast.success(t("Reached the tenant's OpenID configuration."));
        else toast.error(r.error || t("Could not reach the tenant."));
      })
      .catch((e) => toast.error(t("Test failed: {error}", { error: (e as Error).message })))
      .finally(() => setTesting(false));
  };

  const copyRedirect = () => {
    if (!cfg?.redirect_uri) return;
    void navigator.clipboard?.writeText(cfg.redirect_uri);
    toast.success(t("Redirect URI copied."));
  };

  // Precomputed to keep the JSX a single conditional (no nested ternary):
  // operators get a read-only hint, a pending load gets a placeholder, and a
  // manager gets the form.
  let body: React.ReactNode;
  if (!canManage) {
    body = <p className="text-muted-foreground text-xs">{t("Only a manager can change this setting.")}</p>;
  } else if (loading) {
    body = <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  } else {
    body = (
      <>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="sso-redirect" className="font-normal text-muted-foreground text-sm">
            {t("Redirect URI (register this in Entra)")}
          </Label>
          <div className="flex items-center gap-2">
            <Input id="sso-redirect" value={cfg?.redirect_uri ?? ""} readOnly className="bg-muted font-mono text-xs" />
            <Button type="button" variant="outline" onClick={copyRedirect}>
              {t("Copy")}
            </Button>
          </div>
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="sso-tenant" className="font-normal text-muted-foreground text-sm">
            {t("Tenant ID")}
          </Label>
          <Input
            id="sso-tenant"
            value={form.tenant_id}
            onChange={(e) => patch({ tenant_id: e.target.value })}
            placeholder="00000000-0000-0000-0000-000000000000"
            className="font-mono text-sm"
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="sso-client" className="font-normal text-muted-foreground text-sm">
            {t("Client ID")}
          </Label>
          <Input
            id="sso-client"
            value={form.client_id}
            onChange={(e) => patch({ client_id: e.target.value })}
            placeholder="00000000-0000-0000-0000-000000000000"
            className="font-mono text-sm"
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="sso-secret" className="font-normal text-muted-foreground text-sm">
            {t("Client secret")}
            {cfg?.client_secret_set && <span className="ml-2 text-emerald-500 text-xs">{t("Configured")}</span>}
          </Label>
          <Input
            id="sso-secret"
            type="password"
            value={form.client_secret}
            onChange={(e) => patch({ client_secret: e.target.value })}
            placeholder={
              cfg?.client_secret_set ? t("Leave blank to keep the saved secret") : t("Paste the client secret")
            }
            autoComplete="off"
            className="font-mono text-sm"
          />
        </div>

        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="sso-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Enable single sign-on")}
          </Label>
          <Switch
            id="sso-enabled"
            checked={form.enabled}
            onCheckedChange={(v) => patch({ enabled: v, enforce: v ? form.enforce : false })}
          />
        </div>

        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="sso-enforce" className="font-normal text-muted-foreground text-sm">
            {t("Require single sign-on (break-glass password still works)")}
          </Label>
          <Switch
            id="sso-enforce"
            checked={form.enforce}
            disabled={!form.enabled}
            onCheckedChange={(v) => patch({ enforce: v })}
          />
        </div>

        <div className="flex items-center gap-2">
          <Button type="button" onClick={save} disabled={saving}>
            {saving ? t("Saving…") : t("Save")}
          </Button>
          <Button type="button" variant="outline" onClick={test} disabled={testing || !form.tenant_id.trim()}>
            {testing ? t("Testing…") : t("Test tenant")}
          </Button>
        </div>
      </>
    );
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRound className="size-4" />
          {t("Single sign-on (Microsoft Entra)")}
        </CardTitle>
        <CardDescription>
          {t(
            "Let members of your Microsoft Entra (Azure AD) tenant sign in with their organization account. New users are provisioned automatically as operators on first sign-in. Register an app in Entra, add the redirect URI below, and paste its tenant ID, client ID and a client secret here.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">{body}</CardContent>
    </Card>
  );
}

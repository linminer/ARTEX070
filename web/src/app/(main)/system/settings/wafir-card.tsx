"use client";

import * as React from "react";

import { ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// WafirCard toggles WAFIR rule generation (wafir_enabled, off by default). WAFIR is
// a portable, signed WAF virtual-patch rule synthesized from a verified finding's
// proven exploit — a stop-gap an operator can deploy to block the attack while the
// underlying issue is remediated. The switch gates the generate endpoints (the
// finding Mitigation tab and the corpus batch pass); reading an existing rule is
// never gated. The setting is read per request, so a change applies immediately.
export function WafirCard() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.wafir_enabled));
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load WAFIR setting: {error}", { error: (e as Error).message }));
      }
    }
  }, []);

  React.useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh]);

  const toggleEnabled = (v: boolean) => {
    setEnabled(v); // optimistic
    setSaving(true);
    api
      .setSettings({ wafir_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.wafir_enabled));
        toast.success(
          v
            ? t("WAFIR generation on — verified findings can produce a signed WAF virtual-patch rule.")
            : t("WAFIR generation off — new rules can no longer be generated (existing rules stay readable)."),
        );
      })
      .catch((e) => {
        setEnabled(!v); // revert
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const loaded = enabled !== null;
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4" />
          {t("WAFIR rule generation")}
        </CardTitle>
        <CardDescription>
          {t(
            "Lets operators synthesize a WAFIR rule — a portable, signed WAF virtual-patch — from a verified finding's proven exploit, from the finding's Mitigation tab or the corpus batch pass. Each rule is re-proved against its own embedded proof before it is signed, and it never marks a finding fixed: a verified remediation retires it. Only representable classes (injection-style: SQLi, XSS, command/template injection, traversal) qualify. Off by default; reading existing rules is never gated.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="wafir-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Allow WAFIR rule generation")}
          </Label>
          <Switch
            id="wafir-enabled"
            checked={enabled ?? false}
            disabled={!loaded || saving}
            onCheckedChange={toggleEnabled}
          />
        </div>
      </CardContent>
    </Card>
  );
}

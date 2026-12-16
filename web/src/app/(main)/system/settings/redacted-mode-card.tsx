"use client";

import * as React from "react";

import { EyeOffIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// RedactedModeCard toggles demo-safety redaction. When on, the server
// pseudonymizes every identifiable field — hostnames, IPs, URLs, domains, email
// addresses — in the findings list, finding detail, attack-path graph,
// remediation worklist and the CSV/Markdown/JSON exports, before any of it
// leaves the server. It is a view transform gated by a single operator setting:
// stored data is never changed, and turning it off restores the real values. The
// mapping is deterministic and consistent, so a masked attack chain still reads
// as two distinct hosts.
// canManage is the manager-tier gate: operators see the current state read-only
// (the Switch is disabled and a hint is shown); only a manager can toggle it.
// The server enforces the same boundary in PUT /api/settings.
export function RedactedModeCard({ canManage = true }: { canManage?: boolean }) {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request === latestRequest.current) setEnabled(Boolean(settings.redacted_mode));
    } catch (error) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load redacted mode: {error}", { error: (error as Error).message }));
      }
    }
  }, []);
  React.useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh]);

  const toggle = (v: boolean) => {
    if (!canManage) return; // manager-only; server enforces too
    setEnabled(v); // optimistic
    setSaving(true);
    api
      .setSettings({ redacted_mode: v })
      .then((s) => {
        setEnabled(Boolean(s.redacted_mode));
        toast.success(
          v
            ? t(
                "Redacted mode on — identifiable targets are masked across findings, the attack-path graph, the remediation worklist and exports.",
              )
            : t("Redacted mode off — findings and exports show real targets again."),
        );
      })
      .catch((e) => {
        setEnabled(!v); // revert
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <EyeOffIcon className="size-4" />
          {t("Redacted mode")}
        </CardTitle>
        <CardDescription>
          {t(
            "Pseudonymize every identifiable field — hostnames, IPs, URLs, domains and email addresses — in the findings list, finding detail, attack-path graph, remediation worklist and the CSV/Markdown/JSON exports, so live engagement data can be demoed without exposing real targets. The server masks the data before it responds; the same host always maps to the same label, so attack chains stay readable. It is a view transform only — stored data is never changed, and turning it off restores the real values.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="redacted-mode" className="font-normal text-muted-foreground text-sm">
            {t("Mask identifiable data")}
          </Label>
          <Switch
            id="redacted-mode"
            checked={enabled ?? false}
            disabled={enabled === null || saving || !canManage}
            onCheckedChange={toggle}
          />
        </div>
        {!canManage && <p className="text-muted-foreground text-xs">{t("Only a manager can change this setting.")}</p>}
      </CardContent>
    </Card>
  );
}

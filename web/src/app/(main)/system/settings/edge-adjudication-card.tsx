"use client";

import * as React from "react";

import { ScaleIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// EdgeAdjudicationCard toggles the evidence-grounded edge adjudicator
// (edge_adjudication_enabled, off by default). The causal finding-link graph is almost
// entirely heuristic (keyword/category guesses, never checked against proof); when on, an
// operator can run an LLM judge that reads both endpoints' actual proof and overlays a
// confirmed / refuted / revised verdict on each edge — a refuted edge then stops driving
// attack-path risk and the credential-dependency retest guard. The switch gates the
// adjudicate pass; reading the verdicts (the Attack Paths "Edge adjudication" panel) is
// never gated. Read per request, so a change applies immediately.
export function EdgeAdjudicationCard() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.edge_adjudication_enabled));
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load edge-adjudication setting: {error}", { error: (e as Error).message }));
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
      .setSettings({ edge_adjudication_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.edge_adjudication_enabled));
        toast.success(
          v
            ? t("Edge adjudication on — operators can judge heuristic finding-link edges against their proof.")
            : t("Edge adjudication off — edges can no longer be adjudicated (existing verdicts stay readable)."),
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
          <ScaleIcon className="size-4" />
          {t("Edge adjudication")}
        </CardTitle>
        <CardDescription>
          {t(
            "Lets operators run an evidence-grounded judge over the heuristic finding-link graph: it reads both endpoints' proof and overlays a confirmed, refuted, or revised verdict on each edge, so a refuted edge stops driving attack-path risk and the credential-dependency retest guard. Non-destructive — the raw heuristic edge is preserved beside the verdict. Off by default; reading the verdicts is never gated.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="edge-adjudication-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Allow edge adjudication")}
          </Label>
          <Switch
            id="edge-adjudication-enabled"
            checked={enabled ?? false}
            disabled={!loaded || saving}
            onCheckedChange={toggleEnabled}
          />
        </div>
      </CardContent>
    </Card>
  );
}

"use client";

import * as React from "react";

import { LayersIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// ClusteringCard toggles root-cause clustering (root_cause_clustering_enabled, off by
// default). When on, operators can run the clusterer over verified findings and synthesize
// a per-cluster root-cause report (the Root-Cause Clusters view). The switch gates the
// generate / synthesize endpoints; reading clusters is never gated. Read per request, so a
// change applies immediately.
export function ClusteringCard() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.root_cause_clustering_enabled));
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load clustering setting: {error}", { error: (e as Error).message }));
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
      .setSettings({ root_cause_clustering_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.root_cause_clustering_enabled));
        toast.success(
          v
            ? t("Root-cause clustering on — operators can group verified findings and synthesize cluster reports.")
            : t("Root-cause clustering off — clusters can no longer be generated (existing clusters stay readable)."),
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
          <LayersIcon className="size-4" />
          {t("Root-cause clustering")}
        </CardTitle>
        <CardDescription>
          {t(
            "Lets operators group verified findings that share one underlying defect into root-cause clusters, confirm the real ones, and synthesize a per-cluster report — the single fix that closes the whole family — which leads the findings-summary export. Non-destructive: a cluster never changes a finding. Off by default; reading existing clusters is never gated.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="clustering-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Allow root-cause clustering")}
          </Label>
          <Switch
            id="clustering-enabled"
            checked={enabled ?? false}
            disabled={!loaded || saving}
            onCheckedChange={toggleEnabled}
          />
        </div>
      </CardContent>
    </Card>
  );
}

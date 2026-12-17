"use client";

import * as React from "react";

import { LibraryBigIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

// CorpusContextCard controls the corpus-aware worker context the agent uses to
// avoid rediscovering what other tasks already found: a master on/off switch
// (corpus_brief_enabled — all three phases: the launch brief, the ask_corpus tool
// and the dispatch-time priors signal), plus the shared decision model that powers
// the ask_corpus relevance pick and the report_finding duplicate check
// (triage_profile_id + triage_min_confidence). Each control writes a single setting
// through PUT /api/settings; the server reads them per agent run, so a change takes
// effect on the next run without a rebuild. The master switch defaults to the
// ARTEX_CORPUS_BRIEF env gate until it is set here.
const OFF_PROFILE = "0";

export function CorpusContextCard() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [profileId, setProfileId] = React.useState<number>(0);
  const [minConfidence, setMinConfidence] = React.useState<number>(0.5);
  const [confDraft, setConfDraft] = React.useState<string>("0.5");
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string>("");
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const [settings, list] = await Promise.all([api.settings(), api.llmProfiles()]);
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.corpus_brief_enabled));
      const id = Number(settings.triage_profile_id ?? 0);
      setProfileId(Number.isFinite(id) ? id : 0);
      const conf = Number(settings.triage_min_confidence);
      const safeConf = Number.isFinite(conf) && conf > 0 ? conf : 0.5;
      setMinConfidence(safeConf);
      setConfDraft(String(safeConf));
      setProfiles(list);
      setError("");
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        setError((e as Error).message);
        toast.error(t("Failed to load corpus settings: {error}", { error: (e as Error).message }));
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
      .setSettings({ corpus_brief_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.corpus_brief_enabled));
        toast.success(
          v
            ? t("Corpus-aware context on — workers see prior findings from other tasks on the same assets.")
            : t("Corpus-aware context off — workers no longer receive prior findings from other tasks."),
        );
      })
      .catch((e) => {
        setEnabled(!v); // revert
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const saveProfile = (v: string) => {
    const id = Number(v);
    const prev = profileId;
    setProfileId(id); // optimistic
    setSaving(true);
    api
      .setSettings({ triage_profile_id: id })
      .then((s) => {
        setProfileId(Number(s.triage_profile_id ?? 0));
        toast.success(
          id > 0
            ? t("Decision model set to {name}", {
                name: profiles.find((p) => Number(p.id) === id)?.name ?? String(id),
              })
            : t("Decision model off — the main model makes the dedup and relevance calls."),
        );
      })
      .catch((e) => {
        setProfileId(prev); // revert
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const commitConfidence = () => {
    const parsed = Number(confDraft);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
      setConfDraft(String(minConfidence)); // revert invalid input
      toast.error(t("Minimum confidence must be between 0 and 1."));
      return;
    }
    const rounded = Math.round(parsed * 100) / 100;
    if (rounded === minConfidence) {
      setConfDraft(String(rounded));
      return;
    }
    setSaving(true);
    api
      .setSettings({ triage_min_confidence: rounded })
      .then((s) => {
        const saved = Number(s.triage_min_confidence);
        const safe = Number.isFinite(saved) && saved > 0 ? saved : rounded;
        setMinConfidence(safe);
        setConfDraft(String(safe));
        toast.success(t("Minimum confidence set to {value}", { value: safe }));
      })
      .catch((e) => {
        setConfDraft(String(minConfidence)); // revert
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const loaded = enabled !== null;
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <LibraryBigIcon className="size-4" />
          {t("Corpus-aware context")}
        </CardTitle>
        <CardDescription>
          {t(
            "Lets a worker start informed by what other tasks already found on the same assets, so it extends a known finding or skips re-testing instead of rediscovering it. Covers all three layers: a ranked block of prior findings in the worker's launch context, the on-demand ask_corpus tool, and a dispatch-time pointer when a new intent targets assets the corpus already covers. Off by default; prior findings are framed as leads to verify, never as confirmed facts for this task. It costs extra prompt tokens. Read per agent run, so a change applies to runs started afterwards.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="corpus-brief" className="font-normal text-muted-foreground text-sm">
            {t("Feed prior findings to workers")}
          </Label>
          <Switch
            id="corpus-brief"
            checked={enabled ?? false}
            disabled={!loaded || saving}
            onCheckedChange={toggleEnabled}
          />
        </div>

        <div className="border-t pt-4">
          <p className="mb-1 font-medium text-sm">{t("Decision model")}</p>
          <p className="mb-3 text-muted-foreground text-xs">
            {t(
              "An optional small model (an LLM profile serving the /v1/systemone contract) that ranks the most relevant prior finding for ask_corpus and answers the report_finding duplicate check. When off, the main model makes those calls. Shared with the duplicate check — changing it affects both.",
            )}
          </p>
          <div className="flex items-center justify-between gap-4">
            <Label htmlFor="corpus-decision-model" className="font-normal text-muted-foreground text-sm">
              {t("Model profile")}
            </Label>
            <Select value={loaded ? String(profileId) : ""} disabled={!loaded || saving} onValueChange={saveProfile}>
              <SelectTrigger id="corpus-decision-model" className="w-56 shrink-0">
                <SelectValue placeholder={loaded ? t("Off") : t("Loading…")} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={OFF_PROFILE}>{t("Off (main model decides)")}</SelectItem>
                {profiles.map((p) => (
                  <SelectItem key={p.id} value={String(p.id)}>
                    {p.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {profileId > 0 && (
            <div className="mt-3 flex items-center justify-between gap-4">
              <Label htmlFor="corpus-min-confidence" className="font-normal text-muted-foreground text-sm">
                {t("Minimum confidence to suppress a duplicate (0–1)")}
              </Label>
              <Input
                id="corpus-min-confidence"
                type="number"
                min={0}
                max={1}
                step={0.05}
                className="w-24 shrink-0"
                value={confDraft}
                disabled={!loaded || saving}
                onChange={(e) => setConfDraft(e.target.value)}
                onBlur={commitConfidence}
                onKeyDown={(e) => {
                  if (e.key === "Enter") e.currentTarget.blur();
                }}
              />
            </div>
          )}
        </div>

        {error && !loaded && (
          <p className="text-destructive text-xs" role="alert">
            {t("Failed to load corpus settings: {error}", { error })}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

"use client";

import * as React from "react";

import { ActivityIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { OperatingModeName } from "@/lib/types";

// Mirrors the presets in server/cadence.go. "base" is the configured workers setting.
const modes: { value: OperatingModeName; label: string; detail: string }[] = [
  {
    value: "stealth",
    label: t("Stealthy"),
    detail: t(
      "One worker, randomized 0.5–3 s gaps between actions and occasional 10–30 s quiet windows. Slowest, but looks least like an automated scanner.",
    ),
  },
  {
    value: "default",
    label: t("Default"),
    detail: t("Today's behavior exactly: concurrency equals the worker count, with no added delay between actions."),
  },
  {
    value: "aggressive",
    label: t("Aggressive"),
    detail: t("Double the worker count and no delay between actions. Fastest, and the noisiest."),
  },
];

type Reading =
  | { state: "loading"; mode: OperatingModeName | null }
  | { state: "ready"; mode: OperatingModeName }
  | { state: "error"; mode: OperatingModeName | null; message: string };

// OperatingModeCard selects the engine's cadence (concurrency + inter-action
// jitter). The mode is read live by the worker loop, so a change applies to
// running tasks with no restart. Distinct from the target noise profile, which
// paces the requests ARTEX sends to targets.
export function OperatingModeCard() {
  const [reading, setReading] = React.useState<Reading>({ state: "loading", mode: null });
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    setReading(({ mode }) => ({ state: "loading", mode }));
    try {
      const settings = await api.settings();
      const mode = settings.operating_mode;
      if (!mode || !modes.some((m) => m.value === mode)) {
        throw new Error(t("Invalid operating mode in settings."));
      }
      if (request === latestRequest.current) setReading({ state: "ready", mode });
    } catch (error) {
      if (request === latestRequest.current) {
        const message = error instanceof Error ? error.message : String(error);
        setReading(({ mode }) => ({ state: "error", mode, message }));
      }
    }
  }, []);
  React.useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh]);

  const save = (value: OperatingModeName) => {
    setSaving(true);
    api
      .setSettings({ operating_mode: value })
      .then(() => {
        toast.success(
          t("Operating mode set to {mode}", { mode: modes.find((m) => m.value === value)?.label ?? value }),
        );
        setReading({ state: "ready", mode: value });
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  const { mode } = reading;
  const loading = reading.state === "loading";
  const current = modes.find((m) => m.value === mode);
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ActivityIcon className="size-4" />
          {t("Operating cadence")}
        </CardTitle>
        <CardDescription>
          {t(
            "Tunes how the engine paces its own work: how many workers run at once per task, and the randomized delay inserted before each agent action. Default reproduces the current behavior exactly. This is read live, so a change applies to running tasks with no restart. It is separate from the target noise profile, which paces the requests ARTEX sends to targets.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="operating-mode" className="text-sm font-normal text-muted-foreground">
            {t("Mode")}
          </Label>
          <Select
            value={mode ?? ""}
            disabled={reading.state !== "ready" || saving}
            onValueChange={(v) => save(v as OperatingModeName)}
          >
            <SelectTrigger id="operating-mode" className="w-48 shrink-0">
              <SelectValue placeholder={loading ? t("Loading…") : t("Operating mode unavailable")} />
            </SelectTrigger>
            <SelectContent>
              {modes.map((m) => (
                <SelectItem key={m.value} value={m.value}>
                  {m.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        {reading.state === "error" && (
          <p className="text-destructive text-xs" role="alert">
            {t("Failed to load the operating mode: {error}", { error: reading.message })}
          </p>
        )}
        {mode && reading.state !== "ready" && (
          <p className="text-muted-foreground text-xs" role="status">
            {t("Showing the last successfully loaded operating mode.")}
          </p>
        )}
        {current && <p className="text-muted-foreground text-xs">{current.detail}</p>}
      </CardContent>
    </Card>
  );
}

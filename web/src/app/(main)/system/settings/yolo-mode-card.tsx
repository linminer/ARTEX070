"use client";

import * as React from "react";

import { RotateCcwIcon, TriangleAlertIcon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { NoiseProfileName, OperatingModeName, Settings, YoloPreset } from "@/lib/types";

// Safe counter-values for the toggles YOLO governs: the one-click "calm everything
// down" state. Reset applies all four regardless of which are in the preset.
const SAFE: Required<Pick<Settings, "turbo_default" | "scope_auto_approve" | "operating_mode" | "noise_profile">> = {
  turbo_default: false,
  scope_auto_approve: false,
  operating_mode: "default",
  noise_profile: "off",
};

const operatingModes: OperatingModeName[] = ["stealth", "default", "aggressive"];
const noiseProfiles: NoiseProfileName[] = ["off", "quiet", "balanced", "aggressive"];

const operatingModeLabel = (m: OperatingModeName): string =>
  ({ stealth: t("Stealthy"), default: t("Default"), aggressive: t("Aggressive") })[m];
const noiseProfileLabel = (n: NoiseProfileName): string =>
  ({ off: t("Off"), quiet: t("Quiet"), balanced: t("Balanced"), aggressive: t("Aggressive") })[n];

type Reading =
  | { state: "loading" }
  | { state: "ready"; live: Settings; preset: YoloPreset }
  | { state: "error"; message: string };

// Build the live-settings patch from the preset: only the included (present) fields.
function presetPatch(preset: YoloPreset): Partial<Settings> {
  const patch: Partial<Settings> = {};
  if (preset.turbo_default !== undefined) patch.turbo_default = preset.turbo_default;
  if (preset.scope_auto_approve !== undefined) patch.scope_auto_approve = preset.scope_auto_approve;
  if (preset.operating_mode !== undefined) patch.operating_mode = preset.operating_mode;
  if (preset.noise_profile !== undefined) patch.noise_profile = preset.noise_profile;
  return patch;
}

// YoloModeCard is a one-click "run hot" preset: an operator-configurable bundle of the
// aggressive-automation toggles (Turbo-on-by-default, auto-approve agent egress scope,
// aggressive engine cadence, aggressive target noise). It trades stealth and per-command
// approval for speed on authorized engagements. Editing the preset stores a definition;
// nothing changes until the operator applies it, and "Safe defaults" reverts all four.
export function YoloModeCard() {
  const [reading, setReading] = React.useState<Reading>({ state: "loading" });
  const [busy, setBusy] = React.useState(false);
  const [dirty, setDirty] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    setReading({ state: "loading" });
    try {
      const live = await api.settings();
      const preset: YoloPreset = live.yolo_preset ?? {};
      if (request === latestRequest.current) {
        setReading({ state: "ready", live, preset });
        setDirty(false);
      }
    } catch (error) {
      if (request === latestRequest.current) {
        setReading({ state: "error", message: error instanceof Error ? error.message : String(error) });
      }
    }
  }, []);
  React.useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh]);

  if (reading.state !== "ready") {
    return (
      <Card className="mb-4 break-inside-avoid md:mb-6">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ZapIcon className="size-4" />
            {t("YOLO mode")}
          </CardTitle>
          <CardDescription>
            {reading.state === "error"
              ? t("Failed to load the YOLO preset: {error}", { error: reading.message })
              : t("Loading…")}
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const { live, preset } = reading;

  const update = (next: YoloPreset) => {
    setReading({ state: "ready", live, preset: next });
    setDirty(true);
  };
  // For the boolean toggles, "included" means "set to on": presence encodes inclusion.
  const toggleBool = (key: "turbo_default" | "scope_auto_approve", included: boolean) =>
    update({ ...preset, [key]: included ? true : undefined });
  const toggleMode = (included: boolean) =>
    update({ ...preset, operating_mode: included ? (preset.operating_mode ?? "aggressive") : undefined });
  const toggleNoise = (included: boolean) =>
    update({ ...preset, noise_profile: included ? (preset.noise_profile ?? "aggressive") : undefined });

  const savePreset = () => {
    setBusy(true);
    api
      .setSettings({ yolo_preset: preset })
      .then((s) => {
        toast.success(t("YOLO preset saved."));
        setReading({ state: "ready", live: s, preset: s.yolo_preset ?? {} });
        setDirty(false);
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setBusy(false));
  };

  const applyPatch = (patch: Partial<Settings>, okMessage: string) => {
    setBusy(true);
    api
      .setSettings(patch)
      .then((s) => {
        toast.success(okMessage);
        setReading({ state: "ready", live: s, preset: s.yolo_preset ?? preset });
        setDirty(false);
      })
      .catch((e) => toast.error(t("Apply failed: {error}", { error: (e as Error).message })))
      .finally(() => setBusy(false));
  };

  const patch = presetPatch(preset);
  const applyCount = Object.keys(patch).length;

  const liveSummary = t("Now: Turbo default {turbo}, auto-approve egress {scope}, cadence {mode}, noise {noise}.", {
    turbo: live.turbo_default ? t("on") : t("off"),
    scope: live.scope_auto_approve ? t("on") : t("off"),
    mode: operatingModeLabel((live.operating_mode ?? "default") as OperatingModeName),
    noise: noiseProfileLabel((live.noise_profile ?? "off") as NoiseProfileName),
  });

  return (
    <Card className="mb-4 break-inside-avoid border-amber-500/40 md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ZapIcon className="size-4 text-amber-500" />
          {t("YOLO mode")}
        </CardTitle>
        <CardDescription>
          {t(
            "A one-click preset that turns the aggressive-automation toggles on together: run hot and loud with fewer approval stops. Choose which toggles it flips below, then apply. It changes nothing until you apply it, and “Safe defaults” reverts all four.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <p className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-600 dark:text-amber-400">
          <TriangleAlertIcon className="mt-0.5 size-4 shrink-0" />
          <span>
            {t(
              "Applying YOLO reduces stealth and auto-approves actions within your configured scope. Use it only on targets you are authorized to test aggressively.",
            )}
          </span>
        </p>

        <div className="flex flex-col divide-y">
          <div className="flex items-center justify-between gap-4 py-2.5">
            <div className="min-w-0">
              <Label htmlFor="yolo-turbo" className="text-sm font-normal">
                {t("New tasks default to Turbo on")}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t("Approvals are accepted automatically; block rules and network controls still apply.")}
              </p>
            </div>
            <Switch
              id="yolo-turbo"
              checked={preset.turbo_default === true}
              disabled={busy}
              onCheckedChange={(v) => toggleBool("turbo_default", v)}
            />
          </div>

          <div className="flex items-center justify-between gap-4 py-2.5">
            <div className="min-w-0">
              <Label htmlFor="yolo-scope" className="text-sm font-normal">
                {t("Auto-approve agent network scope")}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t("Worker egress opens on discovery, so the scope-approval banner never blocks an agent.")}
              </p>
            </div>
            <Switch
              id="yolo-scope"
              checked={preset.scope_auto_approve === true}
              disabled={busy}
              onCheckedChange={(v) => toggleBool("scope_auto_approve", v)}
            />
          </div>

          <div className="flex items-center justify-between gap-4 py-2.5">
            <div className="min-w-0">
              <Label htmlFor="yolo-mode-value" className="text-sm font-normal">
                {t("Set operating cadence")}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t("How fast and noisily the engine paces its own work.")}
              </p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Select
                value={preset.operating_mode ?? ""}
                disabled={busy || preset.operating_mode === undefined}
                onValueChange={(v) => update({ ...preset, operating_mode: v as OperatingModeName })}
              >
                <SelectTrigger id="yolo-mode-value" className="w-36">
                  <SelectValue placeholder={t("—")} />
                </SelectTrigger>
                <SelectContent>
                  {operatingModes.map((m) => (
                    <SelectItem key={m} value={m}>
                      {operatingModeLabel(m)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Switch
                aria-label={t("Include operating cadence in YOLO")}
                checked={preset.operating_mode !== undefined}
                disabled={busy}
                onCheckedChange={toggleMode}
              />
            </div>
          </div>

          <div className="flex items-center justify-between gap-4 py-2.5">
            <div className="min-w-0">
              <Label htmlFor="yolo-noise-value" className="text-sm font-normal">
                {t("Set target noise profile")}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t("How aggressively ARTEX paces the requests it sends to targets.")}
              </p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Select
                value={preset.noise_profile ?? ""}
                disabled={busy || preset.noise_profile === undefined}
                onValueChange={(v) => update({ ...preset, noise_profile: v as NoiseProfileName })}
              >
                <SelectTrigger id="yolo-noise-value" className="w-36">
                  <SelectValue placeholder={t("—")} />
                </SelectTrigger>
                <SelectContent>
                  {noiseProfiles.map((n) => (
                    <SelectItem key={n} value={n}>
                      {noiseProfileLabel(n)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Switch
                aria-label={t("Include target noise in YOLO")}
                checked={preset.noise_profile !== undefined}
                disabled={busy}
                onCheckedChange={toggleNoise}
              />
            </div>
          </div>
        </div>

        <p className="text-muted-foreground text-xs" role="status">
          {liveSummary}
        </p>

        <div className="flex flex-wrap items-center gap-2">
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button
                size="sm"
                disabled={busy || applyCount === 0}
                className="bg-amber-500 text-white hover:bg-amber-600"
              >
                <ZapIcon className="size-4" />
                {t("Apply YOLO now")}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{t("Apply YOLO preset?")}</AlertDialogTitle>
                <AlertDialogDescription>
                  {t(
                    "This turns on the {count} selected toggle(s) now, reducing stealth and auto-approving actions within your configured scope. You can revert with Safe defaults.",
                    { count: applyCount },
                  )}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                <AlertDialogAction onClick={() => applyPatch(patch, t("YOLO applied."))}>
                  {t("Apply")}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>

          <Button size="sm" variant="outline" disabled={busy || !dirty} onClick={savePreset}>
            {t("Save preset")}
          </Button>

          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button size="sm" variant="ghost" disabled={busy} className="ml-auto">
                <RotateCcwIcon className="size-4" />
                {t("Safe defaults")}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{t("Revert to safe defaults?")}</AlertDialogTitle>
                <AlertDialogDescription>
                  {t(
                    "Turns Turbo default and auto-approve off, cadence back to Default and target noise Off. Running tasks keep their current approvals; this changes new work.",
                  )}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                <AlertDialogAction onClick={() => applyPatch({ ...SAFE }, t("Reverted to safe defaults."))}>
                  {t("Revert")}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </div>
      </CardContent>
    </Card>
  );
}

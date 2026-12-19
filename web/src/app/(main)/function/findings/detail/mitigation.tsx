"use client";

import * as React from "react";

import { CopyIcon, Loader2Icon, RotateCcwIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { WAFIRRule } from "@/lib/types";
import { copyText } from "@/lib/utils";

// statusTone maps a WAFIR lifecycle status to a pill colour: validated (re-proved)
// reads as success, candidate as pending, retired as muted.
function statusTone(status: string): string {
  switch (status) {
    case "validated":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400";
    case "retired":
      return "border-muted-foreground/20 bg-muted text-muted-foreground";
    default:
      return "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400";
  }
}

// CopyButton copies `text` and flashes a confirmation. Disabled when there is
// nothing to copy.
function CopyButton({ text, label }: { text: string; label: string }) {
  const onCopy = React.useCallback(async () => {
    if (await copyText(text)) toast.success(t("Copied to clipboard"));
    else toast.error(t("Could not copy — select and copy manually"));
  }, [text]);
  return (
    <Button variant="outline" size="sm" onClick={onCopy} disabled={!text} className="gap-1.5">
      <CopyIcon className="size-3.5" />
      {label}
    </Button>
  );
}

// FindingMitigationView shows the finding's WAFIR virtual-patch rule: a portable,
// signed WAF detection synthesized from its proven exploit. It is the operator's
// "mitigate while you remediate" surface — copy the SecLang into a WAF, or lift the
// signed JSON into another tool and re-verify it. The rule never marks the finding
// fixed; a verified remediation retires it (handled server-side on retest).
export function FindingMitigationView({ findingId }: { findingId: string }) {
  const [rule, setRule] = React.useState<WAFIRRule | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    api
      .findingWAFIR(findingId)
      .then((res) => {
        if (alive) setRule(res.rules[0] ?? null);
      })
      .catch((error) => console.error("Failed to load WAFIR rule:", error))
      .finally(() => {
        if (alive) setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, [findingId]);

  const generate = React.useCallback(async () => {
    setBusy(true);
    try {
      const r = await api.generateFindingWAFIR(findingId);
      setRule(r);
      toast.success(r.validated ? t("Rule generated and validated") : t("Rule generated (not validated)"));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : t("Generation failed"));
    } finally {
      setBusy(false);
    }
  }, [findingId]);

  if (!loaded) {
    return <p className="p-6 text-muted-foreground text-sm">{t("Loading…")}</p>;
  }

  if (!rule) {
    return (
      <div className="p-6">
        <div className="max-w-prose space-y-3">
          <p className="text-muted-foreground text-sm">
            {t(
              "No WAFIR rule yet. A WAFIR rule is a portable, signed WAF detection synthesized from this finding's proven exploit — a stop-gap you can deploy to block the attack while the underlying issue is being fixed. Only verified findings in a representable class (injection-style: SQLi, XSS, command/template injection, traversal) can produce one.",
            )}
          </p>
          <Button onClick={generate} disabled={busy} className="gap-1.5">
            {busy ? <Loader2Icon className="size-4 animate-spin" /> : <ShieldCheckIcon className="size-4" />}
            {t("Generate WAFIR rule")}
          </Button>
        </div>
      </div>
    );
  }

  const docJSON = (() => {
    try {
      return JSON.stringify(rule.document, null, 2);
    } catch {
      return "";
    }
  })();

  return (
    <div className="space-y-4 p-1">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-3 space-y-0">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-muted-foreground" />
            {t("WAFIR virtual-patch rule")}
          </CardTitle>
          <span
            className={`inline-flex items-center rounded-full border px-2 py-0.5 font-medium text-xs ${statusTone(rule.status)}`}
          >
            {rule.validated ? t("validated") : rule.status}
          </span>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">
            <dt className="text-muted-foreground">{t("Rule id")}</dt>
            <dd className="break-all font-mono text-xs">{rule.id}</dd>
            <dt className="text-muted-foreground">{t("Class")}</dt>
            <dd>{rule.class}</dd>
            <dt className="text-muted-foreground">{t("Traffic hash")}</dt>
            <dd className="break-all font-mono text-xs">{rule.traffic_hash}</dd>
            {rule.model ? (
              <>
                <dt className="text-muted-foreground">{t("Synthesizer")}</dt>
                <dd>{rule.model}</dd>
              </>
            ) : null}
          </dl>
          {rule.status === "retired" ? (
            <p className="text-muted-foreground text-xs">
              {t("This rule is retired — the finding it mitigated has a verified remediation.")}
            </p>
          ) : (
            <p className="text-muted-foreground text-xs">
              {t(
                "Deploy this as a stop-gap only. It does not mark the finding fixed; a verified remediation retires it automatically.",
              )}
            </p>
          )}
        </CardContent>
      </Card>

      {rule.seclang ? (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between gap-3 space-y-0">
            <CardTitle className="text-sm">{t("SecLang (ModSecurity / Coraza)")}</CardTitle>
            <CopyButton text={rule.seclang} label={t("Copy")} />
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs">
              <code>{rule.seclang}</code>
            </pre>
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-3 space-y-0">
          <CardTitle className="text-sm">{t("Signed WAFIR document")}</CardTitle>
          <CopyButton text={docJSON} label={t("Copy JSON")} />
        </CardHeader>
        <CardContent>
          <pre className="max-h-96 overflow-auto rounded-md bg-muted p-3 text-xs">
            <code>{docJSON}</code>
          </pre>
        </CardContent>
      </Card>

      <div className="flex justify-end">
        <Button variant="outline" onClick={generate} disabled={busy} className="gap-1.5">
          {busy ? <Loader2Icon className="size-4 animate-spin" /> : <RotateCcwIcon className="size-4" />}
          {t("Regenerate")}
        </Button>
      </div>
    </div>
  );
}

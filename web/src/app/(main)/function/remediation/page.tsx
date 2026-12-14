"use client";

import * as React from "react";

import Link from "next/link";

import { DownloadIcon, WrenchIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { FINDING_CATEGORIES, findingCategoryLabel } from "@/lib/finding-categories";
import type { RemediationItem, Severity } from "@/lib/types";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

// Localized severity labels, resolved once at module load like finding-categories.ts.
const SEV_LABEL: Record<Severity, string> = {
  critical: t("Critical"),
  high: t("High"),
  medium: t("Medium"),
  low: t("Low"),
};

// Statuses that take a finding out of the active remediation queue (already fixed or
// otherwise closed out), hidden by the default "Open findings only" toggle.
const CLOSED_STATUSES = new Set(["fixed", "resolved", "false_positive", "ignored", "duplicate", "risk_accepted"]);

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
function severityRank(s: string): number {
  return SEVERITY_RANK[s.toLowerCase()] ?? 4;
}
function severityLabel(s: string): string {
  return SEV_LABEL[s as Severity] ?? s;
}
// A finding is chain-uplifted when it enables something more severe than itself —
// the signal that it should be worked earlier than its own severity suggests.
function isUplifted(it: RemediationItem): boolean {
  return it.chain_severity !== "" && severityRank(it.chain_severity) < severityRank(it.severity);
}

function categoryBadgeClass(key: string): string {
  return FINDING_CATEGORIES.find((c) => c.key === key)?.badgeClass ?? "";
}

function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function csvCell(v: string | number): string {
  const s = String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

// buildCsv emits one row per finding; remediation keeps its Markdown, quoted as one cell.
// chain_severity/chain_count carry the chain-risk uplift so an export is prioritized too.
function buildCsv(items: RemediationItem[]): string {
  const header = [
    "ref_code",
    "severity",
    "chain_severity",
    "chain_count",
    "status",
    "name",
    "categories",
    "remediation",
  ];
  const rows = items.map((it) =>
    [
      it.ref_code,
      it.severity,
      it.chain_severity,
      it.chain_count,
      it.status,
      it.name || it.vulnclass,
      it.categories.join("; "),
      it.remediation,
    ]
      .map(csvCell)
      .join(","),
  );
  return [header.join(","), ...rows].join("\n");
}

// buildMarkdown emits a fix runbook: a section per finding, severity-ordered as received.
function buildMarkdown(items: RemediationItem[]): string {
  return items
    .map((it) => {
      const title = it.name || it.vulnclass || it.ref_code;
      const meta = [it.severity, it.status, ...it.categories.map(findingCategoryLabel)].filter(Boolean).join(" · ");
      const chain = isUplifted(it) ? ` — unlocks ${it.chain_severity}` : "";
      return `## ${title}${it.ref_code ? ` (${it.ref_code})` : ""}\n\n${meta}${chain}\n\n${it.remediation}\n`;
    })
    .join("\n---\n\n");
}

export default function RemediationPage() {
  const [items, setItems] = React.useState<RemediationItem[] | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [severity, setSeverity] = React.useState<Severity | "all">("all");
  const [openOnly, setOpenOnly] = React.useState(true);
  const [expanded, setExpanded] = React.useState<ReadonlySet<number>>(new Set());

  React.useEffect(() => {
    let disposed = false;
    setLoading(true);
    api
      .remediationWorklist()
      .then((list) => {
        if (!disposed) {
          setItems(list);
          setError(null);
        }
      })
      .catch((e: unknown) => {
        if (!disposed) setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (!disposed) setLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, []);

  const all = items ?? [];
  const inQueue = (it: RemediationItem) => !openOnly || !CLOSED_STATUSES.has(it.status);
  const filtered = all.filter((it) => (severity === "all" || it.severity === severity) && inQueue(it));
  const severityCount = (sev: Severity) => all.filter((it) => it.severity === sev && inQueue(it)).length;
  const totalCount = all.filter(inQueue).length;

  const toggle = (id: number) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const stamp = new Date().toISOString().slice(0, 10);
  const exportCsv = () =>
    downloadBlob(`remediation-${stamp}.csv`, new Blob([buildCsv(filtered)], { type: "text/csv" }));
  const exportMd = () =>
    downloadBlob(`remediation-${stamp}.md`, new Blob([buildMarkdown(filtered)], { type: "text/markdown" }));

  let body: React.ReactNode;
  if (loading) {
    body = <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  } else if (error) {
    body = <p className="text-destructive text-sm">{t("Couldn't load the remediation worklist.")}</p>;
  } else if (filtered.length === 0) {
    body = <p className="text-muted-foreground text-sm">{t("No findings have remediation guidance yet.")}</p>;
  } else {
    body = (
      <div className="flex flex-col gap-3">
        {filtered.map((it) => {
          const isOpen = expanded.has(it.id);
          const title = it.name || it.vulnclass || it.ref_code;
          return (
            <Card key={it.id}>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge domain="severity" value={it.severity} dot />
                  <Link href={`/function/findings/detail?id=${it.id}`} className="font-medium text-sm hover:underline">
                    {title}
                  </Link>
                  {it.ref_code && <span className="text-muted-foreground text-xs">{it.ref_code}</span>}
                  <StatusBadge domain="finding" value={it.status} dot />
                  {it.categories.map((c) => (
                    <Badge key={c} variant="outline" className={categoryBadgeClass(c)}>
                      {findingCategoryLabel(c)}
                    </Badge>
                  ))}
                  {isUplifted(it) && (
                    <Badge variant="outline" className="border-destructive/50 text-destructive">
                      {t("Unlocks {severity}", { severity: severityLabel(it.chain_severity) })}
                    </Badge>
                  )}
                  {it.chain_count > 0 && (
                    <span className="text-muted-foreground text-xs">
                      {t("Enables {count} downstream", { count: it.chain_count })}
                    </span>
                  )}
                  <div className="flex-1" />
                  <CopyButton text={it.remediation} successMessage={t("Remediation copied")} />
                  <Button variant="ghost" size="sm" onClick={() => toggle(it.id)} aria-expanded={isOpen}>
                    {isOpen ? t("Hide fix") : t("Show fix")}
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                {isOpen ? (
                  <div className="rounded-md border bg-muted/20 p-3">
                    <Markdown text={it.remediation} />
                  </div>
                ) : (
                  <p className="line-clamp-2 text-muted-foreground text-sm">{it.remediation}</p>
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto">
      <div className="flex items-center gap-2">
        <WrenchIcon className="size-5 text-muted-foreground" />
        <h1 className="font-semibold text-xl tracking-tight">{t("Remediation")}</h1>
      </div>
      <p className="text-muted-foreground text-sm">{t("Every finding's fix, highest-impact first.")}</p>

      <div className="flex flex-wrap items-center gap-2">
        <Button variant={severity === "all" ? "secondary" : "ghost"} size="sm" onClick={() => setSeverity("all")}>
          {t("All severities")} ({totalCount})
        </Button>
        {SEVERITIES.map((sev) => (
          <Button
            key={sev}
            variant={severity === sev ? "secondary" : "ghost"}
            size="sm"
            onClick={() => setSeverity(sev)}
          >
            {SEV_LABEL[sev]} ({severityCount(sev)})
          </Button>
        ))}
        <div className="flex-1" />
        <Button
          variant={openOnly ? "secondary" : "ghost"}
          size="sm"
          aria-pressed={openOnly}
          onClick={() => setOpenOnly((v) => !v)}
        >
          {t("Open findings only")}
        </Button>
        <Button variant="outline" size="sm" onClick={exportCsv} disabled={filtered.length === 0}>
          <DownloadIcon /> {t("Export CSV")}
        </Button>
        <Button variant="outline" size="sm" onClick={exportMd} disabled={filtered.length === 0}>
          <DownloadIcon /> {t("Export Markdown")}
        </Button>
      </div>

      {body}
    </div>
  );
}

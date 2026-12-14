"use client";

import * as React from "react";

import Link from "next/link";

import { DownloadIcon, ShieldAlertIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AttackPath, AttackPathReport } from "@/lib/types";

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

function pathChain(p: AttackPath): string {
  return p.nodes.map((n) => n.ref_code || `#${n.id}`).join(" -> ");
}

// buildCsv emits one row per path: its grade, endpoints, the weakest link (cheapest
// cut), and the full ref chain. Export content is plain English, like the findings and
// remediation exports.
function buildCsv(paths: AttackPath[]): string {
  const header = ["severity", "hops", "entry", "objective", "weakest_link", "weakest_severity", "chain"];
  const rows = paths.map((p) =>
    [p.severity, p.length, p.entry, p.objective, p.weakest_link, p.weakest_severity, pathChain(p)]
      .map(csvCell)
      .join(","),
  );
  return [header.join(","), ...rows].join("\n");
}

// buildMarkdown emits an attacker's-eye runbook: a section per path with its chain and
// the single cheapest fix that breaks it, then the keystones (fix one, break many).
function buildMarkdown(rep: AttackPathReport): string {
  const paths = rep.paths
    .map((p, i) => {
      const chain = p.nodes
        .map((n) => `${n.name || n.ref_code}${n.ref_code ? ` (${n.ref_code})` : ""} [${n.severity}]`)
        .join(" → ");
      return `## ${i + 1}. ${p.severity} path — ${p.length} hop(s)\n\n${chain}\n\n**Break the chain at ${p.weakest_link}** (${p.weakest_severity}) — the cheapest fix that severs this path.\n`;
    })
    .join("\n---\n\n");
  if (rep.keystones.length === 0) return paths;
  const ks = rep.keystones
    .map((k) => `- ${k.name || k.ref_code}${k.ref_code ? ` (${k.ref_code})` : ""} — on ${k.path_count} paths`)
    .join("\n");
  return `${paths}\n\n---\n\n# Keystones (fix one, break many)\n\n${ks}\n`;
}

export default function AttackPathsPage() {
  const [report, setReport] = React.useState<AttackPathReport | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let disposed = false;
    setLoading(true);
    api
      .attackPaths()
      .then((r) => {
        if (!disposed) {
          setReport(r);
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

  const paths = report?.paths ?? [];
  const keystones = report?.keystones ?? [];
  const stamp = new Date().toISOString().slice(0, 10);
  const exportCsv = () => downloadBlob(`attack-paths-${stamp}.csv`, new Blob([buildCsv(paths)], { type: "text/csv" }));
  const exportMd = () =>
    downloadBlob(
      `attack-paths-${stamp}.md`,
      new Blob([buildMarkdown(report ?? { paths: [], keystones: [], truncated: false })], { type: "text/markdown" }),
    );

  let body: React.ReactNode;
  if (loading) {
    body = <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  } else if (error) {
    body = <p className="text-destructive text-sm">{t("Couldn't load attack paths.")}</p>;
  } else if (paths.length === 0) {
    body = (
      <p className="text-muted-foreground text-sm">{t("No attack paths yet. Findings aren't linked into chains.")}</p>
    );
  } else {
    body = (
      <div className="flex flex-col gap-3">
        {paths.map((p) => (
          <Card key={pathChain(p)}>
            <CardHeader>
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge domain="severity" value={p.severity} dot />
                <span className="text-muted-foreground text-xs">{t("{count} hops", { count: p.length })}</span>
                <div className="flex-1" />
                <Badge variant="outline" className="border-destructive/50 text-destructive">
                  {t("Weakest link")}: {p.weakest_link}
                </Badge>
              </div>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap items-center gap-1.5 text-sm">
                {p.nodes.map((n, i) => (
                  <React.Fragment key={n.id}>
                    {i > 0 && <span className="text-muted-foreground">→</span>}
                    <Link
                      href={`/function/findings/detail?id=${n.id}`}
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 hover:underline ${
                        n.ref_code === p.weakest_link ? "border-destructive/60 bg-destructive/5" : ""
                      }`}
                    >
                      <StatusBadge domain="severity" value={n.severity} dot />
                      <span>{n.name || n.ref_code}</span>
                    </Link>
                  </React.Fragment>
                ))}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto">
      <div className="flex items-center gap-2">
        <ShieldAlertIcon className="size-5 text-muted-foreground" />
        <h1 className="font-semibold text-xl tracking-tight">{t("Attack Paths")}</h1>
      </div>
      <p className="text-muted-foreground text-sm">
        {t("Chains where findings combine into worse outcomes. Fix the weakest link to break the whole path.")}
      </p>

      {keystones.length > 0 && (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-medium text-sm">{t("Keystones")}</h2>
              <span className="text-muted-foreground text-xs">{t("One fix here breaks multiple paths.")}</span>
            </div>
          </CardHeader>
          <CardContent>
            <div className="flex flex-col gap-2">
              {keystones.map((k) => (
                <div key={k.id} className="flex flex-wrap items-center gap-2">
                  <StatusBadge domain="severity" value={k.severity} dot />
                  <Link href={`/function/findings/detail?id=${k.id}`} className="text-sm hover:underline">
                    {k.name || k.ref_code}
                  </Link>
                  {k.ref_code && <span className="text-muted-foreground text-xs">{k.ref_code}</span>}
                  <Badge variant="outline">{t("On {count} paths", { count: k.path_count })}</Badge>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <div className="flex-1" />
        {report?.truncated && (
          <span className="text-muted-foreground text-xs">{t("Some attack paths were omitted.")}</span>
        )}
        <Button variant="outline" size="sm" onClick={exportCsv} disabled={paths.length === 0}>
          <DownloadIcon /> {t("Export CSV")}
        </Button>
        <Button variant="outline" size="sm" onClick={exportMd} disabled={paths.length === 0}>
          <DownloadIcon /> {t("Export Markdown")}
        </Button>
      </div>

      {body}
    </div>
  );
}

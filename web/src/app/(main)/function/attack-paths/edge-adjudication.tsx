"use client";

import * as React from "react";

import Link from "next/link";

import { RefreshCwIcon, ScaleIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { canRegenerateAttackPaths } from "@/lib/capabilities";
import type { AdjudicatedEdge, EdgeVerdict } from "@/lib/types";

// Verdict colors: confirmed reads positive (emerald), revised is a caution (amber), and
// refuted uses the destructive token — the edge the judge dropped from the effective graph.
const VERDICT_CLASS: Record<EdgeVerdict, string> = {
  confirmed: "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
  revised: "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400",
  refuted: "border-destructive/40 bg-destructive/10 text-destructive",
};

function verdictLabel(v: EdgeVerdict): string {
  if (v === "confirmed") return t("Confirmed");
  if (v === "refuted") return t("Refuted");
  return t("Revised");
}

// kindText renders a finding-link kind as a readable claim; an unknown kind passes through.
function kindText(kind: string): string {
  if (kind === "pivots_to") return t("pivots to");
  if (kind === "escalates") return t("escalates");
  if (kind === "enables") return t("enables");
  return kind;
}

function EndpointLink({ id, ref_code, severity, name }: AdjudicatedEdge["from"]) {
  return (
    <Link
      href={`/function/findings/detail?id=${id}`}
      className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 hover:underline"
    >
      {severity ? <StatusBadge domain="severity" value={severity} dot /> : null}
      <span>{name || ref_code || `#${id}`}</span>
    </Link>
  );
}

// EdgeAdjudicationPanel shows the evidence-grounded judge's work on the heuristic
// finding-link graph: each adjudicated edge with its verdict, the judge's confidence, and
// the rationale — refuted edges included, since the point is to show what was dropped.
// Running the judge is gated on edge_adjudication_enabled (set in Settings); reading the
// verdicts never is. It loads independently of the attack-path report so it can refresh
// after a pass without reloading the page.
export function EdgeAdjudicationPanel() {
  const [edges, setEdges] = React.useState<AdjudicatedEdge[] | null>(null);
  const [enabled, setEnabled] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [canRun, setCanRun] = React.useState(false);
  const [refreshKey, setRefreshKey] = React.useState(0);

  React.useEffect(() => {
    setCanRun(canRegenerateAttackPaths(auth.getCurrentUser()));
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is a nonce kept as a dep to reload after a pass.
  React.useEffect(() => {
    let alive = true;
    api
      .settings()
      .then((s) => {
        if (alive) setEnabled(Boolean(s.edge_adjudication_enabled));
      })
      .catch(() => {
        // The setting read is best-effort — leave the Run control hidden on failure.
        if (alive) setEnabled(false);
      });
    api
      .edgeAdjudications()
      .then((e) => {
        if (alive) setEdges(e);
      })
      .catch(() => {
        if (alive) setEdges([]);
      });
    return () => {
      alive = false;
    };
  }, [refreshKey]);

  const run = () => {
    setRunning(true);
    api
      .adjudicateEdges()
      .then((r) => {
        toast.success(
          t("Adjudicated {adjudicated} edge(s): {confirmed} confirmed, {refuted} refuted, {revised} revised.", {
            adjudicated: r.adjudicated,
            confirmed: r.confirmed,
            refuted: r.refuted,
            revised: r.revised,
          }),
        );
        setRefreshKey((k) => k + 1);
      })
      .catch((e) => toast.error(t("Adjudication failed: {error}", { error: (e as Error).message })))
      .finally(() => setRunning(false));
  };

  const rows = edges ?? [];

  let body: React.ReactNode;
  if (edges === null) {
    body = <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  } else if (rows.length === 0) {
    body = (
      <p className="text-muted-foreground text-sm">
        {enabled
          ? t("No edges adjudicated yet. Run the judge to review the heuristic finding-link edges against their proof.")
          : t(
              "Enable edge adjudication in Settings, then run the judge to review heuristic edges against their proof.",
            )}
      </p>
    );
  } else {
    body = (
      <div className="flex flex-col gap-2.5">
        {rows.map((e) => (
          <div key={e.link_id} className="flex flex-col gap-1 border-b pb-2.5 last:border-b-0 last:pb-0">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <Badge variant="outline" className={VERDICT_CLASS[e.verdict]}>
                {verdictLabel(e.verdict)}
              </Badge>
              {typeof e.confidence === "number" && (
                <span className="text-muted-foreground text-xs">{t("conf {n}", { n: e.confidence.toFixed(2) })}</span>
              )}
              <EndpointLink {...e.from} />
              <span className="text-muted-foreground text-xs">
                {kindText(e.verdict === "revised" && e.kind ? e.kind : e.raw_kind)}
                {e.verdict === "revised" && e.kind && e.kind !== e.raw_kind
                  ? ` (${t("was")} ${kindText(e.raw_kind)})`
                  : ""}
              </span>
              <span className="text-muted-foreground">→</span>
              <EndpointLink {...e.to} />
            </div>
            {e.rationale && <p className="text-muted-foreground text-xs leading-snug">{e.rationale}</p>}
          </div>
        ))}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <ScaleIcon className="size-4 text-muted-foreground" />
          <h2 className="font-medium text-sm">{t("Edge adjudication")}</h2>
          <span className="text-muted-foreground text-xs">
            {t("An evidence-grounded judge rules each heuristic link confirmed, refuted, or revised.")}
          </span>
          <div className="flex-1" />
          {enabled && canRun && (
            <AlertDialog>
              <AlertDialogTrigger asChild>
                <Button size="sm" variant="outline" disabled={running}>
                  <RefreshCwIcon className={running ? "animate-spin" : undefined} />
                  {running ? t("Adjudicating…") : t("Run adjudicator")}
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("Run the edge adjudicator?")}</AlertDialogTitle>
                  <AlertDialogDescription>
                    {t(
                      "Asks the configured LLM to judge each un-reviewed heuristic finding-link edge against both endpoints' proof — one model call per edge, over a bounded batch. Verdicts overlay the edges without changing them; a refuted edge stops driving attack-path risk. Re-runnable: each pass works the remaining backlog.",
                    )}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                  <AlertDialogAction onClick={run}>{t("Run")}</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          )}
        </div>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}

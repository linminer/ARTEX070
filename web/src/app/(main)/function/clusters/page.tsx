"use client";

import * as React from "react";

import Link from "next/link";

import { CheckIcon, LayersIcon, RefreshCwIcon, SparklesIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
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
import type { Cluster, ClusterStatus } from "@/lib/types";
import { useActiveCompanyID } from "@/stores/company/company-store";

function statusBadge(status: ClusterStatus): React.ReactNode {
  if (status === "confirmed") {
    return <Badge className="border-primary/50 bg-primary/10 text-primary">{t("Confirmed")}</Badge>;
  }
  if (status === "dismissed") {
    return <Badge variant="outline">{t("Dismissed")}</Badge>;
  }
  return <Badge variant="secondary">{t("Proposed")}</Badge>;
}

export default function ClustersPage() {
  const companyId = useActiveCompanyID();
  const scope = companyId ?? undefined;
  const [clusters, setClusters] = React.useState<Cluster[]>([]);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [generating, setGenerating] = React.useState(false);
  const [busyId, setBusyId] = React.useState<number | null>(null);
  const [refreshKey, setRefreshKey] = React.useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is a reload nonce.
  React.useEffect(() => {
    let disposed = false;
    setLoading(true);
    api
      .clusters(scope)
      .then((cs) => {
        if (!disposed) {
          setClusters(cs);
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
  }, [scope, refreshKey]);

  const reload = () => setRefreshKey((k) => k + 1);

  const generate = () => {
    setGenerating(true);
    api
      .generateClusters(scope)
      .then((r) => {
        toast.success(
          t("Clustered {members} finding(s) into {created} new root-cause cluster(s).", {
            members: r.members,
            created: r.created,
          }),
        );
        reload();
      })
      .catch((e) => toast.error(t("Clustering failed: {error}", { error: (e as Error).message })))
      .finally(() => setGenerating(false));
  };

  const setStatus = (id: number, status: ClusterStatus, done: string) => {
    setBusyId(id);
    api
      .setClusterStatus(id, status)
      .then(() => {
        toast.success(done);
        reload();
      })
      .catch((e) => toast.error(t("Update failed: {error}", { error: (e as Error).message })))
      .finally(() => setBusyId(null));
  };

  const synthesize = (id: number) => {
    setBusyId(id);
    api
      .synthesizeCluster(id)
      .then(() => {
        toast.success(t("Root-cause report synthesized."));
        reload();
      })
      .catch((e) => toast.error(t("Synthesis failed: {error}", { error: (e as Error).message })))
      .finally(() => setBusyId(null));
  };

  let body: React.ReactNode;
  if (loading) {
    body = <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  } else if (error) {
    body = <p className="text-destructive text-sm">{t("Couldn't load clusters.")}</p>;
  } else if (clusters.length === 0) {
    body = (
      <p className="text-muted-foreground text-sm">
        {t("No clusters yet. Run the clusterer to group verified findings by shared root cause.")}
      </p>
    );
  } else {
    body = (
      <div className="flex flex-col gap-3">
        {clusters.map((c) => {
          const busy = busyId === c.id;
          return (
            <Card key={c.id}>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge domain="severity" value={c.severity || "info"} dot />
                  <span className="font-medium text-sm">{c.title || t("Untitled cluster")}</span>
                  {statusBadge(c.status)}
                  <span className="text-muted-foreground text-xs">
                    {t("{count} findings", { count: c.member_count })}
                  </span>
                </div>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                {c.root_cause && (
                  <p className="text-sm">
                    <span className="text-muted-foreground">{t("Root cause")}: </span>
                    {c.root_cause}
                  </p>
                )}
                <div className="flex flex-wrap items-center gap-1.5 text-sm">
                  {c.members.map((m) => (
                    <Link
                      key={m.finding_id}
                      href={`/function/findings/detail?id=${m.finding_id}`}
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 hover:underline ${
                        m.role === "canonical" ? "border-primary/50 bg-primary/5" : ""
                      }`}
                    >
                      <StatusBadge domain="severity" value={m.severity || "info"} dot />
                      <span>{m.name || m.ref_code}</span>
                    </Link>
                  ))}
                </div>
                {c.synthesized_report && (
                  <div className="max-h-[40vh] overflow-auto rounded-md bg-muted/40 p-3">
                    <Markdown text={c.synthesized_report} />
                  </div>
                )}
                <div className="flex flex-wrap items-center gap-2">
                  {c.status !== "confirmed" && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy}
                      onClick={() => setStatus(c.id, "confirmed", t("Cluster confirmed."))}
                    >
                      <CheckIcon /> {t("Confirm")}
                    </Button>
                  )}
                  {c.status === "confirmed" && (
                    <Button size="sm" variant="outline" disabled={busy} onClick={() => synthesize(c.id)}>
                      <SparklesIcon /> {c.synthesized_report ? t("Re-synthesize") : t("Synthesize report")}
                    </Button>
                  )}
                  <div className="flex-1" />
                  {c.status !== "dismissed" && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button size="sm" variant="ghost" className="text-muted-foreground" disabled={busy}>
                          <XIcon /> {t("Dismiss")}
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>{t("Dismiss this cluster?")}</AlertDialogTitle>
                          <AlertDialogDescription>
                            {t(
                              "Rejects this grouping and frees its findings to be regrouped by a later run. The findings themselves are unchanged.",
                            )}
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                          <AlertDialogAction onClick={() => setStatus(c.id, "dismissed", t("Cluster dismissed."))}>
                            {t("Dismiss")}
                          </AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                </div>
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
        <LayersIcon className="size-5 text-muted-foreground" />
        <h1 className="font-semibold text-xl tracking-tight">{t("Root-Cause Clusters")}</h1>
      </div>
      <p className="text-muted-foreground text-sm">
        {t(
          "Verified findings that share one underlying defect, grouped so a single fix closes the whole family. Confirm a real cluster, then synthesize its root-cause report for the client deliverable.",
        )}
      </p>

      <div className="flex flex-wrap items-center gap-2">
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button size="sm" disabled={generating || loading}>
              <RefreshCwIcon className={generating ? "animate-spin" : undefined} />
              {generating ? t("Clustering…") : t("Generate clusters")}
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t("Generate root-cause clusters?")}</AlertDialogTitle>
              <AlertDialogDescription>
                {t(
                  "Runs the clusterer over the verified findings in scope, grouping those that share one root cause into proposed clusters you can confirm or dismiss. It never changes a finding; re-running only groups findings not already in a cluster. Requires root-cause clustering to be enabled in Settings.",
                )}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
              <AlertDialogAction onClick={generate}>{t("Generate")}</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>

      {body}
    </div>
  );
}

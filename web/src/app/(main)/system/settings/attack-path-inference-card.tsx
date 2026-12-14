"use client";

import * as React from "react";

import { NetworkIcon } from "lucide-react";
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
import { t } from "@/i18n";
import { api } from "@/lib/api";

// AttackPathInferenceCard is an operator-triggered maintenance action: it mines the
// existing exploration DAG and records source='inferred' attack-path links between
// findings, so kill-chains already present in the data light up on each finding's
// Attack path tab without waiting for a new agent run. It is re-runnable and
// idempotent — it only adds links and never overwrites an agent- or operator-set one.
export function AttackPathInferenceCard() {
  const [busy, setBusy] = React.useState(false);
  const [last, setLast] = React.useState<{ created: number; scanned: number } | null>(null);

  const run = () => {
    setBusy(true);
    api
      .inferAttackPath()
      .then((r) => {
        setLast(r);
        toast.success(t("Inferred {created} attack-path link(s) across {scanned} finding(s).", r));
      })
      .catch((e) => toast.error(t("Inference failed: {error}", { error: (e as Error).message })))
      .finally(() => setBusy(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <NetworkIcon className="size-4" />
          {t("Attack-path inference")}
        </CardTitle>
        <CardDescription>
          {t(
            "Derive attack-path links between existing findings from the exploration graph: every finding reached through a prior RCE, pivot, or working-credentials finding gets an inferred link, so kill-chains already in your data appear on each finding’s Attack path tab. Re-runnable and idempotent — it only adds links and never overwrites an agent- or operator-set one.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {last ? (
          <p className="text-muted-foreground text-xs" role="status">
            {t("Last run: added {created} link(s) across {scanned} finding(s).", last)}
          </p>
        ) : null}
        <div>
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button size="sm" disabled={busy}>
                <NetworkIcon className="size-4" />
                {busy ? t("Inferring…") : t("Infer attack paths")}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{t("Infer attack-path links?")}</AlertDialogTitle>
                <AlertDialogDescription>
                  {t(
                    "Scans every finding and adds inferred links from each enabling ancestor (RCE, pivot, or working credentials) in its exploration lineage. Existing agent- and operator-set links are kept; running again only fills gaps.",
                  )}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                <AlertDialogAction onClick={run}>{t("Infer")}</AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </div>
      </CardContent>
    </Card>
  );
}

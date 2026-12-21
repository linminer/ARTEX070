"use client";

import * as React from "react";

import Link from "next/link";

import { LayersIcon } from "lucide-react";

import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Cluster } from "@/lib/types";

// FindingClusterBadge shows the active root-cause cluster a finding belongs to, with a link
// to the Clusters view. It renders nothing when the finding is in no live cluster, so it
// can sit unconditionally in the overview.
export function FindingClusterBadge({ findingId }: { findingId: string }) {
  const [cluster, setCluster] = React.useState<Cluster | null>(null);

  React.useEffect(() => {
    let disposed = false;
    api
      .findingCluster(findingId)
      .then((c) => {
        if (!disposed) setCluster(c);
      })
      .catch(() => {
        if (!disposed) setCluster(null);
      });
    return () => {
      disposed = true;
    };
  }, [findingId]);

  if (!cluster) return null;
  const others = Math.max(0, cluster.member_count - 1);
  return (
    <Card className="border-primary/30 bg-primary/5">
      <CardContent className="flex flex-wrap items-center gap-2 py-3 text-sm">
        <LayersIcon className="size-4 text-primary" />
        <span className="text-muted-foreground">{t("Root-cause cluster")}:</span>
        <Link href={`/function/clusters`} className="font-medium hover:underline">
          {cluster.title || t("Untitled cluster")}
        </Link>
        {others > 0 && (
          <span className="text-muted-foreground text-xs">
            {t("shares a root cause with {count} other finding(s)", { count: others })}
          </span>
        )}
      </CardContent>
    </Card>
  );
}

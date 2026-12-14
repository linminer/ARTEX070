"use client";

import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Edge, TaskNode } from "@/lib/types";

// FindingAttackPathView renders the curated attack-path chain for this finding —
// the findings causally linked to it (finding_links), drawn on the same
// exploration-graph canvas as the lineage view. Edges are labelled by link kind
// (enables / pivots_to / escalates); node labels carry the finding-category
// taxonomy. Distinct from the lineage view, which shows the exploration sub-graph
// the agent traversed; this shows the asserted attacker kill-chain.
export function FindingAttackPathView({ findingId }: { findingId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    api
      .findingAttackPath(findingId)
      .then((g) => {
        if (!alive) return;
        setNodes(g.nodes ?? []);
        setEdges(g.edges ?? []);
      })
      .catch((error) => console.error("Failed to load finding attack path:", error))
      .finally(() => {
        if (alive) setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, [findingId]);

  if (loaded && nodes.length === 0) {
    return (
      <p className="text-muted-foreground p-6 text-sm">
        {t(
          "No attack path yet — this vulnerability has not been linked to any enabling finding. Links are recorded when the agent reports a finding it chained off a prior one (enabled_by).",
        )}
      </p>
    );
  }

  return (
    <ExplorationGraph
      nodes={nodes}
      edges={edges}
      className="h-[68vh]"
      emptyHint={loaded ? t("No attack path") : t("Loading…")}
    />
  );
}

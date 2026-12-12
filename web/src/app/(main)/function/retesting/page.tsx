"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, RotateCcwIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { TablePagination } from "@/components/table-pagination";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type { RetestListItem } from "@/lib/types";

// Reuse the retest panel's wording so a verdict/status reads the same everywhere.
const statusLabels: Record<RetestListItem["status"], string> = {
  pending: t("Waiting to start"),
  running: t("Retesting"),
  completed: t("Completed"),
  failed: t("Retest failed"),
  stopped: t("Stopped"),
};
const verdictLabels: Record<"reproduced" | "fixed" | "inconclusive", string> = {
  reproduced: t("Still reproducible"),
  fixed: t("Fixed"),
  inconclusive: t("Inconclusive"),
};

type Scope = "all" | "active" | "done";

function isActive(r: RetestListItem) {
  return r.status === "pending" || r.status === "running";
}

// retestBadge shows the completed verdict when there is one, otherwise the run state.
function retestBadge(r: RetestListItem) {
  if (r.status === "completed" && r.verdict) {
    return (
      <Badge variant={r.verdict === "reproduced" ? "destructive" : r.verdict === "fixed" ? "default" : "secondary"}>
        {verdictLabels[r.verdict]}
      </Badge>
    );
  }
  return <Badge variant={isActive(r) ? "outline" : "secondary"}>{statusLabels[r.status]}</Badge>;
}

export default function RetestingPage() {
  const [scope, setScope] = React.useState<Scope>("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(100);
  const [data, setData] = React.useState<{ items: RetestListItem[]; total: number; page: number } | null>(null);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    setPage(1);
  }, [scope, pageSize]);

  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const result = await api.retestsPage({
          scope: scope === "all" ? undefined : scope,
          page,
          pageSize,
        });
        if (disposed) return;
        const lastPage = Math.max(1, Math.ceil(result.total / pageSize));
        if (page > lastPage) {
          setPage(lastPage);
          return;
        }
        setData({ items: result.items, total: result.total, page: result.page });
        setError(null);
      } catch (e) {
        if (!disposed) setError((e as Error).message);
      } finally {
        // Poll so in-progress retests update their verdict without a manual refresh.
        if (!disposed) timer = setTimeout(() => void load(), 5000);
      }
    }
    void load();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, [scope, page, pageSize]);

  const loaded = data?.page === page;
  const items = loaded ? data.items : [];
  const scopes: { id: Scope; label: string }[] = [
    { id: "all", label: t("All") },
    { id: "active", label: t("In progress") },
    { id: "done", label: t("Completed") },
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex items-center gap-2">
        <RotateCcwIcon className="size-5 text-muted-foreground" />
        <h1 className="font-semibold text-xl tracking-tight">{t("Retesting")}</h1>
      </div>
      <p className="text-muted-foreground text-sm">
        {t("Every retest across all tasks — follow verification in progress and jump to each finding or session.")}
      </p>

      <div className="flex flex-wrap items-center gap-2">
        {scopes.map((s) => (
          <Button
            key={s.id}
            variant={scope === s.id ? "secondary" : "ghost"}
            size="sm"
            aria-pressed={scope === s.id}
            onClick={() => setScope(s.id)}
          >
            {s.label}
          </Button>
        ))}
        {data ? <span className="ml-auto text-muted-foreground text-xs">{t("{count} total", { count: data.total })}</span> : null}
      </div>

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{t("Failed to load retests: {error}", { error })}</AlertDescription>
        </Alert>
      ) : null}

      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <div className="min-h-0 flex-1 overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Finding")}</TableHead>
                <TableHead>{t("Severity")}</TableHead>
                <TableHead>{t("Retest")}</TableHead>
                <TableHead>{t("Started")}</TableHead>
                <TableHead className="text-right">{t("Session")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!loaded && !error
                ? Array.from({ length: 5 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell colSpan={5}>
                        <Skeleton className="h-6 w-full" />
                      </TableCell>
                    </TableRow>
                  ))
                : null}
              {items.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="min-w-0 max-w-[28rem]">
                    <Link
                      href={`/function/findings/detail?id=${r.finding_id}`}
                      className="group flex min-w-0 flex-col gap-0.5"
                      title={t("Open the finding this retest verifies")}
                    >
                      <span className="flex items-center gap-1 font-mono text-muted-foreground text-xs">
                        {r.ref_code}
                        <ArrowUpRightIcon className="size-3 opacity-0 transition-opacity group-hover:opacity-100" />
                      </span>
                      <span className="truncate text-sm group-hover:underline">
                        {r.finding_name || r.vulnclass || t("Uncategorized")}
                      </span>
                    </Link>
                  </TableCell>
                  <TableCell>
                    <StatusBadge domain="severity" value={r.severity} dot />
                  </TableCell>
                  <TableCell>{retestBadge(r)}</TableCell>
                  <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                    {new Date(r.created_at).toLocaleString(intlLocale)}
                  </TableCell>
                  <TableCell className="text-right">
                    {r.conversation_id != null ? (
                      <Button asChild variant="ghost" size="sm">
                        <Link href={`/chat?c=${r.conversation_id}`}>{t("View session")}</Link>
                      </Button>
                    ) : (
                      <span className="text-muted-foreground text-xs">{t("Conversation deleted")}</span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
              {loaded && items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5}>
                    <Empty>
                      <EmptyHeader>
                        <EmptyTitle>{t("No retests yet")}</EmptyTitle>
                        <EmptyDescription>
                          {t("Start a retest from a finding to verify whether a fix holds; it will appear here.")}
                        </EmptyDescription>
                      </EmptyHeader>
                    </Empty>
                  </TableCell>
                </TableRow>
              ) : null}
            </TableBody>
          </Table>
        </div>
        {data && data.total > 0 ? (
          <TablePagination
            page={page}
            pageSize={pageSize}
            total={data.total}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            pageSizeOptions={[10, 20, 50, 100]}
          />
        ) : null}
      </Card>
    </div>
  );
}

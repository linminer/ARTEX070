"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowDownIcon,
  ArrowUpDownIcon,
  ArrowUpIcon,
  ArrowUpRightIcon,
  CheckIcon,
  ChevronDownIcon,
  ClipboardPasteIcon,
  DownloadIcon,
  LayersIcon,
  PauseIcon,
  PlayIcon,
  RotateCcwIcon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { useQueryState } from "@/hooks/use-query-state";
import { useScrollRestoration } from "@/hooks/use-scroll-restoration";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  ResolveRetestResponse,
  RetestBatch,
  RetestListItem,
  RetestMetrics,
  RetestQueue,
  RetestResolveItem,
} from "@/lib/types";
import { cn } from "@/lib/utils";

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
// Finding-status lens: "all" shows every retest; "open" hides retests of remediated
// findings (status fixed/resolved), reconciling the list with the Findings tiles.
type FindingScope = "all" | "open";
// "queue" is the default grouping (retesting now, then queued, then the rest); it has
// no column header, so clicking any header switches to that explicit column sort.
type SortField = "queue" | "started" | "finding" | "severity" | "retest";
type SortDirection = "asc" | "desc";
type Verdict = "reproduced" | "fixed" | "inconclusive";

// The completed-retest verdicts the Result filter can show or hide.
const VERDICTS: Verdict[] = ["reproduced", "fixed", "inconclusive"];

// Allowed values for the URL-persisted filters (useQueryState validates against these).
const SCOPE_VALUES: Scope[] = ["all", "active", "done"];
const FINDING_VALUES: FindingScope[] = ["all", "open"];
const SORT_VALUES: SortField[] = ["queue", "started", "finding", "severity", "retest"];
const DIR_VALUES: SortDirection[] = ["asc", "desc"];

// Badge colour per verdict: reproduced is an alarm, fixed reads positive, the rest muted.
const verdictBadgeVariant: Record<Verdict, "destructive" | "default" | "secondary"> = {
  reproduced: "destructive",
  fixed: "default",
  inconclusive: "secondary",
};

function isActive(r: RetestListItem) {
  return r.status === "pending" || r.status === "running";
}

// isEligible marks a retest the user can re-run from this page: it has finished
// but did NOT verify a fix. Fixed (resolved) and in-progress runs are excluded.
function isEligible(r: RetestListItem) {
  if (isActive(r)) return false;
  if (r.status === "completed" && r.verdict === "fixed") return false;
  return true;
}

// isExportable marks a row the operator can export from the Completed tab: any
// finished retest, regardless of verdict (a team report wants the fixed ones too).
function isExportable(r: RetestListItem) {
  return r.status === "completed";
}

// isFindingRemediated is true once a finding has reached the retest goal (fixed or
// resolved). Such findings are never retested, so the paste preview leaves them
// unchecked and the backend skips them.
function isFindingRemediated(status: string) {
  return status === "fixed" || status === "resolved";
}

// selectableOn decides which rows carry a selection checkbox for the active tab:
// on the Completed tab selection drives Export (every completed row), elsewhere it
// drives re-run (only findings that can still be retested).
function selectableOn(scope: Scope, r: RetestListItem) {
  return scope === "done" ? isExportable(r) : isEligible(r);
}

// retestBadge shows the completed verdict when there is one, otherwise the run state.
function retestBadge(r: RetestListItem) {
  if (r.status === "completed" && r.verdict) {
    return <Badge variant={verdictBadgeVariant[r.verdict]}>{verdictLabels[r.verdict]}</Badge>;
  }
  return <Badge variant={isActive(r) ? "outline" : "secondary"}>{statusLabels[r.status]}</Badge>;
}

// replayBadge marks a verdict the cheap byte-replay tier sealed (no agent run).
// Agentic verdicts are the default and carry no badge, to keep rows uncluttered.
function replayBadge(r: RetestListItem) {
  if (r.kind !== "replay") return null;
  return (
    <Badge variant="outline" className="gap-1" title={t("Confirmed by the replay tier — no agent run")}>
      <ZapIcon className="size-3" />
      {t("Replay")}
    </Badge>
  );
}

// retestStateBadge labels a matched finding's current retest state in the paste
// preview: "in progress" (can't relaunch) or "retested before"; none renders bare.
function retestStateBadge(state: RetestResolveItem["retest_state"]) {
  if (state === "active") {
    return (
      <Badge variant="outline" className="ml-auto shrink-0">
        {t("In progress")}
      </Badge>
    );
  }
  if (state === "retested") {
    return (
      <Badge variant="secondary" className="ml-auto shrink-0">
        {t("Retested before")}
      </Badge>
    );
  }
  return null;
}

// PasteRetestCard is the deterministic paste-and-retest entry point: the operator
// pastes a (possibly messy) list of finding references, the server extracts and
// resolves them, and after review the confirmed set is retested through the normal
// per-finding path — preserving linkage, minting no new Tasks, sidestepping Chat.
function PasteRetestCard({ onLaunched }: { onLaunched: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [text, setText] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [resolving, setResolving] = React.useState(false);
  const [launching, setLaunching] = React.useState(false);
  const [preview, setPreview] = React.useState<ResolveRetestResponse | null>(null);
  // Finding ids the operator has confirmed for launch (checkboxes in the preview).
  const [checked, setChecked] = React.useState<Set<number>>(new Set());

  // selectable = everything matched that is not already being retested and has not
  // already reached the retest goal (fixed/resolved); those are what "select all" and
  // the default selection cover. Active ones can't re-launch; remediated ones are skipped.
  const selectableIds = React.useMemo(
    () =>
      preview
        ? preview.matched
            .filter((m) => m.retest_state !== "active" && !isFindingRemediated(m.finding_status))
            .map((m) => m.id)
        : [],
    [preview],
  );

  const resolve = React.useCallback(async () => {
    if (!text.trim() || resolving) return;
    setResolving(true);
    try {
      const res = await api.resolveRetestRefs(text);
      setPreview(res);
      setChecked(
        new Set(
          res.matched
            .filter((m) => m.retest_state !== "active" && !isFindingRemediated(m.finding_status))
            .map((m) => m.id),
        ),
      );
      if (res.matched.length === 0) toast.info(t("No findings matched."));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setResolving(false);
    }
  }, [text, resolving]);

  const toggle = React.useCallback((id: number, on: boolean) => {
    setChecked((prev) => {
      const next = new Set(prev);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const clearPreview = React.useCallback(() => {
    setPreview(null);
    setChecked(new Set());
  }, []);

  const launch = React.useCallback(async () => {
    if (checked.size === 0 || launching) return;
    setLaunching(true);
    try {
      const res = await api.batchStartRetests([...checked], notes);
      if (res.started > 0) toast.success(t("Started {count} retests", { count: res.started }));
      if (res.already_active > 0) toast.info(t("{count} already in progress", { count: res.already_active }));
      if (res.skipped > 0) toast.info(t("{count} skipped — already fixed or resolved", { count: res.skipped }));
      const couldNot = res.not_found + res.failed;
      if (couldNot > 0) toast.error(t("{count} could not start", { count: couldNot }));
      setText("");
      setNotes("");
      clearPreview();
      setOpen(false);
      onLaunched();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLaunching(false);
    }
  }, [checked, notes, launching, clearPreview, onLaunched]);

  return (
    <Collapsible open={open} onOpenChange={setOpen} className="rounded-md border">
      <CollapsibleTrigger asChild>
        <button type="button" className="flex w-full items-center gap-2 px-3 py-2 text-left font-medium text-sm">
          <ClipboardPasteIcon className="size-4 text-muted-foreground" />
          {t("Paste retest IDs")}
          <ChevronDownIcon
            className={cn("ml-auto size-4 text-muted-foreground transition-transform", open && "rotate-180")}
          />
        </button>
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-3 border-t px-3 py-3">
        <p className="text-muted-foreground text-xs">
          {t(
            "Paste a list of finding references (ARTEX-F-… codes or plain numbers). Surrounding text is fine — the IDs are picked out, resolved to findings, and retested exactly as if you had selected them on the Findings page.",
          )}
        </p>
        <Textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={4}
          placeholder={t("e.g. ARTEX-F-000123, ARTEX-F-000145, 161")}
          aria-label={t("Finding references to retest")}
          className="font-mono text-xs"
        />
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={() => void resolve()} disabled={resolving || !text.trim()}>
            {resolving ? t("Resolving…") : t("Resolve")}
          </Button>
          {preview ? (
            <Button size="sm" variant="ghost" onClick={clearPreview}>
              {t("Clear")}
            </Button>
          ) : null}
        </div>

        {preview ? (
          <div className="space-y-3">
            {preview.matched.length > 0 ? (
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground text-xs">
                    {t("{count} matched", { count: preview.matched.length })}
                  </span>
                  <div className="flex gap-3">
                    <button
                      type="button"
                      className="text-muted-foreground text-xs underline"
                      onClick={() => setChecked(new Set(selectableIds))}
                    >
                      {t("Select all")}
                    </button>
                    <button
                      type="button"
                      className="text-muted-foreground text-xs underline"
                      onClick={() => setChecked(new Set())}
                    >
                      {t("Select none")}
                    </button>
                  </div>
                </div>
                <ul className="max-h-64 divide-y overflow-auto rounded-md border">
                  {preview.matched.map((m) => {
                    const active = m.retest_state === "active";
                    const remediated = isFindingRemediated(m.finding_status);
                    return (
                      <li key={m.id} className="flex items-center gap-2 px-2 py-1.5">
                        <Checkbox
                          checked={checked.has(m.id)}
                          disabled={active || remediated}
                          onCheckedChange={(c) => toggle(m.id, c === true)}
                          aria-label={t("Retest {ref}", { ref: m.ref_code })}
                        />
                        <StatusBadge domain="severity" value={m.severity} dot />
                        <span className="shrink-0 font-mono text-muted-foreground text-xs">{m.ref_code}</span>
                        <span className="truncate text-sm">{m.name}</span>
                        {remediated ? (
                          <StatusBadge domain="finding" value={m.finding_status} dot className="ml-auto shrink-0" />
                        ) : (
                          retestStateBadge(m.retest_state)
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            ) : (
              <p className="text-muted-foreground text-sm">{t("No findings matched.")}</p>
            )}

            {preview.unmatched.length > 0 ? (
              <p className="text-muted-foreground text-xs">
                {t("Couldn't match {count}:", { count: preview.unmatched.length })}{" "}
                <span className="font-mono">{preview.unmatched.join(", ")}</span>
              </p>
            ) : null}
            {preview.duplicates > 0 ? (
              <p className="text-muted-foreground text-xs">
                {t("{count} duplicate references ignored", { count: preview.duplicates })}
              </p>
            ) : null}

            <div className="space-y-1">
              <Label htmlFor="batch-retest-notes" className="text-muted-foreground text-xs">
                {t("Notes for these retests (optional)")}
              </Label>
              <Input
                id="batch-retest-notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder={t("Applied to every retest launched")}
              />
            </div>

            <Button size="sm" onClick={() => void launch()} disabled={launching || checked.size === 0}>
              <RotateCcwIcon /> {launching ? t("Launching…") : t("Launch {count} retests", { count: checked.size })}
            </Button>
          </div>
        ) : null}
      </CollapsibleContent>
    </Collapsible>
  );
}

// TrackedBatchesCard shows the paste-and-retest launches as tracked efforts: each
// batch remembers the findings launched together and follows them to completion
// (done/total, per-member progress), then lets the operator export the whole
// tested set in one click. It polls so progress advances without a manual
// refresh, and reloads immediately after a launch (via reloadSignal). Renders
// nothing when there are no batches.
function TrackedBatchesCard({ reloadSignal }: { reloadSignal: number }) {
  const [batches, setBatches] = React.useState<RetestBatch[] | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [exporting, setExporting] = React.useState<number | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadSignal is a nonce kept as a dep to force a reload after a launch
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function tick() {
      try {
        const rows = await api.retestBatches();
        if (!disposed) setBatches(rows);
      } catch {
        // Transient failure: keep the last good list and try again on the next tick.
      } finally {
        // Poll so members flip to done as their retests finish.
        if (!disposed) timer = setTimeout(() => void tick(), 5000);
      }
    }
    void tick();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, [reloadSignal]);

  const exportBatch = React.useCallback(
    async (b: RetestBatch, format: "md-single" | "md-zip" | "csv" | "json") => {
      if (exporting != null) return;
      setExporting(b.id);
      try {
        // Reuse the findings export (scope=selected + a finding_id list) — the same
        // path the Completed-tab export uses, so no new backend surface.
        await api.exportFindings({ scope: "selected", ids: b.members.map((m) => String(m.finding_id)), format });
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setExporting(null);
      }
    },
    [exporting],
  );

  const dismiss = React.useCallback(async (id: number) => {
    setBusy(true);
    try {
      await api.deleteRetestBatch(id);
      setBatches((prev) => (prev ? prev.filter((b) => b.id !== id) : prev));
      toast.success(t("Batch dismissed"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }, []);

  if (!batches || batches.length === 0) return null;

  return (
    <Card className="flex flex-col gap-3 p-4">
      <div className="flex items-center gap-2">
        <LayersIcon className="size-4 text-muted-foreground" />
        <h2 className="font-medium text-sm">{t("Tracked batches")}</h2>
        <span className="text-muted-foreground text-xs">{t("{count} tracked", { count: batches.length })}</span>
      </div>
      <div className="flex flex-col gap-3">
        {batches.map((b) => {
          const complete = b.total > 0 && b.done === b.total;
          const pct = b.total > 0 ? Math.round((b.done / b.total) * 100) : 0;
          return (
            <div key={b.id} className="flex flex-col gap-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-muted-foreground text-xs">
                  {new Date(b.created_at).toLocaleString(intlLocale)}
                </span>
                {b.note ? (
                  <span className="max-w-[20rem] truncate text-muted-foreground text-xs italic" title={b.note}>
                    {b.note}
                  </span>
                ) : null}
                <span className="ml-auto flex items-center gap-2">
                  {complete ? (
                    <Badge variant="outline" className="gap-1">
                      <CheckIcon className="size-3" />
                      {t("Complete")}
                    </Badge>
                  ) : (
                    <span className="text-muted-foreground text-xs tabular-nums">
                      {t("{done} of {total} done", { done: b.done, total: b.total })}
                    </span>
                  )}
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted" aria-hidden>
                <div
                  className={cn("h-full rounded-full transition-all", complete ? "bg-emerald-500" : "bg-primary")}
                  style={{ width: `${pct}%` }}
                />
              </div>
              <div className="flex flex-wrap gap-1.5">
                {b.members.map((m) => (
                  <span
                    key={m.finding_id}
                    className="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs"
                    title={`${m.ref_code} · ${m.finding_name || t("Uncategorized")}${m.done ? ` · ${m.verdict || m.status}` : ""}`}
                  >
                    {m.done ? (
                      <CheckIcon className="size-3 text-emerald-600" />
                    ) : (
                      <RotateCcwIcon className="size-3 animate-spin text-muted-foreground" />
                    )}
                    <span className="font-mono text-muted-foreground">{m.ref_code}</span>
                  </span>
                ))}
              </div>
              <div className="flex items-center gap-2">
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={exporting === b.id}
                      aria-label={t("Export the tested findings in this batch")}
                    >
                      <DownloadIcon /> {exporting === b.id ? t("Exporting…") : t("Export tested IDs")}
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="start">
                    <DropdownMenuItem onClick={() => void exportBatch(b, "md-single")}>
                      {t("Markdown summary (.md)")}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => void exportBatch(b, "md-zip")}>
                      {t("Markdown per finding (.zip)")}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => void exportBatch(b, "csv")}>
                      {t("CSV table (.csv)")}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => void exportBatch(b, "json")}>JSON (.json)</DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => void dismiss(b.id)}
                  disabled={busy}
                  aria-label={t("Dismiss this tracked batch")}
                >
                  <XIcon /> {t("Dismiss")}
                </Button>
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

export default function RetestingPage() {
  // Primary filters live in the URL so Back/Forward — and returning from a
  // "View session" navigation — restore the view the user left, matching the
  // other list pages. Paging and selection stay local, as on those pages.
  const [scopeStr, setScope] = useQueryState("scope", "all", SCOPE_VALUES);
  const scope = scopeStr as Scope;
  const [findingStr, setFinding] = useQueryState("finding", "all", FINDING_VALUES);
  const finding = findingStr as FindingScope;
  const openFindings = finding === "open";
  const [sortStr, setSort] = useQueryState("sort", "queue", SORT_VALUES);
  const sort = sortStr as SortField;
  const [dirStr, setDir] = useQueryState("dir", "desc", DIR_VALUES);
  const dir = dirStr as SortDirection;
  // Hidden verdicts travel as a comma-joined "hide" param; shown = all but these.
  const [hideParam, setHideParam] = useQueryState("hide", "");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(100);
  const [data, setData] = React.useState<{
    items: RetestListItem[];
    total: number;
    page: number;
    metrics: RetestMetrics;
  } | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  // Selection is keyed by finding id so it survives paging/sorting and maps
  // straight onto the per-finding retest action.
  const [selected, setSelected] = React.useState<Set<number>>(new Set());
  const [bulkBusy, setBulkBusy] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);
  const [refreshKey, setRefreshKey] = React.useState(0);
  // Live retest-queue state (paused + pending/running counts), refreshed each poll.
  const [queue, setQueue] = React.useState<RetestQueue | null>(null);
  const [queueBusy, setQueueBusy] = React.useState(false);

  // Verdicts to hide, parsed from the URL "hide" param in canonical order (this
  // also drops any unknown token). hideKey is the stable dependency so effects
  // re-run on a real change, not on every render's fresh array.
  const hideKey = React.useMemo(() => {
    const present = new Set(hideParam.split(","));
    return VERDICTS.filter((v) => present.has(v)).join(",");
  }, [hideParam]);
  const hideVerdicts = React.useMemo<Verdict[]>(() => (hideKey ? (hideKey.split(",") as Verdict[]) : []), [hideKey]);
  const shownVerdicts = React.useMemo(() => new Set(VERDICTS.filter((v) => !hideVerdicts.includes(v))), [hideVerdicts]);

  const toggleVerdict = React.useCallback(
    (v: Verdict) => {
      setHideParam((prev) => {
        const hidden = new Set(VERDICTS.filter((x) => prev.split(",").includes(x)));
        // A chip toggles whether its verdict is shown — i.e. absent from "hide".
        if (hidden.has(v)) hidden.delete(v);
        else hidden.add(v);
        return VERDICTS.filter((x) => hidden.has(x)).join(",");
      });
    },
    [setHideParam],
  );

  // Reset to the first page whenever a filter changes; the deps are the trigger.
  // biome-ignore lint/correctness/useExhaustiveDependencies: filter inputs are the intended trigger, not values read in the body
  React.useEffect(() => {
    setPage(1);
  }, [scope, pageSize, sort, dir, hideKey, openFindings]);

  // Changing the scope or verdict filter changes which rows are even eligible, so
  // clear a stale selection rather than carry hidden picks across filters.
  // biome-ignore lint/correctness/useExhaustiveDependencies: filter inputs are the intended trigger, not values read in the body
  React.useEffect(() => {
    setSelected(new Set());
  }, [scope, hideKey, openFindings]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is a manual-refresh nonce kept as a dep to force a reload
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const result = await api.retestsPage({
          scope: scope === "all" ? undefined : scope,
          sort,
          dir,
          hideVerdicts,
          openFindings,
          page,
          pageSize,
        });
        if (disposed) return;
        const lastPage = Math.max(1, Math.ceil(result.total / pageSize));
        if (page > lastPage) {
          setPage(lastPage);
          return;
        }
        setData({ items: result.items, total: result.total, page: result.page, metrics: result.metrics });
        setQueue(result.queue);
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
  }, [scope, page, pageSize, sort, dir, hideVerdicts, openFindings, refreshKey]);

  const loaded = data?.page === page;
  const items = React.useMemo(() => (loaded ? data.items : []), [loaded, data]);

  // Remember the window scroll position per view (filters + page) so Back from a
  // session returns to exactly where the user was, not the top of a fresh list.
  // This page scrolls the window, which App Router resets on Back instead of
  // restoring. See useScrollRestoration.
  const viewKey = `${scope}|${finding}|${sort}|${dir}|${page}|${pageSize}|${hideKey}`;
  useScrollRestoration(loaded, viewKey);

  const onSort = React.useCallback(
    (field: SortField) => {
      if (field === sort) setDir((d) => (d === "asc" ? "desc" : "asc"));
      else {
        setSort(field);
        setDir("desc");
      }
    },
    [sort, setSort, setDir],
  );

  // Eligible finding ids on the current page drive the header "select all" box.
  const pageEligibleFindingIds = React.useMemo(
    () => Array.from(new Set(items.filter((r) => selectableOn(scope, r)).map((r) => r.finding_id))),
    [items, scope],
  );
  const selectedOnPage = pageEligibleFindingIds.filter((id) => selected.has(id));
  let headerChecked: boolean | "indeterminate" = false;
  if (pageEligibleFindingIds.length > 0 && selectedOnPage.length === pageEligibleFindingIds.length)
    headerChecked = true;
  else if (selectedOnPage.length > 0) headerChecked = "indeterminate";

  const toggleOne = React.useCallback((findingId: number, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(findingId);
      else next.delete(findingId);
      return next;
    });
  }, []);

  const toggleSelectedPage = React.useCallback(
    (checked: boolean) => {
      setSelected((prev) => {
        const next = new Set(prev);
        for (const id of pageEligibleFindingIds) {
          if (checked) next.add(id);
          else next.delete(id);
        }
        return next;
      });
    },
    [pageEligibleFindingIds],
  );

  // exportSelected downloads the selected findings through the same export the
  // Findings page uses (scope=selected + a finding_id list), so a retested set can
  // be handed to a team in one click. Only surfaced on the Completed tab.
  const exportSelected = React.useCallback(
    async (format: "md-single" | "md-zip" | "csv" | "json") => {
      if (selected.size === 0 || exporting) return;
      setExporting(true);
      try {
        await api.exportFindings({ scope: "selected", ids: [...selected].map(String), format });
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setExporting(false);
      }
    },
    [selected, exporting],
  );

  // applyBulkRetest fans one retest request out per selected finding (there is no
  // bulk endpoint); the backend dedupes an already-running retest, so re-selecting
  // one that is in flight is harmless.
  const applyBulkRetest = React.useCallback(async () => {
    if (selected.size === 0 || bulkBusy) return;
    const targets = [...selected];
    setBulkBusy(true);
    try {
      // Fire with bounded concurrency so a large selection doesn't hit the server
      // (and the LLM provider) in one burst; the server caps retest runs too.
      const CONCURRENCY = 4;
      type RetestResult = Awaited<ReturnType<typeof api.startFindingRetest>>;
      const results: PromiseSettledResult<RetestResult>[] = new Array(targets.length);
      let next = 0;
      const worker = async () => {
        for (let i = next++; i < targets.length; i = next++) {
          try {
            results[i] = { status: "fulfilled", value: await api.startFindingRetest(String(targets[i]), "") };
          } catch (reason) {
            results[i] = { status: "rejected", reason };
          }
        }
      };
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY, targets.length) }, worker));
      let started = 0;
      let failed = 0;
      let skipped = 0;
      for (const res of results) {
        if (res.status === "rejected") {
          failed++;
          continue;
        }
        if (res.value.created) started++;
        else if (res.value.skipped === "remediated") skipped++;
      }
      setSelected(new Set());
      setRefreshKey((k) => k + 1);
      if (started > 0) toast.success(t("Started retest for {count} findings", { count: started }));
      else if (failed === 0 && skipped === 0) toast.info(t("No new retests to start"));
      if (skipped > 0) toast.info(t("{count} skipped — already fixed or resolved", { count: skipped }));
      if (failed > 0) toast.error(t("{count} retests failed to start", { count: failed }));
    } finally {
      setBulkBusy(false);
    }
  }, [selected, bulkBusy]);

  // Finding ids currently being marked Fixed, to disable the per-row override while
  // its request is in flight.
  const [markingFixed, setMarkingFixed] = React.useState<Set<number>>(new Set());

  // markFixed is the inconclusive-verdict override: a retest often lands
  // "inconclusive" because it couldn't meet the conditions to reproduce — which is
  // usually the operator's cue that it's fixed. This marks the underlying finding
  // Fixed in one click (reversible from Findings), instead of searching for it there.
  const markFixed = React.useCallback(
    async (findingId: number) => {
      if (markingFixed.has(findingId)) return;
      setMarkingFixed((prev) => new Set(prev).add(findingId));
      try {
        await api.setFindingStatus(String(findingId), "fixed");
        toast.success(t("Marked finding Fixed"));
        setRefreshKey((k) => k + 1);
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setMarkingFixed((prev) => {
          const next = new Set(prev);
          next.delete(findingId);
          return next;
        });
      }
    },
    [markingFixed],
  );

  // Pause holds back new retest starts (in-flight ones drain); resume lifts it.
  const togglePause = React.useCallback(async () => {
    if (queueBusy || !queue) return;
    setQueueBusy(true);
    try {
      const next = queue.paused ? await api.resumeRetestQueue() : await api.pauseRetestQueue();
      setQueue(next);
      toast.success(next.paused ? t("Retest queue paused — running retests will finish") : t("Retest queue resumed"));
      setRefreshKey((k) => k + 1);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setQueueBusy(false);
    }
  }, [queue, queueBusy]);

  // Cancel every queued (pending) retest before it starts; running ones are left alone.
  const cancelPending = React.useCallback(async () => {
    if (queueBusy) return;
    setQueueBusy(true);
    try {
      const res = await api.cancelPendingRetests();
      setQueue(res.queue);
      toast.success(t("Cancelled {count} queued retests", { count: res.cancelled }));
      setRefreshKey((k) => k + 1);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setQueueBusy(false);
    }
  }, [queueBusy]);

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

      <PasteRetestCard onLaunched={() => setRefreshKey((k) => k + 1)} />

      <TrackedBatchesCard reloadSignal={refreshKey} />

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
        <Button
          variant={openFindings ? "secondary" : "outline"}
          size="sm"
          aria-pressed={openFindings}
          title={t("Hide retests of remediated findings so this list matches the Findings counts")}
          onClick={() => setFinding(openFindings ? "all" : "open")}
          className={cn(!openFindings && "text-muted-foreground")}
        >
          {t("Open findings only")}
        </Button>
        {data ? (
          <span className="ml-auto text-muted-foreground text-xs">{t("{count} total", { count: data.total })}</span>
        ) : null}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span className="text-muted-foreground text-xs">{t("Result")}</span>
        {VERDICTS.map((v) => {
          const on = shownVerdicts.has(v);
          return (
            <Button
              key={v}
              variant={on ? "secondary" : "outline"}
              size="sm"
              aria-pressed={on}
              aria-label={t("{label} retests — click to show or hide", { label: verdictLabels[v] })}
              onClick={() => toggleVerdict(v)}
              className={cn(!on && "text-muted-foreground")}
            >
              {verdictLabels[v]}
            </Button>
          );
        })}
        <Button
          variant={queue?.paused ? "default" : "outline"}
          size="sm"
          onClick={() => void togglePause()}
          disabled={queueBusy || !queue}
          aria-pressed={queue?.paused ?? false}
        >
          {queue?.paused ? (
            <>
              <PlayIcon /> {t("Resume queue")}
            </>
          ) : (
            <>
              <PauseIcon /> {t("Pause queue")}
            </>
          )}
        </Button>
        {queue?.paused ? <Badge variant="secondary">{t("Queue paused")}</Badge> : null}
        {queue && (queue.running > 0 || queue.pending > 0) ? (
          <span className="text-muted-foreground text-xs tabular-nums">
            {t("{running} running · {pending} queued", { running: queue.running, pending: queue.pending })}
          </span>
        ) : null}
        {queue && queue.pending > 0 ? (
          <Button
            variant="outline"
            size="sm"
            onClick={() => void cancelPending()}
            disabled={queueBusy}
            aria-label={t("Cancel the queued retests waiting to start")}
          >
            <XIcon /> {t("Cancel queued ({count})", { count: queue.pending })}
          </Button>
        ) : null}
      </div>

      {data && data.metrics.reproduced > 0 && data.metrics.replay_reproduced > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5 rounded-md border bg-muted/40 px-3 py-2 text-muted-foreground text-xs">
          <ZapIcon className="size-3.5" />
          <span>
            {t("Replay tier confirmed {replay} of {reproduced} reproductions ({percent}%) without the agent", {
              replay: data.metrics.replay_reproduced,
              reproduced: data.metrics.reproduced,
              percent: Math.round(data.metrics.replay_share * 100),
            })}
          </span>
        </div>
      ) : null}

      {selected.size > 0 ? (
        <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 px-3 py-2">
          <span className="text-muted-foreground text-xs tabular-nums">
            {t("{count} selected", { count: selected.size })}
          </span>
          {scope === "done" ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="sm" variant="outline" disabled={exporting} aria-label={t("Export the selected findings")}>
                  <DownloadIcon /> {exporting ? t("Exporting…") : t("Export selected")}
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start">
                <DropdownMenuItem onClick={() => void exportSelected("md-single")}>
                  {t("Markdown summary (.md)")}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => void exportSelected("md-zip")}>
                  {t("Markdown per finding (.zip)")}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => void exportSelected("csv")}>{t("CSV table (.csv)")}</DropdownMenuItem>
                <DropdownMenuItem onClick={() => void exportSelected("json")}>JSON (.json)</DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          ) : null}
          <Button
            size="sm"
            variant="outline"
            onClick={() => void applyBulkRetest()}
            disabled={bulkBusy}
            aria-label={t("Start a retest for the selected findings")}
          >
            <RotateCcwIcon /> {bulkBusy ? t("Updating…") : t("Retest selected")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())} disabled={bulkBusy}>
            {t("Clear selection")}
          </Button>
        </div>
      ) : null}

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
                <TableHead className="w-10">
                  {pageEligibleFindingIds.length > 0 ? (
                    <Checkbox
                      checked={headerChecked}
                      onCheckedChange={(checked) => toggleSelectedPage(checked === true)}
                      aria-label={t("Select all retests on this page")}
                    />
                  ) : null}
                </TableHead>
                <SortableHead field="finding" label={t("Finding")} activeField={sort} direction={dir} onSort={onSort} />
                <SortableHead
                  field="severity"
                  label={t("Severity")}
                  activeField={sort}
                  direction={dir}
                  onSort={onSort}
                />
                <SortableHead field="retest" label={t("Retest")} activeField={sort} direction={dir} onSort={onSort} />
                <TableHead className="text-right">{t("Retests")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <SortableHead field="started" label={t("Started")} activeField={sort} direction={dir} onSort={onSort} />
                <TableHead>{t("Finished")}</TableHead>
                <TableHead className="text-right">{t("Session")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!loaded && !error
                ? ["r1", "r2", "r3", "r4", "r5"].map((k) => (
                    <TableRow key={k}>
                      <TableCell colSpan={9}>
                        <Skeleton className="h-6 w-full" />
                      </TableCell>
                    </TableRow>
                  ))
                : null}
              {items.map((r) => {
                const eligible = selectableOn(scope, r);
                return (
                  <TableRow key={r.id} data-state={eligible && selected.has(r.finding_id) ? "selected" : undefined}>
                    <TableCell>
                      {eligible ? (
                        <Checkbox
                          checked={selected.has(r.finding_id)}
                          onCheckedChange={(checked) => toggleOne(r.finding_id, checked === true)}
                          aria-label={t("Select retest {ref}", { ref: r.ref_code })}
                        />
                      ) : null}
                    </TableCell>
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
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {retestBadge(r)}
                        {replayBadge(r)}
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <span
                        className={cn(
                          "text-xs tabular-nums",
                          r.retest_count > 1 ? "font-medium text-foreground" : "text-muted-foreground",
                        )}
                        title={t("This finding has been retested {count} times in all", { count: r.retest_count })}
                      >
                        {r.retest_count}×
                      </span>
                    </TableCell>
                    <TableCell>
                      <StatusBadge domain="finding" value={r.finding_status} dot />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                      {r.started_at ? new Date(r.started_at).toLocaleString(intlLocale) : "—"}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                      {r.finished_at ? new Date(r.finished_at).toLocaleString(intlLocale) : "—"}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        {r.status === "completed" &&
                        r.verdict === "inconclusive" &&
                        r.finding_status !== "fixed" &&
                        r.finding_status !== "resolved" ? (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => void markFixed(r.finding_id)}
                            disabled={markingFixed.has(r.finding_id)}
                            title={t("Override the inconclusive verdict and mark this finding Fixed")}
                          >
                            <CheckIcon /> {t("Mark Fixed")}
                          </Button>
                        ) : null}
                        {r.conversation_id != null ? (
                          <Button asChild variant="ghost" size="sm">
                            <Link href={`/chat?c=${r.conversation_id}`}>{t("View session")}</Link>
                          </Button>
                        ) : (
                          <span className="text-muted-foreground text-xs">{t("Conversation deleted")}</span>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
              {loaded && items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={9}>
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

function sortIcon(active: boolean, direction: SortDirection) {
  if (!active) {
    return <ArrowUpDownIcon className="size-3.5 opacity-40 transition-opacity group-hover/sort:opacity-100" />;
  }
  if (direction === "asc") return <ArrowUpIcon className="size-3.5" />;
  return <ArrowDownIcon className="size-3.5" />;
}

function SortableHead({
  field,
  label,
  activeField,
  direction,
  align = "left",
  className,
  onSort,
}: {
  field: SortField;
  label: string;
  activeField: SortField;
  direction: SortDirection;
  align?: "left" | "right";
  className?: string;
  onSort: (field: SortField) => void;
}) {
  const active = activeField === field;
  let ariaSort: React.AriaAttributes["aria-sort"] = "none";
  if (active) ariaSort = direction === "asc" ? "ascending" : "descending";

  let actionLabel = t("Sort by {label} descending", { label });
  if (active) {
    actionLabel =
      direction === "asc"
        ? t("{label} is currently ascending; click to toggle sort direction", { label })
        : t("{label} is currently descending; click to toggle sort direction", { label });
  }

  return (
    <TableHead className={className} aria-sort={ariaSort}>
      <button
        type="button"
        className={cn(
          "group/sort inline-flex h-full w-full items-center gap-1 outline-none focus-visible:underline",
          align === "right" && "justify-end",
        )}
        aria-label={actionLabel}
        onClick={() => onSort(field)}
      >
        <span>{label}</span>
        {sortIcon(active, direction)}
      </button>
    </TableHead>
  );
}

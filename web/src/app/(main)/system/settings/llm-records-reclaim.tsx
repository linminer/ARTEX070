"use client";

import * as React from "react";

import { HardDriveDownloadIcon, Loader2Icon } from "lucide-react";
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
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { LLMRecordsReclaimStatus } from "@/lib/types";

// Format a byte count as a short human string (GiB/MiB/KiB), binary units to
// match pg_total_relation_size's accounting of actual on-disk pages.
function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

// Format an elapsed-seconds count as "N s" or "M m N s".
function formatElapsed(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

// LLMRecordsReclaim renders the one-shot disk-reclaim action inside the
// LLM-records retention card. Pruning deletes rows but leaves their pages
// allocated to the table; this triggers a server-side VACUUM FULL that rewrites
// the table and hands the freed space back to the OS. The rewrite takes an
// exclusive lock, so new calls can't be recorded and the records page stalls
// while it runs — manager-gated and confirmed. Single-flight on the server.
export function LLMRecordsReclaim({ canManage }: { canManage: boolean }) {
  const [status, setStatus] = React.useState<LLMRecordsReclaimStatus | null>(null);
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const [starting, setStarting] = React.useState(false);
  const pollRef = React.useRef<ReturnType<typeof setInterval> | null>(null);

  const stopPolling = React.useCallback(() => {
    if (pollRef.current !== null) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  const refresh = React.useCallback(() => {
    return api
      .llmRecordsReclaimStatus()
      .then((s) => setStatus(s))
      .catch(() => {
        /* transient; the next poll or load retries */
      });
  }, []);

  // Load once, then poll every 2s only while a reclaim is running.
  React.useEffect(() => {
    let cancelled = false;
    void api
      .llmRecordsReclaimStatus()
      .then((s) => {
        if (cancelled) return;
        setStatus(s);
      })
      .catch(() => {
        /* leave status null; the card simply hides the size line */
      });
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [stopPolling]);

  React.useEffect(() => {
    if (status?.running && pollRef.current === null) {
      pollRef.current = setInterval(() => void refresh(), 2000);
    } else if (!status?.running) {
      stopPolling();
    }
  }, [status?.running, refresh, stopPolling]);

  const start = () => {
    setStarting(true);
    api
      .reclaimLLMRecords()
      .then((s) => {
        setStatus(s);
        toast.success(t("Reclaim started — this can take a while."));
      })
      .catch((e: unknown) => {
        toast.error(t("Could not start the reclaim: {error}", { error: errorText(e) }));
        void refresh();
      })
      .finally(() => {
        setStarting(false);
        setConfirmOpen(false);
      });
  };

  const running = status?.running ?? false;
  const nowSec = Date.now() / 1000;
  const elapsed = running && status?.started_at ? formatElapsed(nowSec - status.started_at) : "";
  const lastFreed =
    !running && status?.before_bytes != null && status?.after_bytes != null && status.before_bytes > status.after_bytes
      ? status.before_bytes - status.after_bytes
      : null;

  return (
    <div className="flex flex-col gap-2 border-t pt-3">
      <div className="flex items-center gap-2 font-medium text-sm">
        <HardDriveDownloadIcon className="size-4" />
        {t("Reclaim disk space")}
      </div>
      <p className="text-muted-foreground text-xs">
        {t(
          "Pruning deletes rows but leaves their space allocated to the table. Reclaim rewrites the table to hand that space back to the operating system. It briefly locks the table — new LLM calls are not recorded and the records page stalls while it runs — so run it in a quiet window, after pruning.",
        )}
      </p>

      <div className="flex items-center gap-3">
        <Button
          variant="outline"
          size="sm"
          onClick={() => setConfirmOpen(true)}
          disabled={!canManage || running || starting}
        >
          {(running || starting) && <Loader2Icon className="size-3.5 animate-spin" />}
          {running ? t("Reclaiming… ({elapsed})", { elapsed }) : t("Reclaim now")}
        </Button>
        {status != null && status.current_bytes > 0 && (
          <span className="font-mono text-muted-foreground text-xs">
            {t("Current size: {size}", { size: formatBytes(status.current_bytes) })}
          </span>
        )}
      </div>

      {lastFreed != null && status?.before_bytes != null && status?.after_bytes != null && (
        <p className="text-muted-foreground text-xs">
          {t("Last reclaim freed {freed} ({before} → {after}).", {
            freed: formatBytes(lastFreed),
            before: formatBytes(status.before_bytes),
            after: formatBytes(status.after_bytes),
          })}
        </p>
      )}
      {!running && status?.error && (
        <p className="text-destructive text-xs">{t("Last reclaim failed: {error}", { error: status.error })}</p>
      )}

      <AlertDialog open={confirmOpen} onOpenChange={(open) => !starting && setConfirmOpen(open)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Reclaim disk space now?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                "This rewrites the llm_records table and takes an exclusive lock on it. While it runs, new LLM calls are not recorded and the LLM-records page will stall. It can take several minutes on a large table and cannot be cancelled once started.",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={starting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                start();
              }}
              disabled={starting}
            >
              {starting && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Reclaim now")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function errorText(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

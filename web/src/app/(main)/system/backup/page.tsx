"use client";

import * as React from "react";

import { DatabaseBackupIcon, DownloadIcon, TriangleAlertIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import { api, type BackupJob } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

// pg_dump reports no real percentage, so progress is coarse phase-based feedback.
function phasePercent(job: BackupJob): number {
  if (job.state !== "running") return 100;
  switch (job.phase) {
    case "dumping":
    case "restoring":
      return 65;
    case "starting":
      return 15;
    default:
      return 35;
  }
}

function formatBytes(n: number): string {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = n;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return `${value.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export default function BackupPage() {
  const [exportJob, setExportJob] = React.useState<BackupJob | null>(null);
  const [exporting, setExporting] = React.useState(false);
  const [downloading, setDownloading] = React.useState(false);

  const [restoreJob, setRestoreJob] = React.useState<BackupJob | null>(null);
  const [restoring, setRestoring] = React.useState(false);
  const [restoreFile, setRestoreFile] = React.useState<File | null>(null);
  const [confirmed, setConfirmed] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  // Poll a running export job until it is ready or fails.
  React.useEffect(() => {
    if (!exportJob || exportJob.state !== "running") return;
    const id = exportJob.id;
    return setVisibleInterval(async () => {
      try {
        const j = await api.backupStatus(id);
        setExportJob(j);
        if (j.state === "failed") {
          setExporting(false);
          toast.error(t("Backup failed: {error}", { error: j.error || "" }));
        } else if (j.state === "ready") {
          setExporting(false);
        }
      } catch {
        // transient error — keep polling
      }
    }, 1500);
  }, [exportJob]);

  // Poll a running restore job.
  React.useEffect(() => {
    if (!restoreJob || restoreJob.state !== "running") return;
    const id = restoreJob.id;
    return setVisibleInterval(async () => {
      try {
        const j = await api.backupStatus(id);
        setRestoreJob(j);
        if (j.state === "failed") {
          setRestoring(false);
          toast.error(t("Restore failed: {error}", { error: j.error || "" }));
        } else if (j.state === "ready") {
          setRestoring(false);
          toast.success(t("Restore complete. Restart the server to finish applying it."));
        }
      } catch {
        // transient error — keep polling
      }
    }, 1500);
  }, [restoreJob]);

  const startExport = async () => {
    setExporting(true);
    setExportJob(null);
    try {
      const j = await api.startBackup();
      setExportJob(j);
      toast.success(t("Backup started."));
    } catch (e) {
      setExporting(false);
      toast.error(t("Backup failed: {error}", { error: (e as Error).message }));
    }
  };

  const download = async () => {
    if (!exportJob || exportJob.state !== "ready" || downloading) return;
    setDownloading(true);
    try {
      await api.downloadBackup(exportJob.id, exportJob.filename);
    } catch (e) {
      toast.error(t("Download failed: {error}", { error: (e as Error).message }));
    } finally {
      setDownloading(false);
    }
  };

  const onPickFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0] ?? null;
    setRestoreFile(f);
    setConfirmed(false);
    setRestoreJob(null);
    e.target.value = ""; // allow re-selecting the same file name
  };

  const startRestore = async () => {
    if (!restoreFile || !confirmed) return;
    setRestoring(true);
    try {
      const j = await api.restoreBackup(restoreFile);
      setRestoreJob(j);
      toast.success(t("Restore started."));
    } catch (e) {
      setRestoring(false);
      toast.error(t("Restore failed: {error}", { error: (e as Error).message }));
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("Backup & Restore")}</h1>
        <p className="text-muted-foreground text-sm">
          {t("Export the full database, or restore it from a backup file.")}
        </p>
      </div>

      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <DatabaseBackupIcon className="size-4" />
              {t("Database backup")}
            </CardTitle>
            <CardDescription>
              {t(
                "Download a complete PostgreSQL dump of the ARTEX database — findings, assets, tasks and all knowledge-graph data. Keep it somewhere safe; you can restore it later.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={startExport} disabled={exporting}>
                <DatabaseBackupIcon className="size-3.5" />
                {exporting ? t("Preparing backup…") : t("Create backup")}
              </Button>
              {exportJob?.state === "ready" && (
                <Button variant="outline" onClick={download} disabled={downloading}>
                  <DownloadIcon className="size-3.5" />
                  {downloading ? t("Downloading…") : t("Download backup")}
                </Button>
              )}
            </div>
            {exportJob?.state === "running" && <Progress value={phasePercent(exportJob)} />}
            {exportJob?.state === "failed" && (
              <p className="text-xs text-red-500">{t("Backup failed: {error}", { error: exportJob.error || "" })}</p>
            )}
            {exportJob?.state === "ready" && (
              <p className="text-muted-foreground text-xs">
                {t("Backup ready: {filename} ({size})", {
                  filename: exportJob.filename || "",
                  size: formatBytes(exportJob.size),
                })}
              </p>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <UploadIcon className="size-4" />
              {t("Restore from backup")}
            </CardTitle>
            <CardDescription>
              {t(
                "Restore the database from a backup file created above. This replaces all current data with the backup's contents.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <input ref={fileRef} type="file" accept=".dump" className="hidden" onChange={onPickFile} />
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="outline" onClick={() => fileRef.current?.click()} disabled={restoring}>
                <UploadIcon className="size-3.5" />
                {t("Choose backup file")}
              </Button>
              {restoreFile && <span className="text-muted-foreground max-w-[14rem] truncate text-xs">{restoreFile.name}</span>}
            </div>

            {restoreFile && (
              <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2">
                <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div className="flex flex-col gap-2">
                  <p className="text-xs text-amber-600 dark:text-amber-400">
                    {t("Restoring overwrites the entire current database. This cannot be undone.")}
                  </p>
                  <Label className="flex items-center gap-2 text-xs font-normal">
                    <Checkbox checked={confirmed} onCheckedChange={(v) => setConfirmed(v === true)} />
                    {t("I understand this permanently replaces all current data.")}
                  </Label>
                </div>
              </div>
            )}

            <div>
              <Button
                variant="destructive"
                onClick={startRestore}
                disabled={!restoreFile || !confirmed || restoring}
              >
                {restoring ? t("Restoring…") : t("Restore database")}
              </Button>
            </div>

            {restoreJob?.state === "running" && <Progress value={phasePercent(restoreJob)} />}
            {restoreJob?.state === "failed" && (
              <p className="text-xs text-red-500">{t("Restore failed: {error}", { error: restoreJob.error || "" })}</p>
            )}
            {restoreJob?.state === "ready" && (
              <p className="text-xs text-emerald-600 dark:text-emerald-400">
                {t("Restore complete. Restart the server to finish applying it.")}
              </p>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

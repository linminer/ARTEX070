"use client";

import * as React from "react";

import { UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company } from "@/lib/types";

interface Props {
  readonly onImported?: () => void;
}

// ImportFindingsDialog uploads exported "Vulnerability Findings Summary Report"
// markdown files from other ARTEX instances. Each import creates a NEW task that
// holds the imported findings; the backend reports how many were imported/skipped
// and which uploaded files were not findings exports.
export function ImportFindingsDialog({ onImported }: Props) {
  const [open, setOpen] = React.useState(false);
  const [files, setFiles] = React.useState<File[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [companyId, setCompanyId] = React.useState(0);
  const inputRef = React.useRef<HTMLInputElement>(null);

  // Reset the selection whenever the dialog opens, so a reopen never shows stale
  // files, and load the companies the imports can be scoped to.
  React.useEffect(() => {
    if (open) {
      setFiles([]);
      setCompanyId(0);
      if (inputRef.current) inputRef.current.value = "";
      api
        .companies()
        .then(setCompanies)
        .catch(() => setCompanies([]));
    }
  }, [open]);

  const onPick = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFiles(e.target.files ? Array.from(e.target.files) : []);
  };

  const submit = () => {
    if (files.length === 0 || busy) return;
    setBusy(true);
    api
      .importFindings(files, companyId || undefined)
      .then((res) => {
        toast.success(
          t("Imported {imported} findings into {task} ({skipped} skipped)", {
            imported: res.imported,
            task: res.task_name,
            skipped: res.skipped,
          }),
        );
        if (res.rejected?.length) {
          toast.warning(
            t("Some files were not findings exports and were skipped: {files}", {
              files: res.rejected.join(", "),
            }),
          );
        }
        setOpen(false);
        setFiles([]);
        onImported?.();
      })
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setBusy(false));
  };

  const canSubmit = files.length > 0 && !busy;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline">
          <UploadIcon /> {t("Import")}
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("Import findings")}</DialogTitle>
          <DialogDescription>
            {t(
              "Import exported Vulnerability Findings Summary Report files. Each import creates a new task holding the findings.",
            )}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="import-findings-file">{t("Files")}</Label>
            <input
              ref={inputRef}
              id="import-findings-file"
              type="file"
              accept=".md,text/markdown"
              multiple
              onChange={onPick}
              disabled={busy}
              className="block w-full text-muted-foreground text-sm file:mr-3 file:rounded-md file:border file:border-input file:bg-background file:px-3 file:py-1.5 file:font-medium file:text-foreground file:text-sm hover:file:bg-accent"
            />
          </div>
          {files.length > 0 && (
            <p className="text-muted-foreground text-xs">
              {t("{count} file(s) selected: {files}", {
                count: files.length,
                files: files.map((f) => f.name).join(", "),
              })}
            </p>
          )}
          {companies.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="import-findings-company">{t("Company")}</Label>
              <select
                id="import-findings-company"
                value={companyId}
                onChange={(e) => setCompanyId(Number(e.target.value))}
                disabled={busy}
                className="block w-full rounded-md border border-input bg-background px-3 py-1.5 text-foreground text-sm"
              >
                <option value={0}>{t("No company")}</option>
                {companies.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
              <p className="text-muted-foreground text-xs">
                {t("Scope the imported findings to a company so they appear in its Findings view.")}
              </p>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            {t("Cancel")}
          </Button>
          <Button onClick={submit} disabled={!canSubmit}>
            {busy ? t("Importing…") : t("Import")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

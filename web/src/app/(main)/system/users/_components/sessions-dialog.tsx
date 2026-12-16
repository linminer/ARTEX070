"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { AdminUser, AdminUserSession } from "@/lib/types";

interface Props {
  // The user whose sessions to show; null keeps the dialog closed.
  readonly user: AdminUser | null;
  readonly onOpenChange: (open: boolean) => void;
}

// SessionsDialog lists a user's sign-in sessions and lets a manager revoke any
// of them. A revoked session cannot be used again; the user must sign in afresh.
export function SessionsDialog({ user, onOpenChange }: Props) {
  const [sessions, setSessions] = React.useState<AdminUserSession[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState<ReadonlySet<string>>(new Set());
  const userId = user?.id ?? null;

  React.useEffect(() => {
    if (userId == null) return;
    let live = true;
    setLoading(true);
    api
      .listUserSessions(userId)
      .then((s) => {
        if (live) setSessions(s);
      })
      .catch((e) => {
        if (live) toast.error(t("Failed to load sessions: {error}", { error: (e as Error).message }));
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [userId]);

  const revoke = (sid: string) => {
    if (userId == null) return;
    setBusy((prev) => new Set(prev).add(sid));
    api
      .revokeUserSession(userId, sid)
      .then(() => {
        setSessions((list) =>
          list.map((s) => (s.id === sid ? { ...s, active: false, revoked_at: new Date().toISOString() } : s)),
        );
        toast.success(t("Session revoked."));
      })
      .catch((e) => toast.error(t("Failed to revoke session: {error}", { error: (e as Error).message })))
      .finally(() =>
        setBusy((prev) => {
          const next = new Set(prev);
          next.delete(sid);
          return next;
        }),
      );
  };

  const name = user?.display_name || user?.username || "";

  return (
    <Dialog open={user != null} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("Sessions")}</DialogTitle>
          <DialogDescription>{t("Active and recent sessions for {name}.", { name })}</DialogDescription>
        </DialogHeader>
        {loading && <p className="py-4 text-center text-muted-foreground text-sm">{t("Loading…")}</p>}
        {!loading && sessions.length === 0 && (
          <p className="py-4 text-center text-muted-foreground text-sm">{t("No sessions.")}</p>
        )}
        {!loading && sessions.length > 0 && (
          <div className="max-h-[50vh] overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Status")}</TableHead>
                  <TableHead>{t("Client")}</TableHead>
                  <TableHead>{t("Last seen")}</TableHead>
                  <TableHead>{t("Expires")}</TableHead>
                  <TableHead className="text-right">{t("Actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sessions.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell>
                      {s.active ? (
                        <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                          {t("Active")}
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-muted-foreground">
                          {t("Revoked")}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="max-w-[260px]">
                      <div className="truncate text-sm" title={s.user_agent}>
                        {s.user_agent || "—"}
                      </div>
                      <div className="font-mono text-muted-foreground text-xs">{s.client_ip || "—"}</div>
                    </TableCell>
                    <TableCell className="text-muted-foreground text-sm">
                      {formatShortDateTime(s.last_seen_at, { empty: "—" })}
                    </TableCell>
                    <TableCell className="text-muted-foreground text-sm">
                      {formatShortDateTime(s.expires_at, { empty: "—" })}
                    </TableCell>
                    <TableCell className="text-right">
                      {s.active && (
                        <Button variant="outline" size="sm" disabled={busy.has(s.id)} onClick={() => revoke(s.id)}>
                          {t("Revoke")}
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

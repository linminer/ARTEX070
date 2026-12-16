"use client";

import * as React from "react";

import { KeyRound, MonitorSmartphone, UserPlus } from "lucide-react";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { canManageSecuritySettings } from "@/lib/capabilities";
import { formatShortDateTime } from "@/lib/format";
import type { AdminUser } from "@/lib/types";

import { CreateUserDialog } from "./_components/create-user-dialog";
import { ResetPasswordDialog } from "./_components/reset-password-dialog";
import { SessionsDialog } from "./_components/sessions-dialog";

function errMsg(e: unknown): string {
  return (e as Error).message;
}

// RoleBadge / role label. Two tiers only (migration 0041).
function roleLabel(role: string): string {
  return role === "manager" ? t("Manager") : t("Operator");
}

export default function UsersPage() {
  const currentUser = useCurrentUser();
  const canManage = canManageSecuritySettings(currentUser);

  const [users, setUsers] = React.useState<AdminUser[]>([]);
  const [loading, setLoading] = React.useState(canManage);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [pwTarget, setPwTarget] = React.useState<AdminUser | null>(null);
  const [sessTarget, setSessTarget] = React.useState<AdminUser | null>(null);
  const [disableTarget, setDisableTarget] = React.useState<AdminUser | null>(null);
  // Rows with a mutation in flight, so their controls disable without blocking the page.
  const [busy, setBusy] = React.useState<ReadonlySet<number>>(new Set());

  const reload = React.useCallback(() => {
    if (!canManage) return;
    setLoading(true);
    api
      .listUsers()
      .then(setUsers)
      .catch((e) => toast.error(t("Failed to load users: {error}", { error: errMsg(e) })))
      .finally(() => setLoading(false));
  }, [canManage]);

  React.useEffect(() => {
    reload();
  }, [reload]);

  const withBusy = React.useCallback(async (id: number, fn: () => Promise<void>) => {
    setBusy((prev) => new Set(prev).add(id));
    try {
      await fn();
    } finally {
      setBusy((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  }, []);

  // isSelf: a manager may not demote or disable their own account; the controls
  // are disabled for the signed-in user's row (the server enforces it too).
  const isSelf = React.useCallback(
    (u: AdminUser) => u.username.toLowerCase() === currentUser.username.toLowerCase(),
    [currentUser.username],
  );

  const changeRole = (u: AdminUser, role: string) => {
    if (role === u.role) return;
    void withBusy(u.id, async () => {
      try {
        const updated = await api.updateUser(u.id, { role });
        setUsers((list) => list.map((x) => (x.id === u.id ? updated : x)));
        toast.success(t("Role updated."));
      } catch (e) {
        toast.error(t("Failed to update role: {error}", { error: errMsg(e) }));
      }
    });
  };

  const setDisabled = (u: AdminUser, disabled: boolean) => {
    void withBusy(u.id, async () => {
      try {
        const updated = await api.updateUser(u.id, { disabled });
        setUsers((list) => list.map((x) => (x.id === u.id ? updated : x)));
        toast.success(disabled ? t("User disabled.") : t("User enabled."));
      } catch (e) {
        toast.error(t("Failed to update user: {error}", { error: errMsg(e) }));
      }
    });
  };

  if (!canManage) {
    return (
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <PageHeading />
        <Card>
          <CardContent className="py-6">
            <p className="text-muted-foreground text-sm">{t("Only a manager can manage users.")}</p>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-4">
        <PageHeading />
        <Button onClick={() => setCreateOpen(true)} className="shrink-0">
          <UserPlus className="size-4" />
          {t("Add user")}
        </Button>
      </div>

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("User")}</TableHead>
                <TableHead>{t("Role")}</TableHead>
                <TableHead>{t("Source")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <TableHead>{t("Last sign-in")}</TableHead>
                <TableHead className="text-right">{t("Actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-muted-foreground text-sm">
                    {t("Loading…")}
                  </TableCell>
                </TableRow>
              )}
              {!loading && users.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-muted-foreground text-sm">
                    {t("No users yet.")}
                  </TableCell>
                </TableRow>
              )}
              {!loading &&
                users.length > 0 &&
                users.map((u) => {
                  const self = isSelf(u);
                  const disabled = u.disabled_at != null;
                  const rowBusy = busy.has(u.id);
                  const local = u.source === "local";
                  return (
                    <TableRow key={u.id} className={disabled ? "opacity-60" : undefined}>
                      <TableCell>
                        <div className="flex flex-col">
                          <span className="flex items-center gap-2 font-medium">
                            {u.display_name || u.username}
                            {self && <Badge variant="outline">{t("You")}</Badge>}
                            {u.is_break_glass && <Badge variant="secondary">{t("Break-glass")}</Badge>}
                          </span>
                          <span className="text-muted-foreground text-xs">@{u.username}</span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Select value={u.role} onValueChange={(v) => changeRole(u, v)} disabled={self || rowBusy}>
                          <SelectTrigger className="h-8 w-[130px]">
                            <SelectValue>{roleLabel(u.role)}</SelectValue>
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="operator">{t("Operator")}</SelectItem>
                            <SelectItem value="manager">{t("Manager")}</SelectItem>
                          </SelectContent>
                        </Select>
                      </TableCell>
                      <TableCell className="text-muted-foreground text-sm uppercase">{u.source}</TableCell>
                      <TableCell>
                        {disabled ? (
                          <Badge variant="outline" className="text-muted-foreground">
                            {t("Disabled")}
                          </Badge>
                        ) : (
                          <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                            {t("Active")}
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-muted-foreground text-sm">
                        {formatShortDateTime(u.last_login_at, { empty: t("Never") })}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          {local && (
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => setPwTarget(u)}
                              title={t("Reset password")}
                            >
                              <KeyRound className="size-4" />
                            </Button>
                          )}
                          <Button variant="ghost" size="sm" onClick={() => setSessTarget(u)} title={t("Sessions")}>
                            <MonitorSmartphone className="size-4" />
                          </Button>
                          {disabled ? (
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={rowBusy}
                              onClick={() => setDisabled(u, false)}
                            >
                              {t("Enable")}
                            </Button>
                          ) : (
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={self || rowBusy}
                              onClick={() => setDisableTarget(u)}
                            >
                              {t("Disable")}
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <CreateUserDialog open={createOpen} onOpenChange={setCreateOpen} onCreated={reload} />
      <ResetPasswordDialog user={pwTarget} onOpenChange={(o) => !o && setPwTarget(null)} />
      <SessionsDialog user={sessTarget} onOpenChange={(o) => !o && setSessTarget(null)} />

      <AlertDialog open={disableTarget != null} onOpenChange={(o) => !o && setDisableTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("Disable {name}?", { name: disableTarget?.display_name || disableTarget?.username || "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("They are signed out immediately and cannot sign in until re-enabled.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (disableTarget) setDisabled(disableTarget, true);
                setDisableTarget(null);
              }}
            >
              {t("Disable")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function PageHeading() {
  return (
    <div>
      <h1 className="font-semibold text-xl tracking-tight">{t("Users")}</h1>
      <p className="text-muted-foreground text-sm">
        {t(
          "Create, disable, and assign roles to the people who can sign in. Local accounts use a password; single sign-on accounts are provisioned automatically on first sign-in.",
        )}
      </p>
    </div>
  );
}

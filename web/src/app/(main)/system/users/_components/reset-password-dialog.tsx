"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AdminUser } from "@/lib/types";

interface Props {
  // The user whose password to reset; null keeps the dialog closed.
  readonly user: AdminUser | null;
  readonly onOpenChange: (open: boolean) => void;
}

// ResetPasswordDialog sets a new password for a local user. The server signs the
// user out of every existing session on success.
export function ResetPasswordDialog({ user, onOpenChange }: Props) {
  const [password, setPassword] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (user) setPassword("");
  }, [user]);

  const submit = () => {
    if (!user) return;
    setSaving(true);
    api
      .setUserPassword(user.id, password)
      .then(() => {
        toast.success(t("Password updated."));
        onOpenChange(false);
      })
      .catch((e) => toast.error(t("Failed to set password: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  const name = user?.display_name || user?.username || "";

  return (
    <Dialog open={user != null} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{t("Reset password")}</DialogTitle>
          <DialogDescription>
            {t("Set a new password for {name}. Their existing sessions are signed out.", { name })}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="reset-password">{t("New password")}</Label>
          <Input
            id="reset-password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            {t("Cancel")}
          </Button>
          <Button onClick={submit} disabled={password === "" || saving}>
            {saving ? t("Saving…") : t("Save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

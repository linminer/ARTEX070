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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";

interface Props {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly onCreated: () => void;
}

const EMPTY = { username: "", display_name: "", email: "", password: "", role: "operator" };

// CreateUserDialog creates a local (password) account. The server validates the
// password to the same rules as first-run setup; errors surface as a toast.
export function CreateUserDialog({ open, onOpenChange, onCreated }: Props) {
  const [form, setForm] = React.useState(EMPTY);
  const [saving, setSaving] = React.useState(false);

  // Reset the form whenever the dialog opens, so a reopen never shows stale input.
  React.useEffect(() => {
    if (open) setForm(EMPTY);
  }, [open]);

  const set = (p: Partial<typeof form>) => setForm((f) => ({ ...f, ...p }));

  const submit = () => {
    setSaving(true);
    api
      .createUser({
        username: form.username.trim(),
        display_name: form.display_name.trim(),
        email: form.email.trim(),
        password: form.password,
        role: form.role,
      })
      .then(() => {
        toast.success(t("User created."));
        onOpenChange(false);
        onCreated();
      })
      .catch((e) => toast.error(t("Failed to create user: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  const canSubmit = form.username.trim() !== "" && form.password !== "" && !saving;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("Add user")}</DialogTitle>
          <DialogDescription>{t("Create a local account that signs in with a password.")}</DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-username">{t("Username")}</Label>
            <Input
              id="new-username"
              value={form.username}
              onChange={(e) => set({ username: e.target.value })}
              autoComplete="off"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-display">{t("Display name")}</Label>
            <Input id="new-display" value={form.display_name} onChange={(e) => set({ display_name: e.target.value })} />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-email">{t("Email (optional)")}</Label>
            <Input
              id="new-email"
              type="email"
              value={form.email}
              onChange={(e) => set({ email: e.target.value })}
              autoComplete="off"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-password">{t("Password")}</Label>
            <Input
              id="new-password"
              type="password"
              value={form.password}
              onChange={(e) => set({ password: e.target.value })}
              autoComplete="new-password"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-role">{t("Role")}</Label>
            <Select value={form.role} onValueChange={(v) => set({ role: v })}>
              <SelectTrigger id="new-role">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="operator">{t("Operator")}</SelectItem>
                <SelectItem value="manager">{t("Manager")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            {t("Cancel")}
          </Button>
          <Button onClick={submit} disabled={!canSubmit}>
            {saving ? t("Creating…") : t("Create")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

import { t } from "@/i18n";

// Finding-category taxonomy for the UI. Mirrors db/finding_categories.go
// (FindingCategoryList): the `key` values MUST match the backend keys returned in a
// finding's `categories`, while the labels are translated here. Keep the two in sync
// when adding or renaming a category. Auto-detection itself lives server-side; this is
// only the display (badge + filter) metadata.
export interface FindingCategoryMeta {
  key: string;
  label: string;
  /** Tailwind classes for the outline badge, light + dark. */
  badgeClass: string;
}

export const FINDING_CATEGORIES: FindingCategoryMeta[] = [
  { key: "rce", label: t("Remote code execution"), badgeClass: "border-red-500/40 text-red-600 dark:text-red-400" },
  { key: "pivot", label: t("Pivot"), badgeClass: "border-violet-500/40 text-violet-600 dark:text-violet-400" },
  {
    key: "working_credentials",
    label: t("Working credentials"),
    badgeClass: "border-amber-500/40 text-amber-600 dark:text-amber-400",
  },
  {
    key: "secret_exposure",
    label: t("Exposed secret"),
    badgeClass: "border-fuchsia-500/40 text-fuchsia-600 dark:text-fuchsia-400",
  },
  {
    key: "data_exposure",
    label: t("Exposed data"),
    badgeClass: "border-teal-500/40 text-teal-600 dark:text-teal-400",
  },
  {
    key: "exfiltration",
    label: t("Data exfiltration"),
    badgeClass: "border-rose-500/40 text-rose-600 dark:text-rose-400",
  },
  {
    key: "misconfiguration",
    label: t("Misconfiguration"),
    badgeClass: "border-sky-500/40 text-sky-600 dark:text-sky-400",
  },
];

const byKey = new Map(FINDING_CATEGORIES.map((c) => [c.key, c]));

// findingCategoryLabel maps a backend category key to its translated label, falling
// back to the raw key so an unknown key (e.g. added server-side before the UI knows it)
// still renders something sensible.
export const findingCategoryLabel = (key: string): string => byKey.get(key)?.label ?? key;

export const findingCategoryBadgeClass = (key: string): string => byKey.get(key)?.badgeClass ?? "";

// Affected-party taxonomy: whose asset/secret a finding concerns. Mirrors the backend
// `affected_party` field ("self" = FADV-owned, "external" = a customer/outside vendor,
// "unknown" = undecided default). Used for the list filter, the bulk-tag action and the row badge.
export type AffectedParty = "self" | "external" | "unknown";

// Options offered in the filter/bulk dropdowns (excludes the "all" sentinel the filter adds itself).
export const AFFECTED_PARTIES: AffectedParty[] = ["self", "external", "unknown"];

export const affectedPartyLabel = (party: AffectedParty): string => {
  switch (party) {
    case "self":
      return t("Self");
    case "external":
      return t("External");
    default:
      return t("Unknown");
  }
};

// Tailwind outline-badge classes (light + dark), matching the category badge convention.
// "unknown" renders no badge, so it has no class.
const AFFECTED_PARTY_BADGE_CLASS: Record<AffectedParty, string> = {
  external: "border-orange-500/40 text-orange-600 dark:text-orange-400",
  self: "border-slate-500/40 text-slate-600 dark:text-slate-400",
  unknown: "",
};

export const affectedPartyBadgeClass = (party: AffectedParty): string => AFFECTED_PARTY_BADGE_CLASS[party] ?? "";

import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ChartColumnBig,
  ClipboardList,
  DatabaseBackup,
  FolderOpen,
  FolderSync,
  Globe,
  Layers,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radio,
  RotateCcw,
  ScrollText,
  Send,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Users,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: t("Overview"),
    items: [
      { id: "dashboard", title: t("Dashboard"), url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: t("Chat"), url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: t("Engagements"),
    items: [
      { id: "tasks", title: t("Tasks"), url: "/function/tasks", icon: Target },
      { id: "retesting", title: t("Retesting"), url: "/function/retesting", icon: RotateCcw },
      { id: "findings", title: t("Findings"), url: "/function/findings", icon: Bug },
      { id: "remediation", title: t("Remediation"), url: "/function/remediation", icon: Wrench },
      { id: "attack-paths", title: t("Attack Paths"), url: "/function/attack-paths", icon: ShieldAlert },
      { id: "clusters", title: t("Clusters"), url: "/function/clusters", icon: Layers },
      { id: "reporting", title: t("Reporting"), url: "/function/reporting", icon: ChartColumnBig },
      { id: "assets", title: t("Assets"), url: "/function/assets", icon: Network },
      { id: "sync", title: t("Asset Sync"), url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: t("Workspace"), url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 3,
    label: t("Evidence"),
    items: [
      { id: "traffic", title: t("Traffic"), url: "/function/traffic", icon: Activity },
      { id: "browser", title: t("Browser"), url: "/function/browser", icon: Globe },
      { id: "commands", title: t("Tool Execution"), url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: t("LLM Recording"), url: "/function/llm-records", icon: Radio },
    ],
  },
  {
    id: 4,
    label: t("AI & Tools"),
    items: [
      { id: "llm", title: t("LLM"), url: "/system/llm", icon: Brain },
      { id: "agents", title: t("Agent"), url: "/system/agents", icon: Bot },
      { id: "skills", title: t("Skill"), url: "/system/skills", icon: Sparkles },
      { id: "tools", title: t("Tools"), url: "/system/tools", icon: Wrench },
      { id: "mcp", title: t("MCP"), url: "/system/mcp", icon: Plug },
    ],
  },
  {
    id: 5,
    label: t("Guardrails"),
    items: [
      { id: "intercept", title: t("Interception Rules"), url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: t("Asset Interception"), url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: t("Approval Records"), url: "/system/intercept/approvals", icon: ClipboardList },
    ],
  },
  {
    id: 6,
    label: t("Administration"),
    items: [
      { id: "notify", title: t("Notifications"), url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: t("Chat bot"), url: "/system/chat-bridge", icon: Send },
      { id: "logs", title: t("Logs"), url: "/system/logs", icon: ScrollText },
      { id: "backup", title: t("Backup & Restore"), url: "/system/backup", icon: DatabaseBackup },
      { id: "users", title: t("Users"), url: "/system/users", icon: Users },
      { id: "settings", title: t("System Settings"), url: "/system/settings", icon: Settings2 },
    ],
  },
];

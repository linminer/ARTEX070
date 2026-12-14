"use client";

import * as React from "react";

import { ChartColumnBigIcon, DownloadIcon, ImageDownIcon, InfoIcon } from "lucide-react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  type ChartConfig,
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { Skeleton } from "@/components/ui/skeleton";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type { ReportingOverview } from "@/lib/types";

// Lookback windows the range selector offers.
const RANGES: { days: number; label: string }[] = [
  { days: 30, label: t("30 days") },
  { days: 90, label: t("90 days") },
  { days: 180, label: t("180 days") },
  { days: 365, label: t("1 year") },
];

// Severity colours, aligned with the app's severity palette (critical→low).
const SEV_COLORS = {
  critical: "hsl(0 72% 51%)",
  high: "hsl(25 95% 53%)",
  medium: "hsl(45 93% 47%)",
  low: "hsl(217 91% 60%)",
  unknown: "hsl(220 9% 60%)",
} as const;

const severityChartConfig = {
  critical: { label: t("Critical"), color: SEV_COLORS.critical },
  high: { label: t("High"), color: SEV_COLORS.high },
  medium: { label: t("Medium"), color: SEV_COLORS.medium },
  low: { label: t("Low"), color: SEV_COLORS.low },
  unknown: { label: t("Unknown"), color: SEV_COLORS.unknown },
} satisfies ChartConfig;

const flowChartConfig = {
  discovered: { label: t("Discovered"), color: "hsl(217 91% 60%)" },
  resolved: { label: t("Resolved"), color: "hsl(160 60% 45%)" },
  fixed: { label: t("Fixed"), color: "hsl(175 60% 42%)" },
} satisfies ChartConfig;

const mttrChartConfig = {
  mean_hours: { label: t("Mean time to resolve"), color: "hsl(263 70% 60%)" },
} satisfies ChartConfig;

const retestChartConfig = {
  reproduced: { label: t("Still reproducible"), color: "hsl(0 72% 51%)" },
  fixed: { label: t("Fixed"), color: "hsl(160 60% 45%)" },
  inconclusive: { label: t("Inconclusive"), color: "hsl(220 9% 60%)" },
} satisfies ChartConfig;

// formatBucketLabel renders a bucket's start date compactly for an axis tick.
function formatBucketLabel(iso: string, bucket: string): string {
  const d = new Date(iso);
  if (bucket === "month") return d.toLocaleDateString(intlLocale, { month: "short", year: "2-digit" });
  return d.toLocaleDateString(intlLocale, { month: "short", day: "numeric" });
}

// formatHours renders a duration in hours as "Xd Yh" / "Xh" / "<1h".
function formatHours(h: number | undefined | null): string {
  if (h == null || !Number.isFinite(h) || h <= 0) return "—";
  if (h < 1) return t("<1h");
  const days = Math.floor(h / 24);
  const hours = Math.round(h % 24);
  if (days > 0) return t("{days}d {hours}h", { days, hours });
  return t("{hours}h", { hours });
}

// downloadBlob triggers a client-side file download.
function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// csvCell quotes a CSV field when it contains a comma, quote or newline.
function csvCell(v: string | number): string {
  const s = String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

// buildCsv flattens every per-bucket series into one wide table keyed by bucket.
function buildCsv(ov: ReportingOverview): string {
  const header = [
    "bucket",
    "discovered_critical",
    "discovered_high",
    "discovered_medium",
    "discovered_low",
    "discovered_unknown",
    "resolved",
    "fixed",
    "backlog_critical",
    "backlog_high",
    "backlog_medium",
    "backlog_low",
    "backlog_unknown",
    "mttr_mean_hours",
    "mttr_count",
    "retest_reproduced",
    "retest_fixed",
    "retest_inconclusive",
  ];
  const rows = ov.discovered.map((d, i) => {
    const res = ov.resolutions[i];
    const bl = ov.backlog[i];
    const m = ov.mttr_trend[i];
    const rt = ov.retests[i];
    return [
      d.bucket,
      d.critical,
      d.high,
      d.medium,
      d.low,
      d.unknown,
      res?.resolved ?? 0,
      res?.fixed ?? 0,
      bl?.critical ?? 0,
      bl?.high ?? 0,
      bl?.medium ?? 0,
      bl?.low ?? 0,
      bl?.unknown ?? 0,
      m?.mean_hours ? m.mean_hours.toFixed(2) : "",
      m?.count ?? 0,
      rt?.reproduced ?? 0,
      rt?.fixed ?? 0,
      rt?.inconclusive ?? 0,
    ]
      .map(csvCell)
      .join(",");
  });
  return [header.join(","), ...rows].join("\n");
}

// chartSvgToPng serializes a rendered chart <svg> to a PNG blob, inlining the
// computed fill/stroke/font on every node so the CSS-variable colours survive the
// export (they are defined on the container, not on the SVG elements themselves).
async function chartSvgToPng(container: HTMLElement, scale = 2): Promise<Blob | null> {
  const svg = container.querySelector("svg");
  if (!svg) return null;
  const clone = svg.cloneNode(true) as SVGSVGElement;
  const srcNodes = svg.querySelectorAll("*");
  const dstNodes = clone.querySelectorAll("*");
  for (let i = 0; i < srcNodes.length; i++) {
    const cs = getComputedStyle(srcNodes[i]);
    const dst = dstNodes[i] as SVGElement;
    for (const prop of ["fill", "stroke", "stroke-width", "opacity", "font-size", "font-family", "font-weight"]) {
      const val = cs.getPropertyValue(prop);
      if (val) dst.style.setProperty(prop, val);
    }
  }
  const rect = svg.getBoundingClientRect();
  const width = Math.max(1, Math.round(rect.width));
  const height = Math.max(1, Math.round(rect.height));
  clone.setAttribute("width", String(width));
  clone.setAttribute("height", String(height));
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  const xml = new XMLSerializer().serializeToString(clone);
  const svgUrl = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(xml)}`;
  const img = new Image();
  img.width = width;
  img.height = height;
  await new Promise<void>((resolve, reject) => {
    img.onload = () => resolve();
    img.onerror = () => reject(new Error("image load failed"));
    img.src = svgUrl;
  });
  const canvas = document.createElement("canvas");
  canvas.width = width * scale;
  canvas.height = height * scale;
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  // White background so the PNG reads on any surface (charts are transparent).
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.scale(scale, scale);
  ctx.drawImage(img, 0, 0, width, height);
  return await new Promise<Blob | null>((resolve) => canvas.toBlob((b) => resolve(b), "image/png"));
}

// ChartCard wraps a titled chart with a PNG-export button.
function ChartCard({
  title,
  subtitle,
  filename,
  children,
}: {
  title: string;
  subtitle?: string;
  filename: string;
  children: React.ReactNode;
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  const [busy, setBusy] = React.useState(false);
  const exportPng = React.useCallback(async () => {
    if (!ref.current || busy) return;
    setBusy(true);
    try {
      const blob = await chartSvgToPng(ref.current);
      if (blob) downloadBlob(filename, blob);
    } finally {
      setBusy(false);
    }
  }, [busy, filename]);
  return (
    <Card className="flex min-w-0 flex-col gap-3 p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="font-medium text-sm">{title}</h2>
          {subtitle ? <p className="text-muted-foreground text-xs">{subtitle}</p> : null}
        </div>
        <Button
          variant="ghost"
          size="icon"
          className="size-7 shrink-0 text-muted-foreground"
          onClick={() => void exportPng()}
          disabled={busy}
          aria-label={t("Download this chart as a PNG image")}
          title={t("Download as PNG")}
        >
          <ImageDownIcon className="size-4" />
        </Button>
      </div>
      <div ref={ref}>{children}</div>
    </Card>
  );
}

// KpiCard is one headline metric.
function KpiCard({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <Card className="flex flex-col gap-1 p-4">
      <span className="text-muted-foreground text-xs">{label}</span>
      <span className="font-semibold text-2xl tabular-nums tracking-tight">{value}</span>
      {hint ? <span className="text-muted-foreground text-xs">{hint}</span> : null}
    </Card>
  );
}

export default function ReportingPage() {
  const [days, setDays] = React.useState(90);
  const [data, setData] = React.useState<ReportingOverview | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let disposed = false;
    setLoading(true);
    api
      .reportingOverview({ days })
      .then((ov) => {
        if (disposed) return;
        setData(ov);
        setError(null);
      })
      .catch((e) => {
        if (!disposed) setError((e as Error).message);
      })
      .finally(() => {
        if (!disposed) setLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, [days]);

  const bucket = data?.bucket ?? "week";

  // Flow series: discovered total vs resolved+fixed per bucket.
  const flowData = React.useMemo(() => {
    if (!data) return [];
    return data.discovered.map((d, i) => ({
      bucket: d.bucket,
      discovered: d.critical + d.high + d.medium + d.low + d.unknown,
      resolved: data.resolutions[i]?.resolved ?? 0,
      fixed: data.resolutions[i]?.fixed ?? 0,
    }));
  }, [data]);

  // Status distribution (current snapshot) as a small sorted list for a bar chart.
  const statusData = React.useMemo(() => {
    if (!data) return [];
    return Object.entries(data.status_distribution)
      .map(([status, count]) => ({ status, label: statusLabel(status), count }))
      .sort((a, b) => b.count - a.count);
  }, [data]);

  const exportCsv = React.useCallback(() => {
    if (!data) return;
    const csv = buildCsv(data);
    const stamp = new Date().toISOString().slice(0, 10);
    downloadBlob(`artex-reporting-${days}d-${stamp}.csv`, new Blob([csv], { type: "text/csv;charset=utf-8" }));
  }, [data, days]);

  const trackingNote = React.useMemo(() => {
    if (!data?.tracking_since) return null;
    const since = new Date(data.tracking_since);
    const rangeStart = new Date(data.range_start);
    if (since <= rangeStart) return null; // tracking covers the whole window
    return t(
      "Resolution, backlog and MTTR trends are tracked from {date} onward; earlier history is not reconstructable, so the start of this window reflects discovery only.",
      { date: since.toLocaleDateString(intlLocale, { year: "numeric", month: "short", day: "numeric" }) },
    );
  }, [data]);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto">
      <div className="flex items-center gap-2">
        <ChartColumnBigIcon className="size-5 text-muted-foreground" />
        <h1 className="font-semibold text-xl tracking-tight">{t("Reporting")}</h1>
      </div>
      <p className="text-muted-foreground text-sm">
        {t("Findings and fixes over time — discovery, remediation, backlog and retest outcomes across all tasks.")}
      </p>

      <div className="flex flex-wrap items-center gap-2">
        {RANGES.map((r) => (
          <Button
            key={r.days}
            variant={days === r.days ? "secondary" : "ghost"}
            size="sm"
            aria-pressed={days === r.days}
            onClick={() => setDays(r.days)}
          >
            {r.label}
          </Button>
        ))}
        <div className="ml-auto flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={exportCsv} disabled={!data}>
            <DownloadIcon /> {t("Export CSV")}
          </Button>
        </div>
      </div>

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{t("Failed to load reporting data: {error}", { error })}</AlertDescription>
        </Alert>
      ) : null}

      {trackingNote ? (
        <Alert>
          <InfoIcon className="size-4" />
          <AlertDescription>{trackingNote}</AlertDescription>
        </Alert>
      ) : null}

      {loading && !data ? (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {["k1", "k2", "k3", "k4"].map((k) => (
            <Skeleton key={k} className="h-24 w-full" />
          ))}
        </div>
      ) : null}

      {data ? (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <KpiCard
              label={t("Open findings")}
              value={String(data.open_findings)}
              hint={t("{critical} critical · {high} high", {
                critical: data.open_by_severity.critical,
                high: data.open_by_severity.high,
              })}
            />
            <KpiCard label={t("Discovered (this range)")} value={String(data.discovered_in_range)} />
            <KpiCard
              label={t("Resolved (this range)")}
              value={String(data.resolved_in_range)}
              hint={t("{fixed} fixed", { fixed: data.fixed_in_range })}
            />
            <KpiCard label={t("Mean time to resolve")} value={formatHours(data.mttr_hours)} />
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <ChartCard
              title={t("Discovered vs. resolved")}
              subtitle={t("New findings against remediations, per {bucket}", { bucket: bucketWord(bucket) })}
              filename="artex-discovered-vs-resolved.png"
            >
              <ChartContainer config={flowChartConfig} className="h-[240px] w-full">
                <AreaChart data={flowData} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tickLine={false}
                    axisLine={false}
                    tickMargin={8}
                    minTickGap={24}
                    tickFormatter={(v) => formatBucketLabel(v, bucket)}
                  />
                  <YAxis tickLine={false} axisLine={false} width={28} allowDecimals={false} />
                  <ChartTooltip
                    content={<ChartTooltipContent labelFormatter={(v) => formatBucketLabel(String(v), bucket)} />}
                  />
                  <ChartLegend content={<ChartLegendContent />} />
                  <Area
                    dataKey="discovered"
                    type="monotone"
                    stroke="var(--color-discovered)"
                    fill="var(--color-discovered)"
                    fillOpacity={0.15}
                  />
                  <Area
                    dataKey="resolved"
                    type="monotone"
                    stroke="var(--color-resolved)"
                    fill="var(--color-resolved)"
                    fillOpacity={0.15}
                  />
                  <Area
                    dataKey="fixed"
                    type="monotone"
                    stroke="var(--color-fixed)"
                    fill="var(--color-fixed)"
                    fillOpacity={0.1}
                  />
                </AreaChart>
              </ChartContainer>
            </ChartCard>

            <ChartCard
              title={t("Open backlog by severity")}
              subtitle={t("Unresolved findings at the end of each {bucket}", { bucket: bucketWord(bucket) })}
              filename="artex-backlog-by-severity.png"
            >
              <ChartContainer config={severityChartConfig} className="h-[240px] w-full">
                <AreaChart data={data.backlog} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tickLine={false}
                    axisLine={false}
                    tickMargin={8}
                    minTickGap={24}
                    tickFormatter={(v) => formatBucketLabel(v, bucket)}
                  />
                  <YAxis tickLine={false} axisLine={false} width={28} allowDecimals={false} />
                  <ChartTooltip
                    content={<ChartTooltipContent labelFormatter={(v) => formatBucketLabel(String(v), bucket)} />}
                  />
                  <ChartLegend content={<ChartLegendContent />} />
                  <Area
                    dataKey="critical"
                    stackId="s"
                    type="monotone"
                    stroke="var(--color-critical)"
                    fill="var(--color-critical)"
                    fillOpacity={0.5}
                  />
                  <Area
                    dataKey="high"
                    stackId="s"
                    type="monotone"
                    stroke="var(--color-high)"
                    fill="var(--color-high)"
                    fillOpacity={0.5}
                  />
                  <Area
                    dataKey="medium"
                    stackId="s"
                    type="monotone"
                    stroke="var(--color-medium)"
                    fill="var(--color-medium)"
                    fillOpacity={0.5}
                  />
                  <Area
                    dataKey="low"
                    stackId="s"
                    type="monotone"
                    stroke="var(--color-low)"
                    fill="var(--color-low)"
                    fillOpacity={0.5}
                  />
                </AreaChart>
              </ChartContainer>
            </ChartCard>

            <ChartCard
              title={t("Findings discovered by severity")}
              subtitle={t("New findings per {bucket}", { bucket: bucketWord(bucket) })}
              filename="artex-discovered-by-severity.png"
            >
              <ChartContainer config={severityChartConfig} className="h-[240px] w-full">
                <BarChart data={data.discovered} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} maxBarSize={36}>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tickLine={false}
                    axisLine={false}
                    tickMargin={8}
                    minTickGap={24}
                    tickFormatter={(v) => formatBucketLabel(v, bucket)}
                  />
                  <YAxis tickLine={false} axisLine={false} width={28} allowDecimals={false} />
                  <ChartTooltip
                    content={<ChartTooltipContent labelFormatter={(v) => formatBucketLabel(String(v), bucket)} />}
                  />
                  <ChartLegend content={<ChartLegendContent />} />
                  <Bar dataKey="critical" stackId="s" fill="var(--color-critical)" />
                  <Bar dataKey="high" stackId="s" fill="var(--color-high)" />
                  <Bar dataKey="medium" stackId="s" fill="var(--color-medium)" />
                  <Bar dataKey="low" stackId="s" fill="var(--color-low)" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ChartContainer>
            </ChartCard>

            <ChartCard
              title={t("Retest outcomes")}
              subtitle={t("Completed retests per {bucket}", { bucket: bucketWord(bucket) })}
              filename="artex-retest-outcomes.png"
            >
              <ChartContainer config={retestChartConfig} className="h-[240px] w-full">
                <BarChart data={data.retests} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} maxBarSize={36}>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tickLine={false}
                    axisLine={false}
                    tickMargin={8}
                    minTickGap={24}
                    tickFormatter={(v) => formatBucketLabel(v, bucket)}
                  />
                  <YAxis tickLine={false} axisLine={false} width={28} allowDecimals={false} />
                  <ChartTooltip
                    content={<ChartTooltipContent labelFormatter={(v) => formatBucketLabel(String(v), bucket)} />}
                  />
                  <ChartLegend content={<ChartLegendContent />} />
                  <Bar dataKey="reproduced" stackId="s" fill="var(--color-reproduced)" />
                  <Bar dataKey="fixed" stackId="s" fill="var(--color-fixed)" />
                  <Bar dataKey="inconclusive" stackId="s" fill="var(--color-inconclusive)" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ChartContainer>
            </ChartCard>

            <ChartCard
              title={t("Mean time to resolve")}
              subtitle={t("Average time from discovery to resolved, per {bucket}", { bucket: bucketWord(bucket) })}
              filename="artex-mttr-trend.png"
            >
              <ChartContainer config={mttrChartConfig} className="h-[240px] w-full">
                <LineChart data={data.mttr_trend} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tickLine={false}
                    axisLine={false}
                    tickMargin={8}
                    minTickGap={24}
                    tickFormatter={(v) => formatBucketLabel(v, bucket)}
                  />
                  <YAxis
                    tickLine={false}
                    axisLine={false}
                    width={40}
                    tickFormatter={(v) => `${Math.round(Number(v) / 24)}d`}
                  />
                  <ChartTooltip
                    content={
                      <ChartTooltipContent
                        labelFormatter={(v) => formatBucketLabel(String(v), bucket)}
                        formatter={(value) => formatHours(Number(value))}
                      />
                    }
                  />
                  <Line
                    dataKey="mean_hours"
                    type="monotone"
                    stroke="var(--color-mean_hours)"
                    strokeWidth={2}
                    dot={false}
                    connectNulls
                  />
                </LineChart>
              </ChartContainer>
            </ChartCard>

            <ChartCard
              title={t("Current status distribution")}
              subtitle={t("All findings by their current disposition")}
              filename="artex-status-distribution.png"
            >
              <ChartContainer
                config={{ count: { label: t("Findings"), color: "hsl(217 91% 60%)" } }}
                className="h-[240px] w-full"
              >
                <BarChart data={statusData} layout="vertical" margin={{ top: 4, right: 12, bottom: 4, left: 8 }}>
                  <CartesianGrid horizontal={false} />
                  <XAxis type="number" tickLine={false} axisLine={false} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="label"
                    tickLine={false}
                    axisLine={false}
                    width={110}
                    tick={{ fontSize: 11 }}
                  />
                  <ChartTooltip content={<ChartTooltipContent />} />
                  <Bar dataKey="count" fill="var(--color-count)" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ChartContainer>
            </ChartCard>
          </div>
        </>
      ) : null}
    </div>
  );
}

// bucketWord renders the bucket granularity as a singular noun for subtitles.
function bucketWord(bucket: string): string {
  switch (bucket) {
    case "day":
      return t("day");
    case "month":
      return t("month");
    default:
      return t("week");
  }
}

// statusLabel maps a finding status id to a readable label for the distribution chart.
function statusLabel(status: string): string {
  const labels: Record<string, string> = {
    pending: t("Pending"),
    in_progress: t("In progress"),
    confirmed: t("Confirmed"),
    resolved: t("Resolved"),
    fixed: t("Fixed"),
    false_positive: t("False positive"),
    ignored: t("Ignored"),
    duplicate: t("Duplicate"),
    risk_accepted: t("Risk accepted"),
  };
  return labels[status] ?? status;
}

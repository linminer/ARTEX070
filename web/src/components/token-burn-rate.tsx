"use client";

import * as React from "react";

import { ZapIcon } from "lucide-react";

import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatTokens } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import type { TokenRate } from "@/lib/types";
import { cn } from "@/lib/utils";

// Polls the live token burn rate. One immediate read, then a visibility-aware poll
// (pauses while the tab is hidden). Transient failures keep the last good reading.
function useTokenRate(): TokenRate | null {
  const [rate, setRate] = React.useState<TokenRate | null>(null);
  React.useEffect(() => {
    let disposed = false;
    const read = async () => {
      try {
        const r = await api.tokenRate();
        if (!disposed) setRate(r);
      } catch {
        // transient — keep the last reading
      }
    };
    void read();
    const stop = setVisibleInterval(read, 5000);
    return () => {
      disposed = true;
      stop();
    };
  }, []);
  return rate;
}

// Sparkline draws the burn-rate series as a small inline SVG (no chart lib).
function Sparkline({ series, className }: { series: TokenRate["series"]; className?: string }) {
  const w = 120;
  const h = 28;
  if (series.length < 2) return <svg viewBox={`0 0 ${w} ${h}`} className={className} aria-hidden="true" />;
  const max = Math.max(1, ...series.map((b) => b.tokens_per_s));
  const step = w / (series.length - 1);
  const points = series
    .map((b, i) => `${(i * step).toFixed(1)},${(h - (b.tokens_per_s / max) * h).toFixed(1)}`)
    .join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className={className} preserveAspectRatio="none" aria-hidden="true">
      <polyline
        points={points}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}

// TokenBurnRate shows the live LLM token burn rate.
// - "badge": a compact, always-visible fixed corner chip (hidden while idle).
// - "card": a dashboard card with the rate, the cache-inclusive figure, and a sparkline.
export function TokenBurnRate({ variant = "badge", className }: { variant?: "badge" | "card"; className?: string }) {
  const rate = useTokenRate();

  if (variant === "badge") {
    // Don't show a corner chip until there's something to report.
    if (!rate || rate.tokens_per_s < 1) return null;
    return (
      <div
        className={cn(
          "pointer-events-none fixed right-2 bottom-2 z-50 flex select-none items-center gap-1 rounded bg-background/70 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground tabular-nums backdrop-blur-sm",
          className,
        )}
        title={t("LLM token burn — {all}/s incl. cache, {calls} calls in {window}s", {
          all: formatTokens(Math.round(rate.tokens_per_s_all)),
          calls: rate.calls,
          window: rate.window_s,
        })}
      >
        <ZapIcon className="size-3 text-amber-500" />
        {formatTokens(Math.round(rate.tokens_per_s))}/s
      </div>
    );
  }

  return (
    <Card className={className}>
      <CardHeader className="pb-2">
        <div className="flex items-center gap-1.5 text-muted-foreground text-xs">
          <ZapIcon className="size-3.5 text-amber-500" />
          {t("Token burn rate")}
        </div>
      </CardHeader>
      <CardContent className="flex items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="font-semibold text-2xl tabular-nums">
            {rate ? `${formatTokens(Math.round(rate.tokens_per_s))}/s` : "—"}
          </div>
          {rate ? (
            <div className="truncate text-muted-foreground text-xs tabular-nums">
              {t("{all}/s incl. cache · {calls} calls / {window}s", {
                all: formatTokens(Math.round(rate.tokens_per_s_all)),
                calls: rate.calls,
                window: rate.window_s,
              })}
            </div>
          ) : null}
        </div>
        {rate ? <Sparkline series={rate.series} className="h-8 w-28 shrink-0 text-amber-500" /> : null}
      </CardContent>
    </Card>
  );
}

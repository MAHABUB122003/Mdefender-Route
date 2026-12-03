import { useCallback, useEffect, useState } from "react";
import { Badge } from "../../components/ui/Badge";
import { Panel } from "../../components/app/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const RANGES = [
  ["1h", "1 hour"],
  ["24h", "24 hours"],
  ["7d", "7 days"],
];

function metric(value, suffix = "") {
  if (value == null) return "—";
  return `${Number(value).toLocaleString(undefined, { maximumFractionDigits: 2 })}${suffix}`;
}

function buildVolume(hourly, range) {
  if (range === "1h") return hourly;
  const slots = range === "7d" ? 24 * 7 : 24;
  const byHour = new Map(hourly.map((bucket) => [bucket.hour, bucket]));
  const now = Date.now();

  return Array.from({ length: slots }, (_, index) => {
    const date = new Date(now - (slots - 1 - index) * 60 * 60 * 1000);
    const key = `${date.toISOString().slice(0, 13)}:00`;
    return byHour.get(key) ?? { hour: key, blocked: 0, allowed: 0 };
  });
}

export function PerformancePanel({ network }) {
  const [range, setRange] = useState("24h");
  const [data, setData] = useState(null);
  const [chart, setChart] = useState([]);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    if (!network) return;
    try {
      const payload = await api.performance(network.id, range);
      setData(payload);
      setChart(buildVolume(payload.hourly ?? [], range));
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
    }
  }, [network, range]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  if (!network) {
    return (
      <Panel title="Performance">
        <p className="py-6 text-center text-[0.8125rem] text-muted">
          Add a network to measure resolver performance.
        </p>
      </Panel>
    );
  }

  const engine = data?.engine;
  const max = Math.max(1, ...chart.map((bucket) => bucket.blocked + bucket.allowed));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
            Performance · {network.name}
          </p>
          <h1 className="mt-2 text-display-m">Resolver performance</h1>
          <p className="mt-2 max-w-[64ch] text-[0.8125rem] leading-relaxed text-muted">
            Measured from the decisions the resolver recorded. No target is
            presented as a guarantee.
          </p>
        </div>

        <div className="inline-flex rounded-full border border-line p-0.5">
          {RANGES.map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setRange(id)}
              aria-pressed={range === id}
              className={cn(
                "rounded-full px-3 py-1.5 font-mono text-[0.5625rem] uppercase tracking-[0.1em] transition-colors",
                range === id ? "bg-ink text-paper" : "text-muted hover:text-ink",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error ? (
        <div className="rounded-xs border border-danger/25 bg-danger-soft px-4 py-3 text-[0.8125rem] text-danger">
          {error}
        </div>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {[
          ["Queries", metric(data?.queries), "evaluated in this window"],
          ["Average decision", metric(data?.avg_latency_ms, " ms"), "pipeline only"],
          ["p50", metric(data?.p50_latency_ms, " ms"), "half are faster"],
          ["p95", metric(data?.p95_latency_ms, " ms"), "slowest 5%"],
          ["Max", metric(data?.max_latency_ms, " ms"), "single slowest decision"],
          [
            "Blocked ratio",
            data?.blocked_ratio == null ? "—" : `${(data.blocked_ratio * 100).toFixed(1)}%`,
            `${metric(data?.blocked)} blocked`,
          ],
        ].map(([label, value, hint]) => (
          <div key={label} className="rounded-md border border-line bg-paper-raised p-4">
            <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
              {label}
            </p>
            <p className="u-tabular mt-1.5 text-[1.5rem] font-medium tracking-[-0.02em] text-ink">
              {value}
            </p>
            <p className="mt-1 text-[0.6875rem] text-muted">{hint}</p>
          </div>
        ))}
      </div>

      <Panel title="Volume by hour">
        {chart.length === 0 ? (
          <p className="py-6 text-center text-[0.8125rem] text-muted">
            No queries in this window.
          </p>
        ) : (
          <>
            <div
              className={cn(
                "flex h-[150px] items-end gap-[2px]",
                chart.length === 1 && "max-w-[120px]",
              )}
            >
              {chart.map((bucket) => {
                const total = bucket.blocked + bucket.allowed;
                const height = total === 0 ? 2 : Math.max(8, Math.round((total / max) * 100));
                const blockedShare = total ? (bucket.blocked / total) * 100 : 0;
                return (
                  <div
                    key={bucket.hour}
                    className="group relative flex h-full flex-1 items-end"
                    title={`${bucket.hour} · ${bucket.blocked} blocked · ${bucket.allowed} allowed`}
                  >
                    <div
                      className={cn(
                        "relative w-full overflow-hidden rounded-t-[2px]",
                        total === 0 ? "bg-line" : "bg-ink/15",
                      )}
                      style={{ height: `${height}%` }}
                    >
                      {total > 0 ? (
                        <div
                          className="absolute inset-x-0 top-0 bg-danger/80"
                          style={{ height: `${blockedShare}%` }}
                        />
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-line pt-2.5">
              <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                {chart.length} buckets
              </span>
              <span className="flex items-center gap-3 font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-muted">
                <span className="flex items-center gap-1.5">
                  <span className="size-2 rounded-[1px] bg-ink/25" /> allowed
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="size-2 rounded-[1px] bg-danger/80" /> blocked
                </span>
              </span>
            </div>
          </>
        )}
      </Panel>

      <div className="grid gap-5 lg:grid-cols-2">
        <Panel
          title="Resolver"
          action={
            <Badge variant={engine?.reachable ? "signal" : "danger"}>
              {engine?.reachable ? "online" : "offline"}
            </Badge>
          }
        >
          {engine?.reachable ? (
            <dl className="space-y-2.5 text-[0.75rem]">
              {[
                ["Uptime", `${Math.round((engine.uptime_seconds ?? 0) / 60)} min`],
                ["Upstream", engine.upstream ?? "—"],
                ["Snapshot cache", `${engine.snapshot_cache ?? 0} networks`],
                ["Events delivered", metric(engine.delivered_events)],
                ["Events failed", metric(engine.failed_events)],
              ].map(([label, value]) => (
                <div
                  key={label}
                  className="flex justify-between gap-3 border-b border-line pb-2.5 last:border-b-0 last:pb-0"
                >
                  <dt className="text-muted">{label}</dt>
                  <dd className="text-ink">{value}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="py-3 text-[0.8125rem] leading-relaxed text-muted">
              The resolver service is not reachable from the API, so infrastructure
              health is unknown. Event-derived numbers above are still real.
            </p>
          )}
        </Panel>

        <Panel title="What these numbers mean">
          <ul className="space-y-2.5 text-[0.75rem] leading-relaxed text-muted">
            <li>
              <span className="text-ink">Decision time</span> is the pipeline only — it
              excludes upstream resolution and the trip from your router.
            </li>
            <li>
              <span className="text-ink">p95</span> is computed from stored events in the
              selected window; a quiet network produces small samples.
            </li>
            <li>
              Availability is not shown as a percentage until the resolver reports
              heartbeats. We do not infer uptime from quiet periods.
            </li>
          </ul>
          <p className="mt-4 border-t border-line pt-3 text-[0.6875rem] text-faint">
            {data?.note ?? ""}
          </p>
        </Panel>
      </div>
    </div>
  );
}

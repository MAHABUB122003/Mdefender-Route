import { useEffect, useState } from "react";
import { ArrowRight, CheckCircle2, CircleDashed, Plus, Router } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { CopyField, Metric, Panel, StatusPill } from "../../components/app/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const ENFORCEMENT_LABEL = {
  dns: "DNS filtering",
  doh: "DNS + encrypted DNS",
  agent: "Full enforcement",
};

function timeOf(value) {
  return new Date(value).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function EmptyState({ onAdd }) {
  return (
    <div className="mx-auto max-w-[640px] py-10 text-center">
      <span className="mx-auto grid size-12 place-items-center rounded-full border border-line bg-paper-raised">
        <Router size={20} strokeWidth={1.4} className="text-ink" aria-hidden="true" />
      </span>
      <h1 className="mt-6 text-display-m">No network yet.</h1>
      <p className="mx-auto mt-3 max-w-[46ch] text-[0.9375rem] leading-relaxed text-muted">
        Add your router once and every device behind it is covered — phones,
        laptops, TVs, consoles and the things you forget about.
      </p>
      <ol className="mx-auto mt-8 max-w-[420px] space-y-3 text-left">
        {[
          ["01", "Name the network and pick your router brand"],
          ["02", "Copy the DNS pair into the router"],
          ["03", "Verify — we wait for the first canary lookup"],
        ].map(([index, text]) => (
          <li key={index} className="flex items-start gap-3 border-t border-line pt-3">
            <span className="font-mono text-[0.5625rem] text-faint">{index}</span>
            <span className="text-[0.8125rem] text-ink-soft">{text}</span>
          </li>
        ))}
      </ol>
      <Button className="mt-8" onClick={onAdd}>
        <Plus size={15} aria-hidden="true" />
        Add your first network
      </Button>
      <p className="mt-3 text-[0.6875rem] text-faint">About five minutes, no app on any device.</p>
    </div>
  );
}

function buildChart(hourly) {
  const byHour = new Map((hourly ?? []).map((bucket) => [bucket.hour, bucket]));
  const now = Date.now();
  return Array.from({ length: 24 }, (_, index) => {
    const date = new Date(now - (23 - index) * 60 * 60 * 1000);
    const key = `${date.toISOString().slice(0, 13)}:00`;
    return byHour.get(key) ?? { hour: key, blocked: 0, allowed: 0 };
  });
}

function ActivityChart({ buckets }) {
  const max = Math.max(1, ...buckets.map((bucket) => bucket.blocked + bucket.allowed));
  const activeHours = buckets.filter((bucket) => bucket.blocked + bucket.allowed > 0).length;

  return (
    <div>
      <div className="flex h-[140px] items-end gap-[2px]">
        {buckets.map((bucket) => {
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
          {activeHours} of 24 hours with traffic
        </span>
        <span className="flex items-center gap-3 font-mono text-[0.5625rem] uppercase tracking-[0.1em]">
          <span className="flex items-center gap-1.5 text-muted">
            <span className="size-2 rounded-[1px] bg-ink/25" /> allowed
          </span>
          <span className="flex items-center gap-1.5 text-muted">
            <span className="size-2 rounded-[1px] bg-danger/80" /> blocked
          </span>
        </span>
      </div>
    </div>
  );
}

export function OverviewPanel({
  network,
  onAdd,
  onVerify,
  onSimulate,
  busy,
  verificationStarted,
  mode,
  onOpenNetwork,
  onOpenActivity,
}) {
  const [data, setData] = useState(null);
  const [chart, setChart] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!network) return undefined;
    let cancelled = false;

    const load = async () => {
      try {
        const payload = await api.overview(network.id);
        if (!cancelled) {
          setData(payload);
          setChart(buildChart(payload.hourly));
          setError(null);
        }
      } catch (apiError) {
        if (!cancelled) setError(apiError.message);
      }
    };

    load();
    const timer = window.setInterval(load, 10000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [network]);

  if (!network) return <EmptyState onAdd={onAdd} />;

  const connected = network.status === "connected";
  const metrics = data ?? {
    queries: 0,
    allowed: 0,
    blocked: 0,
    rewritten: 0,
    avg_latency_ms: null,
    p95_latency_ms: null,
    hourly: [],
    top_categories: [],
    recent: [],
  };
  const hasTraffic = metrics.queries > 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
            Network overview
          </p>
          <h1 className="mt-2 text-display-m">{network.name}</h1>
          <p className="mt-2 flex flex-wrap items-center gap-2 text-[0.8125rem] text-muted">
            <StatusPill status={network.status} />
            <span className="text-faint">·</span>
            <span>{ENFORCEMENT_LABEL[network.enforcement] ?? network.enforcement}</span>
            <span className="text-faint">·</span>
            <span className="capitalize">{network.region}</span>
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="ghost" size="sm" onClick={onOpenActivity}>
            Activity log
            <ArrowRight size={13} aria-hidden="true" />
          </Button>
          <Button variant="secondary" size="sm" onClick={onOpenNetwork}>
            Network settings
          </Button>
        </div>
      </div>

      {error ? (
        <div className="rounded-xs border border-danger/25 bg-danger-soft px-4 py-3 text-[0.8125rem] text-danger">
          {error}
        </div>
      ) : null}

      {!connected ? (
        <div className="flex flex-col gap-4 rounded-md border border-warn/30 bg-warn-soft/60 p-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <CircleDashed size={17} className="mt-0.5 shrink-0 text-warn" aria-hidden="true" />
            <div>
              <p className="text-[0.875rem] font-medium text-ink">Protection is not verified yet</p>
              <p className="mt-1 max-w-[58ch] text-[0.8125rem] leading-relaxed text-[#6b5316]">
                {verificationStarted
                  ? "Waiting for the first query from your network. This usually takes under a minute after the router saves its DNS settings."
                  : "Start the verification, then check that your router is using the DNS pair we assigned."}
              </p>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            <Button size="sm" onClick={onVerify} loading={busy}>
              {verificationStarted ? "Check again" : "Start verification"}
            </Button>
            {import.meta.env.DEV ? (
              <Button size="sm" variant="ghost" onClick={onSimulate} loading={busy}>
                Simulate probe
              </Button>
            ) : null}
          </div>
        </div>
      ) : (
        <div className="flex items-center gap-3 rounded-md border border-signal/25 bg-signal-soft/60 px-5 py-4">
          <CheckCircle2 size={17} className="shrink-0 text-signal" aria-hidden="true" />
          <p className="text-[0.8125rem] leading-relaxed text-[#1f4a3d]">
            Verified. Queries from this network are being filtered.
          </p>
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-[1.35fr_0.65fr]">
        <div className="space-y-5">
          <section className="rounded-md border border-line bg-paper-raised p-5">
            <div className="flex items-center justify-between">
              <h2 className="text-[0.875rem] font-medium text-ink">Last 24 hours</h2>
              <Badge variant={hasTraffic ? "signal" : "neutral"}>
                {hasTraffic ? "live" : "no traffic yet"}
              </Badge>
            </div>
            <div className="mt-5 grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-4">
              <Metric
                label="DNS queries"
                value={metrics.queries.toLocaleString()}
                hint="evaluated by the resolver"
              />
              <Metric
                label="Blocked"
                value={metrics.blocked.toLocaleString()}
                hint="policy or intelligence"
              />
              <Metric
                label="Allowed"
                value={(metrics.allowed + metrics.rewritten).toLocaleString()}
                hint={`${metrics.rewritten} rewritten`}
              />
              <Metric
                label="Avg decision"
                value={
                  metrics.avg_latency_ms == null ? "—" : `${metrics.avg_latency_ms.toFixed(2)} ms`
                }
                hint={
                  metrics.p95_latency_ms == null
                    ? "pipeline time"
                    : `p95 ${metrics.p95_latency_ms.toFixed(2)} ms`
                }
              />
            </div>
          </section>

          <Panel
            title="Activity"
            action={
              <button
                type="button"
                onClick={onOpenActivity}
                className="text-[0.75rem] text-muted underline decoration-line-strong underline-offset-4 hover:text-ink"
              >
                Full log
              </button>
            }
          >
            <ActivityChart buckets={chart} />
          </Panel>

          <Panel
            title="Recent events"
            action={
              <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                auto-refresh 10s
              </span>
            }
          >
            {metrics.recent.length === 0 ? (
              <p className="py-4 text-[0.8125rem] text-muted">
                No DNS events yet. As soon as the router resolves through us, the
                decisions appear here.
              </p>
            ) : (
              <ul className="divide-y divide-line">
                {metrics.recent.map((event) => (
                  <li key={event.id} className="flex items-center gap-3 py-2.5">
                    <span className="w-16 shrink-0 font-mono text-[0.625rem] text-faint">
                      {timeOf(event.ts)}
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-[0.75rem] text-ink">
                      {event.domain}
                    </span>
                    <Badge
                      variant={
                        event.action === "blocked"
                          ? "danger"
                          : event.action === "rewritten"
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {event.action}
                    </Badge>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel
            title="Top blocked categories"
            action={
              <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                24h
              </span>
            }
          >
            {metrics.top_categories.length === 0 ? (
              <p className="py-2 text-[0.8125rem] text-muted">Nothing blocked yet.</p>
            ) : (
              <ul className="space-y-3">
                {metrics.top_categories.map((item) => {
                  const max = Math.max(...metrics.top_categories.map((row) => row.count));
                  return (
                    <li key={item.id}>
                      <div className="flex items-baseline justify-between gap-3">
                        <span className="text-[0.8125rem] capitalize text-ink-soft">
                          {item.id}
                        </span>
                        <span className="u-tabular font-mono text-[0.6875rem] text-muted">
                          {item.count}
                        </span>
                      </div>
                      <div className="mt-1.5 h-[3px] rounded-full bg-line">
                        <div
                          className="h-full rounded-full bg-ink/70"
                          style={{ width: `${Math.round((item.count / max) * 100)}%` }}
                        />
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </Panel>

          <Panel title="Your DNS pair">
            <div className="space-y-2.5">
              <CopyField label="Primary DNS" value={network.dns.primary} />
              <CopyField label="Secondary DNS" value={network.dns.secondary} />
            </div>
            <p className="mt-3 text-[0.6875rem] leading-relaxed text-muted">
              Set on the router&apos;s WAN page. Your network key identifies the
              traffic; the addresses are shared by the region.
            </p>
          </Panel>

          {mode === "advanced" ? (
            <Panel title="Engine">
              <dl className="space-y-2.5 text-[0.75rem]">
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">Network key</dt>
                  <dd className="font-mono text-ink">{network.dns.key}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">Enforcement</dt>
                  <dd className="text-ink">{network.enforcement}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">SafeSearch</dt>
                  <dd className="text-ink">{network.settings.safesearch ? "on" : "off"}</dd>
                </div>
              </dl>
            </Panel>
          ) : null}
        </div>
      </div>
    </div>
  );
}

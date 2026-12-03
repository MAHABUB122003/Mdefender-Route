import { useCallback, useEffect, useState } from "react";
import { Search, Sparkles } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Alert } from "../../components/auth/Field";
import { Panel } from "../../components/app/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const STATUS_STYLE = {
  active: "border-signal/25 bg-signal-soft text-signal",
  idle: "border-line text-muted",
  disabled: "border-warn/25 bg-warn-soft text-warn",
};

const ENFORCEMENT_LABEL = {
  dns: "DNS filtering",
  doh: "DNS + encrypted DNS",
  agent: "Full enforcement",
};

function DecisionBadge({ action }) {
  if (action === "blocked") return <Badge variant="danger">blocked</Badge>;
  if (action === "rewritten") return <Badge variant="warn">rewritten</Badge>;
  return <Badge variant="neutral">allowed</Badge>;
}

export function EnginePanel({ network }) {
  const [overview, setOverview] = useState(null);
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    if (!network) return;
    try {
      setOverview(await api.engine(network.id));
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setLoading(false);
    }
  }, [network]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  if (!network) {
    return (
      <Panel title="AI engine">
        <p className="py-6 text-center text-[0.8125rem] text-muted">
          Add a network to inspect the engine.
        </p>
      </Panel>
    );
  }

  const simulate = async (event) => {
    event.preventDefault();
    if (!domain.trim()) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.inspectDomain(network.id, domain.trim()));
    } catch (apiError) {
      setError(
        apiError.code === "ENGINE_UNAVAILABLE"
          ? "The resolver is not running, so no decision can be simulated. Start the engine service and try again."
          : apiError.message,
      );
    } finally {
      setBusy(false);
    }
  };

  const config = overview?.config;
  const engine = overview?.engine;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
            AI engine · {network.name}
          </p>
          <h1 className="mt-2 text-display-m">Detection layers</h1>
          <p className="mt-2 max-w-[64ch] text-[0.8125rem] leading-relaxed text-muted">
            Every lookup runs the same ordered pipeline. Counts below come from the
            resolver&apos;s records for the last 24 hours.
          </p>
        </div>
        <Badge variant={engine?.reachable ? "signal" : "warn"}>
          {engine?.reachable ? "resolver online" : "resolver offline"}
        </Badge>
      </div>

      {error ? (
        <Alert tone="danger" title="Engine">
          {error}
        </Alert>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          ["Enforcement", ENFORCEMENT_LABEL[config?.enforcement] ?? config?.enforcement ?? "—"],
          ["Categories on", config ? `${config.categories_enabled} / ${config.total_categories ?? 13}` : "—"],
          ["Custom rules", config?.rules ?? "—"],
          ["Schedules", config?.schedules ?? "—"],
        ].map(([label, value]) => (
          <div key={label} className="rounded-md border border-line bg-paper-raised px-4 py-3.5">
            <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
              {label}
            </p>
            <p className="mt-1.5 text-[1.0625rem] text-ink">{value}</p>
          </div>
        ))}
      </div>

      <Panel title="Pipeline">
        {loading ? (
          <p className="py-4 text-[0.8125rem] text-muted">Loading layer statistics…</p>
        ) : (
          <ul className="divide-y divide-line">
            {(overview?.layers ?? []).map((layer) => (
              <li key={layer.id} className="grid gap-3 py-4 sm:grid-cols-[3rem_1fr_auto] sm:gap-5">
                <span className="inline-flex h-6 w-fit items-center rounded-xs border border-line-strong px-1.5 font-mono text-[0.625rem] text-ink">
                  {layer.id}
                </span>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-[0.875rem] font-medium text-ink">{layer.name}</h3>
                    <span
                      className={cn(
                        "rounded-full border px-2 py-0.5 font-mono text-[0.5rem] uppercase tracking-[0.1em]",
                        STATUS_STYLE[layer.status] ?? STATUS_STYLE.idle,
                      )}
                    >
                      {layer.status}
                    </span>
                  </div>
                  <p className="mt-1 max-w-[58ch] text-[0.75rem] leading-relaxed text-muted">
                    {layer.description}
                  </p>
                </div>
                <dl className="flex gap-6 text-right sm:justify-end">
                  <div>
                    <dt className="font-mono text-[0.5rem] uppercase tracking-[0.1em] text-faint">
                      hits
                    </dt>
                    <dd className="u-tabular mt-0.5 font-mono text-[0.75rem] text-ink">
                      {layer.count}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[0.5rem] uppercase tracking-[0.1em] text-faint">
                      blocked
                    </dt>
                    <dd className="u-tabular mt-0.5 font-mono text-[0.75rem] text-ink">
                      {layer.blocked}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[0.5rem] uppercase tracking-[0.1em] text-faint">
                      avg
                    </dt>
                    <dd className="u-tabular mt-0.5 font-mono text-[0.75rem] text-ink">
                      {layer.avg_latency_ms == null ? "—" : `${layer.avg_latency_ms.toFixed(2)}ms`}
                    </dd>
                  </div>
                </dl>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <div className="grid gap-5 lg:grid-cols-[1.1fr_0.9fr]">
        <Panel title="Inspect a domain">
          <form onSubmit={simulate} className="flex gap-2">
            <label className="min-w-0 flex-1">
              <span className="sr-only">Domain to inspect</span>
              <input
                value={domain}
                onChange={(event) => setDomain(event.target.value)}
                placeholder="example.com"
                className="w-full rounded-xs border border-line-strong bg-paper px-3 py-2 font-mono text-[0.8125rem] text-ink outline-none placeholder:text-faint focus:border-ink"
              />
            </label>
            <Button type="submit" size="sm" loading={busy}>
              <Search size={13} aria-hidden="true" />
              Evaluate
            </Button>
          </form>

          <p className="mt-2 text-[0.6875rem] leading-relaxed text-muted">
            Runs the real pipeline against this network&apos;s policy — no query is
            sent to the internet.
          </p>

          {result ? (
            <div className="mt-4 rounded-xs border border-line bg-paper-raised p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[0.8125rem] text-ink">{result.domain}</span>
                <DecisionBadge action={result.action} />
              </div>
              <p className="mt-2 text-[0.8125rem] leading-relaxed text-ink-soft">
                {result.explanation}
              </p>
              <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 border-t border-line pt-2.5 font-mono text-[0.625rem] text-faint">
                <span>layer {result.layer}</span>
                {result.category ? <span>category {result.category}</span> : null}
                {result.latency_ms != null ? (
                  <span>{result.latency_ms.toFixed(2)} ms decision</span>
                ) : null}
              </div>
            </div>
          ) : null}
        </Panel>

        <Panel
          title="Resolver health"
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
                ["Classifier", engine.ml_enabled ? "loaded" : "not loaded"],
                ["Signatures", engine.signatures?.toLocaleString() ?? "—"],
                ["Snapshot cache", `${engine.snapshot_cache ?? 0} networks`],
                ["Events delivered", engine.delivered_events?.toLocaleString() ?? "—"],
                ["Events failed", engine.failed_events?.toLocaleString() ?? "—"],
                ["Upstream", engine.upstream ?? "—"],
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
            <div className="py-2">
              <p className="flex items-center gap-2 text-[0.8125rem] text-ink">
                <Sparkles size={14} className="text-warn" aria-hidden="true" />
                The resolver is not reachable.
              </p>
              <p className="mt-2 text-[0.75rem] leading-relaxed text-muted">
                Layer counts still come from stored events. Start the engine
                service to enable the simulator and live health.
              </p>
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Recent blocks">
        {overview?.recent_blocks?.length ? (
          <ul className="divide-y divide-line">
            {overview.recent_blocks.map((item) => (
              <li key={item.id} className="flex items-center justify-between gap-3 py-2.5">
                <span className="truncate font-mono text-[0.75rem] text-ink">{item.domain}</span>
                <span className="flex items-center gap-3">
                  <span className="font-mono text-[0.625rem] text-faint">{item.layer}</span>
                  <Badge variant="danger">{item.category ?? "blocked"}</Badge>
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="py-2 text-[0.8125rem] text-muted">Nothing blocked in the last 24 hours.</p>
        )}
      </Panel>
    </div>
  );
}

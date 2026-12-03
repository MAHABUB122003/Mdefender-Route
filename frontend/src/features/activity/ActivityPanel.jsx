import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowDown, Pause, Play, Search, X } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Panel, StatusPill } from "../../components/app/ui";
import { api } from "../../lib/api";

const CATEGORY_LABELS = {
  adult: "Adult",
  gambling: "Gambling",
  betting: "Betting",
  phishing: "Phishing",
  malware: "Malware",
  downloads: "Downloads",
  suspicious: "Suspicious",
  ads: "Ads",
  social: "Social",
  streaming: "Streaming",
  gaming: "Gaming",
  crypto: "Crypto",
  vpn: "VPN & Proxy",
  vpn_bypass: "VPN Bypass",
  device_pause: "Device Paused",
  custom_block: "Custom block",
  custom_allow: "Custom allow",
  trusted: "Trusted",
  safesearch: "SafeSearch",
  canary: "Canary",
  doh_bypass: "Encrypted DNS",
  app_tiktok: "App: TikTok",
  app_freefire: "App: Free Fire",
  app_pubg: "App: PUBG Mobile",
  app_roblox: "App: Roblox",
  app_facebook: "App: Facebook",
  app_instagram: "App: Instagram",
  app_youtube: "App: YouTube",
  app_discord: "App: Discord",
  app_telegram: "App: Telegram",
  app_whatsapp: "App: WhatsApp",
};

const ACTION_LABEL = { blocked: "Blocked", allowed: "Allowed", rewritten: "Rewritten" };

function timeOf(value) {
  return new Date(value).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function ActivityPanel({ network }) {
  const [items, setItems] = useState([]);
  const [cursor, setCursor] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState("");
  const [action, setAction] = useState("");
  const [category, setCategory] = useState("");
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState(null);

  const filters = useMemo(() => {
    const params = { limit: 50 };
    if (search.trim()) params.q = search.trim();
    if (action) params.action = action;
    if (category) params.category = category;
    return params;
  }, [search, action, category]);

  const load = useCallback(
    async ({ append = false } = {}) => {
      try {
        const params = append && cursor ? { ...filters, before: cursor } : filters;
        const payload = await api.events(network.id, params);
        setItems((current) => (append ? [...current, ...payload.items] : payload.items));
        setCursor(payload.next_cursor);
        setError(null);
      } catch (apiError) {
        setError(apiError.message);
      } finally {
        setLoading(false);
      }
    },
    [network.id, filters, cursor],
  );

  useEffect(() => {
    if (!network) return undefined;
    let cancelled = false;

    const run = async () => {
      try {
        const payload = await api.events(network.id, filters);
        if (!cancelled) {
          setItems(payload.items);
          setCursor(payload.next_cursor);
          setError(null);
        }
      } catch (apiError) {
        if (!cancelled) setError(apiError.message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    run();

    if (!live) {
      return () => {
        cancelled = true;
      };
    }

    const timer = window.setInterval(run, 5000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [network, filters, live]);

  if (!network) {
    return (
      <Panel title="Activity">
        <p className="py-6 text-center text-[0.8125rem] text-muted">
          Add a network to start collecting DNS activity.
        </p>
      </Panel>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
            Activity · {network.name}
          </p>
          <h1 className="mt-2 text-display-m">DNS events</h1>
          <p className="mt-2 flex flex-wrap items-center gap-2 text-[0.8125rem] text-muted">
            <StatusPill status={network.status} />
            <span className="text-faint">·</span>
            <span>Raw events kept for {network.settings.logging_days} days</span>
          </p>
        </div>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => setLive((value) => !value)}
          aria-pressed={live}
        >
          {live ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
          {live ? "Live · pause" : "Paused"}
        </Button>
      </div>

      {error ? (
        <div className="rounded-xs border border-danger/25 bg-danger-soft px-4 py-3 text-[0.8125rem] text-danger">
          {error}
        </div>
      ) : null}

      <Panel>
        <div className="flex flex-wrap items-center gap-2">
          <label className="relative flex-1 min-w-[180px]">
            <span className="sr-only">Search domain</span>
            <Search
              size={13}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint"
              aria-hidden="true"
            />
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search domain"
              className="w-full rounded-xs border border-line-strong bg-paper py-2 pl-8 pr-3 text-[0.8125rem] text-ink outline-none placeholder:text-faint focus:border-ink"
            />
          </label>

          <select
            value={action}
            onChange={(event) => setAction(event.target.value)}
            aria-label="Filter by action"
            className="rounded-xs border border-line-strong bg-paper px-2.5 py-2 text-[0.8125rem] text-ink outline-none focus:border-ink"
          >
            <option value="">All actions</option>
            <option value="blocked">Blocked</option>
            <option value="allowed">Allowed</option>
            <option value="rewritten">Rewritten</option>
          </select>

          <select
            value={category}
            onChange={(event) => setCategory(event.target.value)}
            aria-label="Filter by category"
            className="rounded-xs border border-line-strong bg-paper px-2.5 py-2 text-[0.8125rem] text-ink outline-none focus:border-ink"
          >
            <option value="">All categories</option>
            {Object.entries(CATEGORY_LABELS).map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>

          {search || action || category ? (
            <button
              type="button"
              onClick={() => {
                setSearch("");
                setAction("");
                setCategory("");
              }}
              className="inline-flex items-center gap-1 text-[0.75rem] text-muted underline underline-offset-4 hover:text-ink"
            >
              <X size={11} /> Clear
            </button>
          ) : null}
        </div>

        <div className="mt-4 -mx-5 overflow-x-auto">
          <table className="w-full min-w-[400px] border-collapse text-left sm:min-w-[720px]">
            <thead>
              <tr className="border-y border-line">
                {["Time", "Domain", "Action", "Category"].map((label) => (
                  <th
                    key={label}
                    className="px-5 py-2.5 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint first:pl-5"
                  >
                    {label}
                  </th>
                ))}
                <th className="hidden px-5 py-2.5 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint sm:table-cell">
                  Layer
                </th>
                <th className="hidden px-5 py-2.5 text-right font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint sm:table-cell">
                  Latency
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((event) => (
                <tr
                  key={event.id}
                  onClick={() => setSelected(event)}
                  className="cursor-pointer border-b border-line/70 transition-colors hover:bg-ink/[0.02]"
                >
                  <td className="whitespace-nowrap px-5 py-2.5 font-mono text-[0.625rem] text-faint">
                    {timeOf(event.ts)}
                  </td>
                  <td className="max-w-[280px] truncate px-5 py-2.5 font-mono text-[0.75rem] text-ink">
                    {event.domain}
                  </td>
                  <td className="px-5 py-2.5">
                    <Badge
                      variant={
                        event.action === "blocked"
                          ? "danger"
                          : event.action === "rewritten"
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {ACTION_LABEL[event.action] ?? event.action}
                    </Badge>
                  </td>
                  <td className="px-5 py-2.5 text-[0.75rem] text-muted">
                    {CATEGORY_LABELS[event.category] ?? event.category ?? "—"}
                  </td>
                  <td className="hidden whitespace-nowrap px-5 py-2.5 font-mono text-[0.625rem] text-muted sm:table-cell">
                    {event.layer}
                  </td>
                  <td className="hidden px-5 py-2.5 text-right font-mono text-[0.625rem] text-faint sm:table-cell">
                    {event.latency_ms.toFixed(2)} ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {loading ? (
          <p className="py-6 text-center font-mono text-[0.625rem] uppercase tracking-[0.12em] text-faint">
            Loading events
          </p>
        ) : items.length === 0 ? (
          <div className="py-10 text-center">
            <p className="text-[0.875rem] text-ink">No events match.</p>
            <p className="mx-auto mt-1 max-w-[46ch] text-[0.75rem] text-muted">
              Queries appear here as devices resolve through the resolver. If you
              just connected the router, give it a minute.
            </p>
          </div>
        ) : null}

        {cursor ? (
          <div className="mt-4 flex justify-center">
            <Button size="sm" variant="secondary" onClick={() => load({ append: true })}>
              <ArrowDown size={13} aria-hidden="true" />
              Load more
            </Button>
          </div>
        ) : null}
      </Panel>

      {selected ? (
        <div className="fixed inset-0 z-50">
          <button
            type="button"
            aria-label="Close event details"
            onClick={() => setSelected(null)}
            className="absolute inset-0 bg-ink/25 backdrop-blur-[2px]"
          />
          <aside className="absolute inset-y-0 right-0 flex w-full max-w-[440px] flex-col border-l border-line bg-paper shadow-pop">
            <header className="flex items-center justify-between border-b border-line px-5 py-4">
              <div>
                <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                  Event detail
                </p>
                <p className="mt-1 font-mono text-[0.875rem] text-ink">{selected.domain}</p>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                aria-label="Close"
                className="grid size-8 place-items-center rounded-full border border-line-strong text-ink"
              >
                <X size={14} />
              </button>
            </header>

            <div className="flex-1 overflow-y-auto p-5">
              <div className="flex items-center gap-3">
                <Badge
                  variant={
                    selected.action === "blocked"
                      ? "danger"
                      : selected.action === "rewritten"
                        ? "warn"
                        : "neutral"
                  }
                >
                  {ACTION_LABEL[selected.action]}
                </Badge>
                <span className="text-[0.75rem] text-muted">
                  {CATEGORY_LABELS[selected.category] ?? selected.category ?? "Uncategorised"}
                </span>
              </div>

              <dl className="mt-5 space-y-3">
                {[
                  ["Time", new Date(selected.ts).toLocaleString()],
                  ["Detection layer", selected.layer],
                  ["Reason", selected.reason ?? "—"],
                  ["Query type", selected.qtype],
                  ["Device", selected.device_ip ?? "unknown"],
                  ["Decision time", `${selected.latency_ms.toFixed(3)} ms`],
                ].map(([label, value]) => (
                  <div
                    key={label}
                    className="grid grid-cols-[130px_1fr] gap-3 border-b border-line pb-3 last:border-b-0"
                  >
                    <dt className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                      {label}
                    </dt>
                    <dd className="break-words text-[0.8125rem] text-ink-soft">{value}</dd>
                  </div>
                ))}
              </dl>

              <p className="mt-5 text-[0.6875rem] leading-relaxed text-muted">
                {selected.action === "blocked"
                  ? "The resolver returned 0.0.0.0 for this domain, so the page never loaded."
                  : selected.action === "rewritten"
                    ? "The lookup was rewritten to a safe variant before resolving."
                    : "The domain resolved normally through the upstream resolver."}
              </p>
            </div>
          </aside>
        </div>
      ) : null}
    </div>
  );
}

import { useCallback, useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Panel } from "../../components/app/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

function Switch({ checked, onChange, label, disabled }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors disabled:opacity-50",
        checked ? "border-ink bg-ink" : "border-line-strong bg-transparent",
      )}
    >
      <span
        className={cn(
          "size-[14px] rounded-full transition-transform",
          checked ? "translate-x-[19px] bg-paper" : "translate-x-[3px] bg-faint",
        )}
      />
    </button>
  );
}

function RuleList({ kind, rules, onAdd, onRemove, busy }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState(null);
  const isBlock = kind === "block";

  const submit = async (event) => {
    event.preventDefault();
    if (!value.trim()) return;
    setError(null);
    try {
      await onAdd(kind, value.trim());
      setValue("");
    } catch (apiError) {
      setError(apiError.message);
    }
  };

  return (
    <Panel
      title={isBlock ? "Blocked domains" : "Allowed domains"}
      action={<Badge variant="neutral">{rules.length}</Badge>}
    >
      <form onSubmit={submit} className="flex gap-2">
        <input
          value={value}
          onChange={(event) => {
            setValue(event.target.value);
            setError(null);
          }}
          placeholder={isBlock ? "ads.example.com" : "school.example.edu"}
          aria-label={isBlock ? "Domain to block" : "Domain to allow"}
          className="min-w-0 flex-1 rounded-xs border border-line-strong bg-paper px-3 py-2 font-mono text-[0.75rem] text-ink outline-none placeholder:text-faint focus:border-ink"
        />
        <Button type="submit" size="sm" disabled={busy} variant={isBlock ? "primary" : "secondary"}>
          <Plus size={13} aria-hidden="true" />
          {isBlock ? "Block" : "Allow"}
        </Button>
      </form>

      {error ? <p className="mt-2 text-[0.75rem] text-danger">{error}</p> : null}

      <ul className="mt-4 divide-y divide-line">
        {rules.map((rule) => (
          <li key={rule.id} className="flex items-center justify-between gap-3 py-2.5">
            <div className="min-w-0">
              <p className="truncate font-mono text-[0.75rem] text-ink">{rule.domain}</p>
              {rule.note ? (
                <p className="truncate text-[0.6875rem] text-muted">{rule.note}</p>
              ) : null}
            </div>
            <button
              type="button"
              onClick={() => onRemove(rule.id)}
              aria-label={`Remove ${rule.domain}`}
              className="grid size-7 shrink-0 place-items-center rounded-full text-faint transition-colors hover:bg-danger-soft hover:text-danger"
            >
              <Trash2 size={13} />
            </button>
          </li>
        ))}
        {rules.length === 0 ? (
          <li className="py-2 text-[0.75rem] text-muted">
            {isBlock
              ? "Nothing blocked manually yet. Category filtering still applies."
              : "Nothing allowed manually yet. Allowed domains override blocks."}
          </li>
        ) : null}
      </ul>

      <p className="mt-3 border-t border-line pt-3 text-[0.6875rem] leading-relaxed text-muted">
        {isBlock
          ? "Applied after the allow list. Use it for a site the categories miss."
          : "Overrides category blocks and threat intelligence for this domain and its subdomains."}
      </p>
    </Panel>
  );
}

const KNOWN_APPS = [
  {
    id: "facebook",
    name: "Facebook & Messenger",
    description: "Blocks facebook.com, fbcdn.net, Messenger and Facebook mobile apps.",
  },
  {
    id: "tiktok",
    name: "TikTok & Shorts",
    description: "Blocks TikTok mobile app, video delivery CDNs, and ByteDance shorts.",
  },
  {
    id: "youtube",
    name: "YouTube",
    description: "Blocks YouTube app and video streaming servers (googlevideo, ytimg).",
  },
  {
    id: "instagram",
    name: "Instagram",
    description: "Blocks Instagram app, Reels, photo feeds, and cdninstagram.",
  },
  {
    id: "freefire",
    name: "Free Fire (Garena)",
    description: "Blocks Garena Free Fire mobile game servers and auth services.",
  },
  {
    id: "pubg",
    name: "PUBG Mobile",
    description: "Blocks PUBG Mobile game gateways and Tencent Level Infinite services.",
  },
  {
    id: "roblox",
    name: "Roblox",
    description: "Blocks Roblox game client, web portal, and avatar asset CDNs.",
  },
  {
    id: "snapchat",
    name: "Snapchat",
    description: "Blocks Snapchat app, stories, and multimedia delivery networks.",
  },
  {
    id: "discord",
    name: "Discord",
    description: "Blocks Discord voice, chat, CDN assets, and invite links (discord.gg).",
  },
  {
    id: "telegram",
    name: "Telegram",
    description: "Blocks Telegram messaging servers, web client, and t.me invite links.",
  },
  {
    id: "twitter",
    name: "X (Twitter)",
    description: "Blocks x.com, twitter.com, twimg media, and t.co link shortener.",
  },
  {
    id: "reddit",
    name: "Reddit",
    description: "Blocks reddit.com, redd.it shortlinks, and redditmedia feeds.",
  },
  {
    id: "netflix",
    name: "Netflix",
    description: "Blocks Netflix web portal and nflxvideo streaming delivery clusters.",
  },
  {
    id: "spotify",
    name: "Spotify",
    description: "Blocks Spotify audio streaming, web player, and scdn.co endpoints.",
  },
  {
    id: "twitch",
    name: "Twitch",
    description: "Blocks Twitch live game broadcasts and ttvnw video streams.",
  },
  {
    id: "whatsapp",
    name: "WhatsApp",
    description: "Optional strict lock: blocks WhatsApp web & mobile messaging servers.",
  },
];

export function FilteringPanel({ network }) {
  const [categories, setCategories] = useState([]);
  const [rules, setRules] = useState([]);
  const [blockedApps, setBlockedApps] = useState([]);
  const [savingApp, setSavingApp] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [savingCategory, setSavingCategory] = useState(null);

  const load = useCallback(async () => {
    if (!network) return;
    try {
      const [categoryList, ruleList, appState] = await Promise.all([
        api.categories(network.id),
        api.rules(network.id),
        api.apps(network.id).catch(() => ({ blocked_apps: [] })),
      ]);
      setCategories(categoryList);
      setRules(ruleList);
      setBlockedApps(appState?.blocked_apps || []);
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
    }
  }, [network]);

  useEffect(() => {
    // Initial load for the selected network.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  if (!network) {
    return (
      <Panel title="Filtering">
        <p className="py-6 text-center text-[0.8125rem] text-muted">
          Add a network before configuring filtering.
        </p>
      </Panel>
    );
  }

  const toggleCategory = async (id, enabled) => {
    setSavingCategory(id);
    setCategories((current) =>
      current.map((category) => (category.id === id ? { ...category, enabled } : category)),
    );
    try {
      const updated = await api.updateCategories(network.id, { [id]: enabled });
      setCategories(updated);
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
      load();
    } finally {
      setSavingCategory(null);
    }
  };

  const toggleApp = async (appId, shouldBlock) => {
    setSavingApp(appId);
    const next = shouldBlock
      ? Array.from(new Set([...blockedApps, appId]))
      : blockedApps.filter((id) => id !== appId);
    setBlockedApps(next);
    try {
      const updated = await api.updateApps(network.id, next);
      setBlockedApps(updated.blocked_apps || next);
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
      load();
    } finally {
      setSavingApp(null);
    }
  };

  const addRule = async (kind, domain) => {
    setBusy(true);
    try {
      const created = await api.createRule(network.id, { kind, domain });
      setRules((current) => [created, ...current]);
      setError(null);
    } finally {
      setBusy(false);
    }
  };

  const removeRule = async (ruleId) => {
    setRules((current) => current.filter((rule) => rule.id !== ruleId));
    try {
      await api.deleteRule(network.id, ruleId);
    } catch (apiError) {
      setError(apiError.message);
      load();
    }
  };

  const blocked = rules.filter((rule) => rule.kind === "block");
  const allowed = rules.filter((rule) => rule.kind === "allow");
  const enabledCount = categories.filter((category) => category.enabled).length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
            Filtering · {network.name}
          </p>
          <h1 className="mt-2 text-display-m">Categories and rules</h1>
          <p className="mt-2 max-w-[62ch] text-[0.8125rem] leading-relaxed text-muted">
            {enabledCount} of {categories.length} categories are on. Changes are
            published to the resolver within ten seconds — no router restart.
          </p>
        </div>
      </div>

      {error ? (
        <div className="rounded-xs border border-danger/25 bg-danger-soft px-4 py-3 text-[0.8125rem] text-danger">
          {error}
        </div>
      ) : null}

      <Panel title="Categories">
        <div className="grid gap-x-8 gap-y-0 sm:grid-cols-2">
          {categories.map((category) => (
            <div
              key={category.id}
              className="flex items-start justify-between gap-4 border-t border-line py-3.5 first:border-t-0 sm:[&:nth-child(2)]:border-t-0"
            >
              <div>
                <div className="flex items-center gap-2">
                  <p className="text-[0.8125rem] text-ink">{category.name}</p>
                  {savingCategory === category.id ? (
                    <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                      saving
                    </span>
                  ) : null}
                </div>
                <p className="mt-0.5 max-w-[42ch] text-[0.6875rem] leading-relaxed text-muted">
                  {category.description}
                </p>
              </div>
              <Switch
                label={category.name}
                checked={category.enabled}
                disabled={savingCategory === category.id}
                onChange={(value) => toggleCategory(category.id, value)}
              />
            </div>
          ))}
        </div>

        {categories.length === 0 ? (
          <p className="py-4 text-[0.8125rem] text-muted">Loading categories…</p>
        ) : null}
      </Panel>

      <Panel
        title="App blocker"
        action={
          <Badge variant={blockedApps.length > 0 ? "solid" : "neutral"}>
            {blockedApps.length} blocked
          </Badge>
        }
      >
        <p className="mb-4 text-[0.75rem] text-muted">
          Stop specific apps and games from connecting or refreshing feeds on Wi-Fi without any device-side software.
        </p>
        <div className="grid gap-x-8 gap-y-0 sm:grid-cols-2">
          {KNOWN_APPS.map((app) => {
            const isBlocked = blockedApps.includes(app.id);
            return (
              <div
                key={app.id}
                className="flex items-start justify-between gap-4 border-t border-line py-3.5 first:border-t-0 sm:[&:nth-child(2)]:border-t-0"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <p className="text-[0.8125rem] font-medium text-ink">{app.name}</p>
                    {savingApp === app.id ? (
                      <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                        saving
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-0.5 max-w-[42ch] text-[0.6875rem] leading-relaxed text-muted">
                    {app.description}
                  </p>
                </div>
                <Switch
                  label={app.name}
                  checked={isBlocked}
                  disabled={savingApp === app.id}
                  onChange={(checked) => toggleApp(app.id, checked)}
                />
              </div>
            );
          })}
        </div>
      </Panel>

      <div className="grid gap-5 lg:grid-cols-2">
        <RuleList
          kind="block"
          rules={blocked}
          onAdd={addRule}
          onRemove={removeRule}
          busy={busy}
        />
        <RuleList
          kind="allow"
          rules={allowed}
          onAdd={addRule}
          onRemove={removeRule}
          busy={busy}
        />
      </div>

      <p className="text-[0.6875rem] leading-relaxed text-faint">
        Want a false positive corrected for everyone? Open the event in the
        activity log and report it — the category is reviewed centrally.
      </p>
    </div>
  );
}

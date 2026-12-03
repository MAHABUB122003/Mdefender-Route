import { useState } from "react";
import { AlertTriangle, CheckCircle2, CircleDashed, Clock } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { CopyField, Panel, StatusPill } from "../../components/app/ui";
import { cn } from "../../lib/cn";

const ENFORCEMENT_LABEL = {
  dns: "DNS filtering",
  doh: "DNS + encrypted DNS",
  agent: "Full enforcement",
};

const INTEGRATION_LABEL = {
  dns: "Plain DNS",
  doh: "DNS over HTTPS",
  agent: "Agent",
};

function Toggle({ checked, onChange, label, hint }) {
  return (
    <div className="flex items-start justify-between gap-4 border-t border-line py-3.5 first:border-t-0 first:pt-0">
      <div>
        <p className="text-[0.8125rem] text-ink">{label}</p>
        {hint ? <p className="mt-0.5 max-w-[46ch] text-[0.6875rem] leading-relaxed text-muted">{hint}</p> : null}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={cn(
          "relative mt-0.5 inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors",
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
    </div>
  );
}

export function NetworkPanel({
  network,
  onUpdate,
  onDelete,
  onVerify,
  onSimulate,
  busy,
  mode,
}) {
  const [saveState, setSaveState] = useState("idle");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const settings = network.settings ?? { safesearch: true, block_doh: false, logging_days: 7 };
  const checks = network.verification.checks ?? [];

  const patchSettings = async (next) => {
    setSaveState("saving");
    try {
      await onUpdate({ settings: { ...settings, ...next } });
      setSaveState("saved");
      window.setTimeout(() => setSaveState("idle"), 1600);
    } catch {
      setSaveState("error");
    }
  };

  const remove = async () => {
    setDeleting(true);
    try {
      await onDelete();
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
            Network · {network.type}
          </p>
          <h1 className="mt-2 text-display-m">{network.name}</h1>
          <p className="mt-2 flex flex-wrap items-center gap-2 text-[0.8125rem] text-muted">
            <StatusPill status={network.status} />
            <span className="text-faint">·</span>
            <span>{network.timezone}</span>
            <span className="text-faint">·</span>
            <span className="font-mono text-[0.6875rem]">{network.dns.key}</span>
          </p>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-[1.25fr_0.75fr]">
        <div className="space-y-5">
          <Panel
            title="DNS identity"
            action={
              <Badge variant="neutral">{network.region} region</Badge>
            }
          >
            <div className="grid gap-2.5 sm:grid-cols-2">
              <CopyField label="Primary DNS" value={network.dns.primary} />
              <CopyField label="Secondary DNS" value={network.dns.secondary} />
              <div className="sm:col-span-2">
                <CopyField
                  label="DNS over HTTPS"
                  value={network.dns.doh_url}
                  hint="For routers that support encrypted DNS."
                />
              </div>
              <CopyField
                label="DNS over TLS host"
                value={network.dns.dot_host}
                hint="Use with the DoT option on ASUS and MikroTik."
              />
              <CopyField
                label="Network key"
                value={network.dns.key}
                hint="Keep this private — it identifies your network."
              />
              {mode === "advanced" ? (
                <>
                  <CopyField label="IPv6 primary" value={network.dns.ipv6_primary} />
                  <CopyField label="IPv6 secondary" value={network.dns.ipv6_secondary} />
                </>
              ) : null}
              {import.meta.env.DEV ? (
                <div className="sm:col-span-2">
                  <CopyField
                    label="Local Engine DoH (dev)"
                    value={`http://127.0.0.1:8053/dns-query/${network.dns.key}`}
                    hint="Active local DoH resolver tied directly to this network key."
                  />
                </div>
              ) : null}
            </div>
            <p className="mt-4 border-t border-line pt-3 text-[0.75rem] leading-relaxed text-muted">
              The router pair is shared by every network in this region. Queries are
              attributed to you by the network key, not the address — which is why
              the key must stay private.
            </p>
          </Panel>

          <Panel
            title="Verification"
            action={
              <Button
                size="sm"
                variant="secondary"
                onClick={onVerify}
                loading={busy}
                disabled={network.status === "connected"}
              >
                {network.status === "connected" ? "Verified" : "Run verification"}
              </Button>
            }
          >
            <ul className="space-y-2.5">
              {(checks.length
                ? checks
                : [
                    { id: "canary", label: "Canary lookup", state: "waiting" },
                    { id: "ipv4", label: "IPv4 DNS path", state: "waiting" },
                    { id: "ipv6", label: "IPv6 DNS path", state: "unknown" },
                    { id: "doh", label: "Encrypted DNS path", state: "unknown" },
                  ]
              ).map((check) => (
                <li
                  key={check.id}
                  className="flex items-center justify-between gap-3 border-b border-line pb-2.5 last:border-b-0 last:pb-0"
                >
                  <span className="flex items-center gap-2 text-[0.8125rem] text-ink-soft">
                    {check.state === "passed" ? (
                      <CheckCircle2 size={13} className="text-signal" aria-hidden="true" />
                    ) : check.state === "waiting" ? (
                      <CircleDashed size={13} className="text-warn" aria-hidden="true" />
                    ) : (
                      <CircleDashed size={13} className="text-faint" aria-hidden="true" />
                    )}
                    {check.label}
                  </span>
                  <span
                    className={cn(
                      "font-mono text-[0.5625rem] uppercase tracking-[0.1em]",
                      check.state === "passed" && "text-signal",
                      check.state === "waiting" && "text-warn",
                      check.state === "unknown" && "text-faint",
                    )}
                  >
                    {check.state}
                  </span>
                </li>
              ))}
            </ul>

            {network.verification.message ? (
              <p className="mt-4 border-t border-line pt-3 text-[0.75rem] leading-relaxed text-muted">
                {network.verification.message}
              </p>
            ) : null}

            {network.verification.verified_at ? (
              <p className="mt-3 flex items-center gap-2 font-mono text-[0.625rem] text-faint">
                <Clock size={11} aria-hidden="true" />
                verified {new Date(network.verification.verified_at).toLocaleString()}
              </p>
            ) : null}

            {import.meta.env.DEV ? (
              <div className="mt-4">
                <Button size="sm" variant="ghost" onClick={onSimulate} loading={busy}>
                  Simulate a resolver probe (dev)
                </Button>
              </div>
            ) : null}
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel title="Router">
            <p className="text-[0.875rem] font-medium text-ink">
              {network.router.label ?? network.router.vendor}
            </p>
            <p className="mt-0.5 text-[0.75rem] text-muted">
              {network.router.model || "Model not set"}
            </p>

            <div className="mt-4 space-y-2.5 border-t border-line pt-4 text-[0.75rem]">
              <div className="flex justify-between gap-3">
                <span className="text-muted">Enforcement</span>
                <span className="text-ink">{ENFORCEMENT_LABEL[network.enforcement] ?? network.enforcement}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted">Integration</span>
                <span className="text-ink">{INTEGRATION_LABEL[network.router.integration] ?? network.router.integration}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted">Region</span>
                <span className="capitalize text-ink">{network.region}</span>
              </div>
            </div>

            <p className="mt-4 border-t border-line pt-3 text-[0.6875rem] leading-relaxed text-muted">
              {network.enforcement === "dns"
                ? "This router enforces domain filtering. Encrypted DNS in a browser can bypass it unless you close that path."
                : "This router can enforce encrypted DNS at the gateway, which closes the browser Secure DNS bypass."}
            </p>
          </Panel>

          <Panel
            title="Protection settings"
            action={
              <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                {saveState === "saving" ? "saving…" : saveState === "saved" ? "saved" : ""}
              </span>
            }
          >
            <Toggle
              label="SafeSearch"
              hint="Rewrite Google, Bing, DuckDuckGo and YouTube to their restricted variants."
              checked={settings.safesearch}
              onChange={(value) => patchSettings({ safesearch: value })}
            />
            <Toggle
              label="Block encrypted DNS"
              hint="Refuse known DoH/DoT endpoints so browsers cannot resolve around the router."
              checked={settings.block_doh}
              onChange={(value) => patchSettings({ block_doh: value })}
            />
            <div className="flex items-center justify-between gap-4 border-t border-line pt-3.5">
              <div>
                <p className="text-[0.8125rem] text-ink">Log retention</p>
                <p className="mt-0.5 text-[0.6875rem] text-muted">Raw DNS events</p>
              </div>
              <select
                value={settings.logging_days}
                onChange={(event) =>
                  patchSettings({ logging_days: Number(event.target.value) })
                }
                className="rounded-xs border border-line-strong bg-paper px-2 py-1.5 text-[0.75rem] text-ink outline-none focus:border-ink"
              >
                {[1, 3, 7, 14, 30].map((days) => (
                  <option key={days} value={days}>
                    {days} day{days === 1 ? "" : "s"}
                  </option>
                ))}
              </select>
            </div>
            {saveState === "error" ? (
              <p className="mt-3 text-[0.75rem] text-danger">Could not save. Try again.</p>
            ) : null}
          </Panel>

          <Panel title="Danger zone" className="border-danger/20">
            <div className="flex items-start gap-3">
              <AlertTriangle size={15} className="mt-0.5 shrink-0 text-danger" aria-hidden="true" />
              <div>
                <p className="text-[0.8125rem] text-ink">Delete this network</p>
                <p className="mt-1 text-[0.6875rem] leading-relaxed text-muted">
                  Removes its rules, DNS key and retained events. The router keeps
                  pointing at us until you change it back.
                </p>
              </div>
            </div>
            {confirmDelete ? (
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <Button size="sm" variant="danger" onClick={remove} loading={deleting}>
                  Yes, delete
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setConfirmDelete(false)}>
                  Cancel
                </Button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="mt-4 text-[0.75rem] text-danger underline underline-offset-4"
              >
                Delete network
              </button>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

import { useCallback, useEffect, useState } from "react";
import { Laptop, Monitor, Smartphone, Tv, Wifi, X } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Panel, StatusPill } from "../../components/app/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const TYPE_ICON = {
  phone: Smartphone,
  laptop: Laptop,
  desktop: Monitor,
  tv: Tv,
  tablet: Smartphone,
  iot: Wifi,
  console: Monitor,
  other: Wifi,
};

const TYPE_LABELS = ["phone", "laptop", "desktop", "tv", "tablet", "iot", "console", "other"];
const GROUP_LABELS = [
  ["", "No group"],
  ["kids", "Kids"],
  ["teens", "Teens"],
  ["work", "Work"],
  ["guest", "Guest"],
  ["iot", "IoT"],
];

function relative(value) {
  const diff = Date.now() - new Date(value).getTime();
  const minutes = Math.round(diff / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return `${Math.round(hours / 24)} d ago`;
}

export function DevicesPanel({ network }) {
  const [devices, setDevices] = useState([]);
  const [selected, setSelected] = useState(null);
  const [activity, setActivity] = useState([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    if (!network) return;
    try {
      setDevices(await api.devices(network.id));
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
    }
  }, [network]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  const open = async (device) => {
    setSelected({ ...device });
    setActivity([]);
    try {
      const payload = await api.deviceActivity(network.id, device.id);
      setActivity(payload.events ?? []);
    } catch {
      setActivity([]);
    }
  };

  const save = async () => {
    if (!selected) return;
    setSaving(true);
    try {
      const updated = await api.updateDevice(network.id, selected.id, {
        name: selected.name,
        type: selected.type,
        group: selected.group || null,
        paused: selected.paused,
      });
      setDevices((current) =>
        current.map((device) => (device.id === updated.id ? updated : device)),
      );
      setSelected(null);
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setSaving(false);
    }
  };

  if (!network) {
    return (
      <Panel title="Devices">
        <p className="py-6 text-center text-[0.8125rem] text-muted">
          Add a network to see the devices behind it.
        </p>
      </Panel>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
          Devices · {network.name}
        </p>
        <h1 className="mt-2 text-display-m">Connected devices</h1>
        <p className="mt-2 max-w-[64ch] text-[0.8125rem] leading-relaxed text-muted">
          Devices are discovered from DNS activity. A router that hides client
          addresses behind NAT only reveals itself — device-level attribution needs
          client-subnet data or the agent tier.
        </p>
      </div>

      {error ? (
        <div className="rounded-xs border border-danger/25 bg-danger-soft px-4 py-3 text-[0.8125rem] text-danger">
          {error}
        </div>
      ) : null}

      <Panel
        title="Devices seen"
        action={<Badge variant="neutral">{devices.length}</Badge>}
      >
        {devices.length === 0 ? (
          <div className="py-8 text-center">
            <p className="text-[0.875rem] text-ink">No devices yet.</p>
            <p className="mx-auto mt-1 max-w-[46ch] text-[0.75rem] text-muted">
              A device appears the first time it resolves a domain through the
              resolver.
            </p>
          </div>
        ) : (
          <div className="-mx-5 overflow-x-auto">
            <table className="w-full min-w-[720px] border-collapse text-left">
              <thead>
                <tr className="border-y border-line">
                  {["Device", "Type", "Group", "Last seen", "Queries", "Blocked"].map(
                    (label) => (
                      <th
                        key={label}
                        className="px-5 py-2.5 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint"
                      >
                        {label}
                      </th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {devices.map((device) => {
                  const Icon = TYPE_ICON[device.type] ?? Wifi;
                  return (
                    <tr
                      key={device.id}
                      onClick={() => open(device)}
                      className="cursor-pointer border-b border-line/70 transition-colors hover:bg-ink/[0.02]"
                    >
                      <td className="px-5 py-3">
                        <div className="flex items-center gap-2.5">
                          <span className="grid size-7 place-items-center rounded-full border border-line text-ink">
                            <Icon size={13} strokeWidth={1.5} />
                          </span>
                          <div className="min-w-0">
                            <p className="truncate text-[0.8125rem] text-ink">{device.name}</p>
                            <p className="font-mono text-[0.625rem] text-faint">
                              {device.ip ?? "unknown"}
                            </p>
                          </div>
                        </div>
                      </td>
                      <td className="px-5 py-3 text-[0.75rem] capitalize text-muted">
                        {device.type}
                      </td>
                      <td className="px-5 py-3">
                        {device.group ? (
                          <Badge variant="neutral">{device.group}</Badge>
                        ) : (
                          <span className="text-[0.75rem] text-faint">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-5 py-3 text-[0.75rem] text-muted">
                        {relative(device.last_seen)}
                      </td>
                      <td className="px-5 py-3 font-mono text-[0.6875rem] text-ink-soft">
                        {device.query_count}
                      </td>
                      <td className="px-5 py-3 font-mono text-[0.6875rem] text-ink-soft">
                        {device.blocked_count}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <p className="mt-4 border-t border-line pt-3 text-[0.6875rem] leading-relaxed text-muted">
          Source: DNS inference. Router-integrated discovery (ARP tables) arrives
          with the agent tier.
        </p>
      </Panel>

      {selected ? (
        <div className="fixed inset-0 z-50">
          <button
            type="button"
            aria-label="Close device"
            onClick={() => setSelected(null)}
            className="absolute inset-0 bg-ink/25 backdrop-blur-[2px]"
          />
          <aside className="absolute inset-y-0 right-0 flex w-full max-w-[440px] flex-col border-l border-line bg-paper shadow-pop">
            <header className="flex items-center justify-between border-b border-line px-5 py-4">
              <div>
                <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                  Device
                </p>
                <p className="mt-1 text-[0.9375rem] text-ink">{selected.name}</p>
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
              <label className="block text-[0.75rem] font-medium text-ink" htmlFor="device-name">
                Name
              </label>
              <input
                id="device-name"
                value={selected.name}
                onChange={(event) =>
                  setSelected((current) => ({ ...current, name: event.target.value }))
                }
                className="mt-1.5 w-full rounded-xs border border-line-strong bg-paper-raised px-3 py-2 text-[0.875rem] text-ink outline-none focus:border-ink"
              />

              <div className="mt-4 grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[0.75rem] font-medium text-ink" htmlFor="device-type">
                    Type
                  </label>
                  <select
                    id="device-type"
                    value={selected.type}
                    onChange={(event) =>
                      setSelected((current) => ({ ...current, type: event.target.value }))
                    }
                    className="mt-1.5 w-full rounded-xs border border-line-strong bg-paper-raised px-2.5 py-2 text-[0.8125rem] capitalize text-ink outline-none focus:border-ink"
                  >
                    {TYPE_LABELS.map((type) => (
                      <option key={type} value={type}>
                        {type}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[0.75rem] font-medium text-ink" htmlFor="device-group">
                    Group
                  </label>
                  <select
                    id="device-group"
                    value={selected.group ?? ""}
                    onChange={(event) =>
                      setSelected((current) => ({
                        ...current,
                        group: event.target.value || null,
                      }))
                    }
                    className="mt-1.5 w-full rounded-xs border border-line-strong bg-paper-raised px-2.5 py-2 text-[0.8125rem] text-ink outline-none focus:border-ink"
                  >
                    {GROUP_LABELS.map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <dl className="mt-5 space-y-2.5 border-t border-line pt-4 text-[0.75rem]">
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">IP address</dt>
                  <dd className="font-mono text-ink">{selected.ip ?? "unknown"}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">Discovered by</dt>
                  <dd className="text-ink">{selected.source === "dns" ? "DNS activity" : "Router"}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">First seen</dt>
                  <dd className="text-ink">{new Date(selected.first_seen).toLocaleString()}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">Queries</dt>
                  <dd className="text-ink">{selected.query_count}</dd>
                </div>
              </dl>

              <h3 className="mt-6 font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                Recent activity
              </h3>
              <ul className="mt-2 divide-y divide-line">
                {activity.length === 0 ? (
                  <li className="py-2 text-[0.75rem] text-muted">No stored events.</li>
                ) : (
                  activity.slice(0, 8).map((item) => (
                    <li key={item.id} className="flex items-center justify-between gap-3 py-2">
                      <span className="truncate font-mono text-[0.6875rem] text-ink-soft">
                        {item.domain}
                      </span>
                      <Badge variant={item.action === "blocked" ? "danger" : "neutral"}>
                        {item.action}
                      </Badge>
                    </li>
                  ))
                )}
              </ul>

              <div className="mt-6 flex items-center justify-between gap-4 rounded-xs border border-line bg-paper-raised px-3.5 py-3">
                <div>
                  <p className="text-[0.8125rem] text-ink">Pause internet access</p>
                  <p className="mt-0.5 text-[0.6875rem] leading-relaxed text-muted">
                    Applies where the network can identify this device (agent tier).
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={selected.paused}
                  aria-label="Pause internet access"
                  onClick={() =>
                    setSelected((current) => ({ ...current, paused: !current.paused }))
                  }
                  className={cn(
                    "relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors",
                    selected.paused ? "border-ink bg-ink" : "border-line-strong bg-transparent",
                  )}
                >
                  <span
                    className={cn(
                      "size-[14px] rounded-full transition-transform",
                      selected.paused ? "translate-x-[19px] bg-paper" : "translate-x-[3px] bg-faint",
                    )}
                  />
                </button>
              </div>
            </div>

            <footer className="flex items-center justify-between gap-3 border-t border-line px-5 py-4">
              <StatusPill status={network.status} />
              <div className="flex gap-2">
                <Button variant="ghost" size="sm" onClick={() => setSelected(null)}>
                  Cancel
                </Button>
                <Button size="sm" onClick={save} loading={saving}>
                  Save device
                </Button>
              </div>
            </footer>
          </aside>
        </div>
      ) : null}
    </div>
  );
}

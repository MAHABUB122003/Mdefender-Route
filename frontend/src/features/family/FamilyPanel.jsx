import { useCallback, useEffect, useState } from "react";
import { Plus, Trash2, X } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Panel } from "../../components/app/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const DAYS = [
  ["Mon", 0],
  ["Tue", 1],
  ["Wed", 2],
  ["Thu", 3],
  ["Fri", 4],
  ["Sat", 5],
  ["Sun", 6],
];

const MODES = [
  {
    id: "off",
    title: "Off",
    body: "Only threat categories are blocked. Social, gaming and streaming stay open.",
  },
  {
    id: "balanced",
    title: "Balanced",
    body: "Threats plus adult and gambling are blocked. Distractions stay available.",
  },
  {
    id: "strict",
    title: "Strict",
    body: "Everything is filtered, including social, gaming and streaming.",
  },
];

const SCHEDULE_CATEGORIES = [
  ["social", "Social"],
  ["gaming", "Gaming"],
  ["streaming", "Streaming"],
  ["vpn", "VPN & Proxy"],
  ["adult", "Adult"],
  ["ads", "Ads"],
];

function emptyDraft() {
  return {
    name: "",
    action: "pause",
    days: [0, 1, 2, 3, 4, 5, 6],
    start: "22:00",
    end: "06:00",
    categories: [],
  };
}

function windowLabel(schedule) {
  const days = schedule.days.length === 7 ? "Every day" : schedule.days.map((day) => DAYS[day][0]).join(", ");
  return `${days} · ${schedule.start}–${schedule.end}`;
}

export function FamilyPanel({ network }) {
  const [family, setFamily] = useState(null);
  const [schedules, setSchedules] = useState([]);
  const [draft, setDraft] = useState(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    if (!network) return;
    try {
      const [familyState, scheduleList] = await Promise.all([
        api.family(network.id),
        api.schedules(network.id),
      ]);
      setFamily(familyState);
      setSchedules(scheduleList);
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
    }
  }, [network]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  if (!network) {
    return (
      <Panel title="Family">
        <p className="py-6 text-center text-[0.8125rem] text-muted">
          Add a network before setting family controls.
        </p>
      </Panel>
    );
  }

  const setMode = async (mode) => {
    setSaving(true);
    try {
      const result = await api.setFamily(network.id, mode);
      setFamily((current) => ({ ...current, mode }));
      setError(null);
      return result;
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setSaving(false);
    }
  };

  const addSchedule = async () => {
    if (!draft || draft.name.trim().length < 2) {
      setError("Give the schedule a name.");
      return;
    }
    setSaving(true);
    try {
      const created = await api.createSchedule(network.id, {
        name: draft.name.trim(),
        action: draft.action,
        categories: draft.action === "block" ? draft.categories : [],
        start: draft.start,
        end: draft.end,
        days: draft.days,
      });
      setSchedules((current) => [created, ...current]);
      setDraft(null);
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setSaving(false);
    }
  };

  const toggle = async (schedule) => {
    const next = !schedule.enabled;
    setSchedules((current) =>
      current.map((item) => (item.id === schedule.id ? { ...item, enabled: next } : item)),
    );
    try {
      await api.toggleSchedule(network.id, schedule.id, next);
    } catch (apiError) {
      setError(apiError.message);
      load();
    }
  };

  const remove = async (schedule) => {
    setSchedules((current) => current.filter((item) => item.id !== schedule.id));
    try {
      await api.deleteSchedule(network.id, schedule.id);
    } catch (apiError) {
      setError(apiError.message);
      load();
    }
  };

  const currentMode = family?.mode ?? "balanced";

  return (
    <div className="space-y-5">
      <div>
        <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
          Family · {network.name}
        </p>
        <h1 className="mt-2 text-display-m">Family protection</h1>
        <p className="mt-2 max-w-[64ch] text-[0.8125rem] leading-relaxed text-muted">
          Choose how strict the network is, then add windows for bedtime and study
          time. The resolver applies changes within ten seconds.
        </p>
      </div>

      {error ? (
        <div className="rounded-xs border border-danger/25 bg-danger-soft px-4 py-3 text-[0.8125rem] text-danger">
          {error}
        </div>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-3">
        {MODES.map((mode) => {
          const active = currentMode === mode.id;
          return (
            <button
              key={mode.id}
              type="button"
              onClick={() => setMode(mode.id)}
              aria-pressed={active}
              className={cn(
                "rounded-md border p-5 text-left transition-colors",
                active ? "border-ink bg-paper-raised" : "border-line hover:border-line-strong",
              )}
            >
              <div className="flex items-center justify-between">
                <span className="text-[0.9375rem] font-medium text-ink">{mode.title}</span>
                {active ? <Badge variant="solid">current</Badge> : null}
              </div>
              <p className="mt-2 text-[0.75rem] leading-relaxed text-muted">{mode.body}</p>
            </button>
          );
        })}
      </div>

      {currentMode === "custom" ? (
        <p className="text-[0.75rem] text-muted">
          Categories were customised manually, so no preset is active.
        </p>
      ) : null}

      <Panel
        title="Schedules"
        action={
          <Button size="sm" variant="secondary" onClick={() => setDraft(emptyDraft())}>
            <Plus size={13} aria-hidden="true" />
            New schedule
          </Button>
        }
      >
        {schedules.length === 0 ? (
          <p className="py-3 text-[0.8125rem] text-muted">
            No schedules yet. A bedtime window is the usual first one.
          </p>
        ) : (
          <ul className="divide-y divide-line">
            {schedules.map((schedule) => (
              <li key={schedule.id} className="flex items-center justify-between gap-4 py-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="text-[0.875rem] text-ink">{schedule.name}</p>
                    <Badge variant={schedule.action === "pause" ? "danger" : "warn"}>
                      {schedule.action === "pause" ? "Pause all" : schedule.categories.join(", ")}
                    </Badge>
                    {schedule.enabled ? null : <Badge variant="neutral">disabled</Badge>}
                  </div>
                  <p className="mt-1 font-mono text-[0.625rem] text-faint">
                    {windowLabel(schedule)}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={schedule.enabled}
                    aria-label={`Toggle ${schedule.name}`}
                    onClick={() => toggle(schedule)}
                    className={cn(
                      "relative inline-flex h-[20px] w-[34px] items-center rounded-full border transition-colors",
                      schedule.enabled ? "border-ink bg-ink" : "border-line-strong bg-transparent",
                    )}
                  >
                    <span
                      className={cn(
                        "size-[12px] rounded-full transition-transform",
                        schedule.enabled ? "translate-x-[18px] bg-paper" : "translate-x-[3px] bg-faint",
                      )}
                    />
                  </button>
                  <button
                    type="button"
                    onClick={() => remove(schedule)}
                    aria-label={`Delete ${schedule.name}`}
                    className="grid size-7 place-items-center rounded-full text-faint hover:bg-danger-soft hover:text-danger"
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}

        <p className="mt-4 border-t border-line pt-3 text-[0.6875rem] leading-relaxed text-muted">
          A pause window blocks everything except critical infrastructure such as
          banking and government sites.
        </p>
      </Panel>

      {draft ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <button
            type="button"
            aria-label="Close"
            onClick={() => setDraft(null)}
            className="absolute inset-0 bg-ink/25 backdrop-blur-[2px]"
          />
          <div className="relative w-full max-w-[480px] rounded-md border border-line bg-paper shadow-pop">
            <header className="flex items-center justify-between border-b border-line px-5 py-4">
              <h2 className="text-[0.9375rem] font-medium text-ink">New schedule</h2>
              <button
                type="button"
                onClick={() => setDraft(null)}
                aria-label="Close"
                className="grid size-8 place-items-center rounded-full border border-line-strong text-ink"
              >
                <X size={14} />
              </button>
            </header>

            <div className="space-y-4 p-5">
              <div>
                <label className="text-[0.75rem] font-medium text-ink" htmlFor="schedule-name">
                  Name
                </label>
                <input
                  id="schedule-name"
                  value={draft.name}
                  onChange={(event) =>
                    setDraft((current) => ({ ...current, name: event.target.value }))
                  }
                  placeholder="Bedtime"
                  className="mt-1.5 w-full rounded-xs border border-line-strong bg-paper-raised px-3 py-2 text-[0.875rem] text-ink outline-none focus:border-ink"
                />
              </div>

              <div>
                <span className="text-[0.75rem] font-medium text-ink">Action</span>
                <div className="mt-1.5 grid grid-cols-2 gap-2">
                  {[
                    ["pause", "Pause everything"],
                    ["block", "Block categories"],
                  ].map(([value, label]) => (
                    <button
                      key={value}
                      type="button"
                      onClick={() =>
                        setDraft((current) => ({ ...current, action: value }))
                      }
                      aria-pressed={draft.action === value}
                      className={cn(
                        "rounded-xs border px-3 py-2 text-[0.75rem] transition-colors",
                        draft.action === value
                          ? "border-ink bg-ink text-paper"
                          : "border-line-strong text-ink-soft",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <span className="text-[0.75rem] font-medium text-ink">Days</span>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {DAYS.map(([label, value]) => {
                    const active = draft.days.includes(value);
                    return (
                      <button
                        key={value}
                        type="button"
                        onClick={() =>
                          setDraft((current) => ({
                            ...current,
                            days: active
                              ? current.days.filter((day) => day !== value)
                              : [...current.days, value].sort(),
                          }))
                        }
                        aria-pressed={active}
                        className={cn(
                          "h-8 min-w-10 rounded-full border px-2 text-[0.6875rem] transition-colors",
                          active
                            ? "border-ink bg-ink text-paper"
                            : "border-line-strong text-muted",
                        )}
                      >
                        {label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[0.75rem] font-medium text-ink" htmlFor="start">
                    Start
                  </label>
                  <input
                    id="start"
                    type="time"
                    value={draft.start}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, start: event.target.value }))
                    }
                    className="mt-1.5 w-full rounded-xs border border-line-strong bg-paper-raised px-3 py-2 font-mono text-[0.8125rem] text-ink outline-none focus:border-ink"
                  />
                </div>
                <div>
                  <label className="text-[0.75rem] font-medium text-ink" htmlFor="end">
                    End
                  </label>
                  <input
                    id="end"
                    type="time"
                    value={draft.end}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, end: event.target.value }))
                    }
                    className="mt-1.5 w-full rounded-xs border border-line-strong bg-paper-raised px-3 py-2 font-mono text-[0.8125rem] text-ink outline-none focus:border-ink"
                  />
                </div>
              </div>

              {draft.action === "block" ? (
                <div>
                  <span className="text-[0.75rem] font-medium text-ink">Categories</span>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {SCHEDULE_CATEGORIES.map(([id, label]) => {
                      const active = draft.categories.includes(id);
                      return (
                        <button
                          key={id}
                          type="button"
                          onClick={() =>
                            setDraft((current) => ({
                              ...current,
                              categories: active
                                ? current.categories.filter((item) => item !== id)
                                : [...current.categories, id],
                            }))
                          }
                          aria-pressed={active}
                          className={cn(
                            "h-7 rounded-full border px-2.5 text-[0.6875rem] transition-colors",
                            active
                              ? "border-ink bg-ink text-paper"
                              : "border-line-strong text-muted",
                          )}
                        >
                          {label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ) : null}
            </div>

            <footer className="flex items-center justify-end gap-2 border-t border-line px-5 py-4">
              <Button variant="ghost" size="sm" onClick={() => setDraft(null)}>
                Cancel
              </Button>
              <Button size="sm" onClick={addSchedule} loading={saving}>
                Create schedule
              </Button>
            </footer>
          </div>
        </div>
      ) : null}
    </div>
  );
}

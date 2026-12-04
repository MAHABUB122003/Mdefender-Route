import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Info } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Panel } from "../../components/app/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const PRECEDENCE = [
  ["Device policy", "Applies to one device or group. Wins over everything, where the network can identify the device."],
  ["Schedule", "An active window can pause the network or block chosen categories."],
  ["Allow list", "Overrides category blocks and threat intelligence for that domain."],
  ["Block list", "Exact match first, then the closest parent suffix."],
  ["Category", "The category switches for this network."],
  ["Network default", "Applied when nothing above matched."],
  ["Threat index", "Signature, heuristic and classifier decisions."],
];

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

function minutes(value) {
  const [hour, minute] = value.split(":").map(Number);
  return hour * 60 + minute;
}

function overlaps(a, b) {
  const sameDay = a.days.some((day) => b.days.includes(day));
  if (!sameDay) return false;
  const aStart = minutes(a.start);
  const aEnd = minutes(a.end);
  const bStart = minutes(b.start);
  const bEnd = minutes(b.end);
  const aWraps = aEnd <= aStart;
  const bWraps = bEnd <= bStart;

  if (!aWraps && !bWraps) return aStart < bEnd && bStart < aEnd;
  return true; // an overnight window overlaps almost everything on a shared day
}

export function PoliciesPanel({ network }) {
  const [rules, setRules] = useState([]);
  const [categories, setCategories] = useState([]);
  const [schedules, setSchedules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    if (!network) return;
    try {
      const [ruleList, categoryList, scheduleList] = await Promise.all([
        api.rules(network.id),
        api.categories(network.id),
        api.schedules(network.id),
      ]);
      setRules(ruleList);
      setCategories(categoryList);
      setSchedules(scheduleList);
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
      <Panel title="Policies">
        <p className="py-6 text-center text-[0.8125rem] text-muted">
          Add a network to review its policy.
        </p>
      </Panel>
    );
  }

  if (error) {
    return (
      <Panel title="Policies">
        <p className="py-4 text-[0.8125rem] text-danger">{error}</p>
      </Panel>
    );
  }

  const entries = [];
  const blocked = rules.filter((rule) => rule.kind === "block");
  const allowed = rules.filter((rule) => rule.kind === "allow");

  for (const rule of allowed) {
    if (blocked.some((item) => item.domain === rule.domain)) {
      entries.push({
        tone: "warn",
        title: `${rule.domain} is on both lists`,
        body: "The allow list wins, so this domain is reachable. Remove one of the rules to make the intent explicit.",
      });
    }
  }

  const enabledSchedules = schedules.filter((schedule) => schedule.enabled);
  for (let i = 0; i < enabledSchedules.length; i += 1) {
    for (let j = i + 1; j < enabledSchedules.length; j += 1) {
      if (overlaps(enabledSchedules[i], enabledSchedules[j])) {
        entries.push({
          tone: "warn",
          title: `“${enabledSchedules[i].name}” overlaps “${enabledSchedules[j].name}”`,
          body: "Both windows can be active at the same time. If one pauses and the other blocks categories, the pause wins.",
        });
      }
    }
  }

  const disabled = new Set(
    categories.filter((category) => !category.enabled).map((category) => category.id),
  );
  const scheduledCategories = new Set(
    enabledSchedules.flatMap((schedule) => schedule.categories ?? []),
  );
  for (const category of scheduledCategories) {
    if (disabled.has(category)) {
      entries.push({
        tone: "info",
        title: `${category} is off globally but blocked by a schedule`,
        body: "The category switch is off for the whole network, and the schedule still blocks it inside its window.",
      });
    }
  }

  if (entries.length === 0) {
    entries.push({
      tone: "ok",
      title: "No conflicts detected",
      body: "Rules, categories and schedules do not contradict each other.",
    });
  }

  return (
    <div className="space-y-5">
      <div>
        <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
          Policies · {network.name}
        </p>
        <h1 className="mt-2 text-display-m">Effective policy</h1>
        <p className="mt-2 max-w-[64ch] text-[0.8125rem] leading-relaxed text-muted">
          The resolver applies these rules in a fixed order. This page shows what is
          configured and where two settings disagree.
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        {[
          ["Categories on", `${categories.filter((category) => category.enabled).length} / ${categories.length || 13}`],
          ["Custom rules", `${blocked.length} block · ${allowed.length} allow`],
          ["Schedules", `${enabledSchedules.length} of ${schedules.length} enabled`],
        ].map(([label, value]) => (
          <div key={label} className="rounded-md border border-line bg-paper-raised px-4 py-3.5">
            <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
              {label}
            </p>
            <p className="mt-1.5 text-[1rem] text-ink">{value}</p>
          </div>
        ))}
      </div>

      <Panel
        title="Conflicts and notes"
        action={
          <Badge variant={entries[0].tone === "ok" ? "signal" : "warn"}>
            {entries[0].tone === "ok" ? "clear" : `${entries.length} to review`}
          </Badge>
        }
      >
        <ul className="space-y-3">
          {entries.map((entry) => (
            <li
              key={`${entry.title}-${entry.body.slice(0, 20)}`}
              className={cn(
                "flex gap-3 rounded-xs border px-3.5 py-3",
                entry.tone === "warn" && "border-warn/30 bg-warn-soft/50",
                entry.tone === "info" && "border-line bg-paper",
                entry.tone === "ok" && "border-signal/25 bg-signal-soft/40",
              )}
            >
              {entry.tone === "warn" ? (
                <AlertTriangle size={14} className="mt-0.5 shrink-0 text-warn" />
              ) : (
                <Info size={14} className="mt-0.5 shrink-0 text-muted" />
              )}
              <div>
                <p className="text-[0.8125rem] text-ink">{entry.title}</p>
                <p className="mt-0.5 text-[0.75rem] leading-relaxed text-muted">{entry.body}</p>
              </div>
            </li>
          ))}
        </ul>
      </Panel>

      <Panel title="Precedence (highest first)">
        <ol className="divide-y divide-line">
          {PRECEDENCE.map(([name, body], index) => (
            <li key={name} className="grid gap-2 py-3 sm:grid-cols-[2rem_10rem_1fr] sm:gap-4">
              <span className="font-mono text-[0.625rem] text-faint">{index + 1}</span>
              <span className="text-[0.8125rem] text-ink">{name}</span>
              <span className="text-[0.75rem] leading-relaxed text-muted">{body}</span>
            </li>
          ))}
        </ol>
      </Panel>

      <Panel title="Schedules">
        {schedules.length === 0 ? (
          <p className="py-2 text-[0.8125rem] text-muted">No schedules configured.</p>
        ) : (
          <ul className="divide-y divide-line">
            {schedules.map((schedule) => (
              <li key={schedule.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[0.8125rem] text-ink">{schedule.name}</span>
                    <Badge variant={schedule.enabled ? "signal" : "neutral"}>
                      {schedule.enabled ? "enabled" : "disabled"}
                    </Badge>
                    <Badge variant={schedule.action === "pause" ? "danger" : "warn"}>
                      {schedule.action === "pause" ? "pause all" : schedule.categories.join(", ")}
                    </Badge>
                  </div>
                  <p className="mt-1 font-mono text-[0.625rem] text-faint">
                    {schedule.days.map((day) => DAYS[day]).join(", ")} · {schedule.start}–
                    {schedule.end}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      {loading ? (
        <p className="text-center font-mono text-[0.625rem] uppercase tracking-[0.12em] text-faint">
          Loading policy
        </p>
      ) : null}
    </div>
  );
}

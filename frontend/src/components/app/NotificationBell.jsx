import { useCallback, useEffect, useState } from "react";
import { Bell, CheckCheck, X } from "lucide-react";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const SEVERITY = {
  info: "border-line text-muted",
  warning: "border-warn/30 bg-warn-soft text-warn",
  critical: "border-danger/30 bg-danger-soft text-danger",
};

function ago(value) {
  const diff = Date.now() - new Date(value).getTime();
  const minutes = Math.round(diff / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h`;
  return `${Math.round(hours / 24)}d`;
}

export function NotificationBell() {
  const [items, setItems] = useState([]);
  const [unread, setUnread] = useState(0);
  const [open, setOpen] = useState(false);

  const load = useCallback(async () => {
    try {
      const payload = await api.notifications();
      setItems(payload.items);
      setUnread(payload.unread);
    } catch {
      /* the bell is not critical; leave the last known state */
    }
  }, []);

  useEffect(() => {
    // Initial load plus a slow poll; notifications are not real-time by design.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
    const timer = window.setInterval(load, 30000);
    return () => window.clearInterval(timer);
  }, [load]);

  const markAll = async () => {
    await api.markAllNotificationsRead();
    setItems((current) =>
      current.map((item) => ({ ...item, read_at: item.read_at ?? new Date().toISOString() })),
    );
    setUnread(0);
  };

  const openItem = async (item) => {
    if (!item.read_at) {
      await api.markNotificationRead(item.id);
      setItems((current) =>
        current.map((entry) =>
          entry.id === item.id
            ? { ...entry, read_at: new Date().toISOString() }
            : entry,
        ),
      );
      setUnread((current) => Math.max(0, current - 1));
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label={`Notifications${unread ? `, ${unread} unread` : ""}`}
        className="relative grid size-9 place-items-center rounded-full border border-line-strong text-ink transition-colors hover:border-ink"
      >
        <Bell size={15} strokeWidth={1.6} />
        {unread > 0 ? (
          <span className="absolute -right-1 -top-1 grid min-w-[16px] place-items-center rounded-full bg-ink px-1 font-mono text-[0.5rem] leading-[16px] text-paper">
            {unread > 9 ? "9+" : unread}
          </span>
        ) : null}
      </button>

      {open ? (
        <div className="fixed inset-0 z-50">
          <button
            type="button"
            aria-label="Close notifications"
            onClick={() => setOpen(false)}
            className="absolute inset-0 bg-ink/20 backdrop-blur-[1px]"
          />
          <aside className="absolute inset-y-0 right-0 flex w-full max-w-[400px] flex-col border-l border-line bg-paper shadow-pop">
            <header className="flex items-center justify-between border-b border-line px-5 py-4">
              <div>
                <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                  Notifications
                </p>
                <p className="mt-1 text-[0.9375rem] text-ink">
                  {unread > 0 ? `${unread} unread` : "All caught up"}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close"
                className="grid size-8 place-items-center rounded-full border border-line-strong text-ink"
              >
                <X size={14} />
              </button>
            </header>

            <div className="flex items-center justify-between border-b border-line px-5 py-2.5">
              <button
                type="button"
                onClick={markAll}
                disabled={unread === 0}
                className="inline-flex items-center gap-1.5 text-[0.75rem] text-muted transition-colors hover:text-ink disabled:opacity-40"
              >
                <CheckCheck size={13} /> Mark all read
              </button>
              <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                last 60 days
              </span>
            </div>

            <div className="flex-1 overflow-y-auto">
              {items.length === 0 ? (
                <p className="px-5 py-10 text-center text-[0.8125rem] text-muted">
                  No notifications yet.
                </p>
              ) : (
                <ul className="divide-y divide-line">
                  {items.map((item) => (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => openItem(item)}
                        className={cn(
                          "flex w-full gap-3 px-5 py-4 text-left transition-colors hover:bg-ink/[0.02]",
                          !item.read_at && "bg-ink/[0.015]",
                        )}
                      >
                        <span
                          aria-hidden="true"
                          className={cn(
                            "mt-1.5 size-1.5 shrink-0 rounded-full",
                            item.read_at ? "bg-line-strong" : "bg-ink",
                          )}
                        />
                        <span className="min-w-0 flex-1">
                          <span className="flex items-baseline justify-between gap-3">
                            <span className="text-[0.8125rem] text-ink">{item.title}</span>
                            <span className="shrink-0 font-mono text-[0.5625rem] text-faint">
                              {ago(item.created_at)}
                            </span>
                          </span>
                          {item.body ? (
                            <span className="mt-0.5 block text-[0.75rem] leading-relaxed text-muted">
                              {item.body}
                            </span>
                          ) : null}
                          <span
                            className={cn(
                              "mt-1.5 inline-flex rounded-full border px-2 py-0.5 font-mono text-[0.5rem] uppercase tracking-[0.1em]",
                              SEVERITY[item.severity] ?? SEVERITY.info,
                            )}
                          >
                            {item.type}
                          </span>
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </aside>
        </div>
      ) : null}
    </>
  );
}

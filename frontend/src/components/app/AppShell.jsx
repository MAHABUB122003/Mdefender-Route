import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ChevronDown,
  CreditCard,
  Gauge,
  Globe2,
  Layers,
  LayoutDashboard,
  LogOut,
  Menu,
  Plus,
  Router,
  Settings,
  ShieldCheck,
  Smartphone,
  Users,
  X,
} from "lucide-react";
import { Logo } from "../site/Logo";
import { Button } from "../ui/Button";
import { StatusPill } from "./ui";
import { NotificationBell } from "./NotificationBell";
import { cn } from "../../lib/cn";

const NAV = [
  { id: "overview", label: "Overview", icon: LayoutDashboard, modes: ["simple", "advanced"] },
  { id: "network", label: "Network", icon: Router, modes: ["simple", "advanced"] },
  { id: "filtering", label: "Filtering", icon: ShieldCheck, modes: ["simple", "advanced"] },
  { id: "devices", label: "Devices", icon: Smartphone, modes: ["simple", "advanced"] },
  { id: "activity", label: "Activity", icon: Activity, modes: ["simple", "advanced"] },
  { id: "family", label: "Family", icon: Users, modes: ["simple", "advanced"] },
  { id: "engine", label: "AI engine", icon: Layers, modes: ["advanced"] },
  { id: "performance", label: "Performance", icon: Gauge, modes: ["advanced"] },
  { id: "policies", label: "Policies", icon: Globe2, modes: ["advanced", "simple"] },
  { id: "billing", label: "Billing", icon: CreditCard, modes: ["simple", "advanced"] },
  { id: "settings", label: "Settings", icon: Settings, modes: ["simple", "advanced"] },
];

function initials(name = "") {
  return name
    .split(" ")
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase())
    .join("");
}

export function AppShell({
  user,
  networks,
  activeNetwork,
  onSelectNetwork,
  section,
  onSection,
  mode,
  onMode,
  onAddNetwork,
  onLogout,
  children,
}) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const items = NAV.filter((item) => item.modes.includes(mode));

  const nav = (
    <nav aria-label="Dashboard" className="mt-6 space-y-0.5">
      {items.map((item) => {
        const Icon = item.icon;
        const active = section === item.id;
        return (
          <button
            key={item.id}
            type="button"
            disabled={item.soon}
            onClick={() => {
              onSection(item.id);
              setMobileOpen(false);
            }}
            aria-current={active ? "page" : undefined}
            className={cn(
              "flex w-full items-center gap-3 rounded-sm px-3 py-2 text-left text-[0.8125rem] transition-colors",
              active
                ? "bg-ink text-paper"
                : item.soon
                  ? "text-faint"
                  : "text-ink-soft hover:bg-ink/[0.04] hover:text-ink",
              item.soon && "cursor-not-allowed",
            )}
          >
            <Icon size={15} strokeWidth={1.6} aria-hidden="true" />
            <span className="flex-1">{item.label}</span>
            {item.soon ? (
              <span className="font-mono text-[0.5rem] uppercase tracking-[0.1em] opacity-70">
                soon
              </span>
            ) : null}
          </button>
        );
      })}
    </nav>
  );

  const networkSwitcher = (
    <div className="mt-6">
      <label
        htmlFor="network-switcher"
        className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint"
      >
        Network
      </label>
      <div className="relative mt-1.5">
        <select
          id="network-switcher"
          value={activeNetwork?.id ?? ""}
          onChange={(event) => {
            if (event.target.value === "__add") {
              onAddNetwork();
              return;
            }
            onSelectNetwork(event.target.value);
          }}
          className="w-full appearance-none rounded-xs border border-line-strong bg-paper-raised px-3 py-2 pr-8 text-[0.8125rem] text-ink outline-none focus:border-ink"
        >
          {networks.length === 0 ? <option value="">No networks yet</option> : null}
          {networks.map((network) => (
            <option key={network.id} value={network.id}>
              {network.name}
            </option>
          ))}
          <option value="__add">+ Add network…</option>
        </select>
        <ChevronDown
          size={13}
          className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-faint"
          aria-hidden="true"
        />
      </div>
      {activeNetwork ? (
        <div className="mt-2">
          <StatusPill status={activeNetwork.status} />
        </div>
      ) : null}
    </div>
  );

  return (
    <div className="min-h-screen bg-paper lg:grid lg:grid-cols-[244px_1fr]">
      <aside className="hidden border-r border-line bg-paper lg:flex lg:h-screen lg:flex-col lg:sticky lg:top-0">
        <div className="flex h-[64px] shrink-0 items-center border-b border-line px-5">
          <Link to="/" aria-label="MDefender Route — home">
            <Logo />
          </Link>
        </div>

        <div className="flex-1 overflow-y-auto px-3 py-5">
          {networkSwitcher}

          <div className="mt-6 border-t border-line pt-4">{nav}</div>

          <div className="mt-6 border-t border-line pt-4">
            <p className="px-3 font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
              Interface
            </p>
            <div className="mt-2 flex rounded-full border border-line p-0.5">
              {["simple", "advanced"].map((option) => (
                <button
                  key={option}
                  type="button"
                  onClick={() => onMode(option)}
                  aria-pressed={mode === option}
                  className={cn(
                    "flex-1 rounded-full px-2 py-1.5 font-mono text-[0.5625rem] uppercase tracking-[0.1em] transition-colors",
                    mode === option ? "bg-ink text-paper" : "text-muted hover:text-ink",
                  )}
                >
                  {option}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="shrink-0 border-t border-line p-3">
          <div className="flex items-center gap-2.5 rounded-sm px-2 py-2">
            <span className="grid size-8 shrink-0 place-items-center rounded-full bg-ink text-[0.625rem] font-medium text-paper">
              {initials(user?.name)}
            </span>
            <div className="min-w-0 flex-1">
              <p className="truncate text-[0.75rem] text-ink">{user?.name}</p>
              <p className="truncate text-[0.625rem] text-faint">{user?.email}</p>
            </div>
            <button
              type="button"
              onClick={onLogout}
              aria-label="Sign out"
              className="grid size-7 place-items-center rounded-full text-faint transition-colors hover:bg-ink/[0.05] hover:text-ink"
            >
              <LogOut size={13} />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-h-screen flex-col">
        <header className="sticky top-0 z-30 flex h-[64px] items-center justify-between gap-4 border-b border-line bg-paper/90 px-4 backdrop-blur-md lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open menu"
              className="grid size-9 place-items-center rounded-full border border-line-strong text-ink lg:hidden"
            >
              <Menu size={15} />
            </button>
            <span className="lg:hidden">
              <Logo showWordmark={false} />
            </span>
            <div className="hidden min-w-0 lg:block">
              <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                {activeNetwork ? activeNetwork.name : "No network selected"}
              </p>
              <p className="truncate text-[0.875rem] text-ink">
                {NAV.find((item) => item.id === section)?.label ?? "Overview"}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {activeNetwork ? <StatusPill status={activeNetwork.status} /> : null}
            <NotificationBell />
            <Button size="sm" variant="secondary" onClick={onAddNetwork} className="hidden sm:inline-flex">
              <Plus size={13} aria-hidden="true" />
              Add network
            </Button>
          </div>
        </header>

        <main className="flex-1 px-4 py-6 lg:px-8 lg:py-8">{children}</main>
      </div>

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden">
          <button
            type="button"
            aria-label="Close menu"
            onClick={() => setMobileOpen(false)}
            className="absolute inset-0 bg-ink/30 backdrop-blur-sm"
          />
          <div className="absolute inset-y-0 left-0 flex w-[280px] flex-col bg-paper shadow-pop">
            <div className="flex h-[64px] items-center justify-between border-b border-line px-5">
              <Logo />
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close menu"
                className="grid size-8 place-items-center rounded-full text-muted"
              >
                <X size={16} />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto px-3 py-5">
              {networkSwitcher}
              <div className="mt-6 border-t border-line pt-4">{nav}</div>
            </div>
            <div className="border-t border-line p-4">
              <button
                type="button"
                onClick={onLogout}
                className="flex w-full items-center gap-2 text-[0.8125rem] text-muted"
              >
                <LogOut size={14} /> Sign out
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

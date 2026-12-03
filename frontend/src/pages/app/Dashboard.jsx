import { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { AppShell } from "../../components/app/AppShell";
import { NetworkWizard } from "../../components/app/NetworkWizard";
import { OverviewPanel } from "../../features/overview/OverviewPanel";
import { NetworkPanel } from "../../features/network/NetworkPanel";
import { FilteringPanel } from "../../features/filtering/FilteringPanel";
import { ActivityPanel } from "../../features/activity/ActivityPanel";
import { DevicesPanel } from "../../features/devices/DevicesPanel";
import { FamilyPanel } from "../../features/family/FamilyPanel";
import { EnginePanel } from "../../features/engine/EnginePanel";
import { PerformancePanel } from "../../features/performance/PerformancePanel";
import { PoliciesPanel } from "../../features/policies/PoliciesPanel";
import { BillingPanel } from "../../features/billing/BillingPanel";
import { SettingsPanel } from "../../features/settings/SettingsPanel";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";

const MODE_KEY = "mdefender.mode";
const ADVANCED_ONLY = new Set(["engine", "performance"]);

export function Dashboard() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [networks, setNetworks] = useState([]);
  const [activeId, setActiveId] = useState("");
  const section = searchParams.get("section") ?? "overview";
  const [mode, setMode] = useState(() => {
    const urlSection = new URLSearchParams(window.location.search).get("section");
    if (urlSection && ADVANCED_ONLY.has(urlSection)) return "advanced";
    try {
      return window.localStorage.getItem(MODE_KEY) ?? user?.mode ?? "simple";
    } catch {
      return "simple";
    }
  });
  const [wizardOpen, setWizardOpen] = useState(
    () => new URLSearchParams(window.location.search).get("add") === "1",
  );
  const [wizardKey, setWizardKey] = useState(0);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    try {
      const list = await api.networks();
      setNetworks(list);
      setError(null);
      setActiveId((current) => {
        if (current && list.some((network) => network.id === current)) return current;
        return list[0]?.id ?? "";
      });
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Initial fetch on mount. State is only written after the request resolves.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  const activeNetwork = networks.find((network) => network.id === activeId) ?? null;

  const upsert = useCallback((network) => {
    setNetworks((current) => {
      const exists = current.some((item) => item.id === network.id);
      return exists
        ? current.map((item) => (item.id === network.id ? network : item))
        : [network, ...current];
    });
    setActiveId(network.id);
  }, []);

  const changeMode = (next) => {
    setMode(next);
    try {
      window.localStorage.setItem(MODE_KEY, next);
    } catch {
      /* preference is best effort */
    }
  };

  const setSection = useCallback(
    (id) => {
      if (ADVANCED_ONLY.has(id) && mode === "simple") {
        setMode("advanced");
        try {
          window.localStorage.setItem(MODE_KEY, "advanced");
        } catch {
          /* preference is best effort */
        }
      }
      const next = new URLSearchParams(window.location.search);
      if (id === "overview") next.delete("section");
      else next.set("section", id);
      next.delete("add");
      setSearchParams(next, { replace: true });
    },
    [setSearchParams, mode],
  );

  const closeWizard = () => {
    setWizardOpen(false);
    const next = new URLSearchParams(window.location.search);
    next.delete("add");
    setSearchParams(next, { replace: true });
  };

  const verify = async () => {
    if (!activeNetwork) return;
    setBusy(true);
    setError(null);
    try {
      upsert(await api.startVerification(activeNetwork.id));
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(false);
    }
  };

  const simulate = async () => {
    if (!activeNetwork) return;
    setBusy(true);
    setError(null);
    try {
      upsert(await api.simulateProbe(activeNetwork.id));
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(false);
    }
  };

  const update = async (patch) => {
    if (!activeNetwork) return;
    const updated = await api.updateNetwork(activeNetwork.id, patch);
    upsert(updated);
    return updated;
  };

  const remove = async () => {
    if (!activeNetwork) return;
    await api.deleteNetwork(activeNetwork.id);
    setNetworks((current) => {
      const remaining = current.filter((network) => network.id !== activeNetwork.id);
      setActiveId(remaining[0]?.id ?? "");
      return remaining;
    });
    setSection("overview");
  };

  const handleLogout = async () => {
    await logout();
    navigate("/signin", { replace: true });
  };

  const openWizard = () => {
    setWizardKey((current) => current + 1);
    setWizardOpen(true);
  };

  return (
    <>
      <AppShell
        user={user}
        networks={networks}
        activeNetwork={activeNetwork}
        onSelectNetwork={(id) => {
          setActiveId(id);
          setSection("overview");
        }}
        section={section}
        onSection={setSection}
        mode={mode}
        onMode={changeMode}
        onAddNetwork={openWizard}
        onLogout={handleLogout}
      >
        {error ? (
          <div className="mb-5 rounded-xs border border-danger/25 bg-danger-soft px-4 py-3 text-[0.8125rem] text-danger">
            {error}
          </div>
        ) : null}

        {loading ? (
          <div className="space-y-4">
            <div className="h-8 w-56 animate-pulse rounded-xs bg-ink/[0.06]" />
            <div className="grid gap-4 sm:grid-cols-3">
              {[0, 1, 2].map((index) => (
                <div key={index} className="h-28 animate-pulse rounded-md bg-ink/[0.04]" />
              ))}
            </div>
          </div>
        ) : section === "network" && activeNetwork ? (
          <NetworkPanel
            key={activeNetwork.id}
            network={activeNetwork}
            mode={mode}
            busy={busy}
            onUpdate={update}
            onSync={upsert}
            onDelete={remove}
            onVerify={verify}
            onSimulate={simulate}
          />
        ) : section === "filtering" && activeNetwork ? (
          <FilteringPanel network={activeNetwork} />
        ) : section === "devices" && activeNetwork ? (
          <DevicesPanel network={activeNetwork} />
        ) : section === "family" && activeNetwork ? (
          <FamilyPanel network={activeNetwork} />
        ) : section === "engine" && activeNetwork ? (
          <EnginePanel network={activeNetwork} />
        ) : section === "performance" && activeNetwork ? (
          <PerformancePanel network={activeNetwork} />
        ) : section === "policies" && activeNetwork ? (
          <PoliciesPanel network={activeNetwork} />
        ) : section === "billing" ? (
          <BillingPanel />
        ) : section === "settings" ? (
          <SettingsPanel />
        ) : section === "activity" && activeNetwork ? (
          <ActivityPanel network={activeNetwork} />
        ) : (
          <OverviewPanel
            network={activeNetwork}
            mode={mode}
            busy={busy}
            verificationStarted={activeNetwork?.status === "pending"}
            onAdd={openWizard}
            onVerify={verify}
            onSimulate={simulate}
            onOpenNetwork={() => setSection("network")}
            onOpenActivity={() => setSection("activity")}
          />
        )}
      </AppShell>

      <NetworkWizard
        key={wizardKey}
        open={wizardOpen}
        mode={mode}
        onClose={closeWizard}
        onCreated={upsert}
      />
    </>
  );
}

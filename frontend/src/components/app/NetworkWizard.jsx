import { useEffect, useState } from "react";
import { ArrowLeft, ArrowRight, Check, Circle, X } from "lucide-react";
import { Button } from "../ui/Button";
import { CopyField, StatusPill } from "./ui";
import { Alert, Field, TextInput } from "../auth/Field";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

const TYPES = [
  { id: "home", label: "Home", note: "Family, devices, parental controls" },
  { id: "school", label: "School", note: "Classrooms, labs, guest access" },
  { id: "office", label: "Office", note: "Staff, guests, IoT" },
];

const TIMEZONES = [
  "Asia/Dhaka",
  "Asia/Kolkata",
  "Asia/Karachi",
  "Asia/Dubai",
  "Asia/Singapore",
  "Europe/London",
  "America/New_York",
  "UTC",
];

const STEPS = ["Network", "Router", "DNS", "Verify"];

export function NetworkWizard({ open, onClose, onCreated, mode = "simple", initialRouter = "" }) {
  const [step, setStep] = useState(0);
  const [routers, setRouters] = useState([]);
  const [values, setValues] = useState({
    name: "",
    type: "home",
    timezone: "Asia/Dhaka",
    routerVendor: initialRouter,
    routerModel: "",
  });
  const [network, setNetwork] = useState(null);
  const [errors, setErrors] = useState({});
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    api
      .routers()
      .then((payload) => setRouters(payload.data ?? []))
      .catch(() => setRouters([]));
  }, [open]);

  if (!open) return null;

  const selectedRouter = routers.find((router) => router.id === values.routerVendor);

  const update = (field) => (event) => {
    setValues((current) => ({ ...current, [field]: event.target.value }));
    setErrors((current) => ({ ...current, [field]: undefined }));
    setError(null);
  };

  const next = async () => {
    setError(null);

    if (step === 0) {
      if (values.name.trim().length < 2) {
        setErrors({ name: "Give the network a name, for example “Home”." });
        return;
      }
      setStep(1);
      return;
    }

    if (step === 1) {
      if (!values.routerVendor) {
        setErrors({ routerVendor: "Choose your router brand." });
        return;
      }
      setBusy(true);
      try {
        const created = await api.createNetwork({
          name: values.name.trim(),
          type: values.type,
          timezone: values.timezone,
          router_vendor: values.routerVendor,
          router_model: values.routerModel.trim() || null,
        });
        setNetwork(created);
        onCreated?.(created);
        setStep(2);
      } catch (apiError) {
        setError(apiError.message);
      } finally {
        setBusy(false);
      }
      return;
    }

    if (step === 2) {
      setStep(3);
    }
  };

  const startVerification = async () => {
    if (!network) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.startVerification(network.id);
      setNetwork(updated);
      onCreated?.(updated);
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(false);
    }
  };

  const simulate = async () => {
    if (!network) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.simulateProbe(network.id);
      setNetwork(updated);
      onCreated?.(updated);
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(false);
    }
  };

  const restart = async () => {
    if (network) {
      try {
        await api.deleteNetwork(network.id);
      } catch {
        /* ignore: the user can still start over */
      }
    }
    setNetwork(null);
    setStep(0);
  };

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto bg-paper">
      <div className="mx-auto flex min-h-full w-full max-w-[880px] flex-col px-5 py-6 sm:px-8">
        <header className="flex items-center justify-between gap-4 border-b border-line pb-4">
          <div>
            <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
              Add a network
            </p>
            <h1 className="mt-1.5 text-[1.25rem] font-medium tracking-[-0.02em] text-ink">
              {STEPS[step]} setup
            </h1>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close setup"
            className="grid size-9 place-items-center rounded-full border border-line-strong text-ink"
          >
            <X size={15} />
          </button>
        </header>

        <ol className="mt-5 flex items-center gap-2" aria-label="Setup progress">
          {STEPS.map((label, index) => (
            <li key={label} className="flex flex-1 items-center gap-2">
              <span
                className={cn(
                  "grid size-5 shrink-0 place-items-center rounded-full border font-mono text-[0.5625rem]",
                  index < step && "border-ink bg-ink text-paper",
                  index === step && "border-ink text-ink",
                  index > step && "border-line-strong text-faint",
                )}
              >
                {index < step ? <Check size={10} strokeWidth={2.4} /> : index + 1}
              </span>
              <span
                className={cn(
                  "hidden text-[0.6875rem] sm:block",
                  index <= step ? "text-ink" : "text-faint",
                )}
              >
                {label}
              </span>
              {index < STEPS.length - 1 ? (
                <span className={cn("h-px flex-1", index < step ? "bg-ink" : "bg-line")} />
              ) : null}
            </li>
          ))}
        </ol>

        <div className="flex-1 py-8">
          {error ? (
            <div className="mb-6">
              <Alert title="Something went wrong">{error}</Alert>
            </div>
          ) : null}

          {step === 0 ? (
            <div className="max-w-[560px]">
              <Field
                label="Network name"
                htmlFor="network-name"
                error={errors.name}
                hint="Shown only to you"
              >
                <TextInput
                  id="network-name"
                  placeholder="Home"
                  value={values.name}
                  onChange={update("name")}
                  error={errors.name}
                  autoFocus
                />
              </Field>

              <fieldset className="mt-6">
                <legend className="text-[0.75rem] font-medium text-ink">Network type</legend>
                <div className="mt-2 grid gap-2 sm:grid-cols-3">
                  {TYPES.map((type) => (
                    <button
                      key={type.id}
                      type="button"
                      onClick={() => setValues((current) => ({ ...current, type: type.id }))}
                      aria-pressed={values.type === type.id}
                      className={cn(
                        "rounded-xs border p-3 text-left transition-colors",
                        values.type === type.id
                          ? "border-ink bg-paper-raised"
                          : "border-line hover:border-line-strong",
                      )}
                    >
                      <span className="block text-[0.8125rem] font-medium text-ink">
                        {type.label}
                      </span>
                      <span className="mt-1 block text-[0.6875rem] leading-snug text-muted">
                        {type.note}
                      </span>
                    </button>
                  ))}
                </div>
              </fieldset>

              <div className="mt-6 max-w-[280px]">
                <Field label="Timezone" htmlFor="timezone" hint="Used for schedules">
                  <select
                    id="timezone"
                    value={values.timezone}
                    onChange={update("timezone")}
                    className="w-full rounded-xs border border-line-strong bg-paper-raised px-3 py-2.5 text-[0.875rem] text-ink outline-none focus:border-ink"
                  >
                    {TIMEZONES.map((zone) => (
                      <option key={zone} value={zone}>
                        {zone}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
            </div>
          ) : null}

          {step === 1 ? (
            <div>
              <p className="max-w-[62ch] text-[0.875rem] leading-relaxed text-muted">
                Pick the router that runs this network. We use it to show the right
                menu path and to set the enforcement level you can actually reach.
              </p>

              <fieldset className="mt-5">
                <legend className="sr-only">Router brand</legend>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {routers.map((router) => (
                    <button
                      key={router.id}
                      type="button"
                      onClick={() =>
                        setValues((current) => ({ ...current, routerVendor: router.id }))
                      }
                      aria-pressed={values.routerVendor === router.id}
                      className={cn(
                        "rounded-xs border p-3 text-left transition-colors",
                        values.routerVendor === router.id
                          ? "border-ink bg-paper-raised"
                          : "border-line hover:border-line-strong",
                      )}
                    >
                      <span className="block text-[0.8125rem] font-medium text-ink">
                        {router.name}
                      </span>
                      <span className="mt-0.5 block font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                        {router.enforcement}
                      </span>
                    </button>
                  ))}
                </div>
                {errors.routerVendor ? (
                  <p className="mt-2 text-[0.75rem] text-danger">{errors.routerVendor}</p>
                ) : null}
              </fieldset>

              <div className="mt-6 max-w-[360px]">
                <Field label="Model" htmlFor="router-model" hint="Optional">
                  <TextInput
                    id="router-model"
                    placeholder="e.g. Archer AX55"
                    value={values.routerModel}
                    onChange={update("routerModel")}
                  />
                </Field>
              </div>

              {selectedRouter ? (
                <div className="mt-6 rounded-xs border border-line bg-paper-raised p-4">
                  <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                    {selectedRouter.enforcement} · {selectedRouter.menu_path}
                  </p>
                  <ul className="mt-3 space-y-1.5">
                    {selectedRouter.notes.map((note) => (
                      <li key={note} className="flex gap-2 text-[0.75rem] leading-relaxed text-muted">
                        <Circle size={5} className="mt-1.5 shrink-0 fill-current" />
                        {note}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          ) : null}

          {step === 2 && network ? (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-[56ch] text-[0.875rem] leading-relaxed text-muted">
                  Copy these into your router&apos;s WAN or Internet DNS fields. The
                  addresses are shared per region; the key below identifies this
                  network.
                </p>
                <StatusPill status={network.status} />
              </div>

              <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
                <CopyField label="Primary DNS" value={network.dns.primary} />
                <CopyField label="Secondary DNS" value={network.dns.secondary} />
                <div className="sm:col-span-2">
                  <CopyField
                    label="DNS over HTTPS"
                    value={network.dns.doh_url}
                    hint="Use this on routers that support encrypted DNS."
                  />
                </div>
                <CopyField
                  label="Network key"
                  value={network.dns.key}
                  hint="Identifies this network on every query."
                />
                {mode === "advanced" ? (
                  <>
                    <CopyField label="IPv6 primary" value={network.dns.ipv6_primary} />
                    <CopyField label="IPv6 secondary" value={network.dns.ipv6_secondary} />
                  </>
                ) : null}
              </div>

              <p className="mt-4 text-[0.75rem] leading-relaxed text-muted">
                Also update the IPv6 DNS fields if your router shows them — leaving
                IPv6 on the ISP resolver is the most common silent bypass.
              </p>
            </div>
          ) : null}

          {step === 3 && network ? (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <p className="text-[0.875rem] font-medium text-ink">Verify the connection</p>
                  <p className="mt-1 max-w-[58ch] text-[0.8125rem] leading-relaxed text-muted">
                    We wait for a canary lookup from your network before calling it
                    protected.
                  </p>
                </div>
                <StatusPill status={network.status} />
              </div>

              <div className="mt-5 rounded-xs border border-line bg-paper-raised p-4">
                <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                  Checks
                </p>
                <ul className="mt-3 space-y-2">
                  {(network.verification.checks.length
                    ? network.verification.checks
                    : [
                        { id: "canary", label: "Canary lookup", state: "waiting" },
                        { id: "ipv4", label: "IPv4 DNS path", state: "waiting" },
                        { id: "ipv6", label: "IPv6 DNS path", state: "unknown" },
                        { id: "doh", label: "Encrypted DNS path", state: "unknown" },
                      ]
                  ).map((check) => (
                    <li key={check.id} className="flex items-center justify-between text-[0.8125rem]">
                      <span className="text-ink-soft">{check.label}</span>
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
                  <p className="mt-3 border-t border-line pt-3 text-[0.75rem] leading-relaxed text-muted">
                    {network.verification.message}
                  </p>
                ) : null}
              </div>

              <div className="mt-5 flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={startVerification}
                  loading={busy}
                  disabled={network.status === "connected"}
                >
                  {network.status === "connected" ? "Verified" : "Start verification"}
                </Button>
                {import.meta.env.DEV ? (
                  <Button size="sm" variant="ghost" onClick={simulate} loading={busy}>
                    Simulate a probe (dev)
                  </Button>
                ) : null}
              </div>

              <p className="mt-4 max-w-[62ch] text-[0.6875rem] leading-relaxed text-faint">
                Development builds can simulate the resolver&apos;s probe. In
                production the resolver reports the canary itself, usually within a
                minute of the router saving its settings.
              </p>
            </div>
          ) : null}
        </div>

        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => (step === 0 ? onClose() : setStep((current) => current - 1))}
          >
            <ArrowLeft size={14} aria-hidden="true" />
            {step === 0 ? "Cancel" : "Back"}
          </Button>

          <div className="flex flex-wrap items-center gap-2">
            {step === 3 ? (
              <>
                <button
                  type="button"
                  onClick={restart}
                  className="text-[0.75rem] text-muted underline underline-offset-4 hover:text-ink"
                >
                  Start over
                </button>
                <Button size="sm" onClick={onClose}>
                  Done
                  <ArrowRight size={14} aria-hidden="true" />
                </Button>
              </>
            ) : (
              <Button size="sm" onClick={next} loading={busy}>
                {step === 1 ? "Create network" : "Continue"}
                <ArrowRight size={14} aria-hidden="true" />
              </Button>
            )}
          </div>
        </footer>
      </div>
    </div>
  );
}

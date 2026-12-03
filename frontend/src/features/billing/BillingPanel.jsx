import { useCallback, useEffect, useState } from "react";
import { Check, ExternalLink } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Panel } from "../../components/app/ui";
import { Alert } from "../../components/auth/Field";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";

function money(value) {
  if (value == null) return "Custom";
  return value === 0 ? "$0" : `$${Number(value).toFixed(2)}`;
}

export function BillingPanel() {
  const [subscription, setSubscription] = useState(null);
  const [plans, setPlans] = useState([]);
  const [invoices, setInvoices] = useState([]);
  const [interval, setInterval] = useState("monthly");
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const load = useCallback(async () => {
    try {
      const [sub, planList, invoiceList] = await Promise.all([
        api.subscription(),
        api.plans(),
        api.invoices(),
      ]);
      setSubscription(sub);
      setPlans(planList);
      setInvoices(invoiceList);
      setError(null);
    } catch (apiError) {
      setError(apiError.message);
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  const change = async (planId) => {
    setBusy(planId);
    setError(null);
    setNotice(null);
    try {
      const result = await api.changePlan(planId, interval);
      setNotice(
        result.data.invoice
          ? `Plan updated. Invoice ${result.data.invoice.number} recorded.`
          : "Plan updated.",
      );
      await load();
    } catch (apiError) {
      setError(
        apiError.code === "PLAN_LIMIT_CONFLICT"
          ? apiError.message
          : apiError.code === "CONTACT_SALES"
            ? "Enterprise plans are arranged with our team — use the contact form."
            : apiError.message,
      );
    } finally {
      setBusy(null);
    }
  };

  const cancel = async () => {
    setBusy("cancel");
    setError(null);
    try {
      setSubscription(await api.cancelSubscription());
      setNotice("Subscription cancelled. Access continues until the period ends.");
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(null);
    }
  };

  const currentPlan = subscription?.plan;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
            Subscription
          </p>
          <h1 className="mt-2 text-display-m">Plans and billing</h1>
          <p className="mt-2 max-w-[62ch] text-[0.8125rem] leading-relaxed text-muted">
            Prices in USD. Payments are simulated in this build — a provider is
            connected before launch.
          </p>
        </div>

        <div className="inline-flex rounded-full border border-line p-0.5">
          {[
            ["monthly", "Monthly"],
            ["yearly", "Yearly · save 2 months"],
          ].map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setInterval(id)}
              aria-pressed={interval === id}
              className={cn(
                "rounded-full px-3 py-1.5 text-[0.6875rem] transition-colors",
                interval === id ? "bg-ink text-paper" : "text-muted hover:text-ink",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error ? <Alert tone="danger" title="Billing">{error}</Alert> : null}
      {notice ? <Alert tone="success">{notice}</Alert> : null}

      <div className="grid gap-3 sm:grid-cols-3">
        {[
          ["Current plan", subscription?.plan_name ?? "—"],
          ["Status", subscription?.status ?? "—"],
          [
            "Networks",
            subscription ? `${subscription.networks_used} / ${subscription.max_networks}` : "—",
          ],
        ].map(([label, value]) => (
          <div key={label} className="rounded-md border border-line bg-paper-raised px-4 py-3.5">
            <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
              {label}
            </p>
            <p className="mt-1.5 text-[1.0625rem] capitalize text-ink">{value}</p>
          </div>
        ))}
      </div>

      {subscription?.period_end ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-line px-5 py-4">
          <p className="text-[0.8125rem] text-muted">
            {subscription.cancel_at_period_end ? "Access ends" : "Renews"} on{" "}
            <span className="text-ink">
              {new Date(subscription.period_end).toLocaleDateString()}
            </span>
            .
          </p>
          {currentPlan !== "free" && !subscription.cancel_at_period_end ? (
            <Button size="sm" variant="ghost" onClick={cancel} loading={busy === "cancel"}>
              Cancel subscription
            </Button>
          ) : null}
        </div>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {plans.length === 0 ? (
          <p className="col-span-full py-6 text-[0.8125rem] text-muted">Loading plans…</p>
        ) : null}
        {plans.map((plan) => {
          const active = plan.id === currentPlan;
          const isEnterprise = plan.id === "enterprise";
          const price = interval === "monthly" ? plan.price_monthly : plan.price_yearly;
          return (
            <article
              key={plan.id}
              className={cn(
                "flex flex-col rounded-md border p-5",
                active ? "border-ink bg-paper-raised" : "border-line",
              )}
            >
              <div className="flex items-start justify-between gap-2">
                <h2 className="text-[0.9375rem] font-medium text-ink">{plan.name}</h2>
                {active ? <Badge variant="solid">current</Badge> : null}
              </div>
              <p className="mt-3 flex items-baseline gap-1.5">
                <span className="u-tabular text-[1.75rem] font-medium tracking-[-0.03em] text-ink">
                  {money(price)}
                </span>
                <span className="text-[0.6875rem] text-muted">
                  {isEnterprise
                    ? "annual agreement"
                    : interval === "monthly"
                      ? "per month"
                      : "per year"}
                </span>
              </p>
              <p className="mt-2 min-h-[2.5rem] text-[0.75rem] leading-relaxed text-muted">
                {plan.tagline}
              </p>
              <ul className="mt-4 flex-1 space-y-1.5 border-t border-line pt-3">
                {plan.features.slice(0, 4).map((feature) => (
                  <li key={feature} className="flex items-start gap-2">
                    <Check size={11} className="mt-1 shrink-0 text-ink" aria-hidden="true" />
                    <span className="text-[0.6875rem] leading-snug text-ink-soft">{feature}</span>
                  </li>
                ))}
              </ul>
              {isEnterprise ? (
                <Button to="/contact" size="sm" variant="secondary" className="mt-4 w-full">
                  Talk to sales
                  <ExternalLink size={12} aria-hidden="true" />
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant={active ? "secondary" : "primary"}
                  className="mt-4 w-full"
                  disabled={active}
                  loading={busy === plan.id}
                  onClick={() => change(plan.id)}
                >
                  {active ? "Current plan" : "Switch plan"}
                </Button>
              )}
            </article>
          );
        })}
      </div>

      <Panel title="Invoices" action={<Badge variant="neutral">{invoices.length}</Badge>}>
        {invoices.length === 0 ? (
          <p className="py-2 text-[0.8125rem] text-muted">
            No invoices yet. Switching to a paid plan creates one.
          </p>
        ) : (
          <div className="-mx-5 overflow-x-auto">
            <table className="w-full min-w-[520px] border-collapse text-left">
              <thead>
                <tr className="border-y border-line">
                  {["Invoice", "Date", "Plan", "Interval", "Amount", "Status"].map((label) => (
                    <th
                      key={label}
                      className="px-5 py-2.5 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint"
                    >
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {invoices.map((invoice) => (
                  <tr key={invoice.id} className="border-b border-line/70">
                    <td className="px-5 py-2.5 font-mono text-[0.6875rem] text-ink">
                      {invoice.number}
                    </td>
                    <td className="px-5 py-2.5 text-[0.75rem] text-muted">
                      {new Date(invoice.created_at).toLocaleDateString()}
                    </td>
                    <td className="px-5 py-2.5 text-[0.75rem] capitalize text-muted">
                      {invoice.plan}
                    </td>
                    <td className="px-5 py-2.5 text-[0.75rem] text-muted">{invoice.interval}</td>
                    <td className="px-5 py-2.5 font-mono text-[0.75rem] text-ink">
                      ${Number(invoice.amount).toFixed(2)}
                    </td>
                    <td className="px-5 py-2.5">
                      <Badge variant="signal">{invoice.status}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

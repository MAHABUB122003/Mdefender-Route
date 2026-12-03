import { Fragment, useState } from "react";
import { Check, Minus } from "lucide-react";
import { PageHeader } from "../../components/site/PageHeader";
import { CtaBand } from "../../components/site/CtaBand";
import { SectionLabel } from "../../components/ui/SectionLabel";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { cn } from "../../lib/cn";
import { useAuth } from "../../lib/auth";

const plans = [
  {
    id: "free",
    name: "Free",
    price: { monthly: "$0", yearly: "$0" },
    cadence: { monthly: "forever", yearly: "forever" },
    blurb: "One home network, core protection. Enough to see whether it fits.",
    cta: "Start free",
    variant: "secondary",
  },
  {
    id: "home",
    name: "Home Guardian",
    price: { monthly: "$4.99", yearly: "$49" },
    cadence: { monthly: "per month", yearly: "per year" },
    blurb: "The whole house, every device, with family controls that get used.",
    cta: "Choose Home Guardian",
    variant: "primary",
    featured: true,
  },
  {
    id: "school",
    name: "School & Office",
    price: { monthly: "$29", yearly: "$290" },
    cadence: { monthly: "per month", yearly: "per year" },
    blurb: "Multiple networks, policy profiles and reporting for small organisations.",
    cta: "Choose School & Office",
    variant: "secondary",
  },
  {
    id: "enterprise",
    name: "Enterprise",
    price: { monthly: "Custom", yearly: "Custom" },
    cadence: { monthly: "annual agreement", yearly: "annual agreement" },
    blurb: "ISP and multi-tenant deployments with white-label and API access.",
    cta: "Talk to sales",
    variant: "secondary",
  },
];

const comparison = [
  {
    group: "Protection",
    rows: [
      ["Threat categories", "8", "12", "12", "12"],
      ["Adult & gambling blocking", true, true, true, true],
      ["SafeSearch enforcement", false, true, true, true],
      ["Encrypted-DNS bypass protection", false, true, true, true],
      ["Custom block list", true, true, true, true],
      ["Custom allow list", false, true, true, true],
      ["False-positive review", "Self-serve", "Self-serve", "Priority", "Dedicated"],
      ["AI engine inspector", false, true, true, true],
    ],
  },
  {
    group: "Networks and devices",
    rows: [
      ["Networks", "1", "1", "5", "Unlimited"],
      ["Devices", "50", "Unlimited", "Unlimited", "Unlimited"],
      ["Device groups", "1", "4", "Unlimited", "Unlimited"],
      ["Router setup guides", true, true, true, true],
      ["Enforcement levels", "DNS", "DNS + DoH", "DNS + DoH + firewall", "All, incl. agent"],
    ],
  },
  {
    group: "Control and visibility",
    rows: [
      ["Schedules", false, "Bedtime + study", "Custom windows", "Custom windows"],
      ["Policy priority and conflicts", false, false, true, true],
      ["Log retention", "7 days", "30 days", "90 days", "Custom"],
      ["Weekly reports", false, true, true, true],
      ["CSV export", false, true, true, true],
      ["REST API", false, false, true, true],
      ["White-label", false, false, false, true],
    ],
  },
  {
    group: "Support",
    rows: [
      ["Email support", true, true, true, true],
      ["Response target", "3 days", "2 days", "1 day", "4 hours"],
      ["Onboarding call", false, false, true, true],
      ["Availability target", "—", "99.9%", "99.9%", "99.95%"],
      ["Security review pack", false, false, false, true],
    ],
  },
];

const billingFaq = [
  {
    q: "What happens when I upgrade?",
    a: "The change takes effect immediately. We charge the prorated difference for the rest of the current period, and your new limits apply at once — no need to recreate networks or rules.",
  },
  {
    q: "Can I cancel any time?",
    a: "Yes. Cancelling stops the next renewal; your plan stays active until the end of the paid period, then the account moves to Free with your data intact.",
  },
  {
    q: "Do you offer refunds?",
    a: "First purchases can be refunded in full within 14 days. Renewals within 7 days if unused. Annual plans are refunded pro rata for unused full months after the first 30 days. The refund policy explains the details.",
  },
  {
    q: "How is usage counted?",
    a: "By network, not by device or query. A network is one router and everything behind it. Plans that cap devices use device counts from DNS activity where no router integration is available.",
  },
  {
    q: "Do you charge extra for API access?",
    a: "API access is included from School & Office upward, with a fair-use rate limit of 60 requests per minute. Higher limits are part of enterprise agreements.",
  },
  {
    q: "Which currencies do you accept?",
    a: "Prices are listed in USD. Checkout supports major cards and local currency presentment where the payment processor allows it. Enterprise invoices can be issued in BDT, USD or EUR.",
  },
];

function Value({ value }) {
  if (value === true) {
    return <Check size={14} strokeWidth={2} className="text-ink" aria-label="Included" />;
  }
  if (value === false) {
    return <Minus size={14} strokeWidth={1.6} className="text-faint" aria-label="Not included" />;
  }
  return <span className="text-[0.8125rem] text-ink-soft">{value}</span>;
}

export function Pricing() {
  const { user, status } = useAuth();
  const signedIn = status === "authenticated" || (status === "restoring" && Boolean(user));
  const [interval, setInterval] = useState("monthly");

  return (
    <>
      <PageHeader
        label="Pricing"
        title={
          <>
            Simple, transparent{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              pricing
            </em>
            .
          </>
        }
        lead="No per-device charges. No feature held back to force an upgrade on a single home. Yearly billing saves two months."
        meta={["USD", "Cancel any time", "14-day refund"]}
      >
        <div className="mt-10 inline-flex rounded-full border border-line p-1">
          {[
            { id: "monthly", label: "Monthly" },
            { id: "yearly", label: "Yearly · save 2 months" },
          ].map((option) => (
            <button
              key={option.id}
              type="button"
              onClick={() => setInterval(option.id)}
              aria-pressed={interval === option.id}
              className={cn(
                "rounded-full px-4 py-2 text-[0.8125rem] transition-colors duration-200",
                interval === option.id ? "bg-ink text-paper" : "text-muted hover:text-ink",
              )}
            >
              {option.label}
            </button>
          ))}
        </div>
      </PageHeader>

      <section className="border-b border-line">
        <div className="u-container py-12 lg:py-16">
          <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
            {plans.map((plan) => (
              <article
                key={plan.id}
                className={cn(
                  "flex flex-col rounded-md border p-6",
                  plan.featured ? "border-ink bg-paper-raised" : "border-line",
                )}
              >
                <div className="flex items-start justify-between gap-2">
                  <h2 className="text-[0.9375rem] font-medium text-ink">
                    {plan.name}
                  </h2>
                  {plan.featured ? <Badge variant="solid">Most chosen</Badge> : null}
                </div>

                <div className="mt-5 flex flex-wrap items-baseline gap-2">
                  <span className="u-tabular text-[2rem] font-medium tracking-[-0.03em] text-ink">
                    {plan.price[interval]}
                  </span>
                  <span className="text-[0.75rem] text-muted">
                    {plan.cadence[interval]}
                  </span>
                </div>

                <p className="mt-4 flex-1 text-[0.8125rem] leading-relaxed text-muted">
                  {plan.blurb}
                </p>

                <Button
                  to={
                    plan.id === "enterprise"
                      ? "/contact"
                      : signedIn
                        ? "/app?section=billing"
                        : "/signup"
                  }
                  variant={plan.variant}
                  className="mt-6 w-full"
                >
                  {plan.id !== "enterprise" && signedIn ? "Open billing" : plan.cta}
                </Button>
              </article>
            ))}
          </div>

          <p className="mt-5 text-[0.6875rem] text-muted">
            Prices exclude applicable taxes. Yearly plans are charged once for
            twelve months. Enterprise pricing is quoted per network after a scoping
            call.
          </p>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <SectionLabel index="01">Compare</SectionLabel>
          <h2 className="mt-5 max-w-[18ch] text-display-m">
            What each plan actually includes.
          </h2>

          <div className="mt-10 overflow-x-auto">
            <table className="w-full min-w-[780px] border-collapse text-left">
              <thead>
                <tr className="border-y border-line">
                  <th className="w-[34%] py-3 pr-4 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint">
                    Feature
                  </th>
                  {plans.map((plan) => (
                    <th
                      key={plan.id}
                      className="py-3 pr-4 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint"
                    >
                      {plan.name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {comparison.map((group) => (
                  <Fragment key={group.group}>
                    <tr>
                      <td colSpan={5} className="pt-7">
                        <span className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-muted">
                          {group.group}
                        </span>
                        <div className="mt-2 border-t border-line" />
                      </td>
                    </tr>
                    {group.rows.map((row) => (
                      <tr key={`${group.group}-${row[0]}`} className="border-b border-line">
                        <td className="py-3 pr-4 text-[0.8125rem] text-ink-soft">
                          {row[0]}
                        </td>
                        {row.slice(1).map((value, index) => (
                          <td key={index} className="py-3 pr-4">
                            <Value value={value} />
                          </td>
                        ))}
                      </tr>
                    ))}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.7fr_1.3fr] lg:gap-16">
            <div>
              <SectionLabel index="02">Billing</SectionLabel>
              <h2 className="mt-5 max-w-[12ch] text-display-m">
                The small print, plainly.
              </h2>
              <p className="mt-5 max-w-[36ch] text-body text-muted">
                If something here is unclear, ask before you pay — not after.
              </p>
              <a
                href="/refund"
                className="mt-6 inline-block text-[0.8125rem] text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
              >
                Read the refund policy
              </a>
            </div>

            <div className="border-t border-line">
              {billingFaq.map((item) => (
                <details key={item.q} className="group border-b border-line">
                  <summary className="flex cursor-pointer list-none items-start justify-between gap-6 py-5 [&::-webkit-details-marker]:hidden">
                    <span className="text-[0.9375rem] font-medium leading-snug text-ink">
                      {item.q}
                    </span>
                    <span
                      aria-hidden="true"
                      className="relative mt-1 grid size-4 shrink-0 place-items-center"
                    >
                      <span className="absolute h-px w-3 bg-ink" />
                      <span className="absolute h-3 w-px bg-ink transition-transform duration-200 group-open:rotate-90 group-open:opacity-0" />
                    </span>
                  </summary>
                  <p className="max-w-[70ch] pb-6 pr-8 text-[0.875rem] leading-relaxed text-muted">
                    {item.a}
                  </p>
                </details>
              ))}
            </div>
          </div>
        </div>
      </section>

      <CtaBand
        title={
          <>
            Start on free. Upgrade when the house{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              notices
            </em>
            .
          </>
        }
        body="No card for the free plan. Your networks and rules carry over on upgrade."
      />
    </>
  );
}

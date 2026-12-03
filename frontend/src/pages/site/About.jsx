import { PageHeader } from "../../components/site/PageHeader";
import { CtaBand } from "../../components/site/CtaBand";
import { SectionLabel } from "../../components/ui/SectionLabel";

const principles = [
  {
    n: "01",
    title: "Say what the product does",
    body: "DNS filtering is a layer, not a force field. Every network shows its enforcement level, every block shows its reason, and no page claims 100% protection.",
  },
  {
    n: "02",
    title: "Make the safe choice easy",
    body: "The default install should protect a family without a single configuration decision. Depth is available, never required.",
  },
  {
    n: "03",
    title: "Measure, then publish",
    body: "Counts, latency and accuracy come from reports we can reproduce. If we have not measured it, the site shows a dash instead of a number.",
  },
  {
    n: "04",
    title: "Short retention by default",
    body: "Seven days of raw events, ninety days of aggregates, and a control to go lower. Browsing history is not an asset to hoard.",
  },
];

const facts = [
  ["5,240,600", "threat hosts in the index"],
  ["12", "filter categories"],
  ["6", "router brands with guided setup"],
  ["7", "days of raw logs by default"],
];

export function About() {
  return (
    <>
      <PageHeader
        label="About"
        title={
          <>
            The firewall should live where the{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              internet
            </em>{" "}
            enters.
          </>
        }
        lead="MDefender Route is network-level protection for homes, schools and offices: one DNS change, every device covered, nothing to install. We built it because the alternative — an app on every screen — is expensive, inconsistent and easy to lose."
      />

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.9fr_1.1fr] lg:gap-16">
            <div>
              <SectionLabel index="01">Why</SectionLabel>
              <h2 className="mt-5 max-w-[16ch] text-display-m">
                Forty-seven devices, one router, no plan.
              </h2>
            </div>
            <div className="max-w-[60ch] space-y-4 text-body text-muted">
              <p>
                A modern household has a phone for each adult, a tablet for each
                child, a smart TV, a console, a watch, a speaker and a doorbell.
                Installing and maintaining parental controls on each of them is a
                part-time job — and the device you forget is the one that matters.
              </p>
              <p>
                The network is the one place every device passes through. It is
                also the only place where a single decision applies to all of
                them at once. That is the product: a security layer that lives at
                the gateway, is managed from one dashboard, and is honest about
                what it can and cannot see.
              </p>
              <p>
                We started from a 5.24-million-domain threat index, a
                multi-layer detection engine and a simple observation: the
                hardest part is not blocking. It is making the setup trustworthy
                enough that a parent finishes it, and transparent enough that an
                administrator keeps it.
              </p>
            </div>
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <SectionLabel index="02">Principles</SectionLabel>
          <h2 className="mt-5 max-w-[18ch] text-display-m">
            Four rules we do not trade away.
          </h2>

          <div className="mt-10 grid gap-x-10 gap-y-8 sm:grid-cols-2">
            {principles.map((item) => (
              <div key={item.n} className="border-t border-line pt-5">
                <span className="font-mono text-[0.625rem] text-faint">{item.n}</span>
                <h3 className="mt-3 text-[1.0625rem] font-medium text-ink">
                  {item.title}
                </h3>
                <p className="mt-2 max-w-[42ch] text-[0.875rem] leading-relaxed text-muted">
                  {item.body}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.8fr_1.2fr] lg:gap-16">
            <div>
              <SectionLabel index="03">The engine</SectionLabel>
              <h2 className="mt-5 max-w-[14ch] text-display-m">
                Built on a measured index.
              </h2>
              <p className="mt-5 max-w-[40ch] text-body text-muted">
                The threat index is the part of the product we can point at. It
                is deduplicated, categorised, and rebuilt on a schedule rather
                than patched by hand.
              </p>
            </div>

            <dl className="grid grid-cols-2 gap-y-8 self-center">
              {facts.map(([value, label]) => (
                <div key={label} className="border-l border-line pl-5">
                  <dt className="u-tabular text-[1.5rem] font-medium tracking-[-0.03em] text-ink">
                    {value}
                  </dt>
                  <dd className="mt-1 text-[0.75rem] text-muted">{label}</dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.9fr_1.1fr] lg:gap-16">
            <div>
              <SectionLabel index="04">Where we are</SectionLabel>
              <h2 className="mt-5 max-w-[16ch] text-display-m">
                Small team. Public roadmap.
              </h2>
              <p className="mt-5 max-w-[44ch] text-body text-muted">
                We are a small product and engineering team working from Dhaka,
                building for networks in Bangladesh and beyond — with the same
                care for a single-family router as for a school lab.
              </p>
            </div>

            <div className="border-t border-line">
              {[
                ["Now", "Public platform, single-page dashboard, resolver in Dhaka and Singapore."],
                ["Next", "Agent-based enforcement for gateways that support it."],
                ["Later", "Multi-tenant console and white-label DNS for ISPs."],
              ].map(([when, what]) => (
                <div
                  key={when}
                  className="grid grid-cols-[4.5rem_1fr] gap-4 border-b border-line py-4"
                >
                  <span className="font-mono text-[0.625rem] uppercase tracking-[0.12em] text-faint">
                    {when}
                  </span>
                  <span className="text-[0.875rem] leading-relaxed text-ink-soft">
                    {what}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <CtaBand
        title={
          <>
            Come see whether we mean{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              it
            </em>
            .
          </>
        }
        body="Create a free network, point a router at it, and read the first hundred decisions."
        secondary={{ label: "Contact us", href: "/contact" }}
      />
    </>
  );
}

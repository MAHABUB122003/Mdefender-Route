import { PageHeader } from "../../components/site/PageHeader";
import { CtaBand } from "../../components/site/CtaBand";
import { SectionLabel } from "../../components/ui/SectionLabel";

const groups = [
  {
    id: "getting-started",
    label: "Getting started",
    items: [
      {
        q: "What exactly do I have to change on my router?",
        a: "Two DNS addresses on the WAN or Internet page — the primary and secondary we assign to your network. Some routers also have IPv6 DNS fields; set those too if they are present. The wizard shows the screen for your exact model, and the verification step confirms the change actually took effect.",
      },
      {
        q: "Do I need an account for every family member?",
        a: "No. One account owns the network. Devices are identified automatically through DNS activity, and you can group them (kids, work, guest) without installing anything on them.",
      },
      {
        q: "How long does setup take?",
        a: "About five minutes for a typical router: two minutes in the wizard, two minutes on the router, one minute verifying. ISP-locked routers that hide the DNS fields take longer, which is why the guide includes a workaround for them.",
      },
      {
        q: "Will it break my existing Wi-Fi, mesh or guest network?",
        a: "No. DNS changes do not touch Wi-Fi, mesh backhaul or VLAN configuration. Guest networks inherit the router's DNS unless they have a separate DNS setting, which the guide covers.",
      },
    ],
  },
  {
    id: "protection",
    label: "Protection and accuracy",
    items: [
      {
        q: "How accurate is the blocking?",
        a: "Blocks come from a 5.24M-host threat index plus heuristics and a classifier for unseen domains. No filter is perfect in either direction, so we design for correction: every block shows its reason, and an allow rule overrides everything except a device-specific policy. We publish false-positive rates once we have measured them on real traffic rather than quoting an unverified number.",
      },
      {
        q: "What is a false positive and how do I fix one?",
        a: "A legitimate site that gets blocked. Open the event, read the category and reason, then allow the domain — it takes effect within two seconds. Reporting it sends the domain to review so the category is corrected for every customer.",
      },
      {
        q: "Can it block apps, not just websites?",
        a: "It blocks the domains an app uses to reach its servers, which stops many apps from loading content. It cannot block an app that connects to a hardcoded IP or uses its own encrypted resolver — those need a network firewall or an agent tier.",
      },
      {
        q: "Does it filter YouTube and Google search results?",
        a: "Yes, when SafeSearch is on. We rewrite those lookups to the restricted variants so results are filtered before they reach the page. It works on browsers and on the YouTube app where the app respects DNS-based restriction.",
      },
      {
        q: "What happens if your resolver goes down?",
        a: "Your router keeps the configured secondary address, and if both are unreachable most routers fall back to their ISP resolver — which means filtering pauses rather than the internet breaking. We publish availability on the status page and alert account owners when a network stops reporting.",
      },
    ],
  },
  {
    id: "privacy",
    label: "Privacy and data",
    items: [
      {
        q: "Can you see which pages we visit?",
        a: "No. DNS tells us the domain, not the path, the page content, the search terms or the form data. We log the domain, the decision, the detection layer and the device identifier so the dashboard can show what happened.",
      },
      {
        q: "How long do you keep DNS logs?",
        a: "Seven days by default, and you can lower that to one day. Daily aggregates are kept for 90 days for charts and reports. Deleting a network removes its rules immediately and its raw events within 24 hours.",
      },
      {
        q: "Do you sell data or use it for advertising?",
        a: "No, and the privacy policy commits to that. There are no advertising identifiers in the product, and DNS data is not used for profiling.",
      },
      {
        q: "Is DNS filtering legal where I live?",
        a: "Filtering your own network is generally lawful, and it is your responsibility to use it lawfully — including telling people on a school or office network what is filtered. We publish an acceptable use policy that rules out surveillance without a lawful basis.",
      },
    ],
  },
  {
    id: "billing",
    label: "Plans and billing",
    items: [
      {
        q: "Is there really a free plan?",
        a: "Yes: one network, core categories, a 50-device soft limit, custom block list and seven days of logs. No card, no trial countdown. Upgrade only if you need more categories, schedules or retention.",
      },
      {
        q: "What counts as a network?",
        a: "One router and everything behind it. A second home, a branch office or a separate school building is a second network. Plans differ mainly in how many networks and which enforcement levels you can use.",
      },
      {
        q: "Can I move between monthly and yearly?",
        a: "Yes. Switching to yearly applies the annual price immediately with a prorated credit for the unused monthly period. Switching back takes effect at the next renewal.",
      },
      {
        q: "Do you offer education or non-profit pricing?",
        a: "Schools and non-profits can request a discount through the contact form. We verify the organisation and apply the discount to the School & Office plan.",
      },
    ],
  },
  {
    id: "technical",
    label: "Technical",
    items: [
      {
        q: "Which DNS protocols are supported?",
        a: "Plain DNS over UDP and TCP on port 53, DNS over TLS on 853, and DNS over HTTPS on 443. DoH and DoT are recommended because they encrypt the lookup between your router and us.",
      },
      {
        q: "How fast is the resolver?",
        a: "Decisions are made in memory and cached, and we publish measured p50 and p95 latency per region in the dashboard rather than advertising a marketing number. The lookup is a few dozen bytes and answers are cached according to TTL.",
      },
      {
        q: "Can I get the data through an API?",
        a: "Yes, from the School & Office plan upward: networks, rules, categories, events and usage, with a fair-use limit of 60 requests per minute. Enterprise agreements can raise the limit and add webhooks.",
      },
      {
        q: "Do you support IPv6?",
        a: "Yes. Every network gets an IPv6 DNS pair, and AAAA lookups are filtered the same way as A lookups. The verification step checks for IPv6 leaks specifically, because they are the most common silent bypass.",
      },
    ],
  },
];

export function Faq() {
  return (
    <>
      <PageHeader
        label="Questions"
        title={
          <>
            Asked, then{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              answered
            </em>
            .
          </>
        }
        lead="Everything we get asked before someone points a router at us. If your question is not here, the documentation goes deeper, or write to us directly."
        meta={["21 answers", "Updated November 2026"]}
      />

      <section className="border-b border-line">
        <div className="u-container py-12 lg:py-16">
          <div className="grid gap-10 lg:grid-cols-[220px_1fr] lg:gap-16">
            <aside className="lg:sticky lg:top-24 lg:self-start">
              <h2 className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
                Topics
              </h2>
              <nav aria-label="FAQ topics" className="mt-4">
                <ol className="space-y-2.5 border-l border-line">
                  {groups.map((group) => (
                    <li key={group.id}>
                      <a
                        href={`#${group.id}`}
                        className="block border-l border-transparent pl-4 text-[0.8125rem] text-muted transition-colors hover:border-ink hover:text-ink"
                      >
                        {group.label}
                      </a>
                    </li>
                  ))}
                </ol>
              </nav>
            </aside>

            <div>
              {groups.map((group) => (
                <section
                  key={group.id}
                  id={group.id}
                  className="scroll-mt-28 py-8 first:pt-0"
                >
                  <SectionLabel>{group.label}</SectionLabel>
                  <div className="mt-5 border-t border-line">
                    {group.items.map((item, index) => (
                      <details
                        key={item.q}
                        open={group.id === "getting-started" && index === 0}
                        className="group border-b border-line"
                      >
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
                </section>
              ))}
            </div>
          </div>
        </div>
      </section>

      <CtaBand
        title={
          <>
            Still have a question that is not{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              here
            </em>
            ?
          </>
        }
        body="Send it. We answer support mail ourselves, and good questions become documentation."
        primary={{ label: "Contact us", href: "/contact" }}
        secondary={{ label: "Read the docs", href: "/docs" }}
      />
    </>
  );
}

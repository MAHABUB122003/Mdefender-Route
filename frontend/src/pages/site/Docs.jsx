import { ArrowUpRight } from "lucide-react";
import { PageHeader } from "../../components/site/PageHeader";
import { CtaBand } from "../../components/site/CtaBand";
import { SectionLabel } from "../../components/ui/SectionLabel";

const guides = [
  ["Router setup", "/how-it-works", "TP-Link, Tenda, Netgear, ASUS, MikroTik, OpenWrt and ISP ONTs — the exact field for each."],
  ["DNS verification", "#verify", "What each verification state means and how to read the canary result."],
  ["Rule priority", "#priority", "How allow, block, category and policy rules resolve when they disagree."],
  ["Categories", "/features", "What every category covers, what it does not, and the defaults."],
  ["API", "#api", "Endpoints, authentication, pagination and rate limits."],
  ["Troubleshooting", "/how-it-works", "The five failures we see most, with the fix for each."],
];

const priority = [
  ["1", "Device policy", "Applies to one device or group. Wins over everything."],
  ["2", "Schedule", "Only while the window is active, evaluated in the network timezone."],
  ["3", "Allow list", "Overrides block rules and threat intelligence for that domain."],
  ["4", "Block list", "Exact match first, then the closest parent suffix."],
  ["5", "Category", "The category switch for the network or group."],
  ["6", "Network default", "The fallback policy when nothing above matched."],
  ["7", "Threat index", "L2 signature, L3 heuristic and L4 classifier decisions."],
];

function Code({ children, label }) {
  return (
    <div className="mt-4 overflow-hidden rounded-xs border border-line bg-paper-raised">
      <div className="border-b border-line px-3 py-1.5 font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
        {label}
      </div>
      <pre className="overflow-x-auto px-3 py-3 font-mono text-[0.75rem] leading-relaxed text-ink-soft">
        <code>{children}</code>
      </pre>
    </div>
  );
}

export function Docs() {
  return (
    <>
      <PageHeader
        label="Documentation"
        title={
          <>
            Set it up, verify it, then read the{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              logs
            </em>
            .
          </>
        }
        lead="Everything needed to point a router at MDefender Route and prove that it worked. Written for the person holding the router, not for a whitepaper."
        meta={["Updated November 2026", "Covers v1"]}
      />

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.7fr_1.3fr] lg:gap-16">
            <div>
              <SectionLabel index="01">Quickstart</SectionLabel>
              <h2 className="mt-5 max-w-[12ch] text-display-m">Four steps.</h2>
              <p className="mt-5 max-w-[36ch] text-body text-muted">
                Works on any router that accepts custom DNS. No account on any
                device.
              </p>
            </div>

            <div className="border-t border-line">
              {[
                ["Create a network", "Dashboard → Networks → Add network. Choose home, school or office and confirm the timezone."],
                ["Copy the DNS pair", "The wizard shows two addresses and a DoH URL. Treat them as credentials for that network."],
                ["Set the router's WAN DNS", "Internet / WAN → DNS. Replace both entries. Also set IPv6 DNS if the page offers it."],
                ["Verify", "Click Verify. A canary lookup must arrive before the network is marked protected."],
              ].map(([title, body], index) => (
                <div
                  key={title}
                  className="grid grid-cols-[2rem_1fr] gap-4 border-b border-line py-4"
                >
                  <span className="font-mono text-[0.625rem] text-faint">
                    0{index + 1}
                  </span>
                  <div>
                    <h3 className="text-[0.875rem] font-medium text-ink">{title}</h3>
                    <p className="mt-1 text-[0.8125rem] leading-relaxed text-muted">
                      {body}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section id="verify" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <SectionLabel index="02">Verify from a terminal</SectionLabel>
          <h2 className="mt-5 max-w-[20ch] text-display-m">
            Prove it without trusting a badge.
          </h2>
          <p className="mt-4 max-w-[62ch] text-body text-muted">
            The canary name is unique to your network. If your router is using
            our resolver, the answer comes from us; if it comes from your ISP,
            the change did not take effect.
          </p>

          <div className="mt-8 grid gap-6 lg:grid-cols-2">
            <div>
              <Code label="Canary check">
                {`dig +short verify.net_7f3k2p.mdefenderroute.com
# expected: 0.0.0.0 (a blocked canary)
# anything else: your resolver is not ours yet`}
              </Code>
            </div>
            <div>
              <Code label="Query our resolver directly">
                {`dig @203.0.113.10 example.com +short
# confirms the resolver answers for your network key`}
              </Code>
            </div>
          </div>

          <div id="api" className="mt-6 scroll-mt-24">
            <Code label="API · list networks">
              {`curl https://api.mdefenderroute.com/v1/networks \\
  -H "Authorization: Bearer $MDEFENDER_TOKEN"

# 200 OK
# { "data": [ { "id": "net_7f3k2p", "name": "home-main",
#   "status": "connected", "enforcement": "dns_doh" } ] }`}
            </Code>
          </div>
        </div>
      </section>

      <section id="priority" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.85fr_1.15fr] lg:gap-16">
            <div>
              <SectionLabel index="03">Rule priority</SectionLabel>
              <h2 className="mt-5 max-w-[14ch] text-display-m">
                Why one rule beat another.
              </h2>
              <p className="mt-5 max-w-[42ch] text-body text-muted">
                The order is fixed and deterministic. When a decision looks
                wrong, the event drawer names the rule and the layer that made it.
              </p>
            </div>

            <div className="border-t border-line">
              {priority.map(([n, name, body]) => (
                <div
                  key={n}
                  className="grid grid-cols-[1.75rem_9rem_1fr] items-baseline gap-3 border-b border-line py-3.5"
                >
                  <span className="font-mono text-[0.625rem] text-faint">{n}</span>
                  <span className="text-[0.8125rem] text-ink">{name}</span>
                  <span className="text-[0.8125rem] leading-relaxed text-muted">
                    {body}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <SectionLabel index="04">Guides</SectionLabel>
          <h2 className="mt-5 max-w-[18ch] text-display-m">
            The rest of the manual.
          </h2>

          <div className="mt-10 grid gap-x-10 gap-y-0 sm:grid-cols-2 lg:grid-cols-3">
            {guides.map(([title, href, body]) => (
              <a
                key={title}
                href={href}
                className="group border-t border-line py-5 pr-2"
              >
                <div className="flex items-start justify-between gap-3">
                  <h3 className="text-[0.9375rem] font-medium text-ink">{title}</h3>
                  <ArrowUpRight
                    size={15}
                    className="mt-0.5 shrink-0 text-faint transition-colors group-hover:text-ink"
                    aria-hidden="true"
                  />
                </div>
                <p className="mt-2 max-w-[38ch] text-[0.8125rem] leading-relaxed text-muted">
                  {body}
                </p>
              </a>
            ))}
          </div>

          <p className="mt-6 max-w-[70ch] text-[0.75rem] leading-relaxed text-faint">
            Guides are published as each router family is verified. If a page is
            not linked yet, the support team can send the walkthrough directly.
          </p>
        </div>
      </section>

      <CtaBand
        title={
          <>
            Ready to point a router at{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              it
            </em>
            ?
          </>
        }
        body="The wizard generates your addresses and verifies the result."
      />
    </>
  );
}

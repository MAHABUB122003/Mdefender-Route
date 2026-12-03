import { Check } from "lucide-react";
import { PageHeader } from "../../components/site/PageHeader";
import { CtaBand } from "../../components/site/CtaBand";
import { SectionLabel } from "../../components/ui/SectionLabel";
import { Badge } from "../../components/ui/Badge";
import { ArchitectureDiagram } from "../../components/site/ArchitectureDiagram";

const steps = [
  {
    n: "01",
    title: "Create your network",
    body: "Give it a name, choose the type (home, school, office) and confirm the timezone. The timezone matters: schedules are evaluated in your local time, including daylight saving changes.",
    detail: ["Name and type", "Timezone", "Default protection level"],
  },
  {
    n: "02",
    title: "Tell us your router",
    body: "Pick the brand and model. We show the exact menu path for that router and warn you about models that hide the DNS fields or lock them to the ISP.",
    detail: ["Brand and model", "Integration tier", "Field-by-field guide"],
  },
  {
    n: "03",
    title: "Copy the DNS pair",
    body: "Every network gets its own primary and secondary address, plus a private DNS-over-HTTPS URL. Copy them into the router's WAN or DHCP DNS fields — not the LAN DHCP page, which is the most common mistake.",
    detail: ["Primary + secondary", "DoH endpoint", "IPv6 pair"],
  },
  {
    n: "04",
    title: "Verify the connection",
    body: "Run the check. We send a canary lookup through your network key and confirm the query arrived from your public address. You see each state, not just a green dot.",
    detail: ["Canary lookup", "Leak check", "Proof of enforcement"],
  },
];

const states = [
  ["Not connected", "No query has ever arrived from this network.", "idle", "neutral"],
  ["Configuration pending", "Queries arrive, but the router is still using a fallback resolver.", "pending", "warn"],
  ["DNS detected", "The canary query arrived. We know the router is pointing at us.", "detected", "warn"],
  ["Verification in progress", "Checking IPv4, IPv6, DoH and common bypass paths.", "checking", "warn"],
  ["Connected", "All checks passed. Protection is active.", "active", "signal"],
  ["Connection failed", "The canary did not arrive. The panel lists the likely cause.", "failed", "danger"],
];

const troubleshooting = [
  {
    q: "The router accepted the addresses but nothing arrives.",
    a: "Most often the DNS was entered on the LAN DHCP page instead of the WAN/Internet page, so the router itself still resolves through the ISP. Change the WAN DNS, save, then reboot the router. If the ISP manages the router, the fields may be locked — use the DoH path or a router you control.",
  },
  {
    q: "Queries arrive, but the network shows configuration pending.",
    a: "A second resolver is still configured — usually IPv6 DNS handed out by the router. Set the IPv6 DNS pair as well, or disable IPv6 DNS advertisement. The verification panel points to which path is leaking.",
  },
  {
    q: "It worked, then stopped after a router reboot.",
    a: "Some routers revert WAN DNS when the ISP pushes a configuration. Re-apply the settings and, if the model supports it, disable automatic ISP provisioning for DNS. We re-check the network every 15 minutes and notify you when it drifts.",
  },
  {
    q: "YouTube still shows unrestricted results.",
    a: "SafeSearch rewrites require your network to be the resolver. If a browser has Secure DNS enabled, it bypasses the router entirely. Disable Secure DNS in the browser policy, or block the known DoH endpoints at the router.",
  },
  {
    q: "A site I need is blocked.",
    a: "Open the event in the activity log, read the reason, and allow the domain. It takes effect within two seconds. Report it as a false positive so the category is corrected for everyone else.",
  },
];

const mitigations = [
  {
    title: "Encrypted DNS (DoH/DoT)",
    risk: "The browser or OS resolves on its own, skipping your router.",
    fix: "Point supported routers at our DoH URL, disable browser Secure DNS by policy, and block known DoH endpoints at the gateway.",
    tone: "signal",
  },
  {
    title: "VPN and proxy apps",
    risk: "All traffic, including lookups, leaves through the tunnel.",
    fix: "DNS cannot see inside a VPN. Block VPN endpoints at the router where the model supports it, and manage the device where it does not. Our guide is explicit about this limit.",
    tone: "warn",
  },
  {
    title: "IPv6 leaks",
    risk: "The router advertises its own IPv6 resolver, so devices use it instead.",
    fix: "Configure the IPv6 DNS pair or disable IPv6 DNS advertisement. The verification step checks for this specifically.",
    tone: "signal",
  },
  {
    title: "Hardcoded IP traffic",
    risk: "An app connects to an IP address without ever asking DNS.",
    fix: "Out of scope for DNS filtering. It requires a network firewall or an agent, which is why we offer those tiers instead of claiming otherwise.",
    tone: "danger",
  },
];

export function HowItWorks() {
  return (
    <>
      <PageHeader
        label="How it works"
        title={
          <>
            From one DNS setting to a protected{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              network
            </em>
            .
          </>
        }
        lead="Four steps, about five minutes, no software on any device. This page shows what happens at each step, what can go wrong, and how to prove the change actually took effect."
        meta={["~5 minutes", "No install", "Verified, not assumed"]}
      />

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-12 lg:grid-cols-2 lg:gap-16">
            {steps.map((step) => (
              <div key={step.n} className="border-t border-line pt-6">
                <div className="flex items-baseline justify-between">
                  <span className="font-mono text-[0.6875rem] text-faint">
                    {step.n}
                  </span>
                  <div className="flex gap-1.5">
                    {step.detail.map((item) => (
                      <Badge key={item} variant="neutral">
                        {item}
                      </Badge>
                    ))}
                  </div>
                </div>
                <h2 className="mt-5 text-display-m">{step.title}</h2>
                <p className="mt-3 max-w-[52ch] text-body text-muted">
                  {step.body}
                </p>
              </div>
            ))}
          </div>

          <div className="mt-14 overflow-hidden rounded-md border border-line">
            <div className="flex items-center justify-between border-b border-line bg-paper-raised px-4 py-2.5">
              <span className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
                Assigned to network · home-main
              </span>
              <span className="font-mono text-[0.625rem] text-faint">example</span>
            </div>
            <div className="grid gap-px bg-line sm:grid-cols-3">
              {[
                ["Primary DNS", "203.0.113.10"],
                ["Secondary DNS", "203.0.113.11"],
                ["DNS over HTTPS", "dns.mdefenderroute.com/dns-query/net_7f3k2p"],
              ].map(([label, value]) => (
                <div key={label} className="bg-paper px-4 py-4">
                  <div className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                    {label}
                  </div>
                  <div className="mt-1.5 break-all font-mono text-[0.8125rem] text-ink">
                    {value}
                  </div>
                </div>
              ))}
            </div>
          </div>
          <p className="mt-3 text-[0.6875rem] text-muted">
            Example addresses. Yours are generated per network and shown in the
            wizard with copy controls.
          </p>
        </div>
      </section>

      <section className="bg-night text-paper">
        <div className="u-container py-16 lg:py-24">
          <SectionLabel index="02" tone="dark">
            Request path
          </SectionLabel>
          <h2 className="mt-5 max-w-[20ch] text-display-l text-paper">
            Traffic never passes through us. Only the lookup does.
          </h2>
          <p className="mt-5 max-w-[62ch] text-[1.0625rem] leading-relaxed text-paper/60">
            This is why there is no speed penalty to speak of. Video, downloads
            and game data travel over your own connection; we answer a small
            question about where a domain lives.
          </p>
          <div className="mt-12">
            <ArchitectureDiagram />
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.85fr_1.15fr] lg:gap-16">
            <div>
              <SectionLabel index="03">Verification</SectionLabel>
              <h2 className="mt-5 max-w-[16ch] text-display-m">
                Six states, not a green dot.
              </h2>
              <p className="mt-5 max-w-[46ch] text-body text-muted">
                A router can accept a DNS address and still not use it. We verify
                by observation: a canary lookup must arrive from your public
                address before we call the network protected.
              </p>
            </div>

            <div className="border-t border-line">
              {states.map(([name, body, label, tone]) => (
                <div
                  key={name}
                  className="flex flex-wrap items-baseline justify-between gap-3 border-b border-line py-4"
                >
                  <div>
                    <h3 className="text-[0.875rem] font-medium text-ink">{name}</h3>
                    <p className="mt-1 max-w-[46ch] text-[0.8125rem] leading-relaxed text-muted">
                      {body}
                    </p>
                  </div>
                  <Badge variant={tone}>{label}</Badge>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <SectionLabel index="04">Reality</SectionLabel>
          <h2 className="mt-5 max-w-[18ch] text-display-m">
            What DNS filtering can and cannot close.
          </h2>
          <p className="mt-4 max-w-[64ch] text-body text-muted">
            Every network has a bypass surface. We would rather show it to you
            than let you discover it after trusting a badge.
          </p>

          <div className="mt-10 grid gap-x-10 gap-y-6 sm:grid-cols-2">
            {mitigations.map((item) => (
              <div key={item.title} className="border-t border-line pt-5">
                <div className="flex items-center justify-between gap-3">
                  <h3 className="text-[0.9375rem] font-medium text-ink">
                    {item.title}
                  </h3>
                  <Badge variant={item.tone}>
                    {item.tone === "danger" ? "not covered" : "mitigated"}
                  </Badge>
                </div>
                <p className="mt-2 text-[0.8125rem] leading-relaxed text-muted">
                  {item.risk}
                </p>
                <p className="mt-2.5 border-l border-line pl-3 text-[0.8125rem] leading-relaxed text-ink-soft">
                  {item.fix}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.7fr_1.3fr] lg:gap-16">
            <div>
              <SectionLabel index="05">Troubleshooting</SectionLabel>
              <h2 className="mt-5 max-w-[12ch] text-display-m">
                When it does not work.
              </h2>
              <p className="mt-5 max-w-[38ch] text-body text-muted">
                The dashboard names the cause and the fix. These are the five we
                see most.
              </p>
            </div>

            <div className="border-t border-line">
              {troubleshooting.map((item) => (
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

      <section className="border-b border-line">
        <div className="u-container py-14">
          <div className="flex flex-col gap-4 rounded-md border border-line px-6 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <span className="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-signal-soft">
                <Check size={11} strokeWidth={2.4} className="text-signal" />
              </span>
              <div>
                <h3 className="text-[0.9375rem] font-medium text-ink">
                  Not sure whether your router will work?
                </h3>
                <p className="mt-1 max-w-[60ch] text-[0.8125rem] text-muted">
                  Tell us the model and we will tell you which enforcement level
                  it can reach — before you sign up.
                </p>
              </div>
            </div>
            <a
              href="/contact"
              className="shrink-0 text-[0.8125rem] text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
            >
              Check my router
            </a>
          </div>
        </div>
      </section>

      <CtaBand
        title={
          <>
            Five minutes from now, the whole house is{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              covered
            </em>
            .
          </>
        }
        body="The wizard walks you through your exact router model."
      />
    </>
  );
}

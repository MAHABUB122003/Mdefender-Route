import { PageHeader } from "../../components/site/PageHeader";
import { CtaBand } from "../../components/site/CtaBand";
import { SectionLabel } from "../../components/ui/SectionLabel";
import { Badge } from "../../components/ui/Badge";

const categories = [
  ["Adult content", "Explicit sites, adult blogs, cam and dating platforms.", "Always on"],
  ["Online gambling", "Casinos, lotteries, betting exchanges, in-play sites.", "Always on"],
  ["Betting mirrors", "Rotating clone domains, regional mirrors and redirect chains.", "Always on"],
  ["Phishing", "Credential traps, bank clones, fake delivery and tax portals.", "Always on"],
  ["Malware hosts", "Payload delivery, exploit kits and dropper domains.", "Always on"],
  ["Malicious downloads", "Cracked software, trojan installers and fake updates.", "Always on"],
  ["Suspicious domains", "Newly registered, low-reputation and algorithmically generated hosts.", "Always on"],
  ["Pop-ups & ads", "Aggressive ad networks, redirect chains and notification spam.", "Configurable"],
  ["Social media", "Feeds, shorts and infinite-scroll platforms.", "Off by default"],
  ["Video streaming", "Streaming libraries and short-video apps.", "Off by default"],
  ["Online gaming", "Game stores, launchers, matchmaking and in-game purchases.", "Off by default"],
  ["Crypto scams", "Fake exchanges, wallet drainers and giveaway traps.", "Always on"],
];

const precedence = [
  "Device-specific policy",
  "Active schedule window",
  "Custom allow list",
  "Custom block list (exact, then suffix)",
  "Category policy",
  "Network default policy",
  "Global threat intelligence",
];

const layers = [
  ["L0", "Custom rules", "Evaluated first, exact match beats suffix. Your intent overrides everything below it."],
  ["L1", "Trusted allowlist", "Banking, government, education and critical infrastructure are immune to accidental blocks."],
  ["L2", "Signature index", "5.24M known threat hosts, matched by exact and parent-suffix lookup."],
  ["L3", "Heuristic patterns", "Regex for mirror naming, DGA shapes and obfuscated redirectors."],
  ["L4", "ML classifier", "Character n-gram model scores unseen domains against a calibrated threshold."],
  ["L5", "SafeSearch & anti-bypass", "Rewrites search engines to safe variants and blocks known encrypted-DNS endpoints."],
];

const enforcement = [
  ["DNS only", "Any router", "Blocks domains. Encrypted DNS and VPNs can bypass it.", "All plans"],
  ["DNS + encrypted DNS blocked", "ASUS, MikroTik, OpenWrt", "Closes the browser Secure DNS path. VPN apps can still bypass.", "Home and above"],
  ["DNS + router firewall", "MikroTik, OpenWrt", "Adds port and endpoint rules at the gateway.", "School & Office"],
  ["DNS + agent", "OpenWrt, gateway agent", "Enforces per-device policy at the edge.", "Enterprise"],
];

function Row({ title, body, meta }) {
  return (
    <div className="grid gap-3 border-t border-line py-6 sm:grid-cols-[1fr_auto] sm:items-baseline sm:gap-8">
      <div>
        <h3 className="text-[0.9375rem] font-medium text-ink">{title}</h3>
        <p className="mt-1.5 max-w-[62ch] text-[0.875rem] leading-relaxed text-muted">
          {body}
        </p>
      </div>
      {meta ? <span className="font-mono text-[0.625rem] uppercase tracking-[0.12em] text-faint">{meta}</span> : null}
    </div>
  );
}

export function Features() {
  return (
    <>
      <PageHeader
        label="Platform"
        title={
          <>
            Every control, one{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              dashboard
            </em>
            .
          </>
        }
        lead="Filtering, rules, devices, schedules, logs and diagnostics — in a single page that changes depth instead of changing product. Simple mode for parents, advanced mode for administrators."
        meta={["12 categories", "5 detection layers", "6 router brands", "1 DNS change"]}
      />

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-8 lg:grid-cols-[0.8fr_1.2fr] lg:gap-16">
            <div>
              <SectionLabel index="01">Filtering</SectionLabel>
              <h2 className="mt-5 max-w-[15ch] text-display-m">
                Twelve categories, each with its own switch.
              </h2>
            </div>
            <p className="max-w-[54ch] self-end text-body text-muted">
              Categories are evaluated per network. Turn one off and its domains
              resolve normally for every device on that network — no reboot, no
              reinstall. Blocks are organised so a parent can understand them and
              an admin can audit them.
            </p>
          </div>

          <div className="mt-12 grid gap-x-10 sm:grid-cols-2">
            {categories.map(([name, body, state]) => (
              <div key={name} className="border-t border-line py-4">
                <div className="flex items-baseline justify-between gap-3">
                  <h3 className="text-[0.875rem] font-medium text-ink">{name}</h3>
                  <Badge variant={state === "Always on" ? "signal" : "neutral"}>
                    {state}
                  </Badge>
                </div>
                <p className="mt-1.5 text-[0.8125rem] leading-relaxed text-muted">
                  {body}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.9fr_1.1fr] lg:gap-16">
            <div>
              <SectionLabel index="02">Rules</SectionLabel>
              <h2 className="mt-5 max-w-[14ch] text-display-m">
                Two lists. A deterministic order.
              </h2>
              <p className="mt-5 max-w-[46ch] text-body text-muted">
                A block list and an allow list, plus the knowledge of exactly
                which wins. No ambiguity, no silent surprises: every decision is
                traceable to one line of policy.
              </p>

              <Row
                title="Custom block list"
                body="Block a domain for the whole network or one device group. Exact or suffix matching, optional expiry, and a note so the next admin knows why."
                meta="sync < 2s"
              />
              <Row
                title="Custom allow list"
                body="Restore a falsely blocked site without disabling the whole category. Allow rules take precedence over global threat intelligence."
                meta="sync < 2s"
              />
              <Row
                title="False-positive workflow"
                body="Open the blocked event, read the detection reason, allow the site, and report it back so the category is corrected for everyone."
                meta="tracked"
              />
              <Row
                title="Bulk import"
                body="Paste a list or upload a CSV. Duplicates and invalid domains are rejected with a reason rather than silently skipped."
                meta="csv"
              />
            </div>

            <div className="rounded-md border border-line bg-paper-raised p-6">
              <span className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
                Precedence, highest first
              </span>
              <ol className="mt-5 space-y-0">
                {precedence.map((item, index) => (
                  <li
                    key={item}
                    className="flex items-baseline gap-4 border-b border-line py-3 last:border-b-0"
                  >
                    <span className="w-4 shrink-0 font-mono text-[0.625rem] text-faint">
                      {index + 1}
                    </span>
                    <span className="text-[0.875rem] text-ink-soft">{item}</span>
                  </li>
                ))}
              </ol>
              <p className="mt-5 text-[0.6875rem] leading-relaxed text-muted">
                When two rules conflict, the dashboard explains which one applied
                and offers a one-click fix. Conflict detection runs before a
                policy is published.
              </p>
            </div>
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <SectionLabel index="03">Family, school, office</SectionLabel>
          <h2 className="mt-5 max-w-[18ch] text-display-m">
            Policies that follow people around the house.
          </h2>

          <div className="mt-10 grid gap-x-10 gap-y-6 md:grid-cols-3">
            {[
              {
                title: "Schedules",
                body: "Study, dinner, bedtime. Windows can block categories, pause the whole network, or do nothing special — per device group.",
                meta: "timezone aware",
              },
              {
                title: "Device groups",
                body: "Kids, teenagers, work laptops, guest phones, lab machines, IoT. Rules apply to the group, not to a MAC address you have to find.",
                meta: "per group",
              },
              {
                title: "SafeSearch",
                body: "Google, Bing, DuckDuckGo and YouTube are rewritten to their restricted variants. Per network, one switch.",
                meta: "all engines",
              },
              {
                title: "Pause access",
                body: "A single control to pause internet for a group without touching the router. Reversible in one tap.",
                meta: "instant",
              },
              {
                title: "Reports",
                body: "Weekly digest of blocked attempts by category and device. CSV export for safeguarding records.",
                meta: "weekly",
              },
              {
                title: "Roles",
                body: "Owners, admins and viewers per organisation. A school IT lead can manage networks without seeing billing.",
                meta: "rbac",
              },
            ].map((item) => (
              <div key={item.title} className="border-t border-line pt-5">
                <div className="flex items-baseline justify-between gap-3">
                  <h3 className="text-[0.9375rem] font-medium text-ink">
                    {item.title}
                  </h3>
                  <span className="font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint">
                    {item.meta}
                  </span>
                </div>
                <p className="mt-2 text-[0.8125rem] leading-relaxed text-muted">
                  {item.body}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <div className="grid gap-10 lg:grid-cols-[0.85fr_1.15fr] lg:gap-16">
            <div>
              <SectionLabel index="04">The engine</SectionLabel>
              <h2 className="mt-5 max-w-[14ch] text-display-m">
                Five layers, each explainable.
              </h2>
              <p className="mt-5 max-w-[44ch] text-body text-muted">
                Whenever a domain is blocked, the dashboard shows the layer that
                caught it, the reason code, and the confidence. Nothing is
                blocked anonymously.
              </p>
            </div>

            <div className="border-t border-line">
              {layers.map(([id, name, body]) => (
                <div
                  key={id}
                  className="grid grid-cols-[2.5rem_1fr] items-start gap-4 border-b border-line py-4"
                >
                  <span className="mt-0.5 inline-flex w-fit items-center rounded-xs border border-line-strong px-1.5 py-0.5 font-mono text-[0.625rem] text-ink">
                    {id}
                  </span>
                  <div>
                    <h3 className="text-[0.875rem] font-medium text-ink">{name}</h3>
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

      <section className="border-b border-line">
        <div className="u-container py-16 lg:py-20">
          <SectionLabel index="05">Enforcement</SectionLabel>
          <h2 className="mt-5 max-w-[20ch] text-display-m">
            How much you can enforce depends on the router.
          </h2>
          <p className="mt-4 max-w-[62ch] text-body text-muted">
            We publish this rather than implying every network is equally sealed.
            Each network in the dashboard shows which level it is running.
          </p>

          <div className="mt-10 overflow-x-auto">
            <table className="w-full min-w-[680px] border-collapse text-left">
              <thead>
                <tr className="border-y border-line">
                  {["Level", "Requires", "What it closes", "Available on"].map((cell) => (
                    <th
                      key={cell}
                      className="py-3 pr-4 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint"
                    >
                      {cell}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {enforcement.map((row) => (
                  <tr key={row[0]} className="border-b border-line">
                    <td className="py-4 pr-4 text-[0.8125rem] text-ink">{row[0]}</td>
                    <td className="py-4 pr-4 text-[0.8125rem] text-muted">{row[1]}</td>
                    <td className="py-4 pr-4 text-[0.8125rem] text-muted">{row[2]}</td>
                    <td className="py-4 text-[0.8125rem] text-muted">{row[3]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <CtaBand
        title={
          <>
            See it against your own{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              network
            </em>
            .
          </>
        }
        body="Create a free network, point your router at it, and watch the first queries arrive."
      />
    </>
  );
}

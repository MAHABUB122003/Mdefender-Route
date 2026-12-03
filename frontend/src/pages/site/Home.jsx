import { useState } from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Ban,
  Building2,
  Check,
  Clock,
  Layers,
  ShieldCheck,
} from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge, Dot } from "../../components/ui/Badge";
import { SectionLabel } from "../../components/ui/SectionLabel";
import { DotField } from "../../components/site/DotField";
import { DecisionCard } from "../../components/site/DecisionCard";
import { ArchitectureDiagram } from "../../components/site/ArchitectureDiagram";
import { cn } from "../../lib/cn";
import { useAuth } from "../../lib/auth";

const proof = [
  { value: "5,240,600", label: "threat hosts indexed" },
  { value: "12", label: "filter categories" },
  { value: "0", label: "apps on your devices" },
  { value: "6", label: "router brands supported" },
];

const protections = [
  {
    index: "01",
    title: "Adult & gambling",
    body: "Explicit sites, cam platforms, casinos and the rotating betting mirrors that static lists miss — including domains registered this morning.",
    icon: Ban,
  },
  {
    index: "02",
    title: "Phishing & malware",
    body: "Banking clones, credential traps and payload hosts, stopped at the lookup so the page never gets a chance to load.",
    icon: ShieldCheck,
  },
  {
    index: "03",
    title: "Screen time & bedtime",
    body: "Pause categories on a schedule. Homework hours stay homework hours, and lights-out means lights-out on every device.",
    icon: Clock,
  },
  {
    index: "04",
    title: "Schools & offices",
    body: "Separate policies for classrooms, labs, staff and guest Wi-Fi — managed from one place, without a firewall appliance.",
    icon: Building2,
  },
];

const capabilities = [
  {
    title: "Custom block & allow lists",
    body: "Block a domain, or let a wrongly blocked one through. Changes reach the resolver in seconds and stay until you remove them.",
  },
  {
    title: "Category filters",
    body: "Twelve switchable groups, from adult content and gambling to social feeds, gaming and crypto scams.",
  },
  {
    title: "Router setup wizard",
    body: "Pick your brand, copy two addresses, verify the connection. We show exactly what each step changes on your router.",
  },
  {
    title: "Device visibility",
    body: "See what is on the network, grouped by family, lab or guest — with a clear label for how each device was detected.",
  },
  {
    title: "Live DNS log",
    body: "Every lookup with its decision, detection layer, reason and latency. Searchable, filterable, exportable.",
  },
  {
    title: "Engine inspector",
    body: "Follow one query through all five detection layers and read the exact reason it was allowed or blocked.",
  },
];

const categories = [
  { id: "adult", name: "Adult content", note: "Explicit sites and adult blogs", on: true },
  { id: "gambling", name: "Online gambling", note: "Casinos, lotteries, betting exchanges", on: true },
  { id: "betting", name: "Betting mirrors", note: "Rotating clone and mirror domains", on: true },
  { id: "phishing", name: "Phishing", note: "Credential traps and bank clones", on: true },
  { id: "malware", name: "Malware hosts", note: "Payload delivery and exploit kits", on: true },
  { id: "downloads", name: "Malicious downloads", note: "Cracked software and trojan installers", on: true },
  { id: "suspicious", name: "Suspicious domains", note: "Newly registered, low-reputation hosts", on: true },
  { id: "ads", name: "Pop-ups & ads", note: "Aggressive ad networks and redirect chains", on: true },
  { id: "social", name: "Social media", note: "Feeds, shorts and infinite scroll", on: false },
  { id: "streaming", name: "Video streaming", note: "Streaming and short-video platforms", on: false },
  { id: "gaming", name: "Online gaming", note: "Game stores, launchers, matchmaking", on: false },
  { id: "crypto", name: "Crypto scams", note: "Fake exchanges, drainers, giveaway traps", on: true },
];

const routers = [
  { brand: "TP-Link", models: "Archer, Deco", setup: "DNS fields", level: "Domain filtering", tags: ["DNS"] },
  { brand: "Tenda", models: "AC, AX series", setup: "DNS fields", level: "Domain filtering", tags: ["DNS"] },
  { brand: "Netgear", models: "Nighthawk, Orbi", setup: "DNS fields", level: "Domain filtering", tags: ["DNS"] },
  { brand: "ASUS", models: "RT-AX, ZenWiFi", setup: "DNS + DoH", level: "Domain + encrypted DNS", tags: ["DNS", "DoH"] },
  { brand: "MikroTik", models: "RouterOS 7", setup: "DNS + firewall", level: "Advanced enforcement", tags: ["DNS", "DoH", "Firewall"] },
  { brand: "OpenWrt", models: "Any supported build", setup: "DNS + agent", level: "Full enforcement", tags: ["DNS", "DoH", "Agent"] },
];

const audiences = {
  family: {
    label: "Family",
    title: "A quieter internet for the whole house.",
    lead: "Set it up once, then forget it exists. Every tablet that joins the Wi-Fi inherits the rules already.",
    points: [
      "Bedtime and study-time windows, per device group",
      "SafeSearch enforced on every major search engine",
      "One-tap pause for dinner, without changing the router",
      "Adult and gambling blocking that stays on",
    ],
    sample: {
      title: "Weeknight schedule",
      rows: [
        ["Study time", "16:00 – 18:00 · social blocked"],
        ["Family dinner", "19:00 – 20:00 · internet paused"],
        ["Lights out", "22:30 – 06:00 · all categories"],
      ],
    },
  },
  school: {
    label: "School",
    title: "Classroom policy without a firewall admin.",
    lead: "Give labs, classrooms and guest access their own rules, then prove what happened with an exportable log.",
    points: [
      "Separate profiles for labs, staff and guest Wi-Fi",
      "Exam-mode windows that lock categories on a schedule",
      "Weekly activity reports per network",
      "CSV export for safeguarding and audit requests",
    ],
    sample: {
      title: "Lab policy",
      rows: [
        ["Class hours", "08:00 – 15:00 · gaming blocked"],
        ["Exam mode", "Manual · social + streaming"],
        ["Guest Wi-Fi", "Always · adult + malware"],
      ],
    },
  },
  office: {
    label: "Office",
    title: "Guest Wi-Fi that cannot become a liability.",
    lead: "Keep the guest network clean without touching staff productivity, and keep a record of what was blocked and why.",
    points: [
      "Guest isolation policy with adult and malware blocking",
      "Per-SSID category policy where the router supports it",
      "Audit-ready DNS logs with retention controls",
      "API access for your own reporting stack",
    ],
    sample: {
      title: "Network split",
      rows: [
        ["Staff", "Productivity allowed · malware blocked"],
        ["Guest", "Adult, gambling, phishing blocked"],
        ["Devices", "IoT isolated · no schedule"],
      ],
    },
  },
};

const layers = [
  { id: "L0", name: "Custom rules", detail: "Your block and allow lists decide first. Exact matches beat suffix matches.", tag: "priority 0" },
  { id: "L1", name: "Trusted allowlist", detail: "Banks, government, education and critical infrastructure cannot be caught by mistake.", tag: "never blocks" },
  { id: "L2", name: "Signature index", detail: "5.24M known threat hosts, matched by exact and parent-suffix lookup.", tag: "O(1)" },
  { id: "L3", name: "Heuristic patterns", detail: "Regex for mirror naming, DGA shapes and redirect chains that appear before any list updates.", tag: "regex" },
  { id: "L4", name: "ML classifier", detail: "A character n-gram model scores unseen domains and flags likely threats.", tag: "inference" },
  { id: "L5", name: "SafeSearch & anti-bypass", detail: "Forces safe search, and blocks known encrypted-DNS endpoints when you enable it.", tag: "enforcement" },
];

const plans = [
  {
    name: "Free",
    price: { monthly: "$0", yearly: "$0" },
    cadence: "forever",
    blurb: "One home network, basic protection, enough to see if it fits.",
    features: ["1 network", "Core threat categories", "Custom block list", "7-day activity log"],
    cta: "Start free",
    variant: "secondary",
  },
  {
    name: "Home Guardian",
    price: { monthly: "$4.99", yearly: "$49" },
    cadence: { monthly: "per month", yearly: "per year" },
    blurb: "The whole house, every device, with family controls that actually get used.",
    features: [
      "Unlimited devices",
      "All 12 categories",
      "Allow list & false-positive fixes",
      "Family schedules and bedtime",
      "30-day activity log",
    ],
    cta: "Choose Home Guardian",
    variant: "primary",
    featured: true,
  },
  {
    name: "School & Office",
    price: { monthly: "$29", yearly: "$290" },
    cadence: { monthly: "per month", yearly: "per year" },
    blurb: "Multiple networks, policy profiles and reporting for small organisations.",
    features: [
      "Up to 5 networks",
      "Per-group policies",
      "Scheduled restrictions",
      "Weekly reports & CSV export",
      "API access",
    ],
    cta: "Choose School & Office",
    variant: "secondary",
  },
];

const faqs = [
  {
    q: "How is this different from antivirus on each device?",
    a: "Antivirus runs on one device and inspects files already downloaded to it. MDefender Route sits in the network path and decides whether a domain resolves at all, so every device — including the smart TV that cannot run antivirus — is covered by the same policy. It is not a replacement for device-level protection; it removes a large class of threats before they reach the device.",
  },
  {
    q: "Will it slow down my internet?",
    a: "No traffic is routed through us. Your router still sends video, downloads and game data over your own connection at full speed. Only the domain lookup — a request of a few dozen bytes — passes through the resolver, and answers are cached locally. We publish measured resolver latency in the dashboard rather than advertising a number.",
  },
  {
    q: "Do I need to install anything?",
    a: "No. You change the DNS addresses in your router once. Every device that connects afterwards — phones, laptops, tablets, consoles, IoT — is covered without an app, an agent or a per-device login.",
  },
  {
    q: "What happens when a legitimate site is blocked?",
    a: "Open the event in the activity log, read the detection reason and category, then allow the domain. The rule reaches the resolver in seconds and the site works again. If the block came from our threat index, report it as a false positive so we can correct it for everyone.",
  },
  {
    q: "Can someone bypass it with a VPN or encrypted DNS?",
    a: "DNS filtering is not unbypassable. A VPN, a browser's built-in encrypted DNS, or a hardcoded IP can skip the lookup. That is why we show an enforcement level on every network and provide router-level steps to block known encrypted-DNS endpoints. MikroTik and OpenWrt setups can go further with firewall rules.",
  },
  {
    q: "Which routers do you support?",
    a: "TP-Link, Tenda, Netgear, ASUS, MikroTik and OpenWrt have guided setup today, and any router that lets you set custom DNS works manually. Some ISP-provided ONTs hide the DNS fields — we include a workaround guide and can verify the connection for you.",
  },
  {
    q: "What do you log about my family?",
    a: "Domain names, the decision taken, and which device made the request. Not page contents, not URLs with paths, not traffic. Raw events default to 7 days, daily aggregates to 90 days, and you can lower that in settings. We do not sell data.",
  },
];

function Switch({ checked, onChange, label }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={onChange}
      className={cn(
        "relative mt-0.5 inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors duration-200",
        checked ? "border-ink bg-ink" : "border-line-strong bg-transparent",
      )}
    >
      <span
        className={cn(
          "size-[14px] rounded-full transition-transform duration-200 ease-[cubic-bezier(.2,.7,.2,1)]",
          checked ? "translate-x-[19px] bg-paper" : "translate-x-[3px] bg-faint",
        )}
      />
    </button>
  );
}

export function Home() {
  const { user, status } = useAuth();
  const signedIn = status === "authenticated" || (status === "restoring" && Boolean(user));
  const [blocked, setBlocked] = useState(() =>
    Object.fromEntries(categories.map((category) => [category.id, category.on])),
  );
  const [audience, setAudience] = useState("family");
  const [interval, setInterval] = useState("monthly");

  const activeAudience = audiences[audience];

  return (
    <div id="top">
      {/* ───────────────────────── hero ───────────────────────── */}
      <section className="relative overflow-hidden border-b border-line">
        <DotField className="pointer-events-none absolute -right-[55%] -top-16 h-[560px] w-[900px] opacity-40 fade-radial sm:-right-48 sm:-top-32 sm:h-[720px] sm:w-[980px] sm:opacity-90" />

        <div className="u-container relative pb-14 pt-14 sm:pt-20 lg:pb-16 lg:pt-24">
          <div className="grid items-center gap-14 lg:grid-cols-[1.04fr_0.96fr] lg:gap-10">
            <div>
              <div className="flex items-center gap-2.5 text-muted">
                <Dot className="text-signal" />
                <span className="font-mono text-[0.625rem] uppercase tracking-[0.16em]">
                  AI DNS firewall for the whole network
                </span>
              </div>

              <h1 className="mt-7 text-display-xl">
                The firewall that
                <br className="hidden sm:block" /> lives in your{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  router
                </em>
                .
              </h1>

              <p className="mt-7 max-w-[46ch] text-body-lg text-ink-soft">
                One DNS change protects every phone, laptop, TV and console on
                your network — before a single page loads. No app on any device,
                no per-screen subscription.
              </p>

              <div className="mt-9 flex flex-wrap items-center gap-3">
                <Button to={signedIn ? "/app" : "/signup"} size="lg">
                  {signedIn ? "Go to dashboard" : "Start free"}
                  <ArrowRight size={16} aria-hidden="true" />
                </Button>
                <Button href="#how-it-works" variant="secondary" size="lg">
                  See how it works
                </Button>
              </div>

              <p className="mt-6 text-small text-muted">
                Free plan · 5-minute setup · No card required
              </p>
            </div>

            <div className="relative lg:pl-6">
              <DecisionCard className="relative mx-auto w-full max-w-[420px]" />
            </div>
          </div>

          <dl className="mt-16 grid grid-cols-2 gap-y-8 border-t border-line pt-8 sm:grid-cols-4">
            {proof.map((item) => (
              <div key={item.label} className="sm:border-l sm:border-line sm:pl-6 sm:first:border-l-0 sm:first:pl-0">
                <dt className="u-tabular text-[1.5rem] font-medium tracking-[-0.03em] text-ink">
                  {item.value}
                </dt>
                <dd className="mt-1.5 text-[0.75rem] text-muted">{item.label}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      {/* ───────────────────────── what it protects ───────────────────────── */}
      <section id="platform" className="scroll-mt-24">
        <div className="u-container py-20 lg:py-28">
          <div className="grid gap-10 lg:grid-cols-[0.9fr_1.1fr] lg:gap-16">
            <div>
              <SectionLabel index="01">What it protects</SectionLabel>
              <h2 className="mt-6 max-w-[14ch] text-display-l">
                Bad things, stopped{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  before
                </em>{" "}
                the page.
              </h2>
            </div>
            <div className="lg:pt-14">
              <p className="max-w-[56ch] text-body-lg text-ink-soft">
                Most parental controls live in an app on one device. MDefender
                Route sits in the router, so a tablet you bought this morning is
                already protected the moment it joins the Wi-Fi.
              </p>
            </div>
          </div>

          <div className="mt-14 border-b border-line">
            {protections.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.index}
                  className="group grid gap-4 border-t border-line py-7 sm:grid-cols-[3.5rem_1fr_auto] sm:items-start sm:gap-8"
                >
                  <span className="font-mono text-[0.6875rem] text-faint">
                    {item.index}
                  </span>
                  <div className="max-w-[62ch]">
                    <h3 className="text-h3 text-ink">{item.title}</h3>
                    <p className="mt-2 text-body text-muted">{item.body}</p>
                  </div>
                  <div className="hidden size-12 place-items-center rounded-xs border border-line text-ink transition-colors duration-200 group-hover:border-line-strong sm:grid">
                    <Icon size={19} strokeWidth={1.3} aria-hidden="true" />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* ───────────────────────── how it works (dark) ───────────────────────── */}
      <section id="how-it-works" className="scroll-mt-24 bg-night text-paper">
        <div className="u-container py-20 lg:py-28">
          <div className="grid gap-10 lg:grid-cols-[1fr_1fr] lg:gap-20">
            <div>
              <SectionLabel index="02" tone="dark">
                How it works
              </SectionLabel>
              <h2 className="mt-6 max-w-[16ch] text-display-l text-paper">
                Change one DNS setting. Protect the{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em] text-paper">
                  whole
                </em>{" "}
                network.
              </h2>
            </div>
            <p className="max-w-[52ch] self-end text-[1.0625rem] leading-relaxed text-paper/60">
              No agent, no appliance, no per-device profile. You point the
              router&apos;s DNS at the pair we assign to your network, and every
              lookup after that is evaluated against your rules.
            </p>
          </div>

          <div className="mt-14 grid gap-10 md:grid-cols-3 md:gap-12">
            {[
              {
                n: "01",
                t: "Create your network",
                b: "Name it and pick your router brand. We allocate a dedicated DNS pair and a private DoH address for that network only.",
              },
              {
                n: "02",
                t: "Point the router at us",
                b: "Paste the two addresses into the router's WAN or DHCP DNS fields. The wizard shows the exact screen for your model.",
              },
              {
                n: "03",
                t: "Watch it work",
                b: "Queries start arriving in your dashboard within seconds. Block, allow, or schedule — changes reach the resolver in under two seconds.",
              },
            ].map((step) => (
              <div key={step.n} className="border-t border-night-line pt-6">
                <span className="font-mono text-[0.6875rem] text-paper/40">
                  {step.n}
                </span>
                <h3 className="mt-4 text-[1.0625rem] font-medium text-paper">
                  {step.t}
                </h3>
                <p className="mt-2.5 text-[0.875rem] leading-relaxed text-paper/55">
                  {step.b}
                </p>
              </div>
            ))}
          </div>

          <div className="mt-14">
            <ArchitectureDiagram />
          </div>

          <p className="mt-6 max-w-[74ch] text-[0.8125rem] leading-relaxed text-paper/45">
            DNS filtering controls which domains resolve. It does not inspect
            encrypted traffic, and a VPN or a browser&apos;s built-in encrypted
            DNS can bypass it unless you close those paths on the router. We show
            the enforcement level of every network instead of pretending
            otherwise.
          </p>
        </div>
      </section>

      {/* ───────────────────────── capabilities ───────────────────────── */}
      <section id="capabilities" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-20 lg:py-28">
          <div>
            <SectionLabel index="03">Platform</SectionLabel>
            <h2 className="mt-6 max-w-[20ch] text-display-l">
              Everything the network needs. Nothing on the{" "}
              <em className="font-serif font-normal italic tracking-[-0.01em]">
                device
              </em>
              .
            </h2>
            <p className="mt-6 text-body-lg text-muted">
              The controls an administrator wants, presented at the depth a
              parent can handle. Two modes, one dashboard, the same data.
            </p>
          </div>

          <div className="mt-14 grid gap-x-10 gap-y-0 sm:grid-cols-2 lg:grid-cols-3">
            {capabilities.map((item, index) => (
              <article
                key={item.title}
                className="border-t border-line py-7 pr-2"
              >
                <span className="font-mono text-[0.625rem] text-faint">
                  {String(index + 1).padStart(2, "0")}
                </span>
                <h3 className="mt-4 text-[1.0625rem] font-medium tracking-[-0.015em] text-ink">
                  {item.title}
                </h3>
                <p className="mt-2.5 max-w-[38ch] text-[0.875rem] leading-relaxed text-muted">
                  {item.body}
                </p>
              </article>
            ))}
          </div>

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <Button to="/features" variant="link" size="sm" className="text-[0.8125rem]">
              Full feature list
              <ArrowUpRight size={14} aria-hidden="true" />
            </Button>
          </div>
        </div>
      </section>

      {/* ───────────────────────── categories ───────────────────────── */}
      <section id="categories" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-20 lg:py-28">
          <div className="grid gap-10 lg:grid-cols-[0.85fr_1.15fr] lg:gap-20">
            <div>
              <SectionLabel index="04">Filtering</SectionLabel>
              <h2 className="mt-6 max-w-[13ch] text-display-l">
                Twelve categories. One{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  switch
                </em>{" "}
                each.
              </h2>
              <p className="mt-6 max-w-[36ch] text-body text-muted">
                Turn a whole category off or on for a network. Nothing to
                install, nothing to reboot. Try the switches — this preview is
                not connected to a network yet.
              </p>
            </div>

            <div>
              <div className="grid gap-x-10 sm:grid-cols-2">
                {categories.map((category) => (
                  <div
                    key={category.id}
                    className="flex items-start justify-between gap-4 border-t border-line py-4"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="text-[0.875rem] font-medium text-ink">
                          {category.name}
                        </h3>
                        <span
                          className={cn(
                            "font-mono text-[0.5625rem] uppercase tracking-[0.1em]",
                            blocked[category.id] ? "text-signal" : "text-faint",
                          )}
                        >
                          {blocked[category.id] ? "blocked" : "allowed"}
                        </span>
                      </div>
                      <p className="mt-1 text-[0.75rem] leading-snug text-muted">
                        {category.note}
                      </p>
                    </div>
                    <Switch
                      label={`Block ${category.name}`}
                      checked={blocked[category.id]}
                      onChange={() =>
                        setBlocked((current) => ({
                          ...current,
                          [category.id]: !current[category.id],
                        }))
                      }
                    />
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ───────────────────────── routers ───────────────────────── */}
      <section id="routers" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-20 lg:py-28">
          <div className="grid gap-10 lg:grid-cols-[0.9fr_1.1fr] lg:gap-16">
            <div>
              <SectionLabel index="05">Compatibility</SectionLabel>
              <h2 className="mt-6 max-w-[15ch] text-display-l">
                Works with the router you{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  already
                </em>{" "}
                own.
              </h2>
              <p className="mt-6 max-w-[42ch] text-body text-muted">
                If your router lets you set custom DNS, it works. Some models can
                go further and enforce encrypted DNS and firewall rules. We say
                which is which rather than hiding it.
              </p>
            </div>

            <div className="min-w-0 overflow-x-auto">
              <table className="w-full min-w-[540px] border-collapse text-left">
                <thead>
                  <tr className="border-y border-line">
                    <th className="py-3 pr-4 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint">
                      Router
                    </th>
                    <th className="py-3 pr-4 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint">
                      Setup path
                    </th>
                    <th className="py-3 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint">
                      Enforcement
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {routers.map((router) => (
                    <tr key={router.brand} className="border-b border-line">
                      <td className="py-4 pr-4">
                        <div className="text-[0.875rem] font-medium text-ink">
                          {router.brand}
                        </div>
                        <div className="mt-0.5 text-[0.75rem] text-muted">
                          {router.models}
                        </div>
                      </td>
                      <td className="py-4 pr-4">
                        <div className="flex flex-wrap gap-1">
                          {router.tags.map((tag) => (
                            <Badge
                              key={tag}
                              variant={tag === "Firewall" || tag === "Agent" ? "signal" : "neutral"}
                            >
                              {tag}
                            </Badge>
                          ))}
                        </div>
                        <div className="mt-1.5 text-[0.75rem] text-muted">
                          {router.setup}
                        </div>
                      </td>
                      <td className="py-4 text-[0.8125rem] text-ink-soft">
                        {router.level}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="mt-4 text-[0.75rem] leading-relaxed text-faint">
                ISP-provided ONTs sometimes hide the DNS fields. We include a
                workaround guide, and the verification step tells you whether the
                change actually took effect.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* ───────────────────────── audiences ───────────────────────── */}
      <section id="audiences" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-20 lg:py-28">
          <div className="flex flex-col gap-8 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <SectionLabel index="06">Who it is for</SectionLabel>
              <h2 className="mt-6 max-w-[16ch] text-display-l">
                One platform, three kinds of{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  network
                </em>
                .
              </h2>
            </div>

            <div
              role="tablist"
              aria-label="Audience"
              className="inline-flex self-start rounded-full border border-line p-1"
            >
              {Object.entries(audiences).map(([key, value]) => (
                <button
                  key={key}
                  role="tab"
                  aria-selected={audience === key}
                  onClick={() => setAudience(key)}
                  className={cn(
                    "rounded-full px-4 py-2 text-[0.8125rem] transition-colors duration-200",
                    audience === key
                      ? "bg-ink text-paper"
                      : "text-muted hover:text-ink",
                  )}
                >
                  {value.label}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-12 grid gap-10 lg:grid-cols-[1.05fr_0.95fr] lg:gap-16">
            <div>
              <h3 className="max-w-[20ch] text-display-m">
                {activeAudience.title}
              </h3>
              <p className="mt-5 max-w-[48ch] text-body-lg text-ink-soft">
                {activeAudience.lead}
              </p>

              <ul className="mt-8 space-y-3">
                {activeAudience.points.map((point) => (
                  <li key={point} className="flex items-start gap-3">
                    <span className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border border-line-strong">
                      <Check size={9} strokeWidth={2.2} className="text-ink" />
                    </span>
                    <span className="text-[0.875rem] leading-relaxed text-ink-soft">
                      {point}
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-md border border-line bg-paper-raised p-6">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
                  {activeAudience.sample.title}
                </span>
                <span className="size-1.5 rounded-full bg-signal" />
              </div>
              <dl className="mt-5 space-y-3.5">
                {activeAudience.sample.rows.map(([label, value]) => (
                  <div
                    key={label}
                    className="flex flex-wrap items-baseline justify-between gap-2 border-b border-line pb-3.5 last:border-b-0 last:pb-0"
                  >
                    <dt className="text-[0.8125rem] text-ink">{label}</dt>
                    <dd className="font-mono text-[0.6875rem] text-muted">
                      {value}
                    </dd>
                  </div>
                ))}
              </dl>
              <p className="mt-5 text-[0.6875rem] leading-relaxed text-faint">
                Example configuration, not a live network.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* ───────────────────────── engine ───────────────────────── */}
      <section id="engine" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-20 lg:py-28">
          <div className="grid gap-10 lg:grid-cols-[0.8fr_1.2fr] lg:gap-20">
            <div>
              <SectionLabel index="07">Under the hood</SectionLabel>
              <h2 className="mt-6 max-w-[14ch] text-display-l">
                Six layers. Single-digit{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  milliseconds
                </em>
                .
              </h2>
              <p className="mt-6 max-w-[38ch] text-body text-muted">
                Every lookup runs the same ordered pipeline. When something is
                blocked, you can see which layer did it and why — no black box.
              </p>
              <div className="mt-8 flex items-center gap-2 text-small text-muted">
                <Layers size={16} strokeWidth={1.3} aria-hidden="true" />
                Deterministic order, logged per query
              </div>
            </div>

            <div className="border-t border-line">
              {layers.map((layer) => (
                <div
                  key={layer.id}
                  className="grid grid-cols-[2.5rem_1fr_auto] items-start gap-4 border-b border-line py-4"
                >
                  <span className="mt-0.5 inline-flex w-fit items-center rounded-xs border border-line-strong px-1.5 py-0.5 font-mono text-[0.625rem] text-ink">
                    {layer.id}
                  </span>
                  <div>
                    <h3 className="text-[0.875rem] font-medium text-ink">
                      {layer.name}
                    </h3>
                    <p className="mt-1 max-w-[52ch] text-[0.8125rem] leading-relaxed text-muted">
                      {layer.detail}
                    </p>
                  </div>
                  <span className="hidden font-mono text-[0.5625rem] uppercase tracking-[0.1em] text-faint sm:block">
                    {layer.tag}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ───────────────────────── pricing ───────────────────────── */}
      <section id="pricing" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-20 lg:py-28">
          <div className="flex flex-col gap-8 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <SectionLabel index="08">Pricing</SectionLabel>
              <h2 className="mt-6 max-w-[16ch] text-display-l">
                Simple, transparent{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  pricing
                </em>
                .
              </h2>
              <p className="mt-5 max-w-[44ch] text-body text-muted">
                Start free and stay free if that is all you need. No hidden
                per-device charges, no lock-in.
              </p>
            </div>

            <div className="inline-flex self-start rounded-full border border-line p-1">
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
                    interval === option.id
                      ? "bg-ink text-paper"
                      : "text-muted hover:text-ink",
                  )}
                >
                  {option.label}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-12 grid gap-5 lg:grid-cols-3">
            {plans.map((plan) => {
              const cadence =
                typeof plan.cadence === "string"
                  ? plan.cadence
                  : plan.cadence[interval];

              return (
                <article
                  key={plan.name}
                  className={cn(
                    "flex flex-col rounded-md border p-6",
                    plan.featured
                      ? "border-ink bg-paper-raised"
                      : "border-line bg-transparent",
                  )}
                >
                  <div className="flex items-start justify-between gap-3">
                    <h3 className="text-[0.9375rem] font-medium text-ink">
                      {plan.name}
                    </h3>
                    {plan.featured ? (
                      <Badge variant="solid">Most chosen</Badge>
                    ) : null}
                  </div>

                  <div className="mt-6 flex items-baseline gap-2">
                    <span className="u-tabular font-mono text-[2.25rem] tracking-[-0.04em] text-ink">
                      {plan.price[interval]}
                    </span>
                    <span className="text-[0.75rem] text-muted">{cadence}</span>
                  </div>

                  <p className="mt-4 min-h-[3rem] text-[0.8125rem] leading-relaxed text-muted">
                    {plan.blurb}
                  </p>

                  <ul className="mt-6 flex-1 space-y-2.5 border-t border-line pt-6">
                    {plan.features.map((feature) => (
                      <li key={feature} className="flex items-start gap-2.5">
                        <Check
                          size={12}
                          strokeWidth={2}
                          className="mt-1 shrink-0 text-ink"
                          aria-hidden="true"
                        />
                        <span className="text-[0.8125rem] leading-snug text-ink-soft">
                          {feature}
                        </span>
                      </li>
                    ))}
                  </ul>

                  <Button
                    to={signedIn ? "/app?section=billing" : "/signup"}
                    variant={plan.variant}
                    className="mt-7 w-full"
                  >
                    {signedIn ? "Open billing" : plan.cta}
                  </Button>
                </article>
              );
            })}
          </div>

          <div className="mt-5 flex flex-col gap-4 rounded-md border border-line px-6 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="text-[0.9375rem] font-medium text-ink">
                ISP & Enterprise
              </h3>
              <p className="mt-1 max-w-[60ch] text-[0.8125rem] text-muted">
                Multi-tenant network management, centralised filtering,
                white-label DNS and API access. Built on the same engine.
              </p>
            </div>
            <Button to="/contact" variant="secondary" size="md">
              Talk to us
            </Button>
          </div>

          <p className="mt-5 text-[0.6875rem] text-faint">
            Prices in USD. Yearly billing is charged once and covers twelve
            months. Cancel any time; access continues to the end of the paid
            period.
          </p>
        </div>
      </section>

      {/* ───────────────────────── faq ───────────────────────── */}
      <section id="faq" className="scroll-mt-24 border-b border-line">
        <div className="u-container py-20 lg:py-28">
          <div className="grid gap-10 lg:grid-cols-[0.7fr_1.3fr] lg:gap-20">
            <div>
              <SectionLabel index="09">Questions</SectionLabel>
              <h2 className="mt-6 max-w-[12ch] text-display-l">
                Asked, then{" "}
                <em className="font-serif font-normal italic tracking-[-0.01em]">
                  answered
                </em>
                .
              </h2>
              <p className="mt-6 max-w-[34ch] text-body text-muted">
                If something is still unclear, the documentation goes deeper — or
                ask us directly.
              </p>
              <Button
                href="/docs"
                variant="link"
                size="sm"
                className="mt-6 text-[0.8125rem]"
              >
                Read the documentation
                <ArrowUpRight size={14} aria-hidden="true" />
              </Button>
            </div>

            <div className="border-t border-line">
              {faqs.map((faq) => (
                <details key={faq.q} className="group border-b border-line">
                  <summary className="flex cursor-pointer list-none items-start justify-between gap-6 py-5 [&::-webkit-details-marker]:hidden">
                    <span className="text-[0.9375rem] font-medium leading-snug text-ink">
                      {faq.q}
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
                    {faq.a}
                  </p>
                </details>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ───────────────────────── final cta ───────────────────────── */}
      <section id="get-started" className="scroll-mt-24">
        <div className="u-container relative overflow-hidden py-20 lg:py-28">
          <DotField className="pointer-events-none absolute -right-24 -top-32 h-[420px] w-[560px] opacity-40 fade-radial-soft" />
          <div className="relative max-w-[640px]">
            <h2 className="text-display-l">
              Protect the network. Not forty-seven{" "}
              <em className="font-serif font-normal italic tracking-[-0.01em]">
                devices
              </em>
              .
            </h2>
          </div>
          <div className="relative mt-8 flex flex-wrap items-center gap-3">
            <Button to={signedIn ? "/app" : "/signup"} size="lg">
              {signedIn ? "Go to dashboard" : "Start free"}
              <ArrowRight size={16} aria-hidden="true" />
            </Button>
            <Button to="/contact" variant="secondary" size="lg">
              Talk to sales
            </Button>
          </div>
          <p className="relative mt-6 text-small text-muted">
            Set up in five minutes. Cancel any time. No card for the free plan.
          </p>
        </div>
      </section>
    </div>
  );
}

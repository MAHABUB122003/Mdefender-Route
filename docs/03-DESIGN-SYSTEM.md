# MDefender Route — Design System

**Version:** 1.0 · **Status:** Implementation reference
**Applies to:** `frontend/src/styles`, `frontend/src/components/ui`

> **ডিজাইন থিসিস:** সিকিউরিটি পণ্যের UI হয় ভয় দেখায়, নয়তো প্রযুক্তি দেখিয়ে জ্ঞানী সাজে।
> MDefender Route তৃতীয় পথ নেয় — **শান্ত, সম্পাদকীয় (editorial), এবং প্রমাণ-কেন্দ্রিক**।
> কালি-কাগজের মতো মলিন সাদা পৃষ্ঠা, চুলের মতো সরু রেখা, বড় টাইপ, এবং ডেটা নিজেই কথা বলে।
> রেফারেন্স টেমপ্লেটের ভাষা (বিশাল হেডলাইন, dot-field মোটিফ, একটিই কালো সেকশন) নেওয়া হয়েছে —
> কিন্তু প্যালেট, টাইপোগ্রাফি ও মোটিফ সিকিউরিটি পণ্যের জন্য নতুন করে সংজ্ঞায়িত।

---

## 1. ব্র্যান্ড

**নাম:** MDefender Route
**ট্যাগলাইন:** *The firewall that lives in your router.*
**সাব-লাইন:** Network-wide protection. No app on any device.
**উচ্চারণ/অর্থ:** "Route" = রাউটার + রাউটিং সিদ্ধান্ত — প্রতিটি DNS কুয়েরি কোথায় যাবে, তা এখানেই ঠিক হয়।

**ব্যক্তিত্ব:** শান্ত · নির্ভুল · সৎ · অভিভাবকসুলভ (paternal নয়, protective) · প্রযুক্তিগত কিন্তু সহজ।
**যা নয়:** ভীতিকর red-alert SaaS, neon cyberpunk, "military-grade" বাজওয়ার্ড, AI-হাইপ।

**লোগো:** কালো বর্গক্ষেত্রে একটি সরু রেখার শিল্ড, ভেতরে তিনটি নোড ও দুটি সংযোগ-রেখা
(একটি DNS কুয়েরির পথ)। ২০px-এ শিল্ড পড়া যায়, ১৬px-এ শুধু নোড-পথ পড়া যায়।
ওয়ার্ডমার্ক: `MDefender` (500) + `Route` (400, muted) — একই লাইনে।

**ভয়েস:** সংক্ষিপ্ত বাক্য। সক্রিয় ক্রিয়া। সংখ্যা বললে সোর্স বলবে।
"Blocks adult content and gambling sites on every device." — "Revolutionary AI-powered
next-gen protection" নয়।

---

## 2. ভিজ্যুয়াল ভাষা

| উপাদান | নিয়ম |
|---|---|
| **পৃষ্ঠা** | উষ্ণ অফ-হোয়াইট কাগজ (`#F6F5F1`)। বিশুদ্ধ সাদা নয় — চোখে আরাম, প্রিন্ট-অনুভূতি। |
| **কালি** | প্রায়-কালো (`#111110`), নীল-কালো নয়। |
| **রেখা** | ১px hairline (`#E2DFD6`) সব বিভাজনে। শ্যাডো নয়, রেখাই গঠন তৈরি করে। |
| **টাইপ** | বিশাল grotesque ডিসপ্লে + প্রতি হেডিংয়ে **একটি italic serif শব্দ** (accent)। |
| **মোটিফ** | **Dot-field** — রেডিয়াল ডট গ্রিড, যা নেটওয়ার্ক/কুয়েরি মেশ বোঝায়। শুধু হিরো ও সেকশন কর্নারে। |
| **ছবি** | স্ক্রিনশট ও লাইন-ডায়াগ্রাম। কোনো stock photo নয়। |
| **ইনভার্সন** | পুরো সাইটে ঠিক **একটি** কালো সেকশন (How it works) — বিশ্রামের জায়গা। |
| **নম্বর** | সেকশন লেবেলে `01 —` সিরিয়াল, mono, muted। |
| **বাটন** | Pill। Primary = কালো ভরাট, Secondary = hairline outline, Ghost = টেক্সট। |
| **গতি** | ১৮০–২৪০ms, `cubic-bezier(.2,.7,.2,1)`। bounce নেই। `prefers-reduced-motion` মানে। |

---

## 3. টোকেন

### 3.1 রঙ

| Token | Hex | ব্যবহার |
|---|---|---|
| `--color-paper` | `#F6F5F1` | পেজ ব্যাকগ্রাউন্ড |
| `--color-paper-raised` | `#FBFAF7` | কার্ড, প্যানেল |
| `--color-ink` | `#111110` | হেডিং, primary বাটন |
| `--color-ink-soft` | `#3A3935` | বডি টেক্সট |
| `--color-muted` | `#6E6B64` | সেকেন্ডারি টেক্সট, লেবেল |
| `--color-faint` | `#9A968C` | মাইক্রো-লেবেল, হিন্ট |
| `--color-line` | `#E2DFD6` | hairline |
| `--color-line-strong` | `#CFCBC0` | hover/active border |
| `--color-signal` | `#24594A` | allow, active, link accent (পাইন গ্রিন) |
| `--color-signal-soft` | `#E4ECE6` | signal ব্যাকগ্রাউন্ড |
| `--color-danger` | `#A23B2A` | blocked / threat (অক্সাইড রেড) |
| `--color-danger-soft` | `#F6E7E2` | |
| `--color-warn` | `#8A6414` | review / pending |
| `--color-warn-soft` | `#F4EDDC` | |
| `--color-info` | `#33566F` | informational |
| `--color-night` | `#0E0F0E` | ইনভার্স সেকশন |
| `--color-night-line` | `#262724` | ইনভার্স hairline |

**নিয়ম:** পৃষ্ঠায় একসাথে সর্বোচ্চ একটি অ্যাকসেন্ট রঙ। ড্যাশবোর্ডে status রঙই একমাত্র রঙ।

### 3.2 টাইপোগ্রাফি

```css
--font-sans: "Inter Tight", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
--font-serif: "Instrument Serif", ui-serif, Georgia, serif;      /* শুধু italic accent */
--font-mono: "JetBrains Mono", ui-monospace, "SFMono-Regular", monospace;
```

| Class | Size (fluid) | Leading | Tracking | ব্যবহার |
|---|---|---|---|---|
| `text-display-xl` | `clamp(3.25rem, 7.4vw, 6.75rem)` | 0.92 | −0.035em | হোম হিরো |
| `text-display-l` | `clamp(2.5rem, 5.2vw, 4.25rem)` | 0.96 | −0.03em | সেকশন হেডিং |
| `text-display-m` | `clamp(1.9rem, 3.4vw, 2.75rem)` | 1.0 | −0.025em | সাব-সেকশন |
| `text-h3` | `1.375rem` | 1.25 | −0.015em | কার্ড টাইটেল |
| `text-body-lg` | `1.125rem` | 1.62 | −0.005em | লিড প্যারাগ্রাফ |
| `text-body` | `0.9375rem` | 1.65 | 0 | বডি |
| `text-small` | `0.8125rem` | 1.5 | 0 | সেকেন্ডারি |
| `text-micro` | `0.6875rem` mono | 1.4 | 0.14em uppercase | আইব্রো, টেবিল হেডার |
| `text-numeric` | mono, tabular | 1 | −0.02em | মেট্রিক, লেটেন্সি |

**Accent নিয়ম:** প্রতিটি display হেডিংয়ে সর্বোচ্চ **একটি** শব্দ `font-serif italic`,
tracking স্বাভাবিক (−0.01em), ওজন 400। উদাহরণ: *"Everything you need. Nothing you don't."* →
`Everything you <em>need</em>.` — শুধু `need` italic serif।

### 3.3 স্পেসিং ও গ্রিড

- বেস ইউনিট 4px। স্কেল: 4 · 8 · 12 · 16 · 24 · 32 · 48 · 64 · 96 · 128।
- সেকশন প্যাডিং: `clamp(72px, 9vw, 144px)` উল্লম্ব।
- কনটেইনার: `max-width: 1240px`, gutter `clamp(20px, 4vw, 48px)`।
- ১২-কলাম গ্রিড (ডেস্কটপ), ৬ (ট্যাবলেট), ২ (মোবাইল)।
- **এডিটোরিয়াল রুল:** সেকশন হেডিং কখনো পুরো প্রস্থ নেয় না — সর্বোচ্চ `18ch`–`22ch`।

### 3.4 রেডিয়াস, বর্ডার, শ্যাডো

| Token | মান |
|---|---|
| `--radius-xs` | `2px` (ইনপুট, ট্যাগ) |
| `--radius-sm` | `4px` |
| `--radius-md` | `8px` |
| `--radius-lg` | `12px` (অ্যাপ প্যানেল) |
| `--radius-xl` | `16px` (মোডাল, ড্রয়ার) |
| `--radius-pill` | `999px` (বাটন, ব্যাজ) |

শ্যাডো: `--shadow-pop: 0 24px 64px -24px rgb(17 17 16 / .28)` — শুধু মোডাল/ড্রয়ার/পপওভার।
কার্ডে শ্যাডো **নয়**; hairline + পৃষ্ঠার রঙেই গঠন।

### 3.5 মোটিফ — Dot-field

```css
background-image: radial-gradient(circle at 1px 1px, var(--dot) 1px, transparent 0);
background-size: 14px 14px;
```
- হিরোতে ডান পাশে radially masked, opacity ≤ 0.5।
- ইনভার্স সেকশনে white dot, opacity 0.14।
- কখনো টেক্সটের উপরে নয়; শুধু negative space-এ।

---

## 4. কম্পোনেন্ট

### 4.1 Primitives (`components/ui`)

| Component | States | নোট |
|---|---|---|
| `Button` | primary · secondary · ghost · danger · link; sm/md/lg; loading; disabled; icon | pill; focus ring 2px offset 2 |
| `Input` / `Textarea` / `Select` | default · focus · error · disabled · with-hint · with-icon | ৪৪px উচ্চতা, hairline border |
| `Checkbox` / `Radio` / `Switch` | on · off · indeterminate · disabled | switch 40×22, ১px border |
| `Badge` | neutral · signal · danger · warn · outline | pill, mono 10px uppercase |
| `Tag` / `Chip` | removable, copyable | ডোমেইন পিল |
| `Card` | flat (hairline) · raised · interactive | radius-sm |
| `Panel` | header + body + footer | অ্যাপ সেকশনের কনটেইনার |
| `Table` | sticky header, zebra-none, row hover, empty, loading skeleton | hairline separators |
| `Tabs` | underline · segmented | URL-synced |
| `Drawer` | right (এডিট/ডিটেইল), bottom (মোবাইল) | focus trap |
| `Modal` | sm/md/lg, destructive variant | overlay ink/32 + blur 2px |
| `Tooltip` | top/bottom | 250ms delay |
| `Toast` | success · error · info; action | bottom-right, 4s |
| `EmptyState` | icon + title + body + action | প্রতিটি সেকশনে বাধ্যতামূলক |
| `Skeleton` | text · line · chart · table-row | shimmer নেই — শুধু opacity pulse |
| `StatusDot` | online · degraded · offline · pending | 6px, ping নেই |
| `KpiStat` | label · value · delta · hint | mono সংখ্যা |
| `Sparkline` / `AreaChart` / `BarChart` | real data only | SVG, no chart lib |
| `Progress` | determinate | sync progress |
| `SegmentedControl` | 2–4 options | Simple/Advanced নয় — filter/range |

### 4.2 Site components (`components/site`)

`SiteHeader` (sticky, hairline on scroll, mobile sheet) · `SiteFooter` (৪ কলাম + সাব-ফুটার) ·
`SectionLabel` (`01 — Capabilities`) · `Eyebrow` · `Hero` · `ProofStrip` · `FeatureRow`
(numbered, hairline) · `DarkSection` · `StepList` · `RouterMatrix` · `LogoWall` ·
`PricingCard` · `FaqAccordion` · `CtaBand` · `PageHeader` · `LegalLayout` (sticky TOC) ·
`DotField` · `ArchitectureDiagram` (SVG) · `LiveInspectDemo`.

### 4.3 App components (`components/app`)

`AppShell` (sidebar + topbar) · `SidebarNav` (mode-aware) · `NetworkSwitcher` ·
`ProtectionStatusCard` · `OnboardingChecklist` · `ActivityTable` · `EventDrawer` ·
`CategoryGrid` · `DomainRuleList` · `RouterWizard` · `VerificationPanel` ·
`DeviceTable` · `PolicyBuilder` · `ScheduleEditor` · `EngineLayers` · `LayerCard` ·
`InspectorPanel` · `PerfCharts` · `NotificationPanel` · `PlanCard` · `SettingsSections`.

---

## 5. লেআউট

### 5.1 Marketing
- সেকশন শুরু: `SectionLabel` (mono, muted) → হেডিং (max 22ch) → লিড (max 60ch)।
- হেডিং ও কনটেন্টের মাঝে ২৪–৩২px।
- hairline ডিভাইডার প্রতিটি সেকশনের উপরে; পেজের প্রান্ত পর্যন্ত (full-bleed)।
- হিরো: টেক্সট বাম ৬০%, dot-field + ডায়াগ্রাম ডান ৪০%। মোবাইলে ডায়াগ্রাম নিচে, ছোট।

### 5.2 অ্যাপ
- বাম সাইডবার ২৪০px (collapsed ৬৪px), topbar ৫৬px, কনটেন্ট `max-width: 1400px`।
- ড্যাশবোর্ড একটি পৃষ্ঠা; নেভিগেশন = section anchor + tab, রুট বদলায় না।
- ডিটেইল কাজ ড্রয়ারে (ডানে ৪৮০px), ফর্ম মোডালে (৫৬০px)।
- Simple Mode-এ সাইডবার ৫টি আইটেম; Advanced-এ ৯টি। একই রুট।

---

## 6. ডেটা ভিজ্যুয়ালাইজেশন

- চার্টে গ্রিডলাইন hairline, axis লেবেল mono 10px muted, কোনো legend box নয় — সরাসরি লেবেল।
- রঙ: allowed = ink (ডিফল্ট), blocked = danger, suspicious = warn, whitelisted = signal।
- কখনো pie chart নয়; horizontal bar বা stacked area।
- সংখ্যা সবসময় tabular mono; একক ছোট ও muted (`23 ms` — `ms` ছোট)।
- **ডেমো ডেটা** স্পষ্ট লেবেল: `DEMO DATA` ব্যাজ, শুধু প্রোটোটাইপে।

---

## 7. Two Modes — একই আর্কিটেকচার

| | Simple (অভিভাবক) | Advanced (IT) |
|---|---|---|
| হোম | Protection status + ৪টি বড় টগল | Overview + p95 + layer health |
| ভাষা | "বাচ্চাদের জন্য নিরাপদ", "রাতে ইন্টারনেট বন্ধ" | "DNS policy v42, L3 regex hit" |
| ক্যাটাগরি | ৮টি গ্রুপ, বড় সুইচ | ১২টি + per-category counters |
| লগ | শেষ ২০টি ঘটনা, সহজ ভাষায় | ফুল টেবিল, ফিল্টার, export |
| ইঞ্জিন | লুকানো (এক লাইনে "AI সক্রিয়") | ৫ লেয়ার ইনস্পেক্টর |
| রাউটার | ৩ ধাপ, ছবি | CLI/DoH/gateway ইন্টিগ্রেশন |
| Danger | "এটি ব্লক করা আছে" | reason code + confidence + rule id |

Mode পরিবর্তন কখনো ডেটা বদলায় না — শুধু গভীরতা।

---

## 8. কপি রুল

1. **নিষিদ্ধ:** "100%", "unhackable", "military-grade", "guaranteed", "zero risk"।
2. সংখ্যা সর্বদা বাস্তব ও সোর্সযুক্ত; অজানা হলে "—" দেখাবে, বানানো সংখ্যা নয়।
3. DNS সীমাবদ্ধতা স্বীকার করুন, ছোট ফন্টে নয় — স্বাভাবিক বাক্যে।
4. বাটন লেবেল = কাজ (`Connect router`, `Block domain`)। "Submit" নয়।
5. এরর মেসেজ = কী হয়েছে + কী করবেন। ("DNS not detected. Check that your router's
   WAN DNS is set to 103.86.96.10 and that IPv6 DNS is also updated.")
6. তারিখ/সময় locale-aware; ডোমেইন সবসময় mono।

---

## 9. অ্যাক্সেসিবিলিটি

- কনট্রাস্ট: বডি ≥ 4.5:1, বড় টেক্সট ≥ 3:1। `muted` কে বডিতে ব্যবহার করবেন না।
- ফোকাস: `outline: 2px solid var(--color-ink); outline-offset: 2px` — কখনো `outline:none`।
- কীবোর্ড: সব ইন্টার‌্যাকশন, `Esc` মোডাল/ড্রয়ার বন্ধ, ফোকাস ট্র্যাপ।
- সেমান্টিক: `header/nav/main/section/footer`, প্রতি পেজে একটি `h1`, skip-link।
- টগলে `role="switch"` + `aria-checked`; চার্টে `role="img"` + `aria-label` সারাংশ।
- মোশন: `@media (prefers-reduced-motion: reduce)` — সব transition/animation বন্ধ।

---

## 10. বাস্তবায়ন নোট

- Tailwind v4 `@theme`-এ টোকেন; কম্পোনেন্টে hardcoded hex **নিষিদ্ধ**।
- ফন্ট self-hosted (`@fontsource`) — CDN নির্ভরতা নেই, offline বিল্ড কাজ করে।
- আইকন: `lucide-react`, stroke 1.5, size 16/18/20।
- চার্ট: হাতে লেখা SVG (কোনো chart library নয়) — বান্ডল ছোট, ডিজাইন নিয়ন্ত্রিত।
- প্রতিটি রুট lazy-loaded; marketing ও app আলাদা chunk।

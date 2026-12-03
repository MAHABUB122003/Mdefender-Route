# MDefender Route — Engineering Roadmap

**Version:** 1.0 · **Date:** 2026-11-12 · **Horizon:** 20 weeks to public v1
**Stack:** React 19 + Vite 8 + Tailwind v4 · FastAPI (Python 3.12) + MongoDB 7 + Redis 7
**Read first:** [`01-PRODUCT-ANALYSIS.md`](./01-PRODUCT-ANALYSIS.md)

> এই রোডম্যাপটি "আশা" নয়, **নির্ভরতা-অনুক্রমে সাজানো কাজ**। প্রতিটি ফেজের শেষে একটি
> যাচাইযোগ্য আউটপুট আছে — না হলে পরের ফেজ শুরু হবে না। প্রতিটি সিদ্ধান্তে
> *কেন এই ক্রম* সেটিও লেখা আছে।

---

## 0. নীতি (Non-negotiables)

1. **Truth over marketing.** কোডে যা নেই, সাইটে তা দেখাবে না। প্রতিটি সংখ্যা রিপোর্ট থেকে আসবে।
2. **DNS plane ≠ app plane.** কুয়েরি পাথে কখনো Mongo/HTTP call নয়। Resolver আলাদা সার্ভিস।
3. **One dashboard.** সব সিকিউরিটি অপারেশন এক SPA-তে; আলাদা পেজ নয়, section/tab/drawer।
4. **Progressive disclosure.** Simple Mode-এ ৭টি জিনিস, Advanced-এ ৭০টি — একই ডেটা।
5. **Every state designed.** loading / empty / error / offline / success / partial-data।
6. **Honest enforcement labels.** প্রতিটি নেটওয়ার্কে দেখাবে ঠিক কী এনফোর্স হচ্ছে।
7. **No dead prototype code.** পুরনো Python PoC পোর্ট হবে না; শুধু ডেটাসেট + ML মডেল নেওয়া হবে।

---

## 1. টার্গেট আর্কিটেকচার

```
                          ┌──────────────────────────────────────────┐
   Browser / Router       │            EDGE (Anycast)                │
   ─────────────►         │  dns.mdefender.io  ·  53/udp  53/tcp     │
                          │  dns.mdefender.io/dns-query  (DoH/443)   │
                          │  dns.mdefender.io:853        (DoT)       │
                          └───────────────┬──────────────────────────┘
                                          │ network_key / linked_ip
                          ┌───────────────▼──────────────────────────┐
                          │        RESOLVER  (async, stateless)      │
                          │  ┌────────────────────────────────────┐  │
                          │  │ L0 user rules → L1 allowlist →     │  │
                          │  │ L2 static/bloom → L3 regex →       │  │
                          │  │ L4 ML → L5 safesearch/anti-bypass  │  │
                          │  └────────────────────────────────────┘  │
                          │  Redis: rules snapshot · decision cache  │
                          │  No Mongo on the query path. Ever.       │
                          └───┬───────────────────────────┬──────────┘
                              │ async batched events      │ cache fill
                    ┌─────────▼─────────┐        ┌────────▼─────────┐
                    │  EVENT PIPELINE   │        │  UPSTREAM DNS    │
                    │  (buffer → batch) │        │  1.1.1.1 / 9.9.9 │
                    └─────────┬─────────┘        └──────────────────┘
                              │ insertMany / rollups
   ┌──────────────────────────▼───────────────────────────────────────┐
   │                        CONTROL PLANE                             │
   │  FastAPI  ──  MongoDB  ──  Redis  ──  Worker (arq/APScheduler)   │
   │  auth · networks · rules · policies · billing · notifications    │
   │  rule publish → Redis pub/sub "net:{id}:v{n}" → resolvers reload │
   └──────────────────────────┬───────────────────────────────────────┘
                              │ REST / SSE
   ┌──────────────────────────▼───────────────────────────────────────┐
   │  React SPA — public site + single-page dashboard (Simple/Advanced)│
   └──────────────────────────────────────────────────────────────────┘
```

**কেন এই বিভাজন:** DNS QPS অ্যাপ QPS-এর চেয়ে ১০০–১০০০ গুণ বেশি। দুটো একই প্রসেসে রাখলে
ড্যাশবোর্ড লোড resolver-কে মারবে। তাই resolver আলাদা, stateless, horizontally scalable।

---

## 2. মনোরেপো কাঠামো

```text
router_waf/
├─ docs/                          # এই ডকুমেন্টগুলো
│  ├─ 01-PRODUCT-ANALYSIS.md
│  ├─ 02-ROADMAP.md
│  ├─ 03-DESIGN-SYSTEM.md
│  └─ 04-API.md                   # Phase 3-এ তৈরি হবে
├─ frontend/                      # React 19 + Vite 8 + Tailwind v4
│  ├─ src/
│  │  ├─ app/                     # router, providers, guards
│  │  ├─ components/ui/           # design-system primitives
│  │  ├─ components/site/         # marketing shell (header, footer, motifs)
│  │  ├─ components/app/          # dashboard shell (sidebar, topbar, panels)
│  │  ├─ features/                # overview, rules, devices, activity, engine…
│  │  ├─ pages/                   # site/*, auth/*, app/*, legal/*
│  │  ├─ lib/                     # api client, hooks, formatters, demo data
│  │  └─ styles/                  # tokens, base, utilities
│  └─ public/
├─ backend/                       # FastAPI
│  ├─ app/
│  │  ├─ main.py
│  │  ├─ core/                    # config, db, security, redis, deps
│  │  ├─ api/v1/                  # routers per domain
│  │  ├─ models/                  # pydantic schemas
│  │  ├─ services/                # auth, networks, rules, policy, billing…
│  │  ├─ workers/                 # email, rollups, linked-ip, sync
│  │  └─ seeds/                   # categories, router catalog, plans
│  ├─ tests/
│  └─ pyproject.toml
├─ engine/                        # DNS data plane (Python v1 → Go v2)
│  ├─ mdefender_engine/
│  │  ├─ layers/                  # l0_rules, l1_allow, l2_static, l3_regex, l4_ml, l5_safe
│  │  ├─ resolver.py              # asyncio UDP/TCP + DoH
│  │  ├─ cache.py
│  │  └─ events.py
│  ├─ data/                       # dataset + compiled artifacts
│  └─ tests/
├─ tools/                         # dataset audit, ML eval, benchmarks, rule compiler
└─ docker-compose.yml
```

---

## 3. ডোমেইন মডেল (MongoDB)

**কেন এভাবে:** প্রতি কুয়েরিতে network→rules lookup হবে, তাই rules ছোট ও versioned হতে হবে।
Events সবচেয়ে বড় collection — TTL + rollup বাধ্যতামূলক।

| Collection | মূল ফিল্ড | ইনডেক্স / নোট |
|---|---|---|
| `users` | email, name, password_hash, google_sub, email_verified_at, role, plan, mode, mfa, locale, timezone, status | `email` unique |
| `organizations` | name, slug, plan, white_label, billing_customer_id, owner_user_id | enterprise/multi-network |
| `memberships` | user_id, org_id, role | `(org_id,user_id)` unique |
| `networks` | org_id, owner_user_id, name, type, timezone, dns{primary,secondary,doh_url,dot_host,key}, linked_ips[], router{vendor,model,integration}, status, enforcement, verification{}, last_seen_at | `dns.key` unique |
| `devices` | network_id, name, hostname, type, ip, ipv6, mac, vendor, source(arp\|dns\|agent), group_id, protection{} | `(network_id, ip)` |
| `category_rules` | network_id, category_id, enabled, mode(block\|monitor\|allow) | `(network_id,category_id)` unique |
| `rules` | network_id, kind(blacklist\|whitelist), domain, match(exact\|suffix), note, source, expires_at, priority, sync{state,version} | `(network_id,kind,domain)` unique |
| `policies` | network_id, name, priority, enabled, targets{}, conditions{schedule,categories}, action | priority desc |
| `schedules` | network_id, name, timezone, windows[{days,start,end}], action | |
| `groups` | network_id, name, kind(kids\|work\|iot\|guest) | |
| `events` | network_id, device_id, domain, qtype, category, action, layer, reason_code, reason, latency_ms, ts | `(network_id,ts)` `(network_id,domain)`; **TTL 7d** |
| `rollups_daily` | network_id, date, queries, blocked, by_category, by_device, top_blocked, p95 | `(network_id,date)` unique |
| `fp_reports` | network_id, domain, event_id, category, status, note | |
| `notifications` | user_id, network_id, type, severity, read_at, dedupe_key | TTL 60d |
| `subscriptions` | org_id/owner, plan, interval, status, period_end, provider_id | |
| `invoices` | subscription_id, number, amount, currency, status, period | |
| `sessions` | user_id, refresh_hash, ua, ip, last_used_at, revoked_at | TTL 90d |
| `audit_logs` | actor_id, org_id, action, target, meta, ip, ts | TTL 1y |
| `api_keys` | org_id, name, prefix, hash, scopes[], last_used_at | |

**Rule resolution precedence (deterministic — এটাই বিতর্ক এড়ায়):**

```
1. Device-specific policy       (সবচেয়ে নির্দিষ্ট)
2. Schedule active?             (সময়-ভিত্তিক উইন্ডো)
3. Whitelist (user)             ← ব্লক ভাঙে না, শুধু allow করে
4. Blacklist (user, exact > suffix)
5. Category policy
6. Network default policy
7. Global threat intel (L2/L3/L4)
8. SafeSearch/anti-bypass
9. Allow
```

Conflict হলে UI-তে দেখাবে: *"এই ডোমেইন Kids গ্রুপে blocked, কিন্তু Whitelist-এ allowed —
কোনটি জিতবে এবং কেন"* + এক-ক্লিক fix।

---

## 4. API সারফেস (v1)

`/api/v1` প্রিফিক্স, JWT access (15 মিনিট) + rotating refresh (30 দিন), সব রেসপন্স
`{ data, meta }` বা `{ error: { code, message, details } }`।

| গ্রুপ | এন্ডপয়েন্ট |
|---|---|
| Auth | `POST /auth/register` · `/auth/login` · `/auth/google` · `/auth/refresh` · `/auth/logout` · `/auth/verify-email` · `/auth/verify-email/resend` · `/auth/forgot-password` · `/auth/reset-password` · `GET /auth/me` · `POST /auth/2fa/setup|verify|disable` |
| Profile | `PATCH /me` · `POST /me/password` · `GET /me/sessions` · `DELETE /me/sessions/{id}` · `GET /me/login-history` · `DELETE /me` · `GET/PUT /me/notification-preferences` |
| Networks | `GET/POST /networks` · `GET/PATCH/DELETE /networks/{id}` · `GET /networks/{id}/dns` · `POST /networks/{id}/verify` · `GET /networks/{id}/verification` · `POST /networks/{id}/linked-ip` · `POST /networks/{id}/router` |
| Catalog | `GET /routers` · `GET /categories` · `GET /plans` |
| Overview | `GET /networks/{id}/overview?range=24h` · `GET /networks/{id}/analytics?range=` |
| Activity | `GET /networks/{id}/activity?q=&device=&category=&action=&from=&to=&cursor=` · `GET /events/{id}` · `GET /networks/{id}/activity/stream` (SSE) |
| Rules | `GET/POST /networks/{id}/rules` · `PATCH/DELETE /rules/{id}` · `POST /networks/{id}/rules/import` · `GET /rules/{id}/sync` |
| Categories | `GET/PATCH /networks/{id}/categories` |
| False positive | `GET/POST /networks/{id}/false-positives` · `POST /false-positives/{id}/resolve` |
| Devices | `GET /networks/{id}/devices` · `PATCH /devices/{id}` · `POST /devices/{id}/pause` · `GET /devices/{id}/activity` |
| Family | `GET/PUT /networks/{id}/family` · CRUD `/networks/{id}/schedules` · CRUD `/networks/{id}/policies` · `GET /networks/{id}/policies/conflicts` |
| Engine | `GET /networks/{id}/engine` · `POST /networks/{id}/engine/inspect` |
| Performance | `GET /networks/{id}/performance?range=` |
| Notifications | `GET /notifications` · `POST /notifications/read` · `POST /notifications/read-all` |
| Billing | `GET /subscription` · `POST /subscription/checkout` · `POST /subscription/cancel` · `POST /subscription/change` · `GET /invoices` · `GET /invoices/{id}` |
| Enterprise | `GET/POST /orgs` · `GET /orgs/{id}/networks` · `GET /orgs/{id}/usage` · CRUD `/orgs/{id}/api-keys` |

**Error codes:** `AUTH_REQUIRED`, `EMAIL_TAKEN`, `INVALID_CREDENTIALS`, `EMAIL_NOT_VERIFIED`,
`PLAN_LIMIT_REACHED`, `NETWORK_NOT_VERIFIED`, `DNS_VERIFY_TIMEOUT`, `RULE_CONFLICT`,
`DOMAIN_INVALID`, `SYNC_PENDING`, `RATE_LIMITED`, `INTERNAL`.

---

## 5. ফেজ প্ল্যান

### Phase 0 — Foundation & Truth (Week 0–1)
**লক্ষ্য:** এমন ভিত্তি যাতে পরের ২০ সপ্তাহ দ্রুত এগোয়, এবং মার্কেটিং দাবি যাচাইযোগ্য হয়।

| Deliverable | ফাইল |
|---|---|
| এই ৩টি ডকুমেন্ট | `docs/` |
| Monorepo কাঠামো + `.env.example` + docker-compose | root |
| ডেটাসেট অডিট রিপোর্ট (রুট ডোমেইন, TLD, ক্যাটাগরি, duplicate) | `tools/audit_dataset.py` → `reports/dataset-audit.md` |
| ML eval রিপোর্ট (precision/recall/FPR, threshold curve) | `tools/eval_ml.py` → `reports/ml-eval.md` |
| Resolver বেঞ্চমার্ক হার্নেস | `tools/bench_resolver.py` |
| Design tokens + ১৫টি UI primitive | `frontend/src/styles`, `components/ui` |

**Acceptance:** `python tools/audit_dataset.py` চালালে সংখ্যা মেলে; ML রিপোর্টে FPR লেখা;
`npm run build` পাস; ৩টি ডকুমেন্ট রিভিউ করা।

---

### Phase 1 — Public SaaS Website (Week 1–3)
**কেন আগে:** মানুষ ড্যাশবোর্ড দেখার আগেই সিদ্ধান্ত নেয়। ট্রাস্ট এখানেই তৈরি হয়।

পেজ: Home · Features · How it works · Pricing · About · Contact · Docs · FAQ ·
Privacy · Terms · Security · Acceptable Use · Cookies · Refund · Responsible Disclosure ·
Data Retention · 404.

**Homepage সেকশন (ক্রম অনুযায়ী):** Hero → proof strip → "what it protects" → how it works
(৩ ধাপ + architecture diagram) → core capabilities → category matrix → router compatibility →
family/school/office → live engine demo (ইন্টার‌্যাক্টিভ) → pricing preview → FAQ → final CTA.

**Acceptance:** সব পেজ responsive (360→1920), Lighthouse ≥ 90 perf/a11y, সব CTA কাজ করে,
কোনো ভুয়া সংখ্যা নেই, সাইটম্যাপ + OG meta, reduced-motion respect।

---

### Phase 2 — Authentication & Accounts (Week 3–5)
**Backend:** Argon2id hashing, JWT + refresh rotation, Google OAuth (PKCE), email verify
(24h token), password reset (30 মিনিট, single-use), TOTP 2FA + recovery codes, session list,
login history, rate limiting (Redis), breache-password check (HIBP k-anonymity, optional)।

**Frontend:** Sign in · Create account · Google · Forgot · Reset · Verify pending · Verify success ·
2FA challenge · Auth error states।

**Acceptance:** সব auth ফ্লো end-to-end পাস; ভুল পাসওয়ার্ড/মেয়াদোত্তীর্ণ টোকেন/নেটওয়ার্ক এরর
UI-তে স্পষ্ট; refresh rotation replay detected হলে সেশন বাতিল।

---

### Phase 3 — Networks, DNS Identity & Router Wizard (Week 5–7)
**Backend:** network CRUD; DNS পেয়ার জেনারেশন (`dns1/dns2.mdefender.io` + `network_key`);
DoH URL; verification worker (canary `verify-<key>.mdefender.io` কুয়েরি শনাক্ত);
linked-IP; router catalog (vendor/model/steps/limitations); enforcement level।

**Frontend:** ৪-ধাপ wizard — Network → Router → DNS copy → Verify। Verification states:
`not_connected · pending · dns_detected · verifying · connected · failed`।
প্রতি ভেন্ডরের জন্য ধাপে-ধাপে ইনস্ট্রাকশন, IPv6 চেক, DoH গাইড, troubleshooting।

**Acceptance:** TP-Link/Tenda/MikroTik/Netgear/ASUS/OpenWrt/Other — প্রতিটির গাইড রেন্ডার;
ভুল DNS দিলে `failed` + কারণ; সফল হলে overview-তে `connected`; ১০ মিনিটের মধ্যে প্রথম ইভেন্ট।

---

### Phase 4 — Resolver v1 (Week 7–9)
**Engine:** async UDP/TCP + DoH (`/dns-query`), per-network key resolve, Redis cache,
L0–L5 pipeline, explain payload, block response policy (0.0.0.0 + NXDOMAIN option),
IPv4+IPv6, EDNS0, TC bit, ACL (শুধু নিবন্ধিত নেটওয়ার্ক), rate limit per network।
**Events:** buffered writer (batch 500 / 1s flush) → `events`; rollup worker প্রতি ঘণ্টা।
**Sync:** rule publish → Redis `net:{id}:v{n}` → resolver hot reload (< 2s)।

**Acceptance:** ৫০০+ q/s লোডে p95 < 25ms; নেটওয়ার্ক A-এর রুল নেটওয়ার্ক B-কে প্রভাবিত করে না;
রুল পরিবর্তন ২ সেকেন্ডে ইফেক্টিভ; open-resolver টেস্ট ফেল (ACL কাজ করে)।

---

### Phase 5 — Dashboard: Overview & Activity (Week 9–11)
**Overview:** connection/protection status, devices, queries today, threats blocked,
allowed/blocked, avg response, last sync, ২৪ঘণ্টা activity chart, threat-by-category,
recent events, "attention needed" strip।
**Activity:** virtualized লগ টেবিল, সার্চ/ফিল্টার/তারিখ, event drawer (full explanation:
layer, rule, confidence, device, timing), CSV export, SSE live stream with pause।

**Acceptance:** ১০ হাজার ইভেন্টে স্ক্রল স্মুথ; ফিল্টার URL-এ persist; empty/loading/offline states।

---

### Phase 6 — Rules, Categories & False Positives (Week 11–12)
Blacklist/whitelist CRUD + bulk import (paste/CSV), search, notes, expiry, sync badge।
১২ ক্যাটাগরি toggle + per-category stats। False-positive flow (block → why → allow →
confirm → sync → updated status) + dangerous-domain warning + appeal history।
Advanced rule preview ("এই ডোমেইন এখন কী হবে?")।

**Acceptance:** রুল সেভ → sync badge `pending → synced`; duplicate/ invalid domain প্রত্যাখ্যান;
conflict হলে ব্যাখ্যা।

---

### Phase 7 — Devices, Family & Policies (Week 12–14)
Device inventory (DNS-inferred vs ARP-detected স্পষ্ট লেবেল), rename, group, per-device
restrictions, pause access। Family Mode, bedtime/study schedules, SafeSearch, kids profile।
Policy builder + priority + conflict detector।

**Acceptance:** schedule উইন্ডোতে রুল সত্যিই প্রয়োগ হয় (resolver টেস্ট); device group-এর
রুল শুধু সেই ডিভাইসে; DST/timezone সঠিক।

---

### Phase 8 — Engine Inspector & Performance (Week 14–15)
৫ লেয়ারের লাইভ স্ট্যাটাস, per-layer hits, recent events, "inspect a domain" simulator
(আসল pipeline দিয়ে, ব্যাখ্যা সহ)। Performance পেজ: p50/p95/p99, cache hit ratio,
success/fail, availability, per-region health — সব আসল টেলিমেট্রি থেকে।

**Acceptance:** simulator-এর ফলাফল resolver-এর সাথে হুবহু মেলে; কোনো "guaranteed" সংখ্যা নেই।

---

### Phase 9 — Billing, Notifications & Settings (Week 15–17)
Stripe (test mode) checkout/portal, plan change, cancel, invoices, plan gating middleware।
Notification center + preferences + email templates। Profile, password, 2FA, sessions,
login history, data export, account deletion।

**Acceptance:** plan limit ঠিকমতো এনফোর্স হয় (free = ১ নেটওয়ার্ক); invoice PDF; cancel-এ
period end পর্যন্ত অ্যাক্সেস।

---

### Phase 10 — Enterprise Preview, Hardening & Launch (Week 17–20)
Org/multi-network, API keys, usage endpoints, white-label config (design + read-only preview)।
Security review (OWASP ASVS L2), dependency audit, load test, backup/restore drill, SLO
dashboards, runbooks, status page, on-call alerts। Docs site + router guide PDF।

**Acceptance:** pentest critical = 0; restore drill < 30 মিনিট; status page live; load test
১০× forecast পাস।

---

## 6. স্প্রিন্ট ক্যালেন্ডার

| Sprint | Weeks | Focus | Demo |
|---|---|---|---|
| S1 | 1–2 | Foundation + design system + Home | ওয়েবসাইট হোমপেজ লাইভ |
| S2 | 3–4 | বাকি পাবলিক পেজ + legal | সম্পূর্ণ সাইট নেভিগেবল |
| S3 | 5–6 | Auth backend + UI | signup → verify → login |
| S4 | 7–8 | Networks + wizard | রাউটার কানেক্ট → verified |
| S5 | 9–10 | Resolver + events | লাইভ DNS লগ ড্যাশবোর্ডে |
| S6 | 11–12 | Overview + activity | আসল মেট্রিক্স |
| S7 | 13–14 | Rules + categories + FP | ব্লক → আনব্লক → sync |
| S8 | 15–16 | Devices + family + policies | bedtime schedule কাজ করছে |
| S9 | 17–18 | Engine + performance + billing | প্ল্যান আপগ্রেড |
| S10 | 19–20 | Enterprise + hardening | লঞ্চ রেডি |

---

## 7. এখনই যা করছি (Step 1)

Phase 0 + Phase 1-এর শুরু, এই ক্রমে:

1. ✅ Analysis ডকুমেন্ট (এই ফাইল + `01`)
2. ✅ Design system ডকুমেন্ট (`03`)
3. ⏳ Tailwind v4 টোকেন + ফন্ট + UI primitives
4. ⏳ Marketing shell (Header/Footer) + Homepage সম্পূর্ণ
5. ⏳ `npm run build` + ভিজ্যুয়াল ভেরিফিকেশন

---

## 8. Quality Gates (প্রতিটি PR-এ)

- **Type/lint:** ESLint clean, Python `ruff` + `mypy` (strict on services)
- **Tests:** backend ≥ 80% on services; engine layers ১০০% decision-table টেস্ট
- **A11y:** keyboard navigable, contrast ≥ 4.5:1, focus visible, aria labels
- **Perf:** route-level code splitting, LCP < 2.5s (4G), JS < 250KB gzip initial
- **Security:** secrets env-only, no `pickle` for untrusted, Argon2id, rate limits, CSP
- **Honesty:** নতুন কোনো সংখ্যা যোগ হলে `reports/`-এ তার সোর্স থাকতে হবে

---

## 9. রিস্ক রেজিস্টার

| # | ঝুঁকি | সম্ভাবনা | প্রভাব | প্রশমন |
|---|---|---|---|---|
| R1 | DNS বাইপাস (DoH/VPN) → ইউজার হতাশ | উচ্চ | উচ্চ | Enforcement level স্পষ্ট করা, anti-bypass গাইড, agent রোডম্যাপ |
| R2 | IP-linking ব্যর্থ (CGNAT) | উচ্চ | উচ্চ | DoH network-key কে primary করা |
| R3 | False positive → স্কুল/ব্যাংক ভাঙা | মাঝারি | খুব উচ্চ | Immunity allowlist, FP flow, canary মনিটরিং |
| R4 | Open resolver abuse | মাঝারি | খুব উচ্চ | ACL, rate limit, anycast filtering — লঞ্চ ব্লকার |
| R5 | ডেটা retention আইনি ঝুঁকি | মাঝারি | উচ্চ | ৭ দিন raw, aggregate, DPA, নীতিমালা |
| R6 | লেটেন্সি/খরচ | মাঝারি | মাঝারি | Redis cache, batch events, regional PoPs |
| R7 | রাউটার গাইড ভুল | মাঝারি | মাঝারি | প্রতি মডেল হাতে যাচাই, ছবি/ভিডিও, fallback সাপোর্ট |
| R8 | স্কোপ ক্রিপ | উচ্চ | মাঝারি | §9 non-goals মেনে চলা |

---

## 10. Decisions Log (ADR সংক্ষেপ)

| # | সিদ্ধান্ত | কারণ |
|---|---|---|
| D1 | Resolver আলাদা সার্ভিস | QPS আইসোলেশন, স্বাধীন স্কেলিং |
| D2 | Redis rule snapshot, Mongo durable | ২ সেকেন্ডে রুল ইফেক্ট, Mongo কুয়েরি পাথে নয় |
| D3 | DoH network-key primary identity | IP-ভিত্তিক আইডেন্টিটি ভঙ্গুর |
| D4 | JWT access + rotating refresh | stateless API + revocation সম্ভব |
| D5 | Single SPA, mode-aware | স্পেকের কঠোর requirement, কোড শেয়ারিং |
| D6 | Tailwind v4 `@theme` tokens | একই টোকেন সাইট ও অ্যাপে |
| D7 | Python resolver v1, Go v2 | দ্রুত শিপ; Go পরে পোর্ট (ইন্টারফেস একই) |
| D8 | Events 7-day TTL + daily rollups | খরচ নিয়ন্ত্রণ + অ্যানালিটিক্স ধরে রাখা |
| D9 | Stripe test mode v1 | বিলিং ফ্লো যাচাই, লাইভ কী পরে |
| D10 | 5-layer pipeline fixed order | ব্যাখ্যাযোগ্যতা ও ডিবাগযোগ্যতা |

---

## 11. Definition of Done (একটি ফিচারের জন্য)

1. UI: সব state (loading/empty/error/offline/success) ডিজাইন করা ও বাস্তবায়িত
2. API: ভ্যালিডেশন, error code, permission check, audit log
3. DB: index, uniqueness, migration/seeder হালনাগাদ
4. Sync: রুল হলে publish + badge + resolver test
5. A11y + mobile 360px + dark-safe contrast
6. ডকুমেন্টেশন: API ও ইউজার-ফেসিং behavior
7. ডেমো ডেটা আলাদা ফাইলে, প্রোডাকশনে বন্ধ

---

*এই রোডম্যাপটি লিভিং ডকুমেন্ট — প্রতিটি ফেজ শেষে `Status` আপডেট হবে।*

---

## 12. Progress log

| Date | Phase | Delivered |
|---|---|---|
| 2026-11-12 | 0 | Product analysis, roadmap, design system, frontend foundation (tokens, fonts, primitives, marketing shell). |
| 2026-11-12 | 1 | 19 routes: home, features, how it works, pricing (+ comparison), FAQ (21 answers), about, contact (validated form), docs hub, 8 legal documents, 404. Route-level code splitting, ~114 KB gzip initial JS, build + lint clean. |
| 2026-11-12 | 2 | FastAPI auth service (18 tests passing): Argon2id, 15-min access JWT + rotating opaque refresh with reuse detection, Google ID-token sign-in, email verification, password reset with session revocation, TOTP 2FA + recovery codes, session list/revoke, account lockout and rate limits. Frontend: sign in, sign up, forgot, reset, verify, verify-pending, 2FA screens, auth-aware routing, `/app` account page. |
| 2026-11-12 | 3 | Networks and DNS identity: create/list/update/delete, dedicated network key + regional DNS pair + DoH/DoT endpoints + canary host, router catalogue for 7 vendor families with 6-step guides, plan limits (free = 1 network), ownership scoping, verification state machine with a dev probe simulator. MongoDB persists networks with unique `dns.key` index. Frontend: single-page dashboard shell (sidebar, network switcher, Simple/Advanced), overview with honest empty metrics, network panel with copy controls, settings and verification, and the 4-step router wizard. 30 backend tests passing. |
| 2026-11-12 | 4 | Resolver service: UDP + DoH, 6-layer decision pipeline (L0 rules, L1 trusted, L2 signatures, L3 patterns, L4 classifier, L5 SafeSearch/anti-bypass), snapshot cache against the control plane, batched event delivery, canary-based verification, health endpoint. Backend: rules CRUD, 12 categories with per-network switches, event ingest/list/overview with aggregation, resolver-facing internal API behind a shared secret. Frontend: live overview metrics and 24-hour chart, activity log with filters and event drawer, filtering panel with category switches and block/allow lists. Verified end to end: real queries returned 0.0.0.0 for blocked domains, SafeSearch IPs for Google, and appeared in the dashboard within seconds. 39 backend tests + 13 engine tests passing. |
| 2026-11-12 | 5 | Devices inferred from DNS events (unique per network+IP, counters, rename/type/group, per-device activity), family modes (off/balanced/strict) that rewrite categories, and schedules with day/time windows published to the resolver. Engine evaluates schedules in the network timezone, including overnight windows, and exempts critical infrastructure from pause windows. Frontend: devices table with edit drawer, family panel with mode cards and a schedule editor (days, times, categories, enable/disable/delete). Verified: a live pause window turned `example.org` into 0.0.0.0 while `bangladesh.gov.bd` still resolved; removing the window restored it. 46 backend tests + 22 engine tests passing. |
| 2026-11-12 | 6 | Observability: notification centre with dedupe (verification, malware/phishing per category per day), engine inspector over the real resolver (six layers with live hit/block counts, config summary, domain simulator proxied through the resolver, health panel), and performance view with p50/p95/max, blocked ratio and a padded hourly volume chart. Resolver gained a secret-protected `/inspect` endpoint. Frontend: notification bell with unread badge and drawer, engine and performance panels in advanced mode, deep links that switch mode automatically. Verified live: 54 queries, 6 layers, 2 notifications, engine reachable. 54 backend tests + 22 engine tests passing. |
| 2026-11-12 | 7 | Commercial layer: plan catalogue (Free/Home/School/Enterprise), simulated subscription changes with invoices, downgrade conflict detection (`PLAN_LIMIT_CONFLICT`) and cancellation that keeps access until the period ends. Account settings: profile and interface mode, password change that revokes other sessions, TOTP enable/disable with recovery codes, session list/revoke, notification preferences, and account deletion that purges networks, rules, devices, events and notifications. Policies page computes effective precedence and flags real conflicts (allow+block overlap, overlapping schedules, category off but scheduled). Verified live: upgrade to Home Guardian produced invoice INV-202611-997223 at $4.99; policies flagged the study-time schedule overriding two disabled categories. 65 backend tests + 22 engine tests passing. |
| 2026-11-12 | 8 | Hardening: security headers and request IDs with latency logging, error boundary and offline banner, mobile table layout, loading states, a 20k-entry ML score cache (p95 1.1 ms → 11 µs), resolver load-test tooling, and the API reference plus operations/benchmarks/launch-checklist docs. 71 backend tests + 22 engine tests passing. |

**Next:** Phase 9 — final verification pass: clean install, full route and flow audit, screenshot set, then mark the objective complete.


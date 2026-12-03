# MDefender Route

**AI-powered router firewall & network protection.** One DNS change protects every
device on a network — no app on any device.

This repository contains the product, design and engineering work for the v1 SaaS
platform: public marketing site, authentication, a single-page dashboard, and the
DNS resolver that powers it.

---

## Start here — read in this order

| Document | What it answers |
|---|---|
| [`docs/01-PRODUCT-ANALYSIS.md`](docs/01-PRODUCT-ANALYSIS.md) | What exists today, what is real, what is missing, and the hard technical truths the product must respect. |
| [`docs/02-ROADMAP.md`](docs/02-ROADMAP.md) | The 20-week build plan: architecture, data model, phases, acceptance criteria, risks, progress log. |
| [`docs/03-DESIGN-SYSTEM.md`](docs/03-DESIGN-SYSTEM.md) | Visual direction, tokens, typography, components, two-mode rules. |
| [`docs/04-API.md`](docs/04-API.md) | Every endpoint, the error envelope and the resolver interface. |
| [`docs/05-OPERATIONS.md`](docs/05-OPERATIONS.md) | Runbook, security posture, benchmarks, launch checklist, known limits. |
| [`docs/06-DEPLOYMENT-AND-DATA-PROPOSAL.md`](docs/06-DEPLOYMENT-AND-DATA-PROPOSAL.md) | Current capability audit, honest enforcement limits, Bangladesh deployment plan, data requirements, and launch gates. |

---

## Architecture

```
Browser ──► React SPA (site + single-page dashboard)
                 │ /api/v1
                 ▼
            FastAPI control plane ──► MongoDB (users, networks, rules, events…)
                 ▲   │
     snapshot /  │   │ rule changes bump network.updated_at
     events      │   ▼
            Resolver service (UDP 53 + DoH 443)
                 │  6-layer pipeline, 10 s snapshot cache
                 ▼
            Upstream DNS ──► the internet
```

The resolver never touches MongoDB on the query path: it holds a cached policy
snapshot, answers from memory, and ships batched events back to the API.

---

## Stack

| Layer | Choice |
|---|---|
| Frontend | React 19 · Vite 8 · Tailwind CSS v4 · React Router 7 |
| Backend | FastAPI · Python 3.12 · MongoDB 8 · Redis planned (Phase 6) |
| Resolver | Python asyncio + dnslib, UDP and DNS-over-HTTPS, separate service |
| Charts | Hand-built SVG/CSS (no chart library) |
| Fonts | Inter Tight · Instrument Serif · JetBrains Mono (self-hosted) |

---

## Repository layout

```text
router_waf/
├─ docs/                  # product analysis, roadmap, design system
├─ frontend/              # React app (public site now, dashboard next)
│  └─ src/
│     ├─ components/ui/   # design-system primitives
│     ├─ components/site/ # marketing shell + motifs
│     ├─ pages/site/      # public pages
│     └─ lib/             # helpers
├─ backend/               # FastAPI service (Phase 2)
├─ engine/                # DNS resolver (Phase 4)
├─ tools/                 # dataset audit, ML eval, benchmarks
└─ Datasets/              # 5.24M-domain threat index + trained model
```

---

## Run the frontend

```bash
cd frontend
npm install
npm run dev      # development, http://localhost:7642
npm run build    # production build
npm run preview  # serve the production build
```

## Run the API

```bash
cd backend
pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8642
```

The dev server proxies `/api` to `127.0.0.1:8642`, so running both commands is
enough. The API uses MongoDB (`mongodb://localhost:27017`, database `mdefender`)
by default; set `STORE_BACKEND=memory` for a database-free run. API docs live at
http://127.0.0.1:8642/docs.

Local demo account after a fresh registration: create your own, or use
`mongo.demo@mdefenderroute.com` / `Router2026pass` in the development database.

## Run the resolver

```bash
cd engine
pip install -r requirements.txt
MDEFENDER_BACKEND=http://127.0.0.1:8642 \
MDEFENDER_NETWORK_KEY=net_xxxxxxxxxx \
MDEFENDER_UDP_PORT=5354 \
MDEFENDER_DOH_PORT=8053 \
python -m app.server
```

Then point a dig at it:

```bash
dig @127.0.0.1 -p 5354 pornhub.com +short    # 0.0.0.0
dig @127.0.0.1 -p 5354 google.com +short     # forcesafesearch address
```

Decisions are batched to the API and appear in the dashboard within a couple of
seconds. See [`engine/README.md`](engine/README.md) for the pipeline, the limits
and the DoH endpoint.

> Ports 7642 and 8642 are used instead of 5173/8000 because this machine already
> has services on those ports and Windows reserves part of the 8000 range.
> Override with `VITE_API_PROXY` (frontend) and `--port` (API).

---

## Build status

| Phase | Scope | Status |
|---|---|---|
| 0 | Analysis, roadmap, design system, frontend foundation | **Done** |
| 1 | Public website: home, features, how it works, pricing, FAQ, about, contact, docs, 8 legal pages | **Done** |
| 2 | Auth: FastAPI service + sign in / sign up / recovery / verification / 2FA screens | **Done** |
| 3 | Networks, DNS identity, router wizard, single-page dashboard shell | **Done** |
| 4 | Resolver, decision pipeline, events, live dashboard data | **Done** |
| 5 | Devices, family modes, schedules enforced by the resolver | **Done** |
| 6 | Engine inspector, performance monitoring, notification centre | **Done** |
| 7 | Policies, billing, account settings | **Done** |
| 8 | Hardening: headers, error boundary, offline state, benchmarks, runbook | **Done** |
| 9 | Final verification pass | Next |
| 10 | Enterprise preview and launch | Planned |

### What is live right now

- `frontend/` — production build and lint pass. 19 public routes, 7 auth routes,
  and the single-page dashboard at `/app`: overview, network panel and wizard,
  filtering, devices, activity, family and schedules, engine inspector,
  performance, policies, billing, settings, and a notification drawer.
- `backend/` — FastAPI + MongoDB: auth, networks, rules, categories, DNS events,
  devices, schedules, family, notifications, engine/performance views, billing
  with invoices, account lifecycle, and a resolver-facing internal API.
- `engine/` — UDP DNS + DoH HTTP endpoint + `/inspect`, 6-layer decision
  pipeline with schedules, snapshot cache, batched events, canary verification.
- 71 backend tests and 22 engine tests pass.
- Initial bundle around 135 KB gzipped with route-level code splitting.

**Important data limitation:** the 5.24M-row CSV is not loaded by the current
resolver. Runtime signatures are the curated entries in `engine/app/patterns.py`;
the optional ML model is loaded separately when configured. Treat dataset/model
coverage as unverified until the ingestion and evaluation gates in
[`docs/06-DEPLOYMENT-AND-DATA-PROPOSAL.md`](docs/06-DEPLOYMENT-AND-DATA-PROPOSAL.md)
are complete.

### Measured, not claimed

| Benchmark | Result |
|---|---|
| Pipeline decisions (no ML) | 81,861/s · p50 6 µs · p95 11 µs |
| Pipeline with ML score cache | 95,658/s · p95 11 µs |
| Pipeline with ML, no cache | 3,871/s · p95 1.1 ms |
| UDP loopback, 5k blocked queries | ~800 q/s (client-bound, documented) |

Full method and caveats: [`docs/05-OPERATIONS.md`](docs/05-OPERATIONS.md).

### Verified end to end

Real queries against the local resolver, then observed in the dashboard:

| Query | Answer |
|---|---|
| `pornhub.com` | `0.0.0.0` — L2 signature, adult |
| `1xlite-99432.com` | `0.0.0.0` — L3 pattern, betting mirror |
| `login-secure-9981.com` | `0.0.0.0` — L3 phishing pattern |
| `malware.wicar.org` | `0.0.0.0` — L2 malware, created a notification |
| `google.com` | `216.239.38.120` — L5 SafeSearch rewrite |
| `tiktok.com` | real addresses — social category disabled |
| `bangladesh.gov.bd` | real addresses — L1 trusted |
| `example.org` during a pause window | `0.0.0.0` — L0 schedule, restored on removal |

Billing was exercised against MongoDB: switching to Home Guardian created a paid
invoice and raised nothing that the plan does not include; a downgrade that would
orphan networks is refused with a clear conflict. Deleting an account purges its
networks, rules, devices, events and notifications.

### Known open items

- Device attribution is honest: a NATing router hides client addresses, so
  per-device rules need client-subnet data or the agent tier.
- The UDP listener serves one network key (`MDEFENDER_NETWORK_KEY`) for local
  demos. Production maps linked public IPs to keys; DoH carries the key per path.
- DNS-over-HTTPS needs production TLS termination at a reverse proxy/load
  balancer; the resolver's local HTTP listener is not itself a public TLS endpoint.
- A first-time resolver snapshot miss currently forwards the query without policy
  enforcement. Production must choose and test fail behavior before public launch.
- The activity screen polls every 5 seconds; resolver events flush on a 1.5-second
  timer or at 50 events. This is near-real-time, not instantaneous streaming.
- Billing is simulated: no payment provider is connected and no card data exists.
- Enterprise multi-tenancy is designed (see the roadmap) but not implemented.
- The contact form validates and confirms but is not connected to a mail server.
- Google sign-in requires `GOOGLE_CLIENT_ID` / `VITE_GOOGLE_CLIENT_ID`.
- Email delivery logs to the console in development; no SMTP transport yet.
- Legal documents are complete drafts pending counsel review.

---

## Product principles (non-negotiable)

1. **Truth over marketing.** No number ships without a source in `reports/`.
2. **DNS is a layer, not a guarantee.** Every network shows its real enforcement level.
3. **One dashboard.** Simple and Advanced modes share one architecture.
4. **Every state designed.** Loading, empty, error, offline, success, partial data.
5. **No silent failures.** Rules show `pending → synced`, verification shows why it failed.

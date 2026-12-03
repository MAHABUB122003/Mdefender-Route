# MDefender Route — Operations, Benchmarks & Launch Checklist

## 1. Running the stack

Start order matters only for the first health check; all three retry on their own.

| Service | Port | Command |
|---|---|---|
| API | 8642 | `cd backend && python -m uvicorn app.main:app --port 8642` |
| Resolver | 5354 UDP, 8053 HTTP | `cd engine && python -m app.server` |
| Frontend | 7642 dev / 4173 preview | `cd frontend && npm run dev` |

Required environment (see `backend/.env.example`, `engine/.env.example`):

- `SECRET_KEY` — change before any shared deployment.
- `MONGO_URI` / `STORE_BACKEND=mongo` — the API reads and writes MongoDB.
- `RESOLVER_SECRET` — shared by the API and resolver. Rotate together.
- `MDEFENDER_NETWORK_KEY` — network served by the local UDP listener.
- `MDEFENDER_EVENTS=0` — disables event delivery (load tests only).

## 2. Health and readiness

```bash
curl -s localhost:8642/health        # {"status":"ok","store":"mongo",...}
curl -s localhost:8053/health        # uptime, queries, layers, event sink
```

`GET /health` on the API answers without touching the database; the resolver
health includes `snapshot_fetch_errors` and `events.failed`, which are the two
signals that matter during an incident.

## 3. Security posture

| Control | Where |
|---|---|
| Security headers (`nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP) | API middleware, tested in `test_hardening.py` |
| HSTS | Only when `ENV=production` |
| Request IDs | `X-Request-ID` echoed or generated, logged with latency |
| Argon2id passwords, rotating refresh tokens, session-family revocation | Auth service |
| Account lockout (10 failures / 15 min) + per-IP and per-email limits | Auth service |
| Shared-secret resolver endpoints | `/internal/*` |
| Owner-scoped networks, rules, devices, schedules, events | Every service call |
| Error envelope without stack traces | Exception handlers |

**Not done yet:** WAF/CDN in front of the API, secret manager, key rotation job,
audit log shipping, and the external penetration test. Treat the current build as
pre-production.

## 4. Benchmarks (local, honest caveats)

Machine: Windows laptop, Python 3.12, one process each for engine and client,
client sharing the same CPU over loopback. These are **indicative**, not capacity
planning numbers for production hardware.

### Decision pipeline (`tools/bench_pipeline.py`)

| Configuration | Decisions/s | mean | p50 | p95 |
|---|---:|---:|---:|---:|
| Rules, signatures, patterns (no ML) | 81,861 | 8.4 µs | 6 µs | 11 µs |
| ML loaded, no score cache | 3,871 | 252 µs | 8 µs | 1,112 µs |
| ML loaded + per-domain cache | **95,658** | 7.5 µs | 6 µs | 11 µs |

The classifier costs about a millisecond per **unseen** host. Caching scores per
domain (bounded at 20k entries) removed the tail: p95 fell from 1.1 ms to 11 µs.

### End-to-end UDP (`tools/bench_resolver.py`)

| Pool | Queries | Concurrency | Result |
|---|---:|---:|---|
| Blocked only, events off | 5,000 | 200 | 798 q/s, p50 54 ms, p95 82 ms |
| Mixed, events on | 3,000 | 100 | 502 q/s, p50 27 ms, p95 112 ms, 2 timeouts |

The loopback figure is dominated by the single-process Python client and by the
shared CPU, so it understates the pipeline. The mixed run is dominated by
upstream resolution (1.1.1.1) for allowed domains. Real deployments need a
compiled data plane or multiple workers before quoting throughput.

### What this means

- The decision logic is cheap enough to sit in the DNS path.
- Upstream latency and encrypted-DNS round trips dominate user-perceived time.
- The event sink batches at 1.5 s / 50 events; it is not on the response path
  unless a flush is in flight.

## 5. Data and retention

| Data | Retention |
|---|---|
| DNS events | 7 days (TTL index); per-network setting from 1 day |
| Daily aggregates | 90 days (planned rollups) |
| Sessions | 90 days or revocation |
| Notifications | 60 days |
| Invoices | Kept for accounting |

Account deletion purges networks, rules, schedules, devices, events and
notifications in one request.

## 6. Launch checklist

- [ ] Rotate `SECRET_KEY`, `RESOLVER_SECRET`, MongoDB credentials into a secret manager.
- [ ] Put the API behind TLS and a WAF; enable `ENV=production` for HSTS.
- [ ] Disable `EXPOSE_DEV_TOKENS` and remove the dev probe simulator path.
- [ ] Move rate limiting to Redis (the in-process limiter does not survive scale-out).
- [ ] Run at least two resolver workers behind anycast; remove the single `MDEFENDER_NETWORK_KEY` shortcut and map linked IPs / DoH keys.
- [ ] Configure SMTP or a transactional email provider; remove console email.
- [ ] Connect Stripe in test mode, then live; reconcile invoices with the ledger.
- [ ] Load-test with production-like traffic and publish p95 from real telemetry.
- [ ] External penetration test; remediate criticals before public launch.
- [ ] Publish status page and incident runbook; add alerting on resolver error rate.
- [ ] Counsel review of the eight legal documents.
- [ ] Final accessibility audit (keyboard, screen reader, contrast).

## 7. Known limits (deliberate)

- DNS filtering is domain-level; it cannot see URLs, payloads or hardcoded IPs.
- Per-device attribution fails behind NAT unless client-subnet data or the agent is available.
- The resolver refuses queries without a network key, but exposure still requires ACLs.
- Billing is simulated; no payment provider is connected.
- Multi-tenant enterprise management is designed, not implemented.

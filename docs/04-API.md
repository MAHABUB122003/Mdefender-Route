# MDefender Route — API Reference (v1)

Base URL: `http://127.0.0.1:8642/api/v1` in development, `/api/v1` behind the
frontend proxy. Authentication is a bearer access token; refresh with
`POST /auth/refresh`.

## Conventions

- Responses return the object directly, or `{ "data": ... }` where noted.
- Errors always use one envelope:

```json
{ "error": { "code": "PLAN_LIMIT_REACHED", "message": "…", "details": null } }
```

- Every response carries `X-Request-ID` plus the security headers listed in
  `05-OPERATIONS.md`.
- Rate limits return `429` with `details.retry_after_seconds`.

## Auth

| Method | Path | Notes |
|---|---|---|
| POST | `/auth/register` | 201. Returns tokens, `verification_required`, and in dev `dev_verification_url` |
| POST | `/auth/login` | Returns tokens, or `mfa_required` + `temp_token` |
| POST | `/auth/refresh` | Rotating refresh; reuse revokes the whole session family |
| POST | `/auth/logout` | `{ refresh_token?, all_sessions? }` |
| GET | `/auth/me` | Current user |
| POST | `/auth/verify-email` | `{ token }`, single use |
| POST | `/auth/verify-email/resend` | Always 202 |
| POST | `/auth/forgot-password` | Always 202 |
| POST | `/auth/reset-password` | `{ token, password, confirm_password }` |
| POST | `/auth/google` | `{ credential }` — Google ID token |
| POST | `/auth/2fa/setup` · `/verify` · `/disable` · `/challenge` | TOTP + recovery codes |
| GET | `/auth/sessions` · DELETE `/auth/sessions/{id}` | Session list and revoke |

## Networks

| Method | Path | Notes |
|---|---|---|
| GET | `/routers` | Vendor catalogue with 6-step guides |
| POST | `/networks` | `{ name, type, timezone, router_vendor, router_model? }` |
| GET | `/networks` · `/networks/{id}` | Owner scoped |
| PATCH | `/networks/{id}` | Name, type, timezone, router, settings |
| DELETE | `/networks/{id}` | Returns 204 |
| POST | `/networks/{id}/verify` | Starts verification (`pending`) |
| GET | `/networks/{id}/verification` | State machine + DNS identity |
| POST | `/networks/{id}/verify/simulate` | **Dev only** (`DEV_ONLY` 403 in production) |

Network object highlights:

```json
{
  "id": "…",
  "dns": { "key": "net_…", "primary": "203.0.113.10", "secondary": "203.0.113.11",
           "ipv6_primary": "2001:db8:30::10", "doh_url": "https://…/dns-query/net_…",
           "canary": "verify.net_….dns.mdefenderroute.com" },
  "router": { "vendor": "tp-link", "model": "Archer AX55", "integration": "dns" },
  "enforcement": "dns",
  "status": "not_connected | pending | connected | failed | paused",
  "verification": { "state": "not_started", "checks": [] },
  "categories": { "adult": true, "social": false },
  "family_mode": "balanced"
}
```

## Filtering

| Method | Path | Notes |
|---|---|---|
| GET/POST | `/networks/{id}/rules` | `{ kind: block\|allow, domain, note? }` |
| DELETE | `/networks/{id}/rules/{rule_id}` | |
| GET/PATCH | `/networks/{id}/categories` | 12 categories, per network |
| GET | `/networks/{id}/events` | `?limit&before&action&category&q` |
| GET | `/networks/{id}/overview` | `?range=1h\|24h\|7d` |

## Devices, schedules, family

| Method | Path | Notes |
|---|---|---|
| GET | `/networks/{id}/devices` | Inferred from DNS client IPs |
| PATCH | `/networks/{id}/devices/{device_id}` | name, type, group, paused |
| GET | `/networks/{id}/devices/{device_id}/activity` | |
| GET/POST | `/networks/{id}/schedules` | `{ name, action, categories, start, end, days }` |
| PATCH/DELETE | `/networks/{id}/schedules/{schedule_id}` | PATCH toggles `enabled` |
| GET/PUT | `/networks/{id}/family` | `{ mode: off\|balanced\|strict }` |

## Observability

| Method | Path | Notes |
|---|---|---|
| GET | `/notifications` | `{ items, unread }` |
| POST | `/notifications/{id}/read` · `/notifications/read-all` | |
| GET | `/networks/{id}/engine` | Six layers with hit/block counts, config, health |
| POST | `/networks/{id}/engine/inspect` | `{ domain }` → decision, layer, reason |
| GET | `/networks/{id}/performance` | `?range=` → p50/p95/max, ratio, hourly |

## Billing and account

| Method | Path | Notes |
|---|---|---|
| GET | `/billing/plans` | Catalogue |
| GET | `/billing/subscription` | Plan, interval, period, usage |
| POST | `/billing/change` | `{ plan, interval }` → invoice; 409 on downgrade conflict |
| POST | `/billing/cancel` | Keeps access until `period_end` |
| GET | `/billing/invoices` | |
| PATCH | `/me` | name, timezone, mode |
| POST | `/me/password` | Revokes other sessions |
| GET/PUT | `/me/notification-preferences` | |
| DELETE | `/me` | `{ password, confirm: "DELETE" }`, purges data |

## Internal (resolver only)

Sent with `X-Resolver-Secret`; excluded from OpenAPI.

| Method | Path | Notes |
|---|---|---|
| GET | `/internal/snapshot/{network_key}` | Categories, rules, schedules, timezone, version |
| POST | `/internal/events` | `{ network_key, events[] }`, max 500 |

## Resolver service (port 8053)

| Method | Path | Notes |
|---|---|---|
| GET/POST | `/dns-query/{network_key}` | DNS-over-HTTPS (`application/dns-message`) |
| POST | `/inspect` | Secret-protected decision trace, no resolution |
| GET | `/health` | Uptime, counters, model, snapshot cache, event sink |

UDP listener: `MDEFENDER_UDP_PORT` (5354 locally). Tenant identity in local demos
comes from `MDEFENDER_NETWORK_KEY`; production maps linked public IPs or uses the
DoH path.

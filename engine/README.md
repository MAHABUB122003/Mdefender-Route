# MDefender Route — Resolver

The data plane. Answers DNS over UDP and HTTPS, applies the network's policy,
forwards allowed lookups upstream and reports every decision back to the API.

## Run

```bash
cd engine
pip install -r requirements.txt

export MDEFENDER_BACKEND=http://127.0.0.1:8642
export MDEFENDER_RESOLVER_SECRET=dev-resolver-secret-change-me
export MDEFENDER_NETWORK_KEY=net_xxxxxxxxxx     # network the demo listener serves
export MDEFENDER_UDP_PORT=5354
export MDEFENDER_DOH_PORT=8053
export MDEFENDER_ML_MODEL=../Datasets/firewall_ml_model.pkl

python -m app.server
```

`GET http://127.0.0.1:8053/health` reports query counts, snapshot cache state,
whether the classifier loaded, and event delivery stats.

## Endpoints

| Transport | Address |
|---|---|
| Plain DNS | `127.0.0.1:5354` (UDP) |
| DoH GET | `GET /dns-query/{network_key}?dns=<base64url>` |
| DoH POST | `POST /dns-query/{network_key}` with `application/dns-message` |
| Health | `GET /health` |

## Decision pipeline

Fixed order; each step is recorded in the event so the dashboard can explain it.

| Layer | What it does |
|---|---|
| L0 | Custom block/allow rules from the network. Allow wins over block. |
| L1 | Trusted infrastructure (banking, government, `.edu`, critical CDNs) is never blocked. |
| L2 | Signature index for known hosts, gated by the category switch. |
| L3 | Patterns for mirror naming, regional betting brands and generated hosts. |
| L4 | Character n-gram classifier for unseen hosts (optional model). |
| L5 | SafeSearch rewriting and encrypted-DNS blocking. |
| — | Default allow. |

A disabled category means a match is logged but not blocked — the reason string
says so, and the dashboard shows it.

## Events

Decisions are buffered and posted in batches to
`POST /api/v1/internal/events` with the `X-Resolver-Secret` header. The sink
groups by network key, flushes every 1.5 seconds or 50 events, and keeps a
count of delivered and failed batches in `/health`.

A `verify.` query marks the network as verified in the same request — that is
how the canary check completes.

## Snapshot

Policies are pulled from `GET /api/v1/internal/snapshot/{key}` and cached for
10 seconds. If the control plane is unreachable the resolver serves the last
known snapshot; with no snapshot at all it resolves without filtering and logs
`SNAPSHOT_MISS` so the gap is visible.

## Limits (deliberate, documented)

- **Tenant identity**: the UDP listener uses `MDEFENDER_NETWORK_KEY` because a
  local demo has no way to map source addresses to networks. Production maps
  linked public IPs to keys (or uses the DoH path, which carries the key).
- **Open resolver**: the listener refuses queries when no key is configured, but
  binding it to a public address still requires firewall ACLs and anycast
  filtering. Do not expose it as-is.
- **SafeSearch** is enforced by rewriting the query to the provider's restricted
  hostname and restoring the original name in the answer, not by hardcoded IPs.
- **Anti-bypass** only blocks the known DoH endpoints when the network enables
  it; it cannot stop a VPN or a hardcoded IP.

## Tests

```bash
python -m pytest tests -q
```

13 tests cover rule precedence, category gating, trusted infrastructure,
pattern detection, SafeSearch rewriting, encrypted-DNS blocking and defaults.

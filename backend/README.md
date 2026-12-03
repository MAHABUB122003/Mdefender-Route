# MDefender Route — API (FastAPI)

Authentication and control-plane API. Phase 2 delivers the complete auth
surface; networks, rules and events follow in later phases.

## Run it

```bash
cd backend
python -m venv .venv            # optional
pip install -r requirements.txt

# development: in-memory store, no database needed
uvicorn app.main:app --reload --port 8000
```

Open http://127.0.0.1:8000/docs for the interactive OpenAPI documentation.

The frontend dev server proxies `/api` to `127.0.0.1:8000` (see
`frontend/vite.config.js`), so `npm run dev` plus this command is all you need.

## Storage

| `STORE_BACKEND` | Behaviour |
|---|---|
| `mongo` | MongoDB via motor. This repository's `.env` points at `mongodb://localhost:27017` with database `mdefender`. Indexes (unique email, unique refresh hash, TTL on one-time tokens) are created on startup. |
| `memory` | Process-local, resets on restart. Used by the unit tests and available for quick experiments. |

A local MongoDB 8.3 instance was used to verify the integration: registration
persists an Argon2id hash, sessions and one-time tokens are stored, the unique
indexes and the TTL index exist, and refresh rotation revokes the old session
document rather than deleting it.

## Environment

Copy `.env.example` to `.env`. The important ones:

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | JWT signing key. **Change in production.** |
| `ENV` | `development` exposes dev verification links. |
| `STORE_BACKEND` | `mongo` (default here) or `memory`. |
| `MONGO_URI` / `MONGO_DB` | MongoDB connection and database name. |
| `EXPOSE_DEV_TOKENS` | Returns the verification URL in the register response. Never enable in production. |
| `GOOGLE_CLIENT_ID` | Validates the `aud` claim of Google ID tokens. |
| `CORS_ORIGINS` | Comma-separated allowed origins. |

### Local demo account

The development database contains one seeded account you can use immediately:

```
mongo.demo@mdefenderroute.com
Router2026pass
```

Delete it before any shared deployment.

## Endpoints

| Method | Path | Notes |
|---|---|---|
| POST | `/auth/register` | 201, returns tokens + `verification_required` |
| POST | `/auth/login` | Returns tokens or `mfa_required` + temp token |
| POST | `/auth/refresh` | Rotating refresh tokens, reuse detection |
| POST | `/auth/logout` | Revokes one session or all others |
| GET | `/auth/me` | Current user |
| POST | `/auth/verify-email` | Single-use token, 24 hours |
| POST | `/auth/verify-email/resend` | Always 202 |
| POST | `/auth/forgot-password` | Always 202, single-use token, 30 minutes |
| POST | `/auth/reset-password` | Revokes every session |
| POST | `/auth/google` | Verifies the Google ID token |
| POST | `/auth/2fa/setup` · `/verify` · `/disable` · `/challenge` | TOTP + recovery codes |
| GET | `/auth/sessions` · DELETE `/auth/sessions/{id}` | Session list and revoke |
| GET | `/health` | Liveness + active store |

Errors use one envelope:

```json
{ "error": { "code": "EMAIL_TAKEN", "message": "…", "details": null } }
```

## Security decisions

- **Argon2id** (time 3, memory 64 MiB, parallelism 2) via `argon2-cffi`.
- **Opaque refresh tokens**, stored only as SHA-256 hashes; rotation on every
  refresh; reuse of a replaced token revokes the whole session family.
- **Access tokens** are 15-minute HS256 JWTs carrying `sid`, checked against the
  session on every request so logout is immediate.
- **Account lockout** after 10 failed attempts for 15 minutes, plus per-IP and
  per-email sliding-window rate limits.
- **No account enumeration**: unknown email and wrong password return the same
  error; resend and forgot always return 202.
- Password reset revokes all sessions and emails a security notice.

## Tests

```bash
python -m pytest tests -q
```

18 tests cover registration, duplicate email, weak passwords, validation,
login, lockout, verification, refresh reuse detection, logout, password reset,
2FA setup and challenge, session listing and revocation, Google sign-in and the
unauthenticated paths.

# Aegis AI Trader — Backend (v1)

Single-file Node.js/Express/PostgreSQL backend for `server.js`. Built to match
your existing architecture pattern (single self-contained backend file,
env-flag-gated auto-migration/seeding, no hardcoded credentials).

## What v1 actually does vs. the PRD

The PRD describes 13 microservices, Kafka, Kubernetes, trained ML models
(XGBoost/LightGBM/PyTorch via MLflow), and live MT4/MT5 execution. This
backend implements one real, working service that covers the functional
surface of those with honest v1 substitutes:

| PRD concept | v1 implementation |
|---|---|
| User Service, JWT/RBAC/2FA | Real — JWT access+refresh, bcrypt, owner/trader roles. **2FA not yet implemented.** |
| Trading Service | Real paper-trading ledger — open/modify/close, real P&L on close |
| Risk Service | Real position-sizing formula, real drawdown/exposure computed from your trade rows |
| Market Structure / SMC Service | Real heuristic engine (SMA20/50 trend, swing-based BOS, 3-candle FVG) — **not** the trained ML models from the PRD |
| Machine Learning Service | **Not implemented.** The heuristic signal engine is the natural place to swap in real model inference later (e.g. call a hosted MLflow endpoint from `analyzeCandles`) |
| MT4/MT5 Gateway Service | **Not implemented.** Broker connections are stored as metadata only. A real bridge requires an MT4/MT5 Expert Advisor + socket bridge running next to an actual broker terminal (typically Windows) — that's a separate service, not something a Render web backend can do on its own |
| Analytics Service | Real — win rate, profit factor, drawdown computed from your actual closed trades |
| Notification Service | Notifications are persisted to the DB. Actual email/Telegram delivery is not wired up — add `nodemailer`/Telegram API calls where noted in the code if you want real delivery |
| Audit Service | Real — every mutating action is logged to `audit_logs` |
| Kafka, Kubernetes, Prometheus/Grafana | Not applicable to a single-file Render web service |

This is a solid, functional v1 you can build on incrementally — not a mockup.

## Deploying on Render

1. **Create a PostgreSQL instance** on Render (or use an existing one). Copy its connection string.
2. **Create a Web Service** on Render, pointing at this `server.js` + `package.json`.
   - Build command: `npm install`
   - Start command: `npm start`
3. Set these **environment variables** on the Render service:

   | Variable | Required | Notes |
   |---|---|---|
   | `DATABASE_URL` | yes | From your Render Postgres instance |
   | `JWT_ACCESS_SECRET` | yes | Long random string |
   | `JWT_REFRESH_SECRET` | yes | Long random string, different from above |
   | `AUTO_MIGRATE` | no | `true` (default) creates tables on boot if missing |
   | `SEED_ADMIN` | no | `true` to seed one owner account on first boot |
   | `ADMIN_EMAIL` | if seeding | Owner login email |
   | `ADMIN_PASSWORD` | if seeding | Owner login password (never logged, never in code) |
   | `ADMIN_NAME` | no | Defaults to "Owner" |
   | `CORS_ORIGINS` | recommended | Comma-separated list, e.g. your frontend's URL |
   | `ACCESS_TOKEN_TTL` | no | Defaults to `15m` |
   | `REFRESH_TOKEN_TTL_DAYS` | no | Defaults to `30` |

4. Deploy. On first boot the server creates its schema and (if `SEED_ADMIN=true`) your owner account, exactly the pattern you've used on your other projects — no shell access needed.
5. Once healthy, hit `GET /api/health` to confirm it's up.

## API reference (v1)

All authenticated routes require `Authorization: Bearer <accessToken>`.

- `POST /api/auth/signup` — creates a trader account + a default paper account
- `POST /api/auth/login`
- `POST /api/auth/refresh`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `GET /api/users` (owner)
- `PATCH /api/users/:id/role` (owner)
- `GET/POST /api/broker-connections`
- `GET/POST /api/accounts`
- `GET/POST /api/trades`, `PATCH /api/trades/:id`, `POST /api/trades/:id/close`
- `GET/PUT /api/risk-settings`
- `POST /api/risk/position-size`
- `GET /api/risk/exposure`
- `POST /api/signals/generate` (body: `{ symbol, timeframe, candles: [...] }`)
- `GET /api/signals`
- `GET /api/analytics/overview`
- `GET/POST /api/notifications`
- `GET /api/audit-logs` (owner)
- `GET /api/health`

## Natural next steps (not in this file)

- Swap `analyzeCandles()` for a real model-inference call once you have trained models
- Add a real MT4/MT5 bridge service (separate from this backend) for live execution
- Add 2FA (TOTP) to the auth flow
- Wire real notification delivery (SMTP/Telegram)

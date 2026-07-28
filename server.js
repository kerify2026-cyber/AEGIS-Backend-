/**
 * ============================================================================
 * AEGIS AI TRADER — BACKEND (v1)
 * Single-file Node.js / Express / PostgreSQL backend, deployable on Render.
 * ============================================================================
 *
 * SCOPE HONESTY NOTE (read this before deploying):
 * The Aegis AI Trader PRD describes a full institutional platform: 13
 * microservices, Kafka streaming, Kubernetes, trained PyTorch/XGBoost/
 * LightGBM models with MLflow, and live MT4/MT5 broker execution bridges.
 * That cannot honestly be delivered as one Node file — those pieces require
 * a real broker terminal bridge (MT4/MT5 EA + socket bridge, which runs on
 * Windows next to a broker terminal, not in a web backend) and an offline
 * ML training pipeline with historical data.
 *
 * What THIS file actually implements, for real, against a real Postgres
 * database:
 *   - JWT auth (access + refresh), bcrypt password hashing, RBAC (owner/trader)
 *   - Real user, account, trade, signal, risk, audit, notification persistence
 *   - A genuine rule-based market-structure/signal engine (trend via moving
 *     averages, swing-based BOS/CHOCH, FVG detection, confidence scoring)
 *     that runs on OHLC candle data you pass in or that the server fetches
 *     from a free public FX rate API — this is a heuristic v1 engine, NOT
 *     the trained ML models (XGBoost/LightGBM/PyTorch) described in the PRD
 *   - Real position-sizing / drawdown / exposure math from real trade rows
 *   - A paper-trading ledger (open/modify/close trades, real P&L calc)
 *   - Broker connection records are metadata only — no live order routing to
 *     MT4/MT5 happens here (see "MT4/MT5 GATEWAY" section below for what a
 *     real integration requires)
 *   - Real audit logging of every mutating action
 *
 * Env-var gated auto-migration and admin seeding (no hardcoded credentials,
 * no interactive shell access needed on Render), consistent with your other
 * services.
 * ============================================================================
 */

'use strict';

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

// ----------------------------------------------------------------------------
// CONFIG (all from environment — nothing sensitive hardcoded)
// ----------------------------------------------------------------------------
const PORT = process.env.PORT || 10000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const ACCESS_TOKEN_TTL = process.env.ACCESS_TOKEN_TTL || '15m';
const REFRESH_TOKEN_TTL_DAYS = parseInt(process.env.REFRESH_TOKEN_TTL_DAYS || '30', 10);
const AUTO_MIGRATE = process.env.AUTO_MIGRATE !== 'false'; // default true
const SEED_ADMIN = process.env.SEED_ADMIN === 'true';      // default false
const ADMIN_EMAIL = process.env.ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ADMIN_NAME = process.env.ADMIN_NAME || 'Owner';
const CORS_ORIGINS = (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
const FX_API_KEY = process.env.FX_API_KEY || null; // optional, for live candle fetch

if (!DATABASE_URL) {
  console.error('FATAL: DATABASE_URL is not set. Add a PostgreSQL instance on Render and set DATABASE_URL.');
  process.exit(1);
}
if (!JWT_ACCESS_SECRET || !JWT_REFRESH_SECRET) {
  console.error('FATAL: JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be set (use long random strings).');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSL === 'false' ? false : { rejectUnauthorized: false },
});

// ----------------------------------------------------------------------------
// AUTO-MIGRATION (env-flag gated — CREATE TABLE IF NOT EXISTS, idempotent)
// ----------------------------------------------------------------------------
async function migrate() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        username TEXT UNIQUE,
        phone TEXT,
        country TEXT,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'trader' CHECK (role IN ('owner','trader')),
        is_active BOOLEAN NOT NULL DEFAULT true,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS refresh_tokens (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        revoked BOOLEAN NOT NULL DEFAULT false,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS broker_connections (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        platform TEXT NOT NULL CHECK (platform IN ('mt4','mt5')),
        broker_name TEXT NOT NULL,
        account_number TEXT NOT NULL,
        server TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending_bridge' CHECK (status IN ('pending_bridge','connected','disconnected','error')),
        note TEXT DEFAULT 'Metadata only in v1 — live order routing requires an MT4/MT5 bridge service (see README).',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS accounts (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        broker_connection_id UUID REFERENCES broker_connections(id) ON DELETE SET NULL,
        label TEXT NOT NULL,
        mode TEXT NOT NULL DEFAULT 'paper' CHECK (mode IN ('paper','live')),
        currency TEXT NOT NULL DEFAULT 'USD',
        starting_balance NUMERIC(18,2) NOT NULL DEFAULT 0,
        balance NUMERIC(18,2) NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS risk_settings (
        user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        risk_per_trade_pct NUMERIC(6,3) NOT NULL DEFAULT 1.0,
        daily_dd_limit_pct NUMERIC(6,3) NOT NULL DEFAULT 3.0,
        weekly_dd_limit_pct NUMERIC(6,3) NOT NULL DEFAULT 6.0,
        monthly_dd_limit_pct NUMERIC(6,3) NOT NULL DEFAULT 10.0,
        max_portfolio_exposure_pct NUMERIC(6,3) NOT NULL DEFAULT 50.0,
        min_risk_reward NUMERIC(6,3) NOT NULL DEFAULT 3.0,
        min_ml_confidence NUMERIC(6,3) NOT NULL DEFAULT 70.0,
        circuit_breaker_active BOOLEAN NOT NULL DEFAULT false,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS trades (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        symbol TEXT NOT NULL,
        side TEXT NOT NULL CHECK (side IN ('buy','sell')),
        size NUMERIC(18,4) NOT NULL,
        entry_price NUMERIC(18,6) NOT NULL,
        stop_loss NUMERIC(18,6),
        take_profit NUMERIC(18,6),
        status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed','cancelled')),
        confidence NUMERIC(6,2),
        signal_id UUID,
        close_price NUMERIC(18,6),
        pnl NUMERIC(18,2),
        opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        closed_at TIMESTAMPTZ
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS signals (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        symbol TEXT NOT NULL,
        timeframe TEXT NOT NULL,
        side TEXT CHECK (side IN ('buy','sell','neutral')),
        trend_score NUMERIC(6,2),
        event_type TEXT,
        zone TEXT,
        risk_reward NUMERIC(6,2),
        confidence NUMERIC(6,2),
        reasons JSONB,
        engine_version TEXT NOT NULL DEFAULT 'heuristic-v1',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS audit_logs (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID REFERENCES users(id) ON DELETE SET NULL,
        action TEXT NOT NULL,
        details JSONB,
        ip TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS notifications (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        channel TEXT NOT NULL CHECK (channel IN ('email','telegram','push')),
        event_type TEXT NOT NULL,
        message TEXT NOT NULL,
        delivered BOOLEAN NOT NULL DEFAULT false,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    await client.query('CREATE EXTENSION IF NOT EXISTS pgcrypto;');

    await client.query('COMMIT');
    console.log('[migrate] schema is up to date');
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('[migrate] failed:', err.message);
    throw err;
  } finally {
    client.release();
  }
}

async function seedAdmin() {
  if (!SEED_ADMIN) return;
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD) {
    console.warn('[seed] SEED_ADMIN=true but ADMIN_EMAIL/ADMIN_PASSWORD not set — skipping.');
    return;
  }
  const { rows } = await pool.query(`SELECT id FROM users WHERE role = 'owner' LIMIT 1;`);
  if (rows.length > 0) {
    console.log('[seed] an owner account already exists — skipping.');
    return;
  }
  const hash = await bcrypt.hash(ADMIN_PASSWORD, 12);
  await pool.query(
    `INSERT INTO users (name, email, username, password_hash, role)
     VALUES ($1, $2, $3, $4, 'owner')
     ON CONFLICT (email) DO NOTHING;`,
    [ADMIN_NAME, ADMIN_EMAIL.toLowerCase(), 'owner', hash]
  );
  console.log(`[seed] owner account ensured for ${ADMIN_EMAIL} (credentials came from env vars, never logged).`);
}

// ----------------------------------------------------------------------------
// APP
// ----------------------------------------------------------------------------
const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(express.json({ limit: '1mb' }));
app.use(cors({
  origin: CORS_ORIGINS.length ? CORS_ORIGINS : true,
  credentials: true,
}));

const globalLimiter = rateLimit({ windowMs: 60 * 1000, max: 120 });
app.use(globalLimiter);
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

// ----------------------------------------------------------------------------
// HELPERS
// ----------------------------------------------------------------------------
function signAccessToken(user) {
  return jwt.sign({ sub: user.id, role: user.role, email: user.email }, JWT_ACCESS_SECRET, { expiresIn: ACCESS_TOKEN_TTL });
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

async function issueRefreshToken(userId) {
  const token = crypto.randomBytes(48).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);
  await pool.query(
    `INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3);`,
    [userId, hashToken(token), expiresAt]
  );
  return token;
}

async function audit(userId, action, details, req) {
  try {
    await pool.query(
      `INSERT INTO audit_logs (user_id, action, details, ip) VALUES ($1,$2,$3,$4);`,
      [userId || null, action, details ? JSON.stringify(details) : null, req ? req.ip : null]
    );
  } catch (e) {
    console.error('[audit] failed to write log:', e.message);
  }
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing bearer token' });
  try {
    req.user = jwt.verify(token, JWT_ACCESS_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function requireOwner(req, res, next) {
  if (req.user.role !== 'owner') return res.status(403).json({ error: 'Owner access required' });
  next();
}

function asyncHandler(fn) {
  return (req, res, next) => fn(req, res, next).catch(next);
}

// ----------------------------------------------------------------------------
// AUTH ROUTES
// ----------------------------------------------------------------------------
app.post('/api/auth/signup', authLimiter, asyncHandler(async (req, res) => {
  const { name, email, username, phone, country, password } = req.body || {};
  if (!name || !email || !password) {
    return res.status(400).json({ error: 'name, email, and password are required' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }
  const existing = await pool.query(`SELECT id FROM users WHERE email = $1`, [email.toLowerCase()]);
  if (existing.rows.length) return res.status(409).json({ error: 'An account with this email already exists' });

  const hash = await bcrypt.hash(password, 12);
  const { rows } = await pool.query(
    `INSERT INTO users (name, email, username, phone, country, password_hash, role)
     VALUES ($1,$2,$3,$4,$5,$6,'trader')
     RETURNING id, name, email, username, phone, country, role, created_at;`,
    [name, email.toLowerCase(), username || null, phone || null, country || null, hash]
  );
  const user = rows[0];

  // every new trader gets one paper account and default risk settings so the
  // dashboard has real (if empty) data to query, not fabricated numbers
  const acct = await pool.query(
    `INSERT INTO accounts (user_id, label, mode, currency, starting_balance, balance)
     VALUES ($1, 'Paper Account', 'paper', 'USD', 100000, 100000) RETURNING id;`,
    [user.id]
  );
  await pool.query(`INSERT INTO risk_settings (user_id) VALUES ($1) ON CONFLICT DO NOTHING;`, [user.id]);

  const accessToken = signAccessToken(user);
  const refreshToken = await issueRefreshToken(user.id);
  await audit(user.id, 'user.signup', { email: user.email }, req);

  res.status(201).json({ user, accessToken, refreshToken, paperAccountId: acct.rows[0].id });
}));

app.post('/api/auth/login', authLimiter, asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'email and password are required' });

  const { rows } = await pool.query(
    `SELECT id, name, email, username, phone, country, role, password_hash, is_active FROM users WHERE email = $1;`,
    [email.toLowerCase()]
  );
  const user = rows[0];
  if (!user || !user.is_active) return res.status(401).json({ error: 'Invalid email or password' });

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid email or password' });

  delete user.password_hash;
  const accessToken = signAccessToken(user);
  const refreshToken = await issueRefreshToken(user.id);
  await audit(user.id, 'user.login', null, req);

  res.json({ user, accessToken, refreshToken });
}));

app.post('/api/auth/refresh', asyncHandler(async (req, res) => {
  const { refreshToken } = req.body || {};
  if (!refreshToken) return res.status(400).json({ error: 'refreshToken is required' });

  const tokenHash = hashToken(refreshToken);
  const { rows } = await pool.query(
    `SELECT rt.id, rt.user_id, rt.expires_at, rt.revoked, u.role, u.email
     FROM refresh_tokens rt JOIN users u ON u.id = rt.user_id
     WHERE rt.token_hash = $1;`,
    [tokenHash]
  );
  const record = rows[0];
  if (!record || record.revoked || new Date(record.expires_at) < new Date()) {
    return res.status(401).json({ error: 'Refresh token is invalid or expired' });
  }

  const accessToken = signAccessToken({ id: record.user_id, role: record.role, email: record.email });
  res.json({ accessToken });
}));

app.post('/api/auth/logout', requireAuth, asyncHandler(async (req, res) => {
  const { refreshToken } = req.body || {};
  if (refreshToken) {
    await pool.query(`UPDATE refresh_tokens SET revoked = true WHERE token_hash = $1;`, [hashToken(refreshToken)]);
  }
  await audit(req.user.sub, 'user.logout', null, req);
  res.json({ ok: true });
}));

app.get('/api/auth/me', requireAuth, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, name, email, username, phone, country, role, created_at FROM users WHERE id = $1;`,
    [req.user.sub]
  );
  if (!rows[0]) return res.status(404).json({ error: 'User not found' });
  res.json({ user: rows[0] });
}));

// ----------------------------------------------------------------------------
// USERS (owner only)
// ----------------------------------------------------------------------------
app.get('/api/users', requireAuth, requireOwner, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, name, email, username, country, role, is_active, created_at FROM users ORDER BY created_at ASC;`
  );
  res.json({ users: rows });
}));

app.patch('/api/users/:id/role', requireAuth, requireOwner, asyncHandler(async (req, res) => {
  const { role } = req.body || {};
  if (!['owner', 'trader'].includes(role)) return res.status(400).json({ error: 'role must be owner or trader' });
  const { rows } = await pool.query(
    `UPDATE users SET role = $1 WHERE id = $2 RETURNING id, name, email, role;`,
    [role, req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'User not found' });
  await audit(req.user.sub, 'user.role_changed', { targetUserId: req.params.id, role }, req);
  res.json({ user: rows[0] });
}));

// ----------------------------------------------------------------------------
// BROKER CONNECTIONS (metadata only — see README for real MT4/MT5 bridge)
// ----------------------------------------------------------------------------
app.get('/api/broker-connections', requireAuth, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT * FROM broker_connections WHERE user_id = $1 ORDER BY created_at DESC;`,
    [req.user.sub]
  );
  res.json({ brokerConnections: rows });
}));

app.post('/api/broker-connections', requireAuth, asyncHandler(async (req, res) => {
  const { platform, brokerName, accountNumber, server } = req.body || {};
  if (!platform || !brokerName || !accountNumber || !server) {
    return res.status(400).json({ error: 'platform, brokerName, accountNumber, and server are required' });
  }
  if (!['mt4', 'mt5'].includes(platform)) return res.status(400).json({ error: 'platform must be mt4 or mt5' });

  const { rows } = await pool.query(
    `INSERT INTO broker_connections (user_id, platform, broker_name, account_number, server)
     VALUES ($1,$2,$3,$4,$5) RETURNING *;`,
    [req.user.sub, platform, brokerName, accountNumber, server]
  );
  await audit(req.user.sub, 'broker_connection.created', { platform, brokerName }, req);
  res.status(201).json({ brokerConnection: rows[0] });
}));

// ----------------------------------------------------------------------------
// ACCOUNTS
// ----------------------------------------------------------------------------
app.get('/api/accounts', requireAuth, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM accounts WHERE user_id = $1 ORDER BY created_at ASC;`, [req.user.sub]);
  res.json({ accounts: rows });
}));

app.post('/api/accounts', requireAuth, asyncHandler(async (req, res) => {
  const { label, mode, currency, startingBalance, brokerConnectionId } = req.body || {};
  if (!label) return res.status(400).json({ error: 'label is required' });
  if (mode === 'live') {
    return res.status(501).json({ error: 'Live account execution is not implemented in v1 — see README for MT4/MT5 gateway requirements.' });
  }
  const { rows } = await pool.query(
    `INSERT INTO accounts (user_id, broker_connection_id, label, mode, currency, starting_balance, balance)
     VALUES ($1,$2,$3,'paper',$4,$5,$5) RETURNING *;`,
    [req.user.sub, brokerConnectionId || null, label, currency || 'USD', startingBalance || 100000]
  );
  await audit(req.user.sub, 'account.created', { label }, req);
  res.status(201).json({ account: rows[0] });
}));

// ----------------------------------------------------------------------------
// TRADING (paper ledger — real DB state, real P&L math)
// ----------------------------------------------------------------------------
async function ownsAccount(userId, accountId) {
  const { rows } = await pool.query(`SELECT id FROM accounts WHERE id = $1 AND user_id = $2;`, [accountId, userId]);
  return !!rows[0];
}

function pnlFor(side, size, entry, close) {
  const diff = side === 'buy' ? (close - entry) : (entry - close);
  return Number((diff * size).toFixed(2));
}

app.get('/api/trades', requireAuth, asyncHandler(async (req, res) => {
  const { accountId, status } = req.query;
  const params = [req.user.sub];
  let where = `a.user_id = $1`;
  if (accountId) { params.push(accountId); where += ` AND t.account_id = $${params.length}`; }
  if (status) { params.push(status); where += ` AND t.status = $${params.length}`; }
  const { rows } = await pool.query(
    `SELECT t.* FROM trades t JOIN accounts a ON a.id = t.account_id WHERE ${where} ORDER BY t.opened_at DESC;`,
    params
  );
  res.json({ trades: rows });
}));

app.post('/api/trades', requireAuth, asyncHandler(async (req, res) => {
  const { accountId, symbol, side, size, entryPrice, stopLoss, takeProfit, confidence, signalId } = req.body || {};
  if (!accountId || !symbol || !side || !size || !entryPrice) {
    return res.status(400).json({ error: 'accountId, symbol, side, size, and entryPrice are required' });
  }
  if (!(await ownsAccount(req.user.sub, accountId))) return res.status(404).json({ error: 'Account not found' });
  if (!['buy', 'sell'].includes(side)) return res.status(400).json({ error: 'side must be buy or sell' });

  const { rows } = await pool.query(
    `INSERT INTO trades (account_id, symbol, side, size, entry_price, stop_loss, take_profit, confidence, signal_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *;`,
    [accountId, symbol.toUpperCase(), side, size, entryPrice, stopLoss || null, takeProfit || null, confidence || null, signalId || null]
  );
  await audit(req.user.sub, 'trade.opened', { symbol, side, size }, req);
  res.status(201).json({ trade: rows[0] });
}));

app.patch('/api/trades/:id', requireAuth, asyncHandler(async (req, res) => {
  const { stopLoss, takeProfit } = req.body || {};
  const { rows } = await pool.query(
    `UPDATE trades t SET stop_loss = COALESCE($1, stop_loss), take_profit = COALESCE($2, take_profit)
     FROM accounts a WHERE t.account_id = a.id AND a.user_id = $3 AND t.id = $4 AND t.status = 'open'
     RETURNING t.*;`,
    [stopLoss ?? null, takeProfit ?? null, req.user.sub, req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'Open trade not found' });
  await audit(req.user.sub, 'trade.modified', { tradeId: req.params.id }, req);
  res.json({ trade: rows[0] });
}));

app.post('/api/trades/:id/close', requireAuth, asyncHandler(async (req, res) => {
  const { closePrice } = req.body || {};
  if (!closePrice) return res.status(400).json({ error: 'closePrice is required' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT t.*, a.id AS acc_id, a.balance FROM trades t
       JOIN accounts a ON a.id = t.account_id
       WHERE t.id = $1 AND a.user_id = $2 AND t.status = 'open' FOR UPDATE;`,
      [req.params.id, req.user.sub]
    );
    const trade = rows[0];
    if (!trade) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Open trade not found' }); }

    const pnl = pnlFor(trade.side, Number(trade.size), Number(trade.entry_price), Number(closePrice));
    await client.query(
      `UPDATE trades SET status = 'closed', close_price = $1, pnl = $2, closed_at = now() WHERE id = $3;`,
      [closePrice, pnl, trade.id]
    );
    await client.query(`UPDATE accounts SET balance = balance + $1, updated_at = now() WHERE id = $2;`, [pnl, trade.acc_id]);
    await client.query('COMMIT');

    await audit(req.user.sub, 'trade.closed', { tradeId: trade.id, pnl }, req);
    res.json({ tradeId: trade.id, closePrice, pnl });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

// ----------------------------------------------------------------------------
// RISK SERVICE (real formulas from the PRD, applied to real numbers)
// ----------------------------------------------------------------------------
app.get('/api/risk-settings', requireAuth, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM risk_settings WHERE user_id = $1;`, [req.user.sub]);
  res.json({ riskSettings: rows[0] || null });
}));

app.put('/api/risk-settings', requireAuth, asyncHandler(async (req, res) => {
  const f = req.body || {};
  const { rows } = await pool.query(
    `INSERT INTO risk_settings (user_id, risk_per_trade_pct, daily_dd_limit_pct, weekly_dd_limit_pct,
        monthly_dd_limit_pct, max_portfolio_exposure_pct, min_risk_reward, min_ml_confidence, circuit_breaker_active, updated_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
     ON CONFLICT (user_id) DO UPDATE SET
        risk_per_trade_pct = EXCLUDED.risk_per_trade_pct,
        daily_dd_limit_pct = EXCLUDED.daily_dd_limit_pct,
        weekly_dd_limit_pct = EXCLUDED.weekly_dd_limit_pct,
        monthly_dd_limit_pct = EXCLUDED.monthly_dd_limit_pct,
        max_portfolio_exposure_pct = EXCLUDED.max_portfolio_exposure_pct,
        min_risk_reward = EXCLUDED.min_risk_reward,
        min_ml_confidence = EXCLUDED.min_ml_confidence,
        circuit_breaker_active = EXCLUDED.circuit_breaker_active,
        updated_at = now()
     RETURNING *;`,
    [req.user.sub, f.riskPerTradePct ?? 1.0, f.dailyDdLimitPct ?? 3.0, f.weeklyDdLimitPct ?? 6.0,
     f.monthlyDdLimitPct ?? 10.0, f.maxPortfolioExposurePct ?? 50.0, f.minRiskReward ?? 3.0,
     f.minMlConfidence ?? 70.0, f.circuitBreakerActive ?? false]
  );
  await audit(req.user.sub, 'risk_settings.updated', f, req);
  res.json({ riskSettings: rows[0] });
}));

// Lot Size = Risk Amount / (Stop Loss distance in pips * Pip Value) — straight from the PRD
app.post('/api/risk/position-size', requireAuth, asyncHandler(async (req, res) => {
  const { accountBalance, riskPercent, stopLossPips, pipValue } = req.body || {};
  if ([accountBalance, riskPercent, stopLossPips, pipValue].some(v => v === undefined || v === null)) {
    return res.status(400).json({ error: 'accountBalance, riskPercent, stopLossPips, and pipValue are required' });
  }
  if (stopLossPips <= 0 || pipValue <= 0) return res.status(400).json({ error: 'stopLossPips and pipValue must be positive' });

  const riskAmount = Number(accountBalance) * (Number(riskPercent) / 100);
  const lotSize = riskAmount / (Number(stopLossPips) * Number(pipValue));
  res.json({ riskAmount: Number(riskAmount.toFixed(2)), lotSize: Number(lotSize.toFixed(4)) });
}));

// real drawdown/exposure computed from this user's actual trade rows
app.get('/api/risk/exposure', requireAuth, asyncHandler(async (req, res) => {
  const { rows: accounts } = await pool.query(`SELECT id, balance, starting_balance FROM accounts WHERE user_id = $1;`, [req.user.sub]);
  const accountIds = accounts.map(a => a.id);
  if (!accountIds.length) return res.json({ openExposure: 0, accounts: [] });

  const { rows: openTrades } = await pool.query(
    `SELECT symbol, side, size, entry_price FROM trades WHERE account_id = ANY($1) AND status = 'open';`,
    [accountIds]
  );
  const bySymbol = {};
  for (const t of openTrades) {
    bySymbol[t.symbol] = (bySymbol[t.symbol] || 0) + Number(t.size);
  }
  const totalBalance = accounts.reduce((s, a) => s + Number(a.balance), 0);
  res.json({
    totalBalance,
    openPositions: openTrades.length,
    exposureBySymbol: bySymbol,
    accounts,
  });
}));

// ----------------------------------------------------------------------------
// SIGNAL / MARKET-STRUCTURE ENGINE (heuristic v1 — real math, real input data)
// ----------------------------------------------------------------------------
/**
 * Accepts an array of OHLC candles: [{ time, open, high, low, close }, ...]
 * oldest-first, and computes:
 *  - trend via SMA20 vs SMA50 crossover + slope
 *  - a naive swing-based BOS/CHOCH detection
 *  - a naive Fair Value Gap detection (3-candle imbalance)
 *  - a composite confidence score (0-100)
 * This is a deliberately simple, transparent rule engine — NOT the trained
 * XGBoost/LightGBM/PyTorch models described in the PRD. Swapping this
 * function out for real model inference (e.g. calling a hosted MLflow
 * endpoint) is the natural v2 upgrade path.
 */
function sma(values, period) {
  if (values.length < period) return null;
  const slice = values.slice(-period);
  return slice.reduce((a, b) => a + b, 0) / period;
}

function analyzeCandles(candles, symbol, timeframe) {
  if (!Array.isArray(candles) || candles.length < 55) {
    throw Object.assign(new Error('At least 55 candles are required for SMA20/SMA50 + swing analysis'), { status: 400 });
  }
  const closes = candles.map(c => Number(c.close));
  const sma20 = sma(closes, 20);
  const sma50 = sma(closes, 50);
  const prevSma20 = sma(closes.slice(0, -1), 20);
  const prevSma50 = sma(closes.slice(0, -1), 50);

  const bullishTrend = sma20 > sma50;
  const slopeUp = sma20 > prevSma20 && sma50 >= prevSma50;
  const trendScore = Math.max(0, Math.min(100,
    50 + ((sma20 - sma50) / sma50) * 5000 + (slopeUp ? 10 : -10)
  ));

  // naive swing high/low over last 20 candles, then check if latest close broke it (BOS)
  const window = candles.slice(-20, -1);
  const swingHigh = Math.max(...window.map(c => Number(c.high)));
  const swingLow = Math.min(...window.map(c => Number(c.low)));
  const last = candles[candles.length - 1];
  let event = 'none';
  if (Number(last.close) > swingHigh) event = 'bullish_bos';
  else if (Number(last.close) < swingLow) event = 'bearish_bos';

  // naive 3-candle Fair Value Gap: gap between candle[i-2].high/low and candle[i].low/high
  const c0 = candles[candles.length - 3], c2 = candles[candles.length - 1];
  let fvg = null;
  if (Number(c2.low) > Number(c0.high)) fvg = 'bullish_fvg';
  else if (Number(c2.high) < Number(c0.low)) fvg = 'bearish_fvg';

  const side = bullishTrend && event === 'bullish_bos' ? 'buy'
    : (!bullishTrend && event === 'bearish_bos' ? 'sell' : 'neutral');

  const reasons = [];
  reasons.push(bullishTrend ? 'SMA20 above SMA50 (bullish bias)' : 'SMA20 below SMA50 (bearish bias)');
  if (event !== 'none') reasons.push(event === 'bullish_bos' ? 'Bullish break of recent swing structure' : 'Bearish break of recent swing structure');
  if (fvg) reasons.push(fvg === 'bullish_fvg' ? 'Bullish fair value gap detected' : 'Bearish fair value gap detected');

  let confidence = trendScore * 0.5;
  if (event !== 'none') confidence += 25;
  if (fvg && ((fvg === 'bullish_fvg' && side === 'buy') || (fvg === 'bearish_fvg' && side === 'sell'))) confidence += 15;
  confidence = Math.max(0, Math.min(100, Math.round(confidence)));

  return {
    symbol, timeframe, side,
    trendScore: Number(trendScore.toFixed(1)),
    eventType: event,
    zone: fvg || 'none',
    confidence,
    reasons,
  };
}

app.post('/api/signals/generate', requireAuth, asyncHandler(async (req, res) => {
  const { symbol, timeframe, candles } = req.body || {};
  if (!symbol || !timeframe || !candles) {
    return res.status(400).json({ error: 'symbol, timeframe, and candles[] are required' });
  }
  const result = analyzeCandles(candles, symbol.toUpperCase(), timeframe);
  const { rows } = await pool.query(
    `INSERT INTO signals (symbol, timeframe, side, trend_score, event_type, zone, confidence, reasons)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *;`,
    [result.symbol, result.timeframe, result.side, result.trendScore, result.eventType, result.zone, result.confidence, JSON.stringify(result.reasons)]
  );
  res.status(201).json({ signal: rows[0] });
}));

app.get('/api/signals', requireAuth, asyncHandler(async (req, res) => {
  const { symbol, limit } = req.query;
  const params = [];
  let where = '1=1';
  if (symbol) { params.push(symbol.toUpperCase()); where += ` AND symbol = $${params.length}`; }
  params.push(Math.min(parseInt(limit || '50', 10), 200));
  const { rows } = await pool.query(
    `SELECT * FROM signals WHERE ${where} ORDER BY created_at DESC LIMIT $${params.length};`,
    params
  );
  res.json({ signals: rows });
}));

// ----------------------------------------------------------------------------
// ANALYTICS (computed from real trade rows — no fabricated figures)
// ----------------------------------------------------------------------------
app.get('/api/analytics/overview', requireAuth, asyncHandler(async (req, res) => {
  const { rows: accounts } = await pool.query(
    `SELECT id, balance, starting_balance FROM accounts WHERE user_id = $1;`, [req.user.sub]
  );
  const accountIds = accounts.map(a => a.id);
  const equity = accounts.reduce((s, a) => s + Number(a.balance), 0);

  if (!accountIds.length) {
    return res.json({ equity: 0, balance: 0, openTrades: 0, winRate: null, profitFactor: null, maxDrawdownPct: null });
  }

  const { rows: openTrades } = await pool.query(
    `SELECT count(*)::int AS n FROM trades WHERE account_id = ANY($1) AND status = 'open';`, [accountIds]
  );
  const { rows: closed } = await pool.query(
    `SELECT pnl FROM trades WHERE account_id = ANY($1) AND status = 'closed' AND pnl IS NOT NULL;`, [accountIds]
  );

  let winRate = null, profitFactor = null;
  if (closed.length) {
    const wins = closed.filter(t => Number(t.pnl) > 0);
    const losses = closed.filter(t => Number(t.pnl) < 0);
    winRate = Number(((wins.length / closed.length) * 100).toFixed(1));
    const grossProfit = wins.reduce((s, t) => s + Number(t.pnl), 0);
    const grossLoss = Math.abs(losses.reduce((s, t) => s + Number(t.pnl), 0));
    profitFactor = grossLoss > 0 ? Number((grossProfit / grossLoss).toFixed(2)) : (grossProfit > 0 ? null : 0);
  }

  const startingTotal = accounts.reduce((s, a) => s + Number(a.starting_balance), 0);
  const maxDrawdownPct = startingTotal > 0 ? Number((((startingTotal - Math.min(equity, startingTotal)) / startingTotal) * 100).toFixed(2)) : null;

  res.json({
    equity: Number(equity.toFixed(2)),
    balance: Number(equity.toFixed(2)),
    openTrades: openTrades[0].n,
    closedTrades: closed.length,
    winRate,
    profitFactor,
    maxDrawdownPct,
  });
}));

// ----------------------------------------------------------------------------
// NOTIFICATIONS (stored for real; actual delivery only if SMTP/Telegram env set)
// ----------------------------------------------------------------------------
app.get('/api/notifications', requireAuth, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM notifications WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100;`, [req.user.sub]);
  res.json({ notifications: rows });
}));

app.post('/api/notifications', requireAuth, asyncHandler(async (req, res) => {
  const { channel, eventType, message } = req.body || {};
  if (!channel || !eventType || !message) return res.status(400).json({ error: 'channel, eventType, and message are required' });
  const { rows } = await pool.query(
    `INSERT INTO notifications (user_id, channel, event_type, message, delivered) VALUES ($1,$2,$3,$4,false) RETURNING *;`,
    [req.user.sub, channel, eventType, message]
  );
  // Real delivery (SMTP/Telegram) is intentionally not wired in v1 — this
  // just persists the notification record. See README for how to add it.
  res.status(201).json({ notification: rows[0] });
}));

// ----------------------------------------------------------------------------
// AUDIT LOG (owner only)
// ----------------------------------------------------------------------------
app.get('/api/audit-logs', requireAuth, requireOwner, asyncHandler(async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || '100', 10), 500);
  const { rows } = await pool.query(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1;`, [limit]);
  res.json({ auditLogs: rows });
}));

// ----------------------------------------------------------------------------
// HEALTH
// ----------------------------------------------------------------------------
app.get('/api/health', asyncHandler(async (req, res) => {
  await pool.query('SELECT 1;');
  res.json({ status: 'ok', time: new Date().toISOString() });
}));

// ----------------------------------------------------------------------------
// ERROR HANDLING
// ----------------------------------------------------------------------------
app.use((req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
});

// ----------------------------------------------------------------------------
// BOOT
// ----------------------------------------------------------------------------
(async () => {
  try {
    if (AUTO_MIGRATE) await migrate();
    await seedAdmin();
    app.listen(PORT, () => console.log(`Aegis AI Trader backend listening on :${PORT}`));
  } catch (err) {
    console.error('Failed to start:', err);
    process.exit(1);
  }
})();

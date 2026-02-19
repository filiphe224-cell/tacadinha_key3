/* eslint-disable no-console */
'use strict';

const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT) || 3000;
const KEY_SECRET = String(process.env.TACADINHA_KEY_SECRET || '');
const ADMIN_TOKEN = String(process.env.TACADINHA_ADMIN_TOKEN || '');
const DATABASE_URL = String(process.env.DATABASE_URL || '');
const ALLOW_MEMORY_STORE = String(process.env.TACADINHA_ALLOW_MEMORY_STORE || '') === '1';
const PG_SSL =
  String(process.env.TACADINHA_PG_SSL || '') === '1' ||
  String(process.env.PGSSLMODE || '').toLowerCase() === 'require';

if (!KEY_SECRET) {
  console.warn('[license-api] Missing env: TACADINHA_KEY_SECRET');
}
if (!ADMIN_TOKEN) {
  console.warn('[license-api] Missing env: TACADINHA_ADMIN_TOKEN (generate endpoint will be locked)');
}
if (!DATABASE_URL && !ALLOW_MEMORY_STORE) {
  console.error('[license-api] Missing env: DATABASE_URL (required for 1-key-per-browser binding).');
  console.error('[license-api] For local dev without DB, set TACADINHA_ALLOW_MEMORY_STORE=1.');
  process.exit(1);
}

const BASE32_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const BASE32_LOOKUP = (() => {
  const map = new Map();
  for (let i = 0; i < BASE32_ALPHABET.length; i++) map.set(BASE32_ALPHABET[i], i);
  // Crockford aliases
  map.set('O', map.get('0'));
  map.set('I', map.get('1'));
  map.set('L', map.get('1'));
  return map;
})();

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(input) {
  const s = String(input || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  if (!s) return null;

  let bits = 0;
  let value = 0;
  const out = [];

  for (const ch of s) {
    const v = BASE32_LOOKUP.get(ch);
    if (typeof v !== 'number') return null;
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  // If there are leftover bits, they must be zero (no padding in our keys).
  if (bits > 0) {
    const mask = (1 << bits) - 1;
    if ((value & mask) !== 0) return null;
  }

  return Buffer.from(out);
}

function formatKeyGroups(base32, groupSize = 4) {
  const raw = String(base32 || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const parts = [];
  for (let i = 0; i < raw.length; i += groupSize) parts.push(raw.slice(i, i + groupSize));
  return parts.filter(Boolean).join('-');
}

function constantTimeEquals(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b)) return false;
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function hmacTrunc(payload, bytes = 6) {
  return crypto.createHmac('sha256', KEY_SECRET).update(payload).digest().subarray(0, bytes);
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input || '')).digest('hex');
}

function makeKey({ expiresAtSeconds }) {
  const payload = Buffer.alloc(9);
  payload[0] = 1; // version
  payload.writeUInt32BE(expiresAtSeconds >>> 0, 1);
  crypto.randomBytes(4).copy(payload, 5);

  const sig = hmacTrunc(payload, 6);
  const full = Buffer.concat([payload, sig]); // 15 bytes => 24 base32 chars
  const encoded = base32Encode(full);
  return formatKeyGroups(encoded, 4);
}

function parseKeyCrypto(key) {
  if (!KEY_SECRET) return { ok: false, reason: 'Servidor sem secret configurado.' };

  const raw = String(key || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  if (raw.length !== 24) return { ok: false, reason: 'Formato de key inválido.' };

  const bytes = base32Decode(raw);
  if (!bytes || bytes.length !== 15) return { ok: false, reason: 'Formato de key inválido.' };

  const payload = bytes.subarray(0, 9);
  const sig = bytes.subarray(9, 15);
  const expected = hmacTrunc(payload, 6);
  if (!constantTimeEquals(sig, expected)) return { ok: false, reason: 'Key inválida.' };

  const version = payload[0];
  if (version !== 1) return { ok: false, reason: 'Versão de key inválida.' };

  const expiresAtSeconds = payload.readUInt32BE(1);
  if (expiresAtSeconds === 0) {
    return { ok: true, rawKey: raw, keyHash: sha256Hex(raw), expiresAt: null, expiresAtSeconds, expired: false };
  }

  const expiresAtMs = expiresAtSeconds * 1000;
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) return { ok: false, reason: 'Key inválida.' };

  const expiresAt = new Date(expiresAtMs).toISOString();
  const expired = Date.now() >= expiresAtMs;

  return { ok: true, rawKey: raw, keyHash: sha256Hex(raw), expiresAt, expiresAtSeconds, expired };
}

function validateKeyCrypto(key) {
  const parsed = parseKeyCrypto(key);
  if (!parsed.ok) return { valid: false, reason: parsed.reason };

  if (!parsed.expiresAt) {
    return { valid: true, expiresAt: null, rawKey: parsed.rawKey, keyHash: parsed.keyHash };
  }

  if (parsed.expired) {
    return { valid: false, reason: 'Key expirada.', expiresAt: parsed.expiresAt, rawKey: parsed.rawKey, keyHash: parsed.keyHash };
  }

  return { valid: true, expiresAt: parsed.expiresAt, rawKey: parsed.rawKey, keyHash: parsed.keyHash };
}

function isAdmin(req) {
  const auth = String(req.headers.authorization || '');
  if (auth.startsWith('Bearer ')) return auth.slice('Bearer '.length).trim() === ADMIN_TOKEN;
  const token = String(req.headers['x-admin-token'] || '');
  return token === ADMIN_TOKEN;
}

function canonicalizeDeviceId(input) {
  const s = String(input || '').trim();
  if (!s) return '';
  if (s.length < 8 || s.length > 128) return '';
  if (!/^[A-Za-z0-9:_-]+$/.test(s)) return '';
  return s;
}

function canonicalizeKeyHash(input) {
  const s = String(input || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) return '';
  return s;
}

function createMemoryStore() {
  const map = new Map();
  return {
    kind: 'memory',
    async init() {},
    async getOrBind({ keyHash, deviceId, expiresAt }) {
      const nowIso = new Date().toISOString();
      const existing = map.get(keyHash);
      if (existing) {
        if (existing.deviceId === deviceId) existing.lastSeenAt = nowIso;
        return existing;
      }
      const record = {
        keyHash,
        deviceId,
        expiresAt: expiresAt || null,
        boundAt: nowIso,
        lastSeenAt: nowIso,
      };
      map.set(keyHash, record);
      return record;
    },
    async reset(keyHash) {
      return map.delete(keyHash) ? 1 : 0;
    },
  };
}

function normalizePgTimestamp(ts) {
  if (!ts) return null;
  if (ts instanceof Date) return ts.toISOString();
  const d = new Date(ts);
  if (Number.isFinite(d.getTime())) return d.toISOString();
  return String(ts);
}

function createPostgresStore(databaseUrl) {
  const pool = new Pool({
    connectionString: databaseUrl,
    max: 5,
    ssl: PG_SSL ? { rejectUnauthorized: false } : undefined,
  });
  return {
    kind: 'postgres',
    async init() {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS license_bindings (
          key_hash TEXT PRIMARY KEY,
          device_id TEXT NOT NULL,
          expires_at TIMESTAMPTZ NULL,
          bound_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
      `);
    },
    async getOrBind({ keyHash, deviceId, expiresAt }) {
      await pool.query(
        `
          INSERT INTO license_bindings (key_hash, device_id, expires_at)
          VALUES ($1, $2, $3)
          ON CONFLICT (key_hash) DO NOTHING;
        `,
        [keyHash, deviceId, expiresAt]
      );

      const { rows } = await pool.query(
        `
          SELECT key_hash, device_id, expires_at, bound_at, last_seen_at
          FROM license_bindings
          WHERE key_hash = $1
          LIMIT 1;
        `,
        [keyHash]
      );

      const row = rows && rows[0] ? rows[0] : null;
      if (!row) return null;

      if (String(row.device_id) === deviceId) {
        await pool.query(
          `UPDATE license_bindings SET last_seen_at = now() WHERE key_hash = $1 AND device_id = $2;`,
          [keyHash, deviceId]
        );
      }

      return {
        keyHash,
        deviceId: String(row.device_id),
        expiresAt: normalizePgTimestamp(row.expires_at),
        boundAt: normalizePgTimestamp(row.bound_at),
        lastSeenAt: normalizePgTimestamp(row.last_seen_at),
      };
    },
    async reset(keyHash) {
      const res = await pool.query(`DELETE FROM license_bindings WHERE key_hash = $1;`, [keyHash]);
      return res && typeof res.rowCount === 'number' ? res.rowCount : 0;
    },
  };
}

const DURATION_PRESETS_SECONDS = {
  '1h': 1 * 60 * 60,
  '1d': 1 * 24 * 60 * 60,
  '3d': 3 * 24 * 60 * 60,
  '7d': 7 * 24 * 60 * 60,
  '15d': 15 * 24 * 60 * 60,
  '30d': 30 * 24 * 60 * 60,
};

function parseDurationPreset(input) {
  const raw = String(input || '').trim().toLowerCase();
  if (!raw) return null;
  if (raw === 'lifetime' || raw === 'vitalicio' || raw === 'vitalício') return { kind: 'lifetime' };
  const seconds = DURATION_PRESETS_SECONDS[raw];
  if (!seconds) return null;
  return { kind: 'ttl', seconds };
}

async function start() {
  const store = DATABASE_URL ? createPostgresStore(DATABASE_URL) : createMemoryStore();
  await store.init();
  console.log(`[license-api] store=${store.kind}${store.kind === 'postgres' ? ` ssl=${PG_SSL ? 'on' : 'off'}` : ''}`);

  const app = express();
  app.disable('x-powered-by');
  app.use(
    cors({
      origin: '*',
      methods: ['GET', 'POST', 'OPTIONS'],
      allowedHeaders: ['content-type', 'authorization', 'x-admin-token'],
    })
  );
  app.use(express.json({ limit: '64kb' }));

  app.get('/', (_req, res) => res.json({ ok: true, service: 'tacadinha-license-api' }));
  app.get('/healthz', (_req, res) => res.json({ ok: true }));

  app.post('/v1/keys/validate', async (req, res) => {
    const key = req && req.body && req.body.key;
    const deviceId = canonicalizeDeviceId(req && req.body && req.body.deviceId);
    if (!key) return res.status(400).json({ error: 'Faltando key.' });
    if (!deviceId) return res.status(400).json({ error: 'Faltando deviceId.' });

    const cryptoRes = validateKeyCrypto(key);
    if (!cryptoRes.valid) return res.json({ valid: false, reason: cryptoRes.reason, expiresAt: cryptoRes.expiresAt || null });

    try {
      const binding = await store.getOrBind({ keyHash: cryptoRes.keyHash, deviceId, expiresAt: cryptoRes.expiresAt });
      if (!binding) return res.status(500).json({ error: 'Falha ao acessar storage.' });

      if (binding.deviceId !== deviceId) {
        return res.json({
          valid: false,
          reason: 'Key já está vinculada a outro navegador.',
          expiresAt: cryptoRes.expiresAt || null,
        });
      }

      return res.json({ valid: true, expiresAt: cryptoRes.expiresAt || null });
    } catch (err) {
      console.error('[license-api] validate error:', err);
      return res.status(500).json({ error: 'Erro interno.' });
    }
  });

  app.post('/v1/keys/generate', (req, res) => {
    if (!ADMIN_TOKEN) return res.status(500).json({ error: 'Admin token not configured.' });
    if (!isAdmin(req)) return res.status(401).json({ error: 'Unauthorized.' });
    if (!KEY_SECRET) return res.status(500).json({ error: 'Key secret not configured.' });

    const preset = parseDurationPreset(req && req.body && req.body.duration);
    const nowSeconds = Math.floor(Date.now() / 1000);

    let expiresAtSeconds;
    if (preset) {
      expiresAtSeconds = preset.kind === 'lifetime' ? 0 : nowSeconds + preset.seconds;
    } else {
      // Backward compatible: daysValid (default 30)
      const daysValid = Number(req && req.body && req.body.daysValid);
      const days = Number.isFinite(daysValid) ? Math.floor(daysValid) : 30;
      if (days < 1 || days > 3650) return res.status(400).json({ error: 'daysValid must be between 1 and 3650.' });
      expiresAtSeconds = nowSeconds + days * 86400;
    }

    const key = makeKey({ expiresAtSeconds });
    const expiresAt = expiresAtSeconds === 0 ? null : new Date(expiresAtSeconds * 1000).toISOString();
    return res.json({ key, expiresAt });
  });

  app.post('/v1/keys/reset', async (req, res) => {
    if (!ADMIN_TOKEN) return res.status(500).json({ error: 'Admin token not configured.' });
    if (!isAdmin(req)) return res.status(401).json({ error: 'Unauthorized.' });

    const key = req && req.body && req.body.key;
    const keyHashInput = req && req.body && req.body.keyHash;

    let keyHash = '';
    if (key) {
      const parsed = parseKeyCrypto(key);
      if (!parsed.ok) return res.status(400).json({ error: parsed.reason });
      keyHash = parsed.keyHash;
    } else {
      keyHash = canonicalizeKeyHash(keyHashInput);
      if (!keyHash) return res.status(400).json({ error: 'keyHash inválido.' });
    }

    try {
      const deleted = await store.reset(keyHash);
      return res.json({ ok: true, deleted });
    } catch (err) {
      console.error('[license-api] reset error:', err);
      return res.status(500).json({ error: 'Erro interno.' });
    }
  });

  app.listen(PORT, () => {
    console.log(`[license-api] listening on :${PORT}`);
  });
}

start().catch((err) => {
  console.error('[license-api] failed to start:', err);
  process.exit(1);
});

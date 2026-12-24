// Cipher server: minimal account directory + real-time encrypted relay.
// Persistent storage holds only account lookup hashes, salted password hashes,
// public keys, and a wipe-token hash. Messages, files, calls, presence, and
// sessions live in memory only and expire after one hour / on disconnect.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { WebSocketServer } from 'ws';
import { connectRemoteStore } from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT ?? 3210);
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const HTTPS_KEY = process.env.HTTPS_KEY || '';
const HTTPS_CERT = process.env.HTTPS_CERT || '';
const USE_HTTPS = Boolean(HTTPS_KEY && HTTPS_CERT);
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const DATABASE_URL = String(process.env.DATABASE_URL || '').trim();

const SESSION_TTL_MS = 2 * 60 * 60 * 1000;
const MESSAGE_TTL_MS = 60 * 60 * 1000;
const WIPE_COOKIE_TTL_SECONDS = 180 * 24 * 60 * 60;
const MAX_WS_PAYLOAD = 8 * 1024 * 1024;
const MAX_QUEUE_BYTES = 24 * 1024 * 1024;
const MAX_QUEUED_MESSAGES = 250;
const MAX_JSON_BODY = 16 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const COORD_RE = /^[A-Za-z0-9_-]{43}$/;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const EMAIL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const USERNAME_RE = /^[A-Za-z0-9_]{3,20}$/;

if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535) {
  console.error('PORT must be an integer between 0 and 65535.');
  process.exit(1);
}

// ---------- Minimal persistent storage ----------

let remoteStore = null;
if (DATABASE_URL) {
  try {
    remoteStore = await connectRemoteStore(DATABASE_URL);
  } catch (error) {
    console.error('[cipher] could not connect to DATABASE_URL:', error?.message || 'unknown error');
    process.exit(1);
  }
  console.log('[cipher] using Postgres storage from DATABASE_URL');
} else {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
}

function parsePepper(hex) {
  const value = Buffer.from(String(hex || '').trim(), 'hex');
  if (value.length !== 32) throw new Error('Stored pepper is invalid.');
  return value;
}

async function loadPepper() {
  if (remoteStore) {
    const stored = await remoteStore.getMeta('pepper');
    if (stored !== null) return parsePepper(stored);
    const value = crypto.randomBytes(32);
    return parsePepper(await remoteStore.putMetaIfMissing('pepper', value.toString('hex')));
  }
  const file = path.join(DATA_DIR, 'pepper');
  if (fs.existsSync(file)) return parsePepper(fs.readFileSync(file, 'utf8'));
  const value = crypto.randomBytes(32);
  fs.writeFileSync(file, value.toString('hex'), { mode: 0o600 });
  return value;
}

const pepper = await loadPepper();
const db = new DatabaseSync(remoteStore ? ':memory:' : path.join(DATA_DIR, 'cipherchat.sqlite'));
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = FULL;
  CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    email_hmac TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    enc_jwk TEXT NOT NULL,
    sign_jwk TEXT NOT NULL,
    wipe_hash TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL,
    username_key TEXT NOT NULL,
    avatar TEXT NOT NULL DEFAULT '',
    status_text TEXT NOT NULL DEFAULT '',
    status_privacy TEXT NOT NULL DEFAULT 'everyone',
    status_allowed TEXT NOT NULL DEFAULT '[]',
    status_media TEXT NOT NULL DEFAULT ''
  );
  CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    members TEXT NOT NULL,
    admins TEXT NOT NULL,
    admin_only INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS dating_profiles (
    user_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    age INTEGER NOT NULL,
    gender TEXT NOT NULL,
    looking_for TEXT NOT NULL,
    bio TEXT NOT NULL,
    photo TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'approved',
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS dating_swipes (
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    liked INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (from_id, to_id)
  );
  CREATE TABLE IF NOT EXISTS dating_requests (
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (from_id, to_id)
  );
  CREATE TABLE IF NOT EXISTS dating_reports (
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (from_id, to_id)
  );
  CREATE INDEX IF NOT EXISTS dating_reports_to_idx ON dating_reports (to_id);
`);
const datingProfileColumns = new Set(db.prepare('PRAGMA table_info(dating_profiles)').all().map((column) => column.name));
if (!datingProfileColumns.has('location')) db.exec("ALTER TABLE dating_profiles ADD COLUMN location TEXT NOT NULL DEFAULT ''");
if (!datingProfileColumns.has('status')) db.exec("ALTER TABLE dating_profiles ADD COLUMN status TEXT NOT NULL DEFAULT 'approved'");
const accountColumns = new Set(db.prepare('PRAGMA table_info(accounts)').all().map((column) => column.name));
if (!accountColumns.has('status_media')) db.exec("ALTER TABLE accounts ADD COLUMN status_media TEXT NOT NULL DEFAULT ''");
if (!accountColumns.has('username')) db.exec('ALTER TABLE accounts ADD COLUMN username TEXT');
if (!accountColumns.has('username_key')) db.exec('ALTER TABLE accounts ADD COLUMN username_key TEXT');
if (!accountColumns.has('avatar')) db.exec("ALTER TABLE accounts ADD COLUMN avatar TEXT NOT NULL DEFAULT ''");
if (!accountColumns.has('status_text')) db.exec("ALTER TABLE accounts ADD COLUMN status_text TEXT NOT NULL DEFAULT ''");
if (!accountColumns.has('status_privacy')) db.exec("ALTER TABLE accounts ADD COLUMN status_privacy TEXT NOT NULL DEFAULT 'everyone'");
if (!accountColumns.has('status_allowed')) db.exec("ALTER TABLE accounts ADD COLUMN status_allowed TEXT NOT NULL DEFAULT '[]'");
db.exec(`
  UPDATE accounts SET username = 'user_' || substr(id, 1, 8) WHERE username IS NULL OR username = '';
  UPDATE accounts SET username_key = lower(username) WHERE username_key IS NULL OR username_key = '';
  CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_username_key ON accounts(username_key);
`);
const stmts = {
  insert: db.prepare(
    'INSERT INTO accounts (id, email_hmac, password_hash, enc_jwk, sign_jwk, wipe_hash, username, username_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ),
  byEmail: db.prepare('SELECT * FROM accounts WHERE email_hmac = ?'),
  byUsername: db.prepare('SELECT * FROM accounts WHERE username_key = ?'),
  byId: db.prepare('SELECT * FROM accounts WHERE id = ?'),
  byWipe: db.prepare('SELECT * FROM accounts WHERE wipe_hash = ?'),
  remove: db.prepare('DELETE FROM accounts WHERE id = ?'),
  updateProfile: db.prepare(
    'UPDATE accounts SET avatar = ?, status_text = ?, status_privacy = ?, status_allowed = ?, status_media = ? WHERE id = ?',
  ),
};
const groupStmts = {
  insert: db.prepare(
    `INSERT INTO groups (id, name, members, admins, admin_only, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET name = excluded.name, members = excluded.members, admins = excluded.admins, admin_only = excluded.admin_only`,
  ),
  updateMembers: db.prepare('UPDATE groups SET members = ?, admins = ? WHERE id = ?'),
  byId: db.prepare('SELECT * FROM groups WHERE id = ?'),
  all: db.prepare('SELECT * FROM groups'),
};
const groups = new Map(); // groupId -> { id, name, members, admins, adminOnly, createdBy, createdAt }
const MAX_GROUP_MEMBERS = 32;
const MAX_GROUP_NAME = 40;
const datingStmts = {
  upsertProfile: db.prepare(
    `INSERT INTO dating_profiles (user_id, name, age, gender, looking_for, bio, photo, location, status, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET name = excluded.name, age = excluded.age, gender = excluded.gender,
       looking_for = excluded.looking_for, bio = excluded.bio, photo = excluded.photo, location = excluded.location,
       status = excluded.status, updated_at = excluded.updated_at`,
  ),
  removeProfile: db.prepare('DELETE FROM dating_profiles WHERE user_id = ?'),
  upsertSwipe: db.prepare(
    `INSERT INTO dating_swipes (from_id, to_id, liked, created_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(from_id, to_id) DO UPDATE SET liked = excluded.liked, created_at = excluded.created_at`,
  ),
  removeSwipe: db.prepare('DELETE FROM dating_swipes WHERE from_id = ? AND to_id = ?'),
  removeSwipesFor: db.prepare('DELETE FROM dating_swipes WHERE from_id = ? OR to_id = ?'),
  allProfiles: db.prepare('SELECT * FROM dating_profiles'),
  allSwipes: db.prepare('SELECT * FROM dating_swipes'),
  upsertRequest: db.prepare(
    `INSERT INTO dating_requests (from_id, to_id, created_at) VALUES (?, ?, ?)
     ON CONFLICT(from_id, to_id) DO UPDATE SET created_at = excluded.created_at`,
  ),
  removeRequest: db.prepare('DELETE FROM dating_requests WHERE from_id = ? AND to_id = ?'),
  removeRequestsFor: db.prepare('DELETE FROM dating_requests WHERE from_id = ? OR to_id = ?'),
  allRequests: db.prepare('SELECT * FROM dating_requests'),
  upsertReport: db.prepare(
    `INSERT INTO dating_reports (from_id, to_id, reason, created_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(from_id, to_id) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at`,
  ),
  removeReportsFor: db.prepare('DELETE FROM dating_reports WHERE from_id = ? OR to_id = ?'),
  removeReportsForTarget: db.prepare('DELETE FROM dating_reports WHERE to_id = ?'),
  allReports: db.prepare('SELECT * FROM dating_reports'),
};
const datingProfiles = new Map(); // userId -> { id, name, age, gender, lookingFor, bio, photo, location, status, updatedAt }
const datingSwipes = new Map(); // `${from}>${to}` -> { from, to, liked, createdAt }
const datingRequests = new Map(); // `${from}>${to}` -> { from, to, createdAt }
const datingReports = new Map(); // `${from}>${to}` -> { from, to, reason, createdAt }
const DATING_ADMIN_USERNAMES = new Set(
  String(process.env.ADMIN_USERNAMES || '')
    .split(',')
    .map((value) => value.trim().replace(/^@+/, '').toLowerCase())
    .filter(Boolean),
);
const DATING_MIN_AGE = 18;
const DATING_MAX_AGE = 99;
const DATING_GENDERS = new Set(['woman', 'man', 'nonbinary', 'other']);
const DATING_LOOKING = new Set(['women', 'men', 'everyone']);
const DATING_PHOTO_RE = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const MAX_DATING_PHOTO_CHARS = 400_000;

// Load accounts into the in-memory working database when DATABASE_URL is set.
if (remoteStore) {
  const rows = await remoteStore.loadAccounts();
  const insertHydrated = db.prepare(
    'INSERT INTO accounts (id, email_hmac, password_hash, enc_jwk, sign_jwk, wipe_hash, username, username_key, avatar, status_text, status_privacy, status_allowed, status_media) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  );
  for (const row of rows) {
    insertHydrated.run(
      row.id,
      row.email_hmac,
      row.password_hash,
      row.enc_jwk,
      row.sign_jwk,
      row.wipe_hash,
      row.username,
      row.username_key,
      row.avatar || '',
      row.status_text || '',
      row.status_privacy || 'everyone',
      row.status_allowed || '[]',
      row.status_media || '',
    );
  }
  for (const row of await remoteStore.loadGroups()) {
    const id = String(row.id || '');
    if (!UUID_RE.test(id)) continue;
    let members = [];
    let admins = [];
    try {
      members = JSON.parse(row.members || '[]');
      admins = JSON.parse(row.admins || '[]');
    } catch {
      continue;
    }
    groups.set(id, {
      id,
      name: String(row.name || 'Group').slice(0, MAX_GROUP_NAME),
      members: Array.isArray(members) ? members.filter((value) => typeof value === 'string') : [],
      admins: Array.isArray(admins) ? admins.filter((value) => typeof value === 'string') : [],
      adminOnly: Boolean(row.admin_only),
      createdBy: String(row.created_by || ''),
      createdAt: Number(row.created_at) || 0,
    });
  }
}
for (const row of groupStmts.all.all()) {
  let members = [];
  let admins = [];
  try {
    members = JSON.parse(row.members || '[]');
    admins = JSON.parse(row.admins || '[]');
  } catch {
    continue;
  }
  groups.set(row.id, {
    id: row.id,
    name: row.name,
    members: Array.isArray(members) ? members : [],
    admins: Array.isArray(admins) ? admins : [],
    adminOnly: Boolean(row.admin_only),
    createdBy: row.created_by,
    createdAt: Number(row.created_at) || 0,
  });
}
if (remoteStore) {
  for (const row of await remoteStore.loadDatingProfiles()) {
    const id = String(row.user_id || '');
    if (!UUID_RE.test(id)) continue;
    datingProfiles.set(id, {
      id,
      name: String(row.name || '').slice(0, 40),
      age: Number(row.age) || 0,
      gender: String(row.gender || 'other'),
      lookingFor: String(row.looking_for || 'everyone'),
      bio: String(row.bio || '').slice(0, 300),
      photo: String(row.photo || ''),
      location: String(row.location || '').slice(0, 60),
      status: String(row.status || 'approved'),
      updatedAt: Number(row.updated_at) || 0,
    });
  }
  for (const row of await remoteStore.loadDatingSwipes()) {
    const from = String(row.from_id || '');
    const to = String(row.to_id || '');
    if (!UUID_RE.test(from) || !UUID_RE.test(to)) continue;
    datingSwipes.set(`${from}>${to}`, { from, to, liked: Boolean(row.liked), createdAt: Number(row.created_at) || 0 });
  }
  for (const row of await remoteStore.loadDatingRequests()) {
    const from = String(row.from_id || '');
    const to = String(row.to_id || '');
    if (!UUID_RE.test(from) || !UUID_RE.test(to)) continue;
    datingRequests.set(`${from}>${to}`, { from, to, createdAt: Number(row.created_at) || 0 });
  }
  for (const row of await remoteStore.loadDatingReports()) {
    const from = String(row.from_id || '');
    const to = String(row.to_id || '');
    if (!UUID_RE.test(from) || !UUID_RE.test(to)) continue;
    datingReports.set(`${from}>${to}`, {
      from,
      to,
      reason: String(row.reason || '').slice(0, 200),
      createdAt: Number(row.created_at) || 0,
    });
  }
}
for (const row of datingStmts.allProfiles.all()) {
  datingProfiles.set(row.user_id, {
    id: row.user_id,
    name: row.name,
    age: Number(row.age) || 0,
    gender: row.gender,
    lookingFor: row.looking_for,
    bio: row.bio || '',
    photo: row.photo || '',
    location: row.location || '',
    status: row.status || 'approved',
    updatedAt: Number(row.updated_at) || 0,
  });
}
for (const row of datingStmts.allSwipes.all()) {
  datingSwipes.set(`${row.from_id}>${row.to_id}`, {
    from: row.from_id,
    to: row.to_id,
    liked: Boolean(row.liked),
    createdAt: Number(row.created_at) || 0,
  });
}
for (const row of datingStmts.allRequests.all()) {
  datingRequests.set(`${row.from_id}>${row.to_id}`, {
    from: row.from_id,
    to: row.to_id,
    createdAt: Number(row.created_at) || 0,
  });
}
for (const row of datingStmts.allReports.all()) {
  datingReports.set(`${row.from_id}>${row.to_id}`, {
    from: row.from_id,
    to: row.to_id,
    reason: row.reason || '',
    createdAt: Number(row.created_at) || 0,
  });
}

// ---------- Password hashing (scrypt) ----------

const SCRYPT = { N: 131072, r: 8, p: 1, keylen: 64, maxmem: 256 * 1024 * 1024 };

function scryptAsync(password, salt, params) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      params.keylen,
      { N: params.N, r: params.r, p: params.p, maxmem: params.maxmem },
      (err, key) => (err ? reject(err) : resolve(key)),
    );
  });
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(password, salt, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password, stored) {
  try {
    const parts = String(stored).split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
    if (N < 16384 || N > SCRYPT.N || r < 1 || r > 16 || p < 1 || p > 8) return false;
    const salt = Buffer.from(parts[4], 'base64');
    const expected = Buffer.from(parts[5], 'base64');
    if (salt.length < 16 || expected.length < 32) return false;
    const actual = await scryptAsync(password, salt, {
      N,
      r,
      p,
      keylen: expected.length,
      maxmem: Math.max(SCRYPT.maxmem, 128 * N * r + 1024 * 1024),
    });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// Used for unknown accounts so a login attempt costs the same time either way.
const DUMMY_HASH = await hashPassword(crypto.randomBytes(24).toString('hex'));

// ---------- Small helpers ----------

const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const hmacEmail = (normalized) => crypto.createHmac('sha256', pepper).update(normalized).digest('hex');

class HttpError extends Error {
  constructor(status, message, code = 'error') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function normalizeEmail(value) {
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  if (email.length < 6 || email.length > 254) return null;
  if (!EMAIL_RE.test(email)) return null;
  const at = email.lastIndexOf('@');
  const local = email.slice(0, at);
  if (local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return null;
  return email;
}

function normalizeUsername(value) {
  if (typeof value !== 'string') return null;
  const username = value.trim().replace(/^@+/, '');
  if (!USERNAME_RE.test(username)) return null;
  return username;
}

function usernameFromRow(row) {
  return row?.username || `user_${String(row?.id || '').slice(0, 8)}`;
}

function validatePublicJwk(jwk) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return null;
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return null;
  if (!COORD_RE.test(jwk.x) || !COORD_RE.test(jwk.y)) return null;
  if ('d' in jwk) return null;
  const clean = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
  try {
    crypto.createPublicKey({ key: clean, format: 'jwk' });
  } catch {
    return null;
  }
  return clean;
}

function validatePublicBundle(bundle) {
  if (!bundle || typeof bundle !== 'object') return null;
  const enc = validatePublicJwk(bundle.enc);
  const sign = validatePublicJwk(bundle.sign);
  if (!enc || !sign) return null;
  return { enc, sign };
}

function bundleFromRow(row) {
  return { enc: JSON.parse(row.enc_jwk), sign: JSON.parse(row.sign_jwk) };
}

const STATUS_PRIVACY = new Set(['everyone', 'selected', 'nobody']);
const AVATAR_RE = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const MAX_AVATAR_CHARS = 40000;
const STATUS_MEDIA_RE = /^data:(image\/(png|jpeg|webp)|video\/(mp4|webm));base64,[A-Za-z0-9+/]+={0,2}$/;
const MAX_STATUS_MEDIA_CHARS = 6_000_000;
const STATUS_TTL_MS = 24 * 60 * 60 * 1000;

function validateStatusMedia(value) {
  if (value === undefined) return undefined;
  if (value === null || value === '') return '';
  if (typeof value !== 'object' || Array.isArray(value)) return null;
  const { kind, mime, data, caption } = value;
  if (kind !== 'photo' && kind !== 'video') return null;
  if (typeof data !== 'string' || !STATUS_MEDIA_RE.test(data) || data.length > MAX_STATUS_MEDIA_CHARS) return null;
  const okMime = kind === 'photo' ? /^image\/(png|jpeg|webp)$/ : /^video\/(mp4|webm)$/;
  if (typeof mime !== 'string' || !okMime.test(mime) || !data.startsWith(`data:${mime};base64,`)) return null;
  return JSON.stringify({
    kind,
    mime,
    data,
    caption: cleanStatusText(caption).slice(0, 100),
    createdAt: Date.now(),
  });
}

// Returns the active status media (younger than 24 hours), or null.
function statusMediaFromRow(row) {
  const raw = row?.status_media || '';
  if (!raw) return null;
  try {
    const media = JSON.parse(raw);
    if (!media || typeof media !== 'object') return null;
    if (!Number.isFinite(media.createdAt) || Date.now() - media.createdAt >= STATUS_TTL_MS) return null;
    if (typeof media.data !== 'string' || !STATUS_MEDIA_RE.test(media.data)) return null;
    return { kind: media.kind, mime: media.mime, data: media.data, caption: media.caption || '', createdAt: media.createdAt };
  } catch {
    return null;
  }
}

function profileFromRow(row) {
  let allowed = [];
  try {
    const parsed = JSON.parse(row?.status_allowed || '[]');
    if (Array.isArray(parsed)) allowed = [...new Set(parsed.filter((id) => typeof id === 'string' && UUID_RE.test(id)))];
  } catch {
    allowed = [];
  }
  return {
    avatar: row?.avatar || '',
    statusText: row?.status_text || '',
    statusPrivacy: STATUS_PRIVACY.has(row?.status_privacy) ? row.status_privacy : 'everyone',
    statusAllowed: allowed,
  };
}

function ownProfile(row) {
  return { id: row.id, username: usernameFromRow(row), ...profileFromRow(row), statusMedia: statusMediaFromRow(row) };
}

function cleanStatusText(value) {
  return Array.from(
    String(value ?? '')
      .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '')
      .replace(/\s+/g, ' ')
      .trim(),
  )
    .slice(0, 80)
    .join('');
}

function canSeeStatus(row, viewerId) {
  if (!row) return false;
  if (viewerId === row.id) return true;
  const profile = profileFromRow(row);
  if (profile.statusPrivacy === 'everyone') return true;
  if (profile.statusPrivacy === 'selected') return profile.statusAllowed.includes(viewerId);
  return false;
}

function presenceFor(viewerId, targetId, onlineOverride = null) {
  const row = stmts.byId.get(targetId);
  if (!row) return null;
  const profile = profileFromRow(row);
  const visible = canSeeStatus(row, viewerId);
  const online = onlineOverride === null ? isOnline(targetId) : onlineOverride;
  return {
    type: 'presence',
    id: targetId,
    online: visible ? Boolean(online) : false,
    statusVisible: visible,
    statusHidden: !visible,
    statusText: visible ? profile.statusText : '',
    avatar: profile.avatar,
  };
}

function isSecureRequest(req) {
  if (USE_HTTPS) return true;
  if (TRUST_PROXY && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https') return true;
  return Boolean(req.socket.encrypted);
}

function clientIp(req) {
  if (TRUST_PROXY) {
    const forwarded = String(req.headers['x-forwarded-for'] || '');
    const parts = forwarded.split(',').map((value) => value.trim()).filter(Boolean);
    const last = parts[parts.length - 1];
    if (last && last.length <= 64 && /^[0-9a-fA-F:.]+$/.test(last)) return last;
  }
  return req.socket.remoteAddress || 'unknown';
}

function sameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site === 'cross-site') return false;
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host.toLowerCase() === String(req.headers.host || '').toLowerCase();
  } catch {
    return false;
  }
}

function parseCookies(header) {
  const out = Object.create(null);
  if (typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!name) continue;
    try {
      out[name] = decodeURIComponent(value);
    } catch {
      out[name] = value;
    }
  }
  return out;
}

function wipeCookie(req, token, clear = false) {
  const secure = isSecureRequest(req) ? '; Secure' : '';
  if (clear) {
    return `cipher_wipe=; Path=/api/wipe-account; HttpOnly; SameSite=Strict; Max-Age=0${secure}`;
  }
  return `cipher_wipe=${token}; Path=/api/wipe-account; HttpOnly; SameSite=Strict; Max-Age=${WIPE_COOKIE_TTL_SECONDS}${secure}`;
}

// ---------- Security headers & responses ----------

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self' https: wss: ws: http://127.0.0.1:* http://localhost:*",
  "media-src 'self' blob:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "manifest-src 'self'",
  "worker-src 'self'",
].join('; ');

function applySecurityHeaders(req, res) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(self), geolocation=(), payment=(), usb=()',
  );
  res.setHeader('Cache-Control', 'no-store');
  if (isSecureRequest(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
}

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': payload.length,
    ...extraHeaders,
  });
  res.end(payload);
}

function readJsonBody(req, maxBytes = MAX_JSON_BODY) {
  const type = String(req.headers['content-type'] || '').toLowerCase();
  if (!type.includes('application/json')) {
    return Promise.reject(new HttpError(415, 'Requests must use JSON.', 'unsupported_media_type'));
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) tooLarge = true;
      else chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return reject(new HttpError(413, 'Request is too large.', 'too_large'));
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        const data = raw ? JSON.parse(raw) : {};
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('bad shape');
        resolve(data);
      } catch {
        reject(new HttpError(400, 'Invalid request.', 'bad_request'));
      }
    });
    req.on('error', () => reject(new HttpError(400, 'Invalid request.', 'bad_request')));
  });
}

function requireMethod(req, method) {
  if (req.method !== method) throw new HttpError(405, 'Method not allowed.', 'method_not_allowed');
}

function requireJsonPost(req) {
  requireMethod(req, 'POST');
  if (!sameOrigin(req)) throw new HttpError(403, 'Cross-origin request refused.', 'bad_origin');
}

// ---------- In-memory rate limits & sessions ----------

const buckets = new Map(); // key -> { count, resetAt }

function rateLimit(key, max, windowMs) {
  const now = Date.now();
  let bucket = buckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    bucket = { count: 0, resetAt: now + windowMs };
    buckets.set(key, bucket);
  }
  bucket.count += 1;
  if (bucket.count > max) return Math.ceil((bucket.resetAt - now) / 1000);
  return 0;
}

function enforceRate(key, max, windowMs) {
  const retry = rateLimit(key, max, windowMs);
  if (retry > 0) {
    const error = new HttpError(429, 'Too many requests. Try again later.', 'rate_limited');
    error.retryAfter = retry;
    throw error;
  }
}

const sessions = new Map(); // tokenHash -> { userId, expiresAt }

// Sessions live in memory only and are never written to disk or Postgres.
function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  sessions.set(sha256(token), { userId, expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

function getSessionFromToken(token) {
  if (typeof token !== 'string' || token.length < 32 || token.length > 128) return null;
  const tokenHash = sha256(token);
  const session = sessions.get(tokenHash);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(tokenHash);
    return null;
  }
  session.expiresAt = Date.now() + SESSION_TTL_MS;
  return { ...session, tokenHash };
}

function requireAuth(req) {
  const header = String(req.headers.authorization || '');
  if (!header.startsWith('Bearer ')) throw new HttpError(401, 'Sign in again.', 'unauthorized');
  const auth = getSessionFromToken(header.slice(7).trim());
  if (!auth) throw new HttpError(401, 'Session expired. Sign in again.', 'unauthorized');
  return auth;
}

function revokeSession(tokenHash) {
  const session = sessions.get(tokenHash);
  sessions.delete(tokenHash);
  if (!session) return;
  for (const ws of [...(socketsByUser.get(session.userId) || [])]) {
    if (ws.sessionHash === tokenHash) {
      try {
        ws.close(4001, 'Logged out');
      } catch {
        /* already closed */
      }
    }
  }
}

// ---------- Real-time relay state (memory only) ----------

const socketsByUser = new Map(); // userId -> Set<ws>
const watchers = new Map(); // watched userId -> Set<ws>
const pending = new Map(); // recipientId -> Map<messageId, { envelope, bytes, expiresAt }>
const completed = new Map(); // messageId -> { from, to, expiresAt }
const calls = new Map(); // callId -> { from, to, createdAt }
const userCall = new Map(); // userId -> callId

function logRemoteError(error) {
  console.error('[cipher] storage write failed:', error?.message || 'unknown error');
}

// Load waiting messages when DATABASE_URL is set, so a restart does not drop
// them. Sessions stay in memory only, so a restart signs everyone out.
if (remoteStore) {
  const now = Date.now();
  for (const row of await remoteStore.loadPending(now)) {
    const expiresAt = Number(row.expires_at);
    if (!Number.isFinite(expiresAt) || expiresAt <= now) continue;
    let envelope;
    try {
      envelope = JSON.parse(row.envelope);
    } catch {
      continue;
    }
    if (!envelope || envelope.id !== row.message_id || envelope.to !== row.recipient_id || envelope.from !== row.from_id) {
      continue;
    }
    let queue = pending.get(row.recipient_id);
    if (!queue) {
      queue = new Map();
      pending.set(row.recipient_id, queue);
    }
    if (queue.size >= MAX_QUEUED_MESSAGES) continue;
    queue.set(row.message_id, {
      envelope,
      bytes: Number(row.bytes) || envelope.ct.length,
      expiresAt,
    });
  }
  await remoteStore.pruneExpired(now);
}

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_WS_PAYLOAD, perMessageDeflate: false });

function wsSend(ws, object) {
  if (ws.readyState !== 1) return;
  try {
    ws.send(JSON.stringify(object));
  } catch {
    /* socket closed while sending */
  }
}

function sendToUser(userId, object) {
  const set = socketsByUser.get(userId);
  if (!set) return;
  for (const ws of set) wsSend(ws, object);
}

function isOnline(userId) {
  const set = socketsByUser.get(userId);
  return Boolean(set && set.size > 0);
}

function notifyWatchers(userId, online) {
  const set = watchers.get(userId);
  if (!set) return;
  for (const ws of set) {
    const presence = presenceFor(ws.userId, userId, online);
    if (presence) wsSend(ws, presence);
  }
}

function clearWatchList(ws) {
  if (!ws.watch) return;
  for (const id of ws.watch) {
    const set = watchers.get(id);
    if (!set) continue;
    set.delete(ws);
    if (set.size === 0) watchers.delete(id);
  }
  ws.watch.clear();
}

function endCallState(callId) {
  const call = calls.get(callId);
  if (!call) return null;
  calls.delete(callId);
  for (const userId of call.participants || [call.from, call.to]) {
    if (userCall.get(userId) === callId) userCall.delete(userId);
  }
  return call;
}

// Called when a participant disconnects or deletes the account.
function callParticipantGone(userId, callId) {
  const call = calls.get(callId);
  if (!call) {
    if (userCall.get(userId) === callId) userCall.delete(userId);
    return;
  }
  if (call.kind === 'group') {
    if (userId === call.from) {
      const targets = new Set([...call.participants, ...call.joined]);
      endCallState(callId);
      for (const id of targets) {
        if (id !== userId) sendToUser(id, { type: 'call', from: userId, callId, kind: 'end' });
      }
      return;
    }
    const wasJoined = call.joined.has(userId);
    call.joined.delete(userId);
    call.participants.delete(userId);
    if (userCall.get(userId) === callId) userCall.delete(userId);
    const targets = wasJoined ? call.joined : new Set([call.from]);
    for (const id of targets) {
      sendToUser(id, { type: 'call', from: userId, callId, kind: wasJoined ? 'participant-left' : 'decline' });
    }
    if (call.joined.size === 0) endCallState(callId);
    return;
  }
  endCallState(callId);
  const peer = call.from === userId ? call.to : call.from;
  sendToUser(peer, { type: 'call', from: userId, callId, kind: 'end' });
}

async function deleteAccount(userId) {
  await removeDatingProfile(userId);
  if (remoteStore) await remoteStore.deleteAccount(userId);
  const sockets = [...(socketsByUser.get(userId) || [])];
  for (const ws of sockets) {
    wsSend(ws, { type: 'account_deleted' });
    try {
      ws.close(4003, 'Account deleted');
    } catch {
      /* ignore */
    }
  }

  pending.delete(userId);
  for (const [recipientId, queue] of [...pending.entries()]) {
    for (const [messageId, entry] of [...queue.entries()]) {
      if (entry.envelope.from === userId) queue.delete(messageId);
    }
    if (queue.size === 0) pending.delete(recipientId);
  }

  for (const [callId, call] of [...calls.entries()]) {
    if (!call.participants.has(userId)) continue;
    callParticipantGone(userId, callId);
  }

  for (const [tokenHash, session] of [...sessions.entries()]) {
    if (session.userId === userId) sessions.delete(tokenHash);
  }

  notifyWatchers(userId, false);
  stmts.remove.run(userId);
}

function validateEnvelope(input, senderId) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  if (input.v !== 1) return null;
  if (typeof input.id !== 'string' || !UUID_RE.test(input.id)) return null;
  if (input.from !== senderId) return null;
  if (typeof input.to !== 'string' || !UUID_RE.test(input.to) || input.to === senderId) return null;
  if (!Number.isSafeInteger(input.sentAt) || input.sentAt <= 0) return null;
  const now = Date.now();
  if (input.sentAt < now - MESSAGE_TTL_MS - 5 * 60 * 1000) return null;
  if (input.sentAt > now + 5 * 60 * 1000) return null;

  const epk = input.epk;
  if (!epk || typeof epk !== 'object' || epk.kty !== 'EC' || epk.crv !== 'P-256') return null;
  if (typeof epk.x !== 'string' || typeof epk.y !== 'string' || !COORD_RE.test(epk.x) || !COORD_RE.test(epk.y)) {
    return null;
  }
  if ('d' in epk) return null;

  const { salt, iv, ct, sig } = input;
  if (typeof salt !== 'string' || salt.length < 16 || salt.length > 64 || !B64_RE.test(salt)) return null;
  if (typeof iv !== 'string' || iv.length < 12 || iv.length > 64 || !B64_RE.test(iv)) return null;
  if (typeof ct !== 'string' || ct.length < 8 || ct.length > 6_000_000 || !B64_RE.test(ct)) return null;
  if (typeof sig !== 'string' || sig.length < 60 || sig.length > 256 || !B64_RE.test(sig)) return null;

  return {
    v: 1,
    id: input.id,
    from: input.from,
    to: input.to,
    sentAt: input.sentAt,
    epk: { kty: 'EC', crv: 'P-256', x: epk.x, y: epk.y },
    salt,
    iv,
    ct,
    sig,
  };
}

async function relayMessage(ws, input) {
  const envelope = validateEnvelope(input, ws.userId);
  if (!envelope) {
    wsSend(ws, { type: 'error', code: 'bad_message', message: 'Message could not be sent.' });
    return Promise.resolve();
  }
  if (!stmts.byId.get(envelope.to)) {
    wsSend(ws, { type: 'error', code: 'no_recipient', id: envelope.id, message: 'This account no longer exists.' });
    return;
  }

  const done = completed.get(envelope.id);
  if (done) {
    if (done.from === envelope.from && done.to === envelope.to) wsSend(ws, { type: 'delivered', id: envelope.id });
    return;
  }

  let queue = pending.get(envelope.to);
  if (!queue) {
    queue = new Map();
    pending.set(envelope.to, queue);
  }
  let queueBytes = 0;
  for (const entry of queue.values()) queueBytes += entry.bytes;
  if (!queue.has(envelope.id) && (queue.size >= MAX_QUEUED_MESSAGES || queueBytes + envelope.ct.length > MAX_QUEUE_BYTES)) {
    wsSend(ws, {
      type: 'error',
      code: 'queue_full',
      id: envelope.id,
      message: 'Recipient is unavailable. Cipher will retry for one hour.',
    });
    return;
  }
  const expiresAt = Date.now() + MESSAGE_TTL_MS;
  if (remoteStore) {
    try {
      await remoteStore.savePending(
        envelope.to,
        envelope.id,
        envelope.from,
        JSON.stringify(envelope),
        envelope.ct.length,
        expiresAt,
      );
    } catch (error) {
      logRemoteError(error);
      wsSend(ws, { type: 'error', code: 'queue_failed', id: envelope.id, message: 'Message could not be sent. Try again.' });
      return;
    }
  }
  queue.set(envelope.id, {
    envelope,
    bytes: envelope.ct.length,
    expiresAt,
  });
  wsSend(ws, { type: 'sent', id: envelope.id });
  sendToUser(envelope.to, { type: 'message', envelope });
}

async function relayDeliveryAck(ws, msg) {
  if (typeof msg.id !== 'string' || typeof msg.from !== 'string') return;
  const queue = pending.get(ws.userId);
  const entry = queue?.get(msg.id);
  if (entry) {
    if (entry.envelope.from !== msg.from) return;
    const expiresAt = Date.now() + MESSAGE_TTL_MS;
    if (remoteStore) {
      try {
        await remoteStore.completePending(ws.userId, msg.id, msg.from);
      } catch (error) {
        logRemoteError(error);
      }
    }
    queue.delete(msg.id);
    if (queue.size === 0) pending.delete(ws.userId);
    completed.set(msg.id, { from: msg.from, to: ws.userId, expiresAt });
    sendToUser(msg.from, { type: 'delivered', id: msg.id });
    return;
  }
  const done = completed.get(msg.id);
  if (done && done.from === msg.from && done.to === ws.userId) {
    sendToUser(msg.from, { type: 'delivered', id: msg.id });
  }
}

function relayReadReceipt(ws, msg) {
  if (typeof msg.to !== 'string' || !UUID_RE.test(msg.to) || !Array.isArray(msg.ids)) return;
  const ids = [...new Set(msg.ids.filter((id) => typeof id === 'string' && id.length >= 8 && id.length <= 64))].slice(0, 200);
  if (ids.length === 0) return;
  sendToUser(msg.to, { type: 'read', from: ws.userId, ids });
}

function handleWatch(ws, msg) {
  if (!Array.isArray(msg.ids)) return;
  clearWatchList(ws);
  for (const id of msg.ids.slice(0, 300)) {
    if (typeof id !== 'string' || !UUID_RE.test(id) || id === ws.userId) continue;
    ws.watch.add(id);
    let set = watchers.get(id);
    if (!set) {
      set = new Set();
      watchers.set(id, set);
    }
    set.add(ws);
    const presence = presenceFor(ws.userId, id);
    if (presence) wsSend(ws, presence);
  }
}

function relayCallSignal(ws, msg) {
  const { callId, kind } = msg;
  if (typeof callId !== 'string' || !UUID_RE.test(callId)) return;
  const base = { type: 'call', from: ws.userId, callId };
  const now = Date.now();

  if (kind === 'group-offer') {
    if (calls.has(callId)) return;
    if (userCall.has(ws.userId)) {
      wsSend(ws, { type: 'call_unavailable', callId, reason: 'busy' });
      return;
    }
    const isLink = msg.link === true;
    const rawList = Array.isArray(msg.participants) ? msg.participants : isLink ? [] : null;
    if (!rawList) return;
    const invitees = [...new Set(rawList)];
    if (invitees.length > 31) return;
    if (!isLink && invitees.length < 1) return;
    if (invitees.some((id) => typeof id !== 'string' || !UUID_RE.test(id) || id === ws.userId)) return;
    let reason = null;
    for (const id of invitees) {
      if (!stmts.byId.get(id) || !isOnline(id)) {
        reason = 'offline';
        break;
      }
      if (userCall.has(id)) {
        reason = 'busy';
        break;
      }
    }
    if (reason) {
      wsSend(ws, { type: 'call_unavailable', callId, reason });
      return;
    }
    const participants = new Set([ws.userId, ...invitees]);
    calls.set(callId, {
      from: ws.userId,
      to: null,
      kind: 'group',
      link: isLink,
      participants,
      joined: new Set([ws.userId]),
      createdAt: now,
      answeredAt: null,
    });
    for (const id of participants) userCall.set(id, callId);
    for (const id of invitees) {
      sendToUser(id, { ...base, kind: 'group-invite', participants: [...participants], joined: [ws.userId] });
    }
    return;
  }

  const call = calls.get(callId);

  // Join a group call through a shared call link. The link is the call ID.
  if (kind === 'link-join') {
    if (!call || call.kind !== 'group' || !call.link) {
      wsSend(ws, { type: 'call_unavailable', callId, reason: 'no_call' });
      return;
    }
    if (call.participants.has(ws.userId)) {
      if (!call.joined.has(ws.userId)) {
        wsSend(ws, { type: 'call', from: call.from, callId, kind: 'group-invite', participants: [...call.participants], joined: [...call.joined], link: true });
      }
      return;
    }
    if (userCall.has(ws.userId) && userCall.get(ws.userId) !== callId) {
      wsSend(ws, { type: 'call_unavailable', callId, reason: 'busy' });
      return;
    }
    if (call.joined.size >= 32 || call.participants.size >= 32) {
      wsSend(ws, { type: 'call_unavailable', callId, reason: 'full' });
      return;
    }
    call.participants.add(ws.userId);
    userCall.set(ws.userId, callId);
    wsSend(ws, { type: 'call', from: call.from, callId, kind: 'group-invite', participants: [...call.participants], joined: [...call.joined], link: true });
    return;
  }

  if (kind === 'offer') {
    if (typeof msg.sdp !== 'string' || msg.sdp.length < 20 || msg.sdp.length > 30_000) return;
    if (call) {
      if (call.kind !== 'group') return;
      if (typeof msg.to !== 'string' || msg.to === ws.userId) return;
      if (!call.joined.has(ws.userId) || !call.joined.has(msg.to)) return;
      sendToUser(msg.to, { ...base, kind: 'offer', sdp: msg.sdp });
      return;
    }
    const to = msg.to;
    if (typeof to !== 'string' || !UUID_RE.test(to) || to === ws.userId) return;
    if (userCall.has(ws.userId) || userCall.has(to)) {
      wsSend(ws, { type: 'call_unavailable', callId, reason: 'busy' });
      return;
    }
    if (!isOnline(to) || !stmts.byId.get(to)) {
      wsSend(ws, { type: 'call_unavailable', callId, reason: 'offline' });
      return;
    }
    calls.set(callId, {
      from: ws.userId,
      to,
      kind: 'direct',
      participants: new Set([ws.userId, to]),
      joined: new Set([ws.userId, to]),
      createdAt: now,
      answeredAt: null,
    });
    userCall.set(ws.userId, callId);
    userCall.set(to, callId);
    sendToUser(to, { ...base, kind: 'offer', sdp: msg.sdp });
    return;
  }

  if (!call) return;
  if (!call.participants.has(ws.userId)) return;

  // Add more people to a running group call.
  if (kind === 'invite-add') {
    if (call.kind !== 'group' || !call.joined.has(ws.userId) || !Array.isArray(msg.participants)) return;
    const ids = [...new Set(msg.participants)].filter(
      (id) => typeof id === 'string' && UUID_RE.test(id) && !call.participants.has(id),
    );
    if (!ids.length) return;
    if (call.participants.size + ids.length > 32) {
      wsSend(ws, { type: 'error', code: 'invite_failed', message: 'A group call can have up to 32 people.' });
      return;
    }
    let reason = null;
    for (const id of ids) {
      if (!stmts.byId.get(id) || !isOnline(id)) {
        reason = 'offline';
        break;
      }
      if (userCall.has(id)) {
        reason = 'busy';
        break;
      }
    }
    if (reason) {
      wsSend(ws, {
        type: 'error',
        code: 'invite_failed',
        message: `Someone you chose is ${reason === 'busy' ? 'on another call' : 'offline'}.`,
      });
      return;
    }
    for (const id of ids) {
      call.participants.add(id);
      userCall.set(id, callId);
      sendToUser(id, {
        type: 'call',
        from: ws.userId,
        callId,
        kind: 'group-invite',
        participants: [...call.participants],
        joined: [...call.joined],
      });
    }
    for (const id of call.joined) {
      sendToUser(id, {
        type: 'call',
        from: ws.userId,
        callId,
        kind: 'participants-updated',
        participants: [...call.participants],
        joined: [...call.joined],
      });
    }
    return;
  }

  // Recording consent signals stay inside the active call. No recording data
  // passes through the relay; only request, answer, start, and stop notices.
  if (kind === 'record-request' || kind === 'record-response' || kind === 'record-start' || kind === 'record-stop') {
    if (!call.joined.has(ws.userId)) return;
    const targets = [];
    const hasTarget = typeof msg.to === 'string' && msg.to.length > 0;
    if (hasTarget) {
      if (call.participants.has(msg.to) && msg.to !== ws.userId) targets.push(msg.to);
    } else if (kind !== 'record-response') {
      for (const id of call.joined) {
        if (id !== ws.userId) targets.push(id);
      }
    }
    for (const id of targets) {
      const payload = { ...base, kind };
      if (kind === 'record-response') payload.allow = msg.allow === true;
      sendToUser(id, payload);
    }
    return;
  }

  const isGroup = call.kind === 'group';
  const pickPeer = () => {
    if (typeof msg.to === 'string' && call.participants.has(msg.to) && msg.to !== ws.userId) return msg.to;
    if (isGroup) return call.from;
    return ws.userId === call.from ? call.to : call.from;
  };

  if (isGroup && kind === 'join') {
    if (!call.joined.has(ws.userId)) {
      call.joined.add(ws.userId);
      for (const id of call.joined) {
        sendToUser(id, {
          ...base,
          kind: 'participant-joined',
          joined: [...call.joined],
          participants: [...call.participants],
        });
      }
    }
    return;
  }

  if (kind === 'answer') {
    if (typeof msg.sdp !== 'string' || msg.sdp.length < 20 || msg.sdp.length > 30_000) return;
    const peer = pickPeer();
    if (isGroup && !(call.joined.has(ws.userId) && call.joined.has(peer))) return;
    if (!isGroup) call.answeredAt = now;
    sendToUser(peer, { ...base, kind: 'answer', sdp: msg.sdp });
    return;
  }

  if (kind === 'ice') {
    if (!msg.candidate || typeof msg.candidate !== 'object' || Array.isArray(msg.candidate)) return;
    let serialized;
    try {
      serialized = JSON.stringify(msg.candidate);
    } catch {
      return;
    }
    if (serialized.length > 5000) return;
    const peer = pickPeer();
    if (isGroup && !(call.joined.has(ws.userId) && call.joined.has(peer))) return;
    sendToUser(peer, { ...base, kind: 'ice', candidate: JSON.parse(serialized) });
    return;
  }

  if (kind === 'busy') {
    if (isGroup) return;
    const peer = pickPeer();
    endCallState(callId);
    sendToUser(peer, { ...base, kind: 'busy' });
    return;
  }

  if (kind === 'decline') {
    if (isGroup) {
      if (call.joined.has(ws.userId)) return;
      call.participants.delete(ws.userId);
      if (userCall.get(ws.userId) === callId) userCall.delete(ws.userId);
      for (const id of call.joined) sendToUser(id, { ...base, kind: 'decline' });
      return;
    }
    const peer = pickPeer();
    endCallState(callId);
    sendToUser(peer, { ...base, kind: 'decline' });
    return;
  }

  if (kind === 'end') {
    if (isGroup) {
      if (ws.userId === call.from) {
        const targets = new Set([...call.participants, ...call.joined]);
        endCallState(callId);
        for (const id of targets) sendToUser(id, { ...base, kind: 'end' });
        return;
      }
      const wasJoined = call.joined.has(ws.userId);
      call.joined.delete(ws.userId);
      call.participants.delete(ws.userId);
      if (userCall.get(ws.userId) === callId) userCall.delete(ws.userId);
      if (!wasJoined) {
        sendToUser(call.from, { ...base, kind: 'decline' });
        return;
      }
      for (const id of call.joined) sendToUser(id, { ...base, kind: 'participant-left' });
      if (call.joined.size === 0) endCallState(callId);
      return;
    }
    const peer = pickPeer();
    endCallState(callId);
    sendToUser(peer, { ...base, kind: 'end' });
  }
}

function handleCallSignal(ws, msg) {
  relayCallSignal(ws, msg);
}

async function onSocketMessage(ws, data, isBinary) {
  if (isBinary) {
    ws.close(1003, 'Text frames only');
    return;
  }
  let msg;
  try {
    msg = JSON.parse(data.toString('utf8'));
  } catch {
    ws.close(1003, 'Invalid frame');
    return;
  }
  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || typeof msg.type !== 'string') {
    ws.close(1003, 'Invalid frame');
    return;
  }

  if (!ws.authed) {
    if (msg.type !== 'auth') {
      ws.close(4001, 'Authenticate first');
      return;
    }
    const auth = getSessionFromToken(msg.token);
    if (!auth) {
      wsSend(ws, { type: 'error', code: 'unauthorized', message: 'Session expired.' });
      ws.close(4001, 'Unauthorized');
      return;
    }
    clearTimeout(ws.authTimer);
    ws.authed = true;
    ws.userId = auth.userId;
    ws.sessionHash = auth.tokenHash;

    const wasOffline = !socketsByUser.has(ws.userId);
    let set = socketsByUser.get(ws.userId);
    if (!set) {
      set = new Set();
      socketsByUser.set(ws.userId, set);
    }
    set.add(ws);
    wsSend(ws, { type: 'ready' });

    const queue = pending.get(ws.userId);
    if (queue) {
      const now = Date.now();
      for (const [id, entry] of [...queue.entries()]) {
        if (entry.expiresAt <= now) queue.delete(id);
        else wsSend(ws, { type: 'message', envelope: entry.envelope, queued: true });
      }
      if (queue.size === 0) pending.delete(ws.userId);
    }
    if (wasOffline) notifyWatchers(ws.userId, true);
    return;
  }

  const now = Date.now();
  if (now > ws.rateResetAt) {
    ws.rateResetAt = now + 60_000;
    ws.rateCount = 0;
  }
  ws.rateCount += 1;
  if (ws.rateCount > 600) {
    if (!ws.rateWarned) {
      ws.rateWarned = true;
      wsSend(ws, { type: 'error', code: 'rate_limited', message: 'Slow down.' });
    }
    return;
  }

  switch (msg.type) {
    case 'message':
      await relayMessage(ws, msg.envelope);
      break;
    case 'delivery_ack':
      await relayDeliveryAck(ws, msg);
      break;
    case 'read':
      relayReadReceipt(ws, msg);
      break;
    case 'watch':
      handleWatch(ws, msg);
      break;
    case 'call':
      handleCallSignal(ws, msg);
      break;
    case 'ping':
      wsSend(ws, { type: 'pong' });
      break;
    default:
      break;
  }
}

function onSocketClose(ws) {
  clearTimeout(ws.authTimer);
  clearWatchList(ws);
  if (!ws.userId) return;
  const set = socketsByUser.get(ws.userId);
  if (!set) return;
  set.delete(ws);
  if (set.size > 0) return;
  socketsByUser.delete(ws.userId);

  notifyWatchers(ws.userId, false);
  const callId = userCall.get(ws.userId);
  if (callId) callParticipantGone(ws.userId, callId);
}

wss.on('connection', (ws) => {
  ws.authed = false;
  ws.userId = null;
  ws.sessionHash = null;
  ws.watch = new Set();
  ws.rateCount = 0;
  ws.rateResetAt = 0;
  ws.rateWarned = false;
  ws.authTimer = setTimeout(() => {
    if (!ws.authed) ws.close(4001, 'Authentication timeout');
  }, 8000);
  // Run frame handling one at a time so storage writes keep message order.
  ws.chain = Promise.resolve();
  ws.on('message', (data, isBinary) => {
    ws.chain = ws.chain
      .then(() => onSocketMessage(ws, data, isBinary))
      .catch((error) => {
        console.error('[cipher] websocket message failed:', error?.message || 'unknown error');
      });
  });
  ws.on('close', () => onSocketClose(ws));
  ws.on('error', () => {
    try {
      ws.terminate();
    } catch {
      /* ignore */
    }
  });
});

// ---------- HTTP API ----------

async function handleRegister(req, res) {
  requireJsonPost(req);
  const ip = clientIp(req);
  enforceRate(`register-ip:${ip}`, 30, 15 * 60 * 1000);
  const body = await readJsonBody(req);
  const email = normalizeEmail(body.email);
  if (!email) throw new HttpError(400, 'Enter a valid email address.', 'bad_email');
  const password = body.password;
  if (typeof password !== 'string' || password.length < 4 || password.length > 128) {
    throw new HttpError(400, 'Password must be 4 to 128 characters.', 'bad_password');
  }
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    throw new HttpError(400, 'Password must include at least one letter and one number.', 'bad_password');
  }
  const publicBundle = validatePublicBundle(body.publicBundle);
  if (!publicBundle) throw new HttpError(400, 'Your encryption keys could not be registered.', 'bad_keys');
  const username = normalizeUsername(body.username);
  if (!username) {
    throw new HttpError(400, 'Choose a username with 3 to 20 letters, numbers, or underscores.', 'bad_username');
  }
  const usernameKey = username.toLowerCase();
  if (stmts.byUsername.get(usernameKey)) {
    throw new HttpError(409, 'That username is taken. Try another.', 'username_taken');
  }

  const emailHmac = hmacEmail(email);
  if (stmts.byEmail.get(emailHmac)) {
    throw new HttpError(409, 'An account already exists for this email. Sign in or use another email.', 'email_taken');
  }
  enforceRate(`register-email:${emailHmac}`, 6, 15 * 60 * 1000);

  const id = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  const wipeToken = crypto.randomBytes(32).toString('base64url');
  const wipeHash = sha256(wipeToken);

  const accountRow = {
    id,
    email_hmac: emailHmac,
    password_hash: passwordHash,
    enc_jwk: JSON.stringify(publicBundle.enc),
    sign_jwk: JSON.stringify(publicBundle.sign),
    wipe_hash: wipeHash,
    username,
    username_key: usernameKey,
  };
  try {
    if (remoteStore) await remoteStore.insertAccount(accountRow);
    stmts.insert.run(
      id,
      emailHmac,
      passwordHash,
      accountRow.enc_jwk,
      accountRow.sign_jwk,
      wipeHash,
      username,
      usernameKey,
    );
  } catch (error) {
    if (remoteStore) await remoteStore.deleteAccount(id).catch(() => {});
    const message = String(error?.message || '').toLowerCase();
    const constraint = String(error?.constraint || '').toLowerCase();
    if (error?.code === '23505' || message.includes('unique')) {
      if (constraint.includes('username') || message.includes('username')) throw new HttpError(409, 'That username is taken. Try another.', 'username_taken');
      throw new HttpError(409, 'An account already exists for this email. Sign in or use another email.', 'email_taken');
    }
    throw error;
  }

  const token = createSession(id);
  sendJson(res, 201, { token, user: { id, username, publicBundle } }, {
    'Set-Cookie': wipeCookie(req, wipeToken),
  });
}

async function handleLogin(req, res) {
  requireJsonPost(req);
  const ip = clientIp(req);
  enforceRate(`login-ip:${ip}`, 120, 15 * 60 * 1000);
  const body = await readJsonBody(req);
  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' && body.password.length <= 512 ? body.password : '';
  const emailHmac = email ? hmacEmail(email) : null;
  if (emailHmac) enforceRate(`login-email:${emailHmac}`, 20, 15 * 60 * 1000);

  const account = emailHmac ? stmts.byEmail.get(emailHmac) : null;
  const ok = await verifyPassword(password, account ? account.password_hash : DUMMY_HASH);
  if (!account || !email || !ok) {
    throw new HttpError(401, 'Email or password is not correct.', 'bad_credentials');
  }

  const token = createSession(account.id);
  sendJson(res, 200, {
    token,
    user: { id: account.id, username: usernameFromRow(account), publicBundle: bundleFromRow(account) },
  });
}

async function handleLookup(req, res, auth) {
  requireMethod(req, 'POST');
  if (!sameOrigin(req)) throw new HttpError(403, 'Cross-origin request refused.', 'bad_origin');
  enforceRate(`lookup-session:${auth.tokenHash}`, 40, 60 * 1000);
  enforceRate(`lookup-ip:${clientIp(req)}`, 120, 60 * 1000);
  const body = await readJsonBody(req);
  let account;
  if (body.email === undefined && typeof body.username === 'string') {
    const username = normalizeUsername(body.username);
    if (!username) throw new HttpError(400, 'Enter a username with 3 to 20 letters, numbers, or underscores.', 'bad_username');
    account = stmts.byUsername.get(username.toLowerCase());
  } else {
    const email = normalizeEmail(body.email);
    if (!email) throw new HttpError(400, 'Enter a valid email address.', 'bad_email');
    account = stmts.byEmail.get(hmacEmail(email));
  }
  if (!account) throw new HttpError(404, 'No Cipher account matches that email or username.', 'not_found');
  sendJson(res, 200, { id: account.id, username: usernameFromRow(account), publicBundle: bundleFromRow(account) });
}

async function handleUserBundle(req, res, auth, userId) {
  requireMethod(req, 'GET');
  enforceRate(`bundle-session:${auth.tokenHash}`, 240, 60 * 1000);
  if (!UUID_RE.test(userId)) throw new HttpError(404, 'Account not found.', 'not_found');
  const account = stmts.byId.get(userId);
  if (!account) throw new HttpError(404, 'Account not found.', 'not_found');
  sendJson(res, 200, { id: account.id, username: usernameFromRow(account), publicBundle: bundleFromRow(account) });
}

async function handleWipe(req, res) {
  requireJsonPost(req);
  enforceRate(`wipe-ip:${clientIp(req)}`, 30, 60 * 60 * 1000);
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies.cipher_wipe;
  if (typeof token !== 'string' || token.length < 32 || token.length > 128) {
    throw new HttpError(403, 'This device has no wipe link. Sign in on the original device to erase the account.', 'no_wipe_link');
  }
  const account = stmts.byWipe.get(sha256(token));
  if (!account) {
    res.setHeader('Set-Cookie', wipeCookie(req, '', true));
    throw new HttpError(403, 'This account was already erased or the wipe link is not valid.', 'no_wipe_link');
  }
  await deleteAccount(account.id);
  res.setHeader('Set-Cookie', wipeCookie(req, '', true));
  res.writeHead(204);
  res.end();
}

// ---------- Cipher Dating ----------

function cleanDatingText(value, max) {
  return Array.from(
    String(value ?? '')
      .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '')
      .replace(/\s+/g, ' ')
      .trim(),
  )
    .slice(0, max)
    .join('');
}

const DATING_REVIEW_ENABLED = DATING_ADMIN_USERNAMES.size > 0;

// "want to meet" uses plural words (women, men, everyone), while a profile
// gender uses woman, man, nonbinary, or other.
function datingLikesGender(lookingFor, gender) {
  if (lookingFor === 'everyone') return true;
  if (lookingFor === 'women') return gender === 'woman';
  if (lookingFor === 'men') return gender === 'man';
  return false;
}

// Both people must want to meet the other person's gender.
function datingCompatible(a, b) {
  if (!a || !b) return false;
  return datingLikesGender(a.lookingFor, b.gender) && datingLikesGender(b.lookingFor, a.gender);
}

function isDatingAdmin(userId) {
  const account = stmts.byId.get(userId);
  return Boolean(account && DATING_ADMIN_USERNAMES.has(usernameFromRow(account).toLowerCase()));
}

function datingProfilePayload(profile) {
  const account = profile ? stmts.byId.get(profile.id) : null;
  if (!profile || !account) return null;
  return {
    id: profile.id,
    username: usernameFromRow(account),
    name: profile.name,
    age: profile.age,
    gender: profile.gender,
    lookingFor: profile.lookingFor,
    bio: profile.bio,
    photo: profile.photo,
    location: profile.location || '',
    status: profile.status || 'approved',
    updatedAt: profile.updatedAt,
  };
}

async function saveDatingProfile(profile) {
  datingProfiles.set(profile.id, profile);
  if (remoteStore) {
    try {
      await remoteStore.saveDatingProfile(profile);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.upsertProfile.run(
    profile.id,
    profile.name,
    profile.age,
    profile.gender,
    profile.lookingFor,
    profile.bio,
    profile.photo,
    profile.location || '',
    profile.status || 'approved',
    profile.updatedAt,
  );
}

async function removeDatingProfile(userId) {
  datingProfiles.delete(userId);
  for (const [key, swipe] of [...datingSwipes.entries()]) {
    if (swipe.from === userId || swipe.to === userId) datingSwipes.delete(key);
  }
  for (const [key, request] of [...datingRequests.entries()]) {
    if (request.from === userId || request.to === userId) datingRequests.delete(key);
  }
  for (const [key, report] of [...datingReports.entries()]) {
    if (report.from === userId || report.to === userId) datingReports.delete(key);
  }
  if (remoteStore) {
    try {
      await remoteStore.deleteDatingProfile(userId);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.removeProfile.run(userId);
  datingStmts.removeSwipesFor.run(userId, userId);
  datingStmts.removeRequestsFor.run(userId, userId);
  datingStmts.removeReportsFor.run(userId, userId);
}

async function saveDatingSwipe(swipe) {
  datingSwipes.set(`${swipe.from}>${swipe.to}`, swipe);
  if (remoteStore) {
    try {
      await remoteStore.saveDatingSwipe(swipe);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.upsertSwipe.run(swipe.from, swipe.to, swipe.liked ? 1 : 0, swipe.createdAt);
}

async function removeDatingSwipe(from, to) {
  datingSwipes.delete(`${from}>${to}`);
  if (remoteStore) {
    try {
      await remoteStore.deleteDatingSwipe(from, to);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.removeSwipe.run(from, to);
}

function datingMatchesFor(userId) {
  const matches = [];
  for (const swipe of datingSwipes.values()) {
    if (swipe.from !== userId || !swipe.liked) continue;
    const back = datingSwipes.get(`${swipe.to}>${userId}`);
    if (!back || !back.liked) continue;
    const other = datingProfiles.get(swipe.to);
    const account = stmts.byId.get(swipe.to);
    if (!other || !account) continue;
    matches.push({
      id: other.id,
      username: usernameFromRow(account),
      name: other.name,
      photo: other.photo,
      matchedAt: Math.max(swipe.createdAt, back.createdAt),
    });
  }
  matches.sort((a, b) => b.matchedAt - a.matchedAt);
  return matches;
}

async function handleDatingProfile(req, res, auth) {
  if (req.method === 'GET') {
    requireMethod(req, 'GET');
    enforceRate(`dating-profile-get:${auth.tokenHash}`, 120, 60 * 1000);
    sendJson(res, 200, {
      profile: datingProfilePayload(datingProfiles.get(auth.userId)),
      isAdmin: isDatingAdmin(auth.userId),
      reviewEnabled: DATING_REVIEW_ENABLED,
    });
    return;
  }
  if (req.method === 'DELETE') {
    if (!sameOrigin(req)) throw new HttpError(403, 'Cross-origin request refused.', 'bad_origin');
    enforceRate(`dating-profile-delete:${auth.tokenHash}`, 20, 60 * 1000);
    await removeDatingProfile(auth.userId);
    sendJson(res, 200, { ok: true });
    return;
  }
  requireJsonPost(req);
  enforceRate(`dating-profile-save:${auth.tokenHash}`, 60, 60 * 1000);
  const body = await readJsonBody(req, 600_000);
  const name = cleanDatingText(body.name, 40);
  if (!name) throw new HttpError(400, 'Enter your name or nickname.', 'bad_dating');
  const age = Number(body.age);
  if (!Number.isInteger(age) || age < DATING_MIN_AGE || age > DATING_MAX_AGE) {
    throw new HttpError(400, `Enter your age from ${DATING_MIN_AGE} to ${DATING_MAX_AGE}.`, 'bad_dating');
  }
  const gender = typeof body.gender === 'string' && DATING_GENDERS.has(body.gender) ? body.gender : null;
  if (!gender) throw new HttpError(400, 'Choose who you are.', 'bad_dating');
  const lookingFor = typeof body.lookingFor === 'string' && DATING_LOOKING.has(body.lookingFor) ? body.lookingFor : null;
  if (!lookingFor) throw new HttpError(400, 'Choose who you want to meet.', 'bad_dating');
  const bio = cleanDatingText(body.bio, 300);
  const location = cleanDatingText(body.location, 60);
  const photo = typeof body.photo === 'string' ? body.photo : '';
  if (photo !== '' && (!DATING_PHOTO_RE.test(photo) || photo.length > MAX_DATING_PHOTO_CHARS)) {
    throw new HttpError(400, 'Use a small PNG, JPEG, or WebP photo.', 'bad_dating');
  }
  // When ADMIN_USERNAMES is set, new and edited profiles wait for admin review.
  const status = isDatingAdmin(auth.userId) || !DATING_REVIEW_ENABLED ? 'approved' : 'pending';
  const profile = { id: auth.userId, name, age, gender, lookingFor, bio, photo, location, status, updatedAt: Date.now() };
  await saveDatingProfile(profile);
  sendJson(res, 200, { profile: datingProfilePayload(profile) });
}

async function handleDatingCandidates(req, res, auth) {
  requireMethod(req, 'GET');
  enforceRate(`dating-candidates:${auth.tokenHash}`, 120, 60 * 1000);
  const me = datingProfiles.get(auth.userId);
  if (!me) {
    sendJson(res, 200, { profiles: [], matches: [], requests: [] });
    return;
  }
  const profiles = [];
  for (const profile of datingProfiles.values()) {
    if (profile.id === auth.userId) continue;
    if ((profile.status || 'approved') !== 'approved') continue;
    if (!stmts.byId.get(profile.id)) continue;
    if (!datingCompatible(me, profile)) continue;
    if (datingSwipes.has(`${auth.userId}>${profile.id}`)) continue;
    if (datingRequests.has(`${profile.id}>${auth.userId}`)) continue;
    const payload = datingProfilePayload(profile);
    if (payload) profiles.push(payload);
  }
  for (let i = profiles.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(i + 1);
    [profiles[i], profiles[j]] = [profiles[j], profiles[i]];
  }
  const requests = [];
  for (const request of datingRequests.values()) {
    if (request.to !== auth.userId) continue;
    const sender = datingProfiles.get(request.from);
    if (!sender || (sender.status || 'approved') !== 'approved') continue;
    if (!datingCompatible(me, sender)) continue;
    const payload = datingProfilePayload(sender);
    if (payload) requests.push({ ...payload, requestedAt: request.createdAt });
  }
  requests.sort((a, b) => b.requestedAt - a.requestedAt);
  sendJson(res, 200, { profiles: profiles.slice(0, 30), matches: datingMatchesFor(auth.userId), requests });
}

async function handleDatingSwipe(req, res, auth) {
  requireJsonPost(req);
  enforceRate(`dating-swipe:${auth.tokenHash}`, 600, 60 * 1000);
  const body = await readJsonBody(req);
  const targetId = typeof body.targetId === 'string' && UUID_RE.test(body.targetId) ? body.targetId : null;
  if (!targetId || targetId === auth.userId) throw new HttpError(400, 'Choose a profile first.', 'bad_dating');
  const liked = body.liked === true;
  const me = datingProfiles.get(auth.userId);
  if (!me) throw new HttpError(400, 'Create your dating profile first.', 'no_dating_profile');
  if ((me.status || 'approved') !== 'approved') {
    throw new HttpError(403, 'Your profile is waiting for review.', 'profile_pending');
  }
  if (datingRequests.has(`${auth.userId}>${targetId}`)) {
    throw new HttpError(409, 'You already sent a chat request to this profile.', 'already_responded');
  }
  const target = datingProfiles.get(targetId);
  if (!target || !stmts.byId.get(targetId) || (target.status || 'approved') !== 'approved') {
    throw new HttpError(404, 'This profile is no longer available.', 'not_found');
  }
  if (!datingCompatible(me, target)) {
    throw new HttpError(400, 'This profile does not match your preferences.', 'not_compatible');
  }
  const swipe = { from: auth.userId, to: targetId, liked, createdAt: Date.now() };
  await saveDatingSwipe(swipe);
  const back = datingSwipes.get(`${targetId}>${auth.userId}`);
  let match = null;
  if (liked && back && back.liked) {
    match = {
      id: target.id,
      username: usernameFromRow(stmts.byId.get(targetId)),
      name: target.name,
      photo: target.photo,
      matchedAt: Math.max(swipe.createdAt, back.createdAt),
    };
  }
  sendJson(res, 200, { matched: Boolean(match), match });
}

async function handleDatingUnmatch(req, res, auth) {
  requireJsonPost(req);
  enforceRate(`dating-unmatch:${auth.tokenHash}`, 120, 60 * 1000);
  const body = await readJsonBody(req);
  const targetId = typeof body.targetId === 'string' && UUID_RE.test(body.targetId) ? body.targetId : null;
  if (!targetId) throw new HttpError(400, 'Choose a match first.', 'bad_dating');
  await removeDatingSwipe(auth.userId, targetId);
  await removeDatingSwipe(targetId, auth.userId);
  sendJson(res, 200, { ok: true });
}

async function saveDatingRequest(request) {
  datingRequests.set(`${request.from}>${request.to}`, request);
  if (remoteStore) {
    try {
      await remoteStore.saveDatingRequest(request);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.upsertRequest.run(request.from, request.to, request.createdAt);
}

async function removeDatingRequest(from, to) {
  datingRequests.delete(`${from}>${to}`);
  if (remoteStore) {
    try {
      await remoteStore.deleteDatingRequest(from, to);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.removeRequest.run(from, to);
}

function datingMatchPayload(target, matchedAt) {
  const account = stmts.byId.get(target.id);
  if (!account) return null;
  return {
    id: target.id,
    username: usernameFromRow(account),
    name: target.name,
    photo: target.photo,
    matchedAt,
  };
}

// A chat request works like a hidden Like. If the other person also sent a
// request, the two become a match at once.
async function handleDatingRequest(req, res, auth) {
  requireJsonPost(req);
  enforceRate(`dating-request:${auth.tokenHash}`, 120, 60 * 1000);
  const body = await readJsonBody(req);
  const targetId = typeof body.targetId === 'string' && UUID_RE.test(body.targetId) ? body.targetId : null;
  if (!targetId || targetId === auth.userId) throw new HttpError(400, 'Choose a profile first.', 'bad_dating');
  const me = datingProfiles.get(auth.userId);
  if (!me) throw new HttpError(400, 'Create your dating profile first.', 'no_dating_profile');
  if ((me.status || 'approved') !== 'approved') throw new HttpError(403, 'Your profile is waiting for review.', 'profile_pending');
  const target = datingProfiles.get(targetId);
  if (!target || !stmts.byId.get(targetId) || (target.status || 'approved') !== 'approved') {
    throw new HttpError(404, 'This profile is no longer available.', 'not_found');
  }
  if (!datingCompatible(me, target)) {
    throw new HttpError(400, 'This profile does not match your preferences.', 'not_compatible');
  }
  if (datingSwipes.has(`${auth.userId}>${targetId}`)) {
    throw new HttpError(409, 'You already responded to this profile.', 'already_responded');
  }
  const now = Date.now();
  const reverse = datingRequests.get(`${targetId}>${auth.userId}`);
  if (reverse) {
    await saveDatingSwipe({ from: auth.userId, to: targetId, liked: true, createdAt: now });
    await saveDatingSwipe({ from: targetId, to: auth.userId, liked: true, createdAt: now });
    await removeDatingRequest(targetId, auth.userId);
    await removeDatingRequest(auth.userId, targetId);
    sendJson(res, 200, { requested: true, matched: true, match: datingMatchPayload(target, now) });
    return;
  }
  await saveDatingSwipe({ from: auth.userId, to: targetId, liked: false, createdAt: now });
  await saveDatingRequest({ from: auth.userId, to: targetId, createdAt: now });
  sendJson(res, 200, { requested: true, matched: false, match: null });
}

async function handleDatingRequestRespond(req, res, auth) {
  requireJsonPost(req);
  enforceRate(`dating-request-respond:${auth.tokenHash}`, 240, 60 * 1000);
  const body = await readJsonBody(req);
  const fromId = typeof body.fromId === 'string' && UUID_RE.test(body.fromId) ? body.fromId : null;
  const accept = body.accept === true;
  if (!fromId || fromId === auth.userId) throw new HttpError(400, 'Choose a request first.', 'bad_dating');
  if (!datingRequests.has(`${fromId}>${auth.userId}`)) throw new HttpError(404, 'This request is no longer there.', 'not_found');
  const sender = datingProfiles.get(fromId);
  if (!sender || (sender.status || 'approved') !== 'approved') throw new HttpError(404, 'This profile is no longer available.', 'not_found');
  const me = datingProfiles.get(auth.userId);
  if (!datingCompatible(me, sender)) throw new HttpError(404, 'This request is no longer there.', 'not_found');
  const now = Date.now();
  await removeDatingRequest(fromId, auth.userId);
  if (accept) {
    await saveDatingSwipe({ from: fromId, to: auth.userId, liked: true, createdAt: now });
    await saveDatingSwipe({ from: auth.userId, to: fromId, liked: true, createdAt: now });
    await removeDatingRequest(auth.userId, fromId);
    sendJson(res, 200, { ok: true, matched: true, match: datingMatchPayload(sender, now) });
    return;
  }
  await saveDatingSwipe({ from: auth.userId, to: fromId, liked: false, createdAt: now });
  sendJson(res, 200, { ok: true, matched: false, match: null });
}

async function saveDatingReport(report) {
  datingReports.set(`${report.from}>${report.to}`, report);
  if (remoteStore) {
    try {
      await remoteStore.saveDatingReport(report);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.upsertReport.run(report.from, report.to, report.reason || '', report.createdAt);
}

async function removeDatingReportsForTarget(targetId) {
  for (const [key, report] of [...datingReports.entries()]) {
    if (report.to === targetId) datingReports.delete(key);
  }
  if (remoteStore) {
    try {
      await remoteStore.deleteDatingReportsForTarget(targetId);
    } catch (error) {
      logRemoteError(error);
    }
  }
  datingStmts.removeReportsForTarget.run(targetId);
}

async function handleDatingReport(req, res, auth) {
  requireJsonPost(req);
  enforceRate(`dating-report:${auth.tokenHash}`, 60, 60 * 1000);
  const body = await readJsonBody(req);
  const targetId = typeof body.targetId === 'string' && UUID_RE.test(body.targetId) ? body.targetId : null;
  const reason = cleanDatingText(body.reason, 200);
  if (!targetId || targetId === auth.userId) throw new HttpError(400, 'Choose a profile first.', 'bad_dating');
  const me = datingProfiles.get(auth.userId);
  if (!me) throw new HttpError(400, 'Create your dating profile first.', 'no_dating_profile');
  const target = datingProfiles.get(targetId);
  if (!target || !stmts.byId.get(targetId)) throw new HttpError(404, 'This profile is no longer available.', 'not_found');
  await saveDatingReport({ from: auth.userId, to: targetId, reason, createdAt: Date.now() });
  sendJson(res, 200, { ok: true });
}

async function handleDatingAdminProfiles(req, res, auth) {
  requireMethod(req, 'GET');
  if (!isDatingAdmin(auth.userId)) throw new HttpError(403, 'Only dating admins can review profiles.', 'forbidden');
  enforceRate(`dating-admin-list:${auth.tokenHash}`, 120, 60 * 1000);
  const profiles = [];
  for (const profile of datingProfiles.values()) {
    const payload = datingProfilePayload(profile);
    if (!payload) continue;
    const reports = [];
    for (const report of datingReports.values()) {
      if (report.to !== profile.id) continue;
      const account = stmts.byId.get(report.from);
      reports.push({
        fromUsername: account ? usernameFromRow(account) : 'deleted user',
        reason: report.reason || '',
        createdAt: report.createdAt,
      });
    }
    reports.sort((a, b) => b.createdAt - a.createdAt);
    payload.reports = reports;
    profiles.push(payload);
  }
  profiles.sort((a, b) => {
    if (a.reports.length !== b.reports.length) return b.reports.length - a.reports.length;
    const ap = a.status === 'pending' ? 1 : 0;
    const bp = b.status === 'pending' ? 1 : 0;
    if (ap !== bp) return bp - ap;
    return b.updatedAt - a.updatedAt;
  });
  sendJson(res, 200, { profiles, reviewEnabled: DATING_REVIEW_ENABLED });
}

async function handleDatingAdminReview(req, res, auth) {
  requireJsonPost(req);
  if (!isDatingAdmin(auth.userId)) throw new HttpError(403, 'Only dating admins can review profiles.', 'forbidden');
  enforceRate(`dating-admin-review:${auth.tokenHash}`, 300, 60 * 1000);
  const body = await readJsonBody(req);
  const userId = typeof body.userId === 'string' && UUID_RE.test(body.userId) ? body.userId : null;
  const action = body.action;
  if (!userId || (action !== 'approve' && action !== 'reject')) throw new HttpError(400, 'Choose a profile and an action.', 'bad_dating');
  const profile = datingProfiles.get(userId);
  if (!profile) throw new HttpError(404, 'This profile is no longer there.', 'not_found');
  profile.status = action === 'approve' ? 'approved' : 'rejected';
  await saveDatingProfile(profile);
  // An admin decision also clears the reports on this profile.
  await removeDatingReportsForTarget(userId);
  sendJson(res, 200, { profile: datingProfilePayload(profile) });
}

// ---------- Groups (admin-only posting) ----------

function cleanGroupName(value) {
  return Array.from(
    String(value ?? '')
      .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '')
      .replace(/\s+/g, ' ')
      .trim(),
  )
    .slice(0, MAX_GROUP_NAME)
    .join('');
}

function groupPayload(group) {
  return {
    id: group.id,
    name: group.name,
    members: group.members,
    admins: group.admins,
    adminOnly: group.adminOnly,
    createdBy: group.createdBy,
    createdAt: group.createdAt,
  };
}

function parseGroupMembers(value) {
  if (!Array.isArray(value)) return null;
  const ids = [...new Set(value.filter((id) => typeof id === 'string' && UUID_RE.test(id)))].slice(0, MAX_GROUP_MEMBERS);
  if (ids.some((id) => !stmts.byId.get(id))) return null;
  return ids;
}

async function saveGroup(group) {
  groups.set(group.id, group);
  if (remoteStore) {
    try {
      await remoteStore.saveGroup(group);
    } catch (error) {
      logRemoteError(error);
    }
  }
  groupStmts.insert.run(
    group.id,
    group.name,
    JSON.stringify(group.members),
    JSON.stringify(group.admins),
    group.adminOnly ? 1 : 0,
    group.createdBy,
    group.createdAt,
  );
}

async function handleCreateGroup(req, res, auth) {
  requireJsonPost(req);
  enforceRate(`group-create:${auth.tokenHash}`, 20, 60 * 1000);
  const body = await readJsonBody(req);
  const name = cleanGroupName(body.name);
  if (!name) throw new HttpError(400, 'Enter a group name.', 'bad_group');
  const memberIds = parseGroupMembers(body.members);
  if (!memberIds) throw new HttpError(400, 'Group members must be existing Cipher accounts.', 'bad_group');
  const members = [...new Set([auth.userId, ...memberIds])];
  if (members.length < 2) throw new HttpError(400, 'Choose at least one other person for the group.', 'bad_group');
  if (members.length > MAX_GROUP_MEMBERS) throw new HttpError(400, `A group can have up to ${MAX_GROUP_MEMBERS} people.`, 'bad_group');
  const group = {
    id: crypto.randomUUID(),
    name,
    members,
    admins: [auth.userId],
    adminOnly: true,
    createdBy: auth.userId,
    createdAt: Date.now(),
  };
  await saveGroup(group);
  sendJson(res, 201, { group: groupPayload(group) });
}

async function handleGetGroup(req, res, auth, groupId) {
  requireMethod(req, 'GET');
  enforceRate(`group-get:${auth.tokenHash}`, 120, 60 * 1000);
  const group = groups.get(groupId);
  if (!group) throw new HttpError(404, 'This group no longer exists.', 'not_found');
  if (!group.members.includes(auth.userId)) throw new HttpError(404, 'This group no longer exists.', 'not_found');
  sendJson(res, 200, { group: groupPayload(group) });
}

async function handleAddGroupMembers(req, res, auth, groupId) {
  requireJsonPost(req);
  enforceRate(`group-add:${auth.tokenHash}`, 30, 60 * 1000);
  const group = groups.get(groupId);
  if (!group) throw new HttpError(404, 'This group no longer exists.', 'not_found');
  if (!group.admins.includes(auth.userId)) throw new HttpError(403, 'Only a group admin can add members.', 'forbidden');
  const body = await readJsonBody(req);
  const added = parseGroupMembers(body.members);
  if (!added || !added.length) throw new HttpError(400, 'Choose at least one Cipher account.', 'bad_group');
  const members = [...new Set([...group.members, ...added])];
  if (members.length > MAX_GROUP_MEMBERS) throw new HttpError(400, `A group can have up to ${MAX_GROUP_MEMBERS} people.`, 'bad_group');
  group.members = members;
  await saveGroup(group);
  sendJson(res, 200, { group: groupPayload(group) });
}

async function handleLogout(req, res, auth) {
  requireMethod(req, 'POST');
  if (!sameOrigin(req)) throw new HttpError(403, 'Cross-origin request refused.', 'bad_origin');
  revokeSession(auth.tokenHash);
  res.writeHead(204);
  res.end();
}

async function handleGetProfile(req, res, auth) {
  requireMethod(req, 'GET');
  enforceRate(`profile-session:${auth.tokenHash}`, 90, 60 * 1000);
  const row = stmts.byId.get(auth.userId);
  if (!row) throw new HttpError(404, 'Account not found.', 'not_found');
  sendJson(res, 200, ownProfile(row));
}

async function handleUpdateProfile(req, res, auth) {
  requireJsonPost(req);
  enforceRate(`profile-update:${auth.tokenHash}`, 30, 60 * 1000);
  const row = stmts.byId.get(auth.userId);
  if (!row) throw new HttpError(404, 'Account not found.', 'not_found');
  const body = await readJsonBody(req, 6_500_000);
  const current = profileFromRow(row);
  let statusMedia = row.status_media || '';
  if (body.statusMedia !== undefined) {
    const validated = validateStatusMedia(body.statusMedia);
    if (validated === null) throw new HttpError(400, 'Status media must be a small photo (PNG, JPEG, WebP) or video (MP4, WebM).', 'bad_status');
    statusMedia = validated;
  }
  if (statusMedia) {
    // Drop an expired status so old media does not stay in storage.
    try {
      const parsed = JSON.parse(statusMedia);
      if (!parsed || !Number.isFinite(parsed.createdAt) || Date.now() - parsed.createdAt >= STATUS_TTL_MS) statusMedia = '';
    } catch {
      statusMedia = '';
    }
  }

  const avatar = body.avatar === undefined ? current.avatar : body.avatar;
  if (typeof avatar !== 'string' || avatar.length > MAX_AVATAR_CHARS || (avatar !== '' && !AVATAR_RE.test(avatar))) {
    throw new HttpError(400, 'Use a small PNG, JPEG, or WebP profile picture.', 'bad_avatar');
  }
  if (avatar.length > Math.floor((MAX_AVATAR_CHARS * 3) / 4) + 4) {
    throw new HttpError(400, 'The profile picture is too large.', 'bad_avatar');
  }

  const statusText = body.statusText === undefined ? current.statusText : cleanStatusText(body.statusText);
  if (body.statusText !== undefined && typeof body.statusText !== 'string') {
    throw new HttpError(400, 'Status text is not valid.', 'bad_status');
  }

  const statusPrivacy = body.statusPrivacy === undefined ? current.statusPrivacy : body.statusPrivacy;
  if (!STATUS_PRIVACY.has(statusPrivacy)) {
    throw new HttpError(400, 'Choose who can see your status.', 'bad_status');
  }

  let statusAllowed = current.statusAllowed;
  if (body.statusAllowed !== undefined) {
    if (!Array.isArray(body.statusAllowed)) throw new HttpError(400, 'Choose who can see your status.', 'bad_status');
    statusAllowed = [
      ...new Set(body.statusAllowed.filter((id) => typeof id === 'string' && UUID_RE.test(id) && id !== auth.userId)),
    ].slice(0, 200);
  }

  const allowedJson = JSON.stringify(statusAllowed);
  if (remoteStore) await remoteStore.updateProfile(auth.userId, avatar, statusText, statusPrivacy, allowedJson, statusMedia);
  stmts.updateProfile.run(avatar, statusText, statusPrivacy, allowedJson, statusMedia, auth.userId);
  const updated = stmts.byId.get(auth.userId);
  notifyWatchers(auth.userId, isOnline(auth.userId));
  sendJson(res, 200, ownProfile(updated));
}

async function handleUserProfile(req, res, auth, userId) {
  requireMethod(req, 'GET');
  enforceRate(`user-profile-session:${auth.tokenHash}`, 120, 60 * 1000);
  enforceRate(`user-profile-ip:${clientIp(req)}`, 240, 60 * 1000);
  if (!UUID_RE.test(userId)) throw new HttpError(404, 'Account not found.', 'not_found');
  const row = stmts.byId.get(userId);
  if (!row) throw new HttpError(404, 'Account not found.', 'not_found');
  const profile = profileFromRow(row);
  const visible = canSeeStatus(row, auth.userId);
  sendJson(res, 200, {
    id: row.id,
    username: usernameFromRow(row),
    avatar: profile.avatar,
    statusVisible: visible,
    statusText: visible ? profile.statusText : '',
    statusMedia: visible ? statusMediaFromRow(row) : null,
    online: visible ? isOnline(userId) : false,
    checkedAt: Date.now(),
  });
}

// ---------- Static files ----------

const STATIC_FILES = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/index.html', ['index.html', 'text/html; charset=utf-8']],
  ['/dating.html', ['dating.html', 'text/html; charset=utf-8']],
  ['/dating.js', ['dating.js', 'text/javascript; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
  ['/glass.css', ['glass.css', 'text/css; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/crypto.js', ['crypto.js', 'text/javascript; charset=utf-8']],
  ['/security.js', ['security.js', 'text/javascript; charset=utf-8']],
  ['/proxy-rules.js', ['proxy-rules.js', 'text/javascript; charset=utf-8']],
  ['/favicon.svg', ['favicon.svg', 'image/svg+xml']],
  ['/manifest.webmanifest', ['manifest.webmanifest', 'application/manifest+json; charset=utf-8']],
  ['/sw.js', ['sw.js', 'text/javascript; charset=utf-8']],
  ['/pwa.js', ['pwa.js', 'text/javascript; charset=utf-8']],
  ['/shield.js', ['shield.js', 'text/javascript; charset=utf-8']],
  ['/icons/icon-192.png', ['icons/icon-192.png', 'image/png']],
  ['/icons/icon-512.png', ['icons/icon-512.png', 'image/png']],
  ['/icons/icon-maskable-512.png', ['icons/icon-maskable-512.png', 'image/png']],
  ['/icons/apple-touch-icon.png', ['icons/apple-touch-icon.png', 'image/png']],
]);

async function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Method not allowed.', 'method_not_allowed');
  if (pathname === '/favicon.ico') {
    res.writeHead(204);
    res.end();
    return;
  }
  const entry = STATIC_FILES.get(pathname);
  if (!entry) throw new HttpError(404, 'Not found.', 'not_found');
  const [file, mime] = entry;
  let data;
  try {
    data = await fs.promises.readFile(path.join(PUBLIC_DIR, file));
  } catch {
    throw new HttpError(404, 'Not found.', 'not_found');
  }
  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': data.length,
    'X-Content-Type-Options': 'nosniff',
  });
  if (req.method === 'HEAD') res.end();
  else res.end(data);
}

async function handleRequest(req, res) {
  applySecurityHeaders(req, res);
  let pathname;
  try {
    pathname = new URL(req.url, 'http://localhost').pathname;
  } catch {
    throw new HttpError(400, 'Bad request.', 'bad_request');
  }

  if (pathname === '/api/health') {
    requireMethod(req, 'GET');
    sendJson(res, 200, { ok: true });
    return;
  }
  if (pathname === '/api/register') {
    await handleRegister(req, res);
    return;
  }
  if (pathname === '/api/login') {
    await handleLogin(req, res);
    return;
  }
  if (pathname === '/api/wipe-account') {
    await handleWipe(req, res);
    return;
  }
  if (pathname === '/api/logout') {
    await handleLogout(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/lookup') {
    await handleLookup(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/groups') {
    await handleCreateGroup(req, res, requireAuth(req));
    return;
  }
  const groupMatch = /^\/api\/groups\/([0-9a-f-]{36})$/i.exec(pathname);
  if (groupMatch) {
    await handleGetGroup(req, res, requireAuth(req), groupMatch[1]);
    return;
  }
  const groupMembersMatch = /^\/api\/groups\/([0-9a-f-]{36})\/members$/i.exec(pathname);
  if (groupMembersMatch) {
    await handleAddGroupMembers(req, res, requireAuth(req), groupMembersMatch[1]);
    return;
  }
  if (pathname === '/api/dating/profile') {
    await handleDatingProfile(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/candidates') {
    await handleDatingCandidates(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/swipe') {
    await handleDatingSwipe(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/unmatch') {
    await handleDatingUnmatch(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/request') {
    await handleDatingRequest(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/request/respond') {
    await handleDatingRequestRespond(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/report') {
    await handleDatingReport(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/admin/profiles') {
    await handleDatingAdminProfiles(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/dating/admin/review') {
    await handleDatingAdminReview(req, res, requireAuth(req));
    return;
  }
  if (pathname === '/api/profile') {
    const auth = requireAuth(req);
    if (req.method === 'GET') await handleGetProfile(req, res, auth);
    else await handleUpdateProfile(req, res, auth);
    return;
  }
  const bundleMatch = /^\/api\/users\/([0-9a-f-]{36})\/bundle$/i.exec(pathname);
  if (bundleMatch) {
    await handleUserBundle(req, res, requireAuth(req), bundleMatch[1]);
    return;
  }
  const profileMatch = /^\/api\/users\/([0-9a-f-]{36})\/profile$/i.exec(pathname);
  if (profileMatch) {
    await handleUserProfile(req, res, requireAuth(req), profileMatch[1]);
    return;
  }
  if (pathname.startsWith('/api/')) throw new HttpError(404, 'Not found.', 'not_found');
  await serveStatic(req, res, pathname);
}

// ---------- Server & upgrade ----------

function onRequest(req, res) {
  handleRequest(req, res).catch((error) => {
    if (res.headersSent) {
      try {
        res.end();
      } catch {
        /* ignore */
      }
      return;
    }
    if (error instanceof HttpError) {
      const headers = {};
      if (error.retryAfter) headers['Retry-After'] = String(error.retryAfter);
      sendJson(res, error.status, { error: error.message, code: error.code }, headers);
      return;
    }
    console.error('[cipher] request failed:', error?.message || 'unknown error');
    sendJson(res, 500, { error: 'Something went wrong.', code: 'server_error' });
  });
}

let server;
if (USE_HTTPS) {
  server = https.createServer(
    { key: fs.readFileSync(HTTPS_KEY), cert: fs.readFileSync(HTTPS_CERT), minVersion: 'TLSv1.2' },
    onRequest,
  );
} else {
  server = http.createServer(onRequest);
}
server.requestTimeout = 20_000;
server.headersTimeout = 15_000;
server.keepAliveTimeout = 5_000;

server.on('upgrade', (req, socket, head) => {
  let pathname = '';
  try {
    pathname = new URL(req.url, 'http://localhost').pathname;
  } catch {
    socket.destroy();
    return;
  }
  if (pathname !== '/ws') {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const origin = req.headers.origin;
  let originOk = true;
  if (origin) {
    try {
      originOk = new URL(origin).host.toLowerCase() === String(req.headers.host || '').toLowerCase();
    } catch {
      originOk = false;
    }
  }
  if (!originOk || req.headers['sec-fetch-site'] === 'cross-site') {
    socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const retry = rateLimit(`ws-upgrade:${clientIp(req)}`, 180, 60_000);
  if (retry > 0) {
    socket.write('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

const sweepTimer = setInterval(() => {
  const now = Date.now();
  const expiredPending = [];
  for (const [recipientId, queue] of [...pending.entries()]) {
    for (const [id, entry] of [...queue.entries()]) {
      if (entry.expiresAt <= now) {
        queue.delete(id);
        expiredPending.push([recipientId, id]);
      }
    }
    if (queue.size === 0) pending.delete(recipientId);
  }
  for (const [id, entry] of [...completed.entries()]) {
    if (entry.expiresAt <= now) completed.delete(id);
  }
  for (const [id, call] of [...calls.entries()]) {
    if (now - call.createdAt <= 120_000) continue;
    if (call.kind === 'group') {
      if (call.joined.size > 1) continue;
      const targets = new Set([...call.participants, ...call.joined]);
      endCallState(id);
      for (const userId of targets) sendToUser(userId, { type: 'call', from: call.from, callId: id, kind: 'end' });
    } else {
      if (call.answeredAt) continue;
      endCallState(id);
      sendToUser(call.to, { type: 'call', from: call.from, callId: id, kind: 'end' });
      sendToUser(call.from, { type: 'call', from: call.to, callId: id, kind: 'end' });
    }
  }
  for (const [tokenHash, session] of [...sessions.entries()]) {
    if (session.expiresAt <= now) sessions.delete(tokenHash);
  }
  for (const [key, bucket] of [...buckets.entries()]) {
    if (bucket.resetAt <= now) buckets.delete(key);
  }
  if (remoteStore && expiredPending.length > 0) {
    void remoteStore.deletePendingEntries(expiredPending).catch(logRemoteError);
  }
}, 30_000);
sweepTimer.unref?.();

let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  clearInterval(sweepTimer);
  for (const ws of wss.clients) {
    try {
      ws.close(1001, 'Server shutting down');
    } catch {
      /* ignore */
    }
  }
  server.close(() => {
    try {
      db.close();
    } catch {
      /* ignore */
    }
    const finish = () => process.exit(0);
    if (remoteStore) remoteStore.close().then(finish, finish);
    else finish();
  });
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.on('error', (error) => {
  console.error('[cipher] server error:', error.message);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  const address = server.address();
  const scheme = USE_HTTPS ? 'https' : 'http';
  console.log(`[cipher] listening on ${scheme}://${HOST}:${address.port}`);
});

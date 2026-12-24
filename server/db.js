// Optional Postgres storage for hosts without a persistent disk.
// Set DATABASE_URL to a Postgres connection string (for example, a free Neon
// project). Cipher writes only durable account data and undelivered encrypted
// messages to Postgres. Sign-in sessions, delivered messages, and delivery
// receipts are never written to the database.
// Without DATABASE_URL, the server uses the local SQLite file in DATA_DIR.

// The pg package is loaded only when DATABASE_URL is set. This keeps the
// Windows app local server small; it does not need Postgres support.

// cipher_sessions and cipher_completed existed in an earlier version. Drop
// them on every start so old traces do not stay in the database.
const SCHEMA = `
DROP TABLE IF EXISTS cipher_sessions;
DROP TABLE IF EXISTS cipher_completed;
CREATE TABLE IF NOT EXISTS cipher_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cipher_accounts (
  id TEXT PRIMARY KEY,
  email_hmac TEXT NOT NULL CONSTRAINT cipher_accounts_email_key UNIQUE,
  password_hash TEXT NOT NULL,
  enc_jwk TEXT NOT NULL,
  sign_jwk TEXT NOT NULL,
  wipe_hash TEXT NOT NULL CONSTRAINT cipher_accounts_wipe_key UNIQUE,
  username TEXT NOT NULL,
  username_key TEXT NOT NULL CONSTRAINT cipher_accounts_username_key UNIQUE,
  avatar TEXT NOT NULL DEFAULT '',
  status_text TEXT NOT NULL DEFAULT '',
  status_privacy TEXT NOT NULL DEFAULT 'everyone',
  status_allowed TEXT NOT NULL DEFAULT '[]',
  status_media TEXT NOT NULL DEFAULT ''
);
ALTER TABLE cipher_accounts ADD COLUMN IF NOT EXISTS status_media TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS cipher_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  members TEXT NOT NULL,
  admins TEXT NOT NULL,
  admin_only INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS cipher_pending (
  recipient_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  from_id TEXT NOT NULL,
  envelope TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (recipient_id, message_id)
);
CREATE INDEX IF NOT EXISTS cipher_pending_from_idx ON cipher_pending (from_id);
CREATE TABLE IF NOT EXISTS cipher_dating_profiles (
  user_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  age INTEGER NOT NULL,
  gender TEXT NOT NULL,
  looking_for TEXT NOT NULL,
  bio TEXT NOT NULL,
  photo TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'approved',
  updated_at BIGINT NOT NULL
);
ALTER TABLE cipher_dating_profiles ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT '';
ALTER TABLE cipher_dating_profiles ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'approved';
CREATE TABLE IF NOT EXISTS cipher_dating_requests (
  from_id TEXT NOT NULL,
  to_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (from_id, to_id)
);
CREATE INDEX IF NOT EXISTS cipher_dating_requests_to_idx ON cipher_dating_requests (to_id);
CREATE TABLE IF NOT EXISTS cipher_dating_reports (
  from_id TEXT NOT NULL,
  to_id TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL,
  PRIMARY KEY (from_id, to_id)
);
CREATE INDEX IF NOT EXISTS cipher_dating_reports_to_idx ON cipher_dating_reports (to_id);
CREATE TABLE IF NOT EXISTS cipher_dating_swipes (
  from_id TEXT NOT NULL,
  to_id TEXT NOT NULL,
  liked INTEGER NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (from_id, to_id)
);
CREATE INDEX IF NOT EXISTS cipher_dating_swipes_to_idx ON cipher_dating_swipes (to_id);
`;

// Remote databases must use TLS. Local test databases may disable it.
function withRequiredTls(connectionString) {
  let url;
  try {
    url = new URL(connectionString);
  } catch {
    return connectionString;
  }
  const host = url.hostname.toLowerCase();
  const local = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  if (!local && !url.searchParams.has('sslmode')) url.searchParams.set('sslmode', 'require');
  return url.toString();
}

export async function connectRemoteStore(connectionString) {
  const raw = String(connectionString || '').trim();
  if (!raw) return null;

  let Pool;
  try {
    const pg = await import('pg');
    Pool = pg.default?.Pool || pg.Pool;
  } catch {
    throw new Error('Postgres support needs the pg package. Run npm install on the server.');
  }
  const pool = new Pool({
    connectionString: withRequiredTls(raw),
    max: 4,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 15_000,
    query_timeout: 20_000,
    allowExitOnIdle: true,
  });
  pool.on('error', (error) => {
    console.error('[cipher] Postgres pool error:', error?.message || 'unknown error');
  });

  let client;
  try {
    client = await pool.connect();
    await client.query(SCHEMA);
  } catch (error) {
    await pool.end().catch(() => {});
    throw error;
  } finally {
    client?.release();
  }

  const q = (text, params) => pool.query(text, params);

  return {
    async getMeta(key) {
      const { rows } = await q('SELECT value FROM cipher_meta WHERE key = $1', [key]);
      return rows[0]?.value ?? null;
    },

    // Returns the stored value, which can come from another server instance.
    async putMetaIfMissing(key, value) {
      await q('INSERT INTO cipher_meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING', [key, value]);
      const { rows } = await q('SELECT value FROM cipher_meta WHERE key = $1', [key]);
      return rows[0]?.value ?? value;
    },

    async loadAccounts() {
      const { rows } = await q(
        `SELECT id, email_hmac, password_hash, enc_jwk, sign_jwk, wipe_hash, username, username_key,
                avatar, status_text, status_privacy, status_allowed, status_media
           FROM cipher_accounts`,
      );
      return rows;
    },

    async insertAccount(row) {
      await q(
        `INSERT INTO cipher_accounts (id, email_hmac, password_hash, enc_jwk, sign_jwk, wipe_hash, username, username_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [row.id, row.email_hmac, row.password_hash, row.enc_jwk, row.sign_jwk, row.wipe_hash, row.username, row.username_key],
      );
    },

    async updateProfile(userId, avatar, statusText, statusPrivacy, statusAllowed, statusMedia = '') {
      await q(
        'UPDATE cipher_accounts SET avatar = $1, status_text = $2, status_privacy = $3, status_allowed = $4, status_media = $5 WHERE id = $6',
        [avatar, statusText, statusPrivacy, statusAllowed, statusMedia, userId],
      );
    },

    async loadGroups() {
      const { rows } = await q(
        'SELECT id, name, members, admins, admin_only, created_by, created_at FROM cipher_groups',
      );
      return rows;
    },

    async saveGroup(group) {
      await q(
        `INSERT INTO cipher_groups (id, name, members, admins, admin_only, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (id) DO UPDATE SET
           name = EXCLUDED.name,
           members = EXCLUDED.members,
           admins = EXCLUDED.admins,
           admin_only = EXCLUDED.admin_only`,
        [
          group.id,
          group.name,
          JSON.stringify(group.members),
          JSON.stringify(group.admins),
          group.adminOnly ? 1 : 0,
          group.createdBy,
          group.createdAt,
        ],
      );
    },

    async loadDatingProfiles() {
      const { rows } = await q(
        'SELECT user_id, name, age, gender, looking_for, bio, photo, location, status, updated_at FROM cipher_dating_profiles',
      );
      return rows;
    },

    async saveDatingProfile(profile) {
      await q(
        `INSERT INTO cipher_dating_profiles (user_id, name, age, gender, looking_for, bio, photo, location, status, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (user_id) DO UPDATE SET
           name = EXCLUDED.name,
           age = EXCLUDED.age,
           gender = EXCLUDED.gender,
           looking_for = EXCLUDED.looking_for,
           bio = EXCLUDED.bio,
           photo = EXCLUDED.photo,
           location = EXCLUDED.location,
           status = EXCLUDED.status,
           updated_at = EXCLUDED.updated_at`,
        [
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
        ],
      );
    },

    async deleteDatingProfile(userId) {
      await q('DELETE FROM cipher_dating_reports WHERE from_id = $1 OR to_id = $1', [userId]);
      await q('DELETE FROM cipher_dating_requests WHERE from_id = $1 OR to_id = $1', [userId]);
      await q('DELETE FROM cipher_dating_swipes WHERE from_id = $1 OR to_id = $1', [userId]);
      await q('DELETE FROM cipher_dating_profiles WHERE user_id = $1', [userId]);
    },

    async loadDatingSwipes() {
      const { rows } = await q('SELECT from_id, to_id, liked, created_at FROM cipher_dating_swipes');
      return rows;
    },

    async saveDatingSwipe(swipe) {
      await q(
        `INSERT INTO cipher_dating_swipes (from_id, to_id, liked, created_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (from_id, to_id) DO UPDATE SET liked = EXCLUDED.liked, created_at = EXCLUDED.created_at`,
        [swipe.from, swipe.to, swipe.liked ? 1 : 0, swipe.createdAt],
      );
    },

    async deleteDatingSwipe(fromId, toId) {
      await q('DELETE FROM cipher_dating_swipes WHERE from_id = $1 AND to_id = $2', [fromId, toId]);
    },

    async loadDatingRequests() {
      const { rows } = await q('SELECT from_id, to_id, created_at FROM cipher_dating_requests');
      return rows;
    },

    async saveDatingRequest(request) {
      await q(
        `INSERT INTO cipher_dating_requests (from_id, to_id, created_at) VALUES ($1, $2, $3)
         ON CONFLICT (from_id, to_id) DO UPDATE SET created_at = EXCLUDED.created_at`,
        [request.from, request.to, request.createdAt],
      );
    },

    async deleteDatingRequest(fromId, toId) {
      await q('DELETE FROM cipher_dating_requests WHERE from_id = $1 AND to_id = $2', [fromId, toId]);
    },

    async loadDatingReports() {
      const { rows } = await q('SELECT from_id, to_id, reason, created_at FROM cipher_dating_reports');
      return rows;
    },

    async saveDatingReport(report) {
      await q(
        `INSERT INTO cipher_dating_reports (from_id, to_id, reason, created_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (from_id, to_id) DO UPDATE SET reason = EXCLUDED.reason, created_at = EXCLUDED.created_at`,
        [report.from, report.to, report.reason || '', report.createdAt],
      );
    },

    async deleteDatingReportsForTarget(targetId) {
      await q('DELETE FROM cipher_dating_reports WHERE to_id = $1', [targetId]);
    },

    // Removes the account and every waiting message linked to it.
    async deleteAccount(userId) {
      await q('DELETE FROM cipher_dating_reports WHERE from_id = $1 OR to_id = $1', [userId]);
      await q('DELETE FROM cipher_dating_requests WHERE from_id = $1 OR to_id = $1', [userId]);
      await q('DELETE FROM cipher_dating_swipes WHERE from_id = $1 OR to_id = $1', [userId]);
      await q('DELETE FROM cipher_dating_profiles WHERE user_id = $1', [userId]);
      await q('DELETE FROM cipher_pending WHERE recipient_id = $1 OR from_id = $1', [userId]);
      await q('DELETE FROM cipher_accounts WHERE id = $1', [userId]);
    },

    async loadPending(now) {
      const { rows } = await q(
        `SELECT recipient_id, message_id, from_id, envelope, bytes, expires_at
           FROM cipher_pending WHERE expires_at > $1`,
        [now],
      );
      return rows;
    },

    async savePending(recipientId, messageId, fromId, envelope, bytes, expiresAt) {
      await q(
        `INSERT INTO cipher_pending (recipient_id, message_id, from_id, envelope, bytes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (recipient_id, message_id) DO UPDATE
           SET from_id = EXCLUDED.from_id,
               envelope = EXCLUDED.envelope,
               bytes = EXCLUDED.bytes,
               expires_at = EXCLUDED.expires_at`,
        [recipientId, messageId, fromId, envelope, bytes, expiresAt],
      );
    },

    // Deletes a waiting message as soon as the receiver confirms delivery.
    async completePending(recipientId, messageId, fromId) {
      await q(
        'DELETE FROM cipher_pending WHERE recipient_id = $1 AND message_id = $2 AND from_id = $3',
        [recipientId, messageId, fromId],
      );
    },

    async deletePendingEntries(entries) {
      if (entries.length === 0) return;
      const recipients = entries.map((entry) => entry[0]);
      const ids = entries.map((entry) => entry[1]);
      await q(
        `DELETE FROM cipher_pending p
          USING unnest($1::text[], $2::text[]) AS u(recipient_id, message_id)
          WHERE p.recipient_id = u.recipient_id AND p.message_id = u.message_id`,
        [recipients, ids],
      );
    },

    async pruneExpired(now) {
      await q('DELETE FROM cipher_pending WHERE expires_at <= $1', [now]);
    },

    async close() {
      await pool.end().catch(() => {});
    },
  };
}

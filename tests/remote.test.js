import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { generateIdentity, encryptMessage, decryptMessage, randomId } from '../public/crypto.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function startPostgres() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['tests/helpers/pglite-server.mjs'], {
      cwd: ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`Postgres did not start. ${err}`));
    }, 60_000);
    child.stdout.on('data', (chunk) => {
      out += chunk.toString();
      const match = /PGREADY ([^\s]+)/.exec(out);
      if (match) {
        clearTimeout(timer);
        resolve({
          child,
          url: `postgresql://postgres:postgres@${match[1]}/postgres?sslmode=disable`,
        });
      }
    });
    child.stderr.on('data', (chunk) => {
      err += chunk.toString();
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Postgres exited during startup (${code}). ${err}`));
    });
  });
}

function startServer(env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['server/index.js'], {
      cwd: ROOT,
      env: { ...process.env, PORT: '0', HOST: '127.0.0.1', ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => reject(new Error(`Server did not start. ${err}`)), 30_000);
    child.stdout.on('data', (chunk) => {
      out += chunk.toString();
      const match = /listening on (https?:\/\/[^\s]+)/.exec(out);
      if (match) {
        clearTimeout(timer);
        resolve({ child, base: match[1], getStderr: () => err });
      }
    });
    child.stderr.on('data', (chunk) => {
      err += chunk.toString();
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Server exited during startup (${code}). ${err}`));
    });
  });
}

async function stopServer(server) {
  const exited = new Promise((resolve) => server.child.once('exit', resolve));
  server.child.kill('SIGTERM');
  await Promise.race([exited, sleep(4000)]);
  if (server.child.exitCode === null) server.child.kill('SIGKILL');
}

async function queryDb(url, text, params) {
  const client = new pg.Client({ connectionString: url });
  await client.connect();
  try {
    return await client.query(text, params);
  } finally {
    await client.end().catch(() => {});
  }
}

function wsClient(url, token) {
  const ws = new WebSocket(url);
  const inbox = [];
  const waiters = [];
  ws.addEventListener('message', (event) => {
    let msg;
    try {
      msg = JSON.parse(event.data);
    } catch {
      return;
    }
    const index = waiters.findIndex((waiter) => waiter.predicate(msg));
    if (index >= 0) {
      const waiter = waiters.splice(index, 1)[0];
      clearTimeout(waiter.timer);
      waiter.resolve(msg);
    } else {
      inbox.push(msg);
    }
  });
  const opened = new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve);
    ws.addEventListener('error', () => reject(new Error('WebSocket connection failed')));
  });
  function next(predicate, timeout = 8000) {
    const index = inbox.findIndex(predicate);
    if (index >= 0) return Promise.resolve(inbox.splice(index, 1)[0]);
    return new Promise((resolve, reject) => {
      const waiter = { predicate, resolve };
      waiter.timer = setTimeout(() => {
        const i = waiters.indexOf(waiter);
        if (i >= 0) waiters.splice(i, 1);
        reject(new Error('Timed out waiting for WebSocket message'));
      }, timeout);
      waiters.push(waiter);
    });
  }
  const client = {
    ws,
    inbox,
    next,
    has(predicate) {
      return inbox.some(predicate);
    },
    send(obj) {
      ws.send(JSON.stringify(obj));
    },
    async auth() {
      await opened;
      ws.send(JSON.stringify({ type: 'auth', token }));
      await next((m) => m.type === 'ready');
      return client;
    },
    close() {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    },
  };
  return client;
}

test('DATABASE_URL survives restarts without saving sessions and deletes message traces', async (t) => {
  const postgres = await startPostgres();
  const dirs = [
    fs.mkdtempSync(path.join(os.tmpdir(), 'cipher-remote-a-')),
    fs.mkdtempSync(path.join(os.tmpdir(), 'cipher-remote-b-')),
  ];
  const sockets = [];
  let server = null;

  t.after(async () => {
    for (const client of sockets) client.close();
    if (server && server.child.exitCode === null) await stopServer(server);
    try {
      postgres.child.kill('SIGTERM');
    } catch {
      /* ignore */
    }
    await sleep(600);
    try {
      postgres.child.kill('SIGKILL');
    } catch {
      /* ignore */
    }
    for (const dir of dirs) {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
  });

  const api = async (base, route, { method = 'GET', token, body, cookie } = {}) => {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    if (cookie) headers.Cookie = cookie;
    const response = await fetch(`${base}${route}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await response.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
    }
    return { status: response.status, data, setCookie: response.headers.get('set-cookie') };
  };
  const wsUrl = (base) => `${base.replace(/^http/, 'ws')}/ws`;
  const login = (base, email, password) =>
    api(base, '/api/login', { method: 'POST', body: { email, password } });

  server = await startServer({ DATA_DIR: dirs[0], DATABASE_URL: postgres.url });

  const aliceIdentity = await generateIdentity();
  const bobIdentity = await generateIdentity();

  const aliceReg = await api(server.base, '/api/register', {
    method: 'POST',
    body: {
      username: 'alice_remote',
      email: 'alice@example.com',
      password: 'a-strong-password-1',
      publicBundle: aliceIdentity.publicBundle,
    },
  });
  assert.equal(aliceReg.status, 201, JSON.stringify(aliceReg.data));
  const bobReg = await api(server.base, '/api/register', {
    method: 'POST',
    body: {
      username: 'bob_remote',
      email: 'bob@example.com',
      password: 'b-strong-password-2',
      publicBundle: bobIdentity.publicBundle,
    },
  });
  assert.equal(bobReg.status, 201, JSON.stringify(bobReg.data));

  const aliceId = aliceReg.data.user.id;
  const bobId = bobReg.data.user.id;
  const aliceToken1 = aliceReg.data.token;
  const bobToken1 = bobReg.data.token;
  const bobWipeCookie = bobReg.setCookie.split(';')[0];

  const profileSave = await api(server.base, '/api/profile', {
    method: 'POST',
    token: aliceToken1,
    body: { statusText: 'still here', statusPrivacy: 'nobody' },
  });
  assert.equal(profileSave.status, 200);

  // The database holds accounts only: no session or delivery tables.
  const tablesAfterRegister = await queryDb(
    postgres.url,
    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
  );
  const tableNames = tablesAfterRegister.rows.map((row) => row.table_name);
  assert.ok(tableNames.includes('cipher_accounts'));
  assert.ok(tableNames.includes('cipher_meta'));
  assert.equal(tableNames.includes('cipher_sessions'), false);
  assert.equal(tableNames.includes('cipher_completed'), false);

  // Alice sends to Bob while he is offline. Only ciphertext is queued.
  const aliceWs = await wsClient(wsUrl(server.base), aliceToken1).auth();
  sockets.push(aliceWs);
  const queuedId = randomId();
  const queuedEnvelope = await encryptMessage({
    identityPrivateKeys: aliceIdentity.privateKeys,
    recipientBundle: bobIdentity.publicBundle,
    senderId: aliceId,
    recipientId: bobId,
    id: queuedId,
    sentAt: Date.now(),
    payload: { kind: 'text', text: 'Across a restart', senderName: 'Alice' },
  });
  aliceWs.send({ type: 'message', envelope: queuedEnvelope });
  await aliceWs.next((m) => m.type === 'sent' && m.id === queuedId);

  const pending = await queryDb(postgres.url, 'SELECT envelope FROM cipher_pending');
  assert.equal(pending.rows.length, 1);
  assert.equal(pending.rows[0].envelope.includes('Across a restart'), false);

  // Simulate old traces left by an earlier version.
  await queryDb(
    postgres.url,
    "CREATE TABLE IF NOT EXISTS cipher_sessions (token_hash TEXT); INSERT INTO cipher_sessions VALUES ('old-session'); CREATE TABLE IF NOT EXISTS cipher_completed (message_id TEXT); INSERT INTO cipher_completed VALUES ('old-message');",
  );

  aliceWs.close();
  await stopServer(server);

  // Start again with a new, empty DATA_DIR. Data must come from Postgres.
  server = await startServer({ DATA_DIR: dirs[1], DATABASE_URL: postgres.url });

  const oldTables = await queryDb(
    postgres.url,
    "SELECT to_regclass('public.cipher_sessions') AS sessions, to_regclass('public.cipher_completed') AS completed",
  );
  assert.equal(oldTables.rows[0].sessions, null);
  assert.equal(oldTables.rows[0].completed, null);

  // Sessions are not saved: the old token must not work after a restart.
  const staleProfile = await api(server.base, '/api/profile', { token: aliceToken1 });
  assert.equal(staleProfile.status, 401);
  const staleSocket = new WebSocket(wsUrl(server.base));
  const staleClosed = new Promise((resolve) => staleSocket.addEventListener('close', (event) => resolve(event.code)));
  await new Promise((resolve, reject) => {
    staleSocket.addEventListener('open', resolve);
    staleSocket.addEventListener('error', () => reject(new Error('WebSocket connection failed')));
  });
  staleSocket.send(JSON.stringify({ type: 'auth', token: bobToken1 }));
  assert.equal(await staleClosed, 4001);

  const aliceLogin = await login(server.base, 'alice@example.com', 'a-strong-password-1');
  assert.equal(aliceLogin.status, 200, JSON.stringify(aliceLogin.data));
  assert.equal(aliceLogin.data.user.id, aliceId);
  const aliceToken2 = aliceLogin.data.token;
  const bobLogin = await login(server.base, 'bob@example.com', 'b-strong-password-2');
  assert.equal(bobLogin.status, 200);
  const bobToken2 = bobLogin.data.token;

  const profileAfter = await api(server.base, '/api/profile', { token: aliceToken2 });
  assert.equal(profileAfter.status, 200);
  assert.equal(profileAfter.data.statusText, 'still here');
  assert.equal(profileAfter.data.statusPrivacy, 'nobody');

  const lookupAfter = await api(server.base, '/api/lookup', {
    method: 'POST',
    token: aliceToken2,
    body: { username: 'bob_remote' },
  });
  assert.equal(lookupAfter.status, 200);
  assert.equal(lookupAfter.data.id, bobId);

  const duplicate = await api(server.base, '/api/register', {
    method: 'POST',
    body: {
      username: 'alice_remote',
      email: 'other@example.com',
      password: 'another-password-3',
      publicBundle: bobIdentity.publicBundle,
    },
  });
  assert.equal(duplicate.status, 409);
  assert.equal(duplicate.data.code, 'username_taken');

  // Bob reconnects with a new session and gets the waiting message.
  const bobWs = await wsClient(wsUrl(server.base), bobToken2).auth();
  sockets.push(bobWs);
  const queued = await bobWs.next((m) => m.type === 'message' && m.envelope?.id === queuedId);
  assert.equal(queued.queued, true);
  const opened = await decryptMessage(queued.envelope, bobIdentity.privateKeys, aliceIdentity.publicBundle, bobId);
  assert.deepEqual(opened, { kind: 'text', text: 'Across a restart', senderName: 'Alice' });

  // The delivery confirmation deletes the waiting message from Postgres.
  bobWs.send({ type: 'delivery_ack', id: queuedId, from: aliceId });
  await sleep(300);
  const pendingAfterAck = await queryDb(postgres.url, 'SELECT count(*)::int AS n FROM cipher_pending');
  assert.equal(pendingAfterAck.rows[0].n, 0);

  bobWs.close();
  await stopServer(server);

  // Start again: the delivered message is gone from Postgres and is not sent again.
  server = await startServer({ DATA_DIR: dirs[0], DATABASE_URL: postgres.url });
  const bobLogin3 = await login(server.base, 'bob@example.com', 'b-strong-password-2');
  assert.equal(bobLogin3.status, 200);
  const bobAgain = await wsClient(wsUrl(server.base), bobLogin3.data.token).auth();
  sockets.push(bobAgain);
  await sleep(300);
  assert.equal(bobAgain.has((m) => m.type === 'message' && m.envelope?.id === queuedId), false);

  // Wiping an account removes it and its waiting messages from Postgres.
  const wipe = await api(server.base, '/api/wipe-account', {
    method: 'POST',
    cookie: bobWipeCookie,
    body: {},
  });
  assert.equal(wipe.status, 204);
  bobAgain.close();
  await stopServer(server);

  server = await startServer({ DATA_DIR: dirs[1], DATABASE_URL: postgres.url });
  const bobGone = await login(server.base, 'bob@example.com', 'b-strong-password-2');
  assert.equal(bobGone.status, 401);
  const aliceStill = await login(server.base, 'alice@example.com', 'a-strong-password-1');
  assert.equal(aliceStill.status, 200);

  const remaining = await queryDb(
    postgres.url,
    'SELECT (SELECT count(*)::int FROM cipher_accounts) AS accounts, (SELECT count(*)::int FROM cipher_pending) AS pending',
  );
  assert.equal(remaining.rows[0].accounts, 1);
  assert.equal(remaining.rows[0].pending, 0);
});

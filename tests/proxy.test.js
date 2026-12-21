import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateIdentity } from '../public/crypto.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function startNode(script, env, readyPattern, label) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script], {
      cwd: ROOT,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => reject(new Error(`${label} did not start. ${err}`)), 15_000);
    child.stdout.on('data', (chunk) => {
      out += chunk.toString();
      const match = readyPattern.exec(out);
      if (match) {
        clearTimeout(timer);
        resolve({ child, base: match[1], getErr: () => err });
      }
    });
    child.stderr.on('data', (chunk) => {
      err += chunk.toString();
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`${label} exited during startup (${code}). ${err}`));
    });
  });
}

function wsSession(url) {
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
  return {
    ws,
    async auth(token) {
      await opened;
      ws.send(JSON.stringify({ type: 'auth', token }));
      await this.next((m) => m.type === 'ready');
    },
    next(predicate, timeout = 4000) {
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
    },
    send(obj) {
      ws.send(JSON.stringify(obj));
    },
    close() {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    },
  };
}

test('Cipher privacy proxy forwards API and WebSocket traffic', async (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cipher-proxy-test-'));
  const server = await startNode(
    'server/index.js',
    { PORT: '0', HOST: '127.0.0.1', DATA_DIR: dataDir },
    /listening on (https?:\/\/[^\s]+)/,
    'Cipher server',
  );
  const proxy = await startNode(
    'proxy/server.js',
    { PROXY_PORT: '0', PROXY_HOST: '127.0.0.1', TARGET_URL: server.base, PROXY_LOCATION: 'DE' },
    /listening on (https?:\/\/[^\s]+)/,
    'Cipher proxy',
  );
  const sockets = [];
  const proxyBase = proxy.base;
  const proxyWs = `${proxyBase.replace(/^http/, 'ws')}/ws`;

  t.after(async () => {
    for (const client of sockets) client.close();
    proxy.child.kill();
    server.child.kill();
    await sleep(300);
    try {
      fs.rmSync(dataDir, { recursive: true, force: true });
    } catch {
      /* Windows can hold SQLite files briefly */
    }
  });

  async function api(route, { method = 'GET', token, body, origin = 'https://chat.example' } = {}) {
    const headers = { Origin: origin };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    const response = await fetch(`${proxyBase}${route}`, {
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
    return { status: response.status, data, headers: response.headers };
  }

  await t.test('serves API health with CORS and refuses non-API paths', async () => {
    const health = await api('/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.ok, true);
    assert.equal(health.headers.get('access-control-allow-origin'), '*');
    assert.equal(health.headers.get('cache-control'), 'no-store');
    assert.equal(health.headers.get('x-cipher-proxy-location'), 'DE');
    assert.match(health.headers.get('access-control-expose-headers') || '', /X-Cipher-Proxy-Location/i);

    const preflight = await fetch(`${proxyBase}/api/register`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://chat.example',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'authorization, content-type',
      },
    });
    assert.equal(preflight.status, 204);
    assert.match(preflight.headers.get('access-control-allow-headers') || '', /Authorization/i);
    assert.match(preflight.headers.get('access-control-allow-methods') || '', /POST/);

    const page = await fetch(`${proxyBase}/`);
    assert.equal(page.status, 404);
    const wipe = await api('/api/wipe-account', { method: 'POST', body: {} });
    assert.equal(wipe.status, 404);
    const unknown = await api('/api/does-not-exist');
    assert.equal(unknown.status, 404);
    assert.equal(page.headers.get('access-control-allow-origin'), '*');
  });

  await t.test('registers users, looks up by username, and relays WebSocket frames', async () => {
    const aliceIdentity = await generateIdentity();
    const bobIdentity = await generateIdentity();

    const aliceReg = await api('/api/register', {
      method: 'POST',
      body: {
        username: 'Alice_Proxy',
        email: 'alice@mailinator.com',
        password: 'alice-proxy-passphrase-42!',
        publicBundle: aliceIdentity.publicBundle,
      },
    });
    assert.equal(aliceReg.status, 201);
    assert.equal(aliceReg.data.user.username, 'Alice_Proxy');
    assert.equal(aliceReg.headers.get('access-control-allow-origin'), '*');
    assert.equal(aliceReg.headers.get('set-cookie'), null);

    const bobReg = await api('/api/register', {
      method: 'POST',
      body: {
        username: 'Bob_Proxy',
        email: 'bob@10minutemail.com',
        password: 'bob-proxy-passphrase-77!',
        publicBundle: bobIdentity.publicBundle,
      },
    });
    assert.equal(bobReg.status, 201);
    const alice = aliceReg.data;
    const bob = bobReg.data;

    const lookup = await api('/api/lookup', {
      method: 'POST',
      token: alice.token,
      body: { username: '@bob_proxy' },
    });
    assert.equal(lookup.status, 200);
    assert.equal(lookup.data.id, bob.user.id);
    assert.equal(lookup.data.username, 'Bob_Proxy');
    assert.deepEqual(lookup.data.publicBundle, bobIdentity.publicBundle);

    const aliceWs = wsSession(proxyWs);
    const bobWs = wsSession(proxyWs);
    sockets.push(aliceWs, bobWs);
    await aliceWs.auth(alice.token);
    await bobWs.auth(bob.token);

    aliceWs.send({ type: 'watch', ids: [bob.user.id] });
    const presence = await aliceWs.next((m) => m.type === 'presence' && m.id === bob.user.id);
    assert.equal(presence.online, true);

    aliceWs.send({ type: 'ping' });
    const pong = await aliceWs.next((m) => m.type === 'pong');
    assert.equal(pong.type, 'pong');

    bobWs.send({ type: 'ping' });
    const bobPong = await bobWs.next((m) => m.type === 'pong');
    assert.equal(bobPong.type, 'pong');
  });
});

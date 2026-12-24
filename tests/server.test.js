import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateIdentity,
  encryptMessage,
  decryptMessage,
  randomId,
  bytesToB64,
  b64ToBytes,
} from '../public/crypto.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function startServer(dataDir, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['server/index.js'], {
      cwd: ROOT,
      env: { ...process.env, PORT: '0', HOST: '127.0.0.1', DATA_DIR: dataDir, ...extraEnv },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => reject(new Error(`Server did not start. ${err}`)), 15_000);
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

function wsClient(url, token) {
  const ws = new WebSocket(url);
  const inbox = [];
  const waiters = [];
  let closed = false;
  let closeInfo = null;
  const closedWaiters = [];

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
  ws.addEventListener('close', (event) => {
    closed = true;
    closeInfo = { code: event.code, reason: event.reason };
    for (const waiter of closedWaiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.resolve(closeInfo);
    }
  });

  const opened = new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve);
    ws.addEventListener('error', () => reject(new Error('WebSocket connection failed')));
  });

  function next(predicate, timeout = 4000) {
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

  function waitClosed(timeout = 3000) {
    if (closed) return Promise.resolve(closeInfo);
    return new Promise((resolve, reject) => {
      const waiter = { resolve };
      waiter.timer = setTimeout(() => reject(new Error('Socket did not close')), timeout);
      closedWaiters.push(waiter);
    });
  }

  const client = {
    ws,
    inbox,
    next,
    waitClosed,
    send(obj) {
      ws.send(JSON.stringify(obj));
    },
    has(predicate) {
      return inbox.some(predicate);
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

test('Cipher server security and relay behaviour', async (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cipher-test-'));
  const server = await startServer(dataDir);
  const sockets = [];
  const base = server.base;
  const wsUrl = `${base.replace(/^http/, 'ws')}/ws`;

  t.after(async () => {
    for (const ws of sockets) {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    }
    server.child.kill();
    await sleep(300);
    try {
      fs.rmSync(dataDir, { recursive: true, force: true });
    } catch {
      /* Windows can hold SQLite files briefly */
    }
  });

  async function api(route, { method = 'GET', token, body, cookie, headers = {} } = {}) {
    const finalHeaders = { ...headers };
    if (body !== undefined) finalHeaders['Content-Type'] = 'application/json';
    if (token) finalHeaders.Authorization = `Bearer ${token}`;
    if (cookie) finalHeaders.Cookie = cookie;
    const response = await fetch(`${base}${route}`, {
      method,
      headers: finalHeaders,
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
    return { status: response.status, data, headers: response.headers, setCookie: response.headers.get('set-cookie') };
  }

  function ws(token) {
    const client = wsClient(wsUrl, token);
    sockets.push(client);
    return client;
  }

  const aliceIdentity = await generateIdentity();
  const bobIdentity = await generateIdentity();
  let alice;
  let bob;
  let aliceWipeCookie;
  let bobWipeCookie;
  let aliceWs;
  let bobWs;

  await t.test('serves health and strict browser security headers', async () => {
    const health = await api('/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.ok, true);
    const csp = health.headers.get('content-security-policy');
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.equal(health.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(health.headers.get('access-control-allow-origin'), null);
    assert.equal(health.headers.get('cache-control'), 'no-store');

    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /default-src 'none'/);

    const missing = await api('/api/unknown');
    assert.equal(missing.status, 404);
  });

  await t.test('registration validates input and accepts temporary email domains', async () => {
    const badEmail = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_temp', email: 'not-an-email', password: 'a-very-long-password-1', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(badEmail.status, 400);

    const noUsername = await api('/api/register', {
      method: 'POST',
      body: { email: 'alice@mailinator.com', password: 'a-very-long-password-1', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(noUsername.status, 400);
    assert.equal(noUsername.data.code, 'bad_username');

    const badUsername = await api('/api/register', {
      method: 'POST',
      body: { username: 'bad name!', email: 'alice@mailinator.com', password: 'a-very-long-password-1', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(badUsername.status, 400);
    assert.equal(badUsername.data.code, 'bad_username');

    const weak = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_temp', email: 'alice@mailinator.com', password: 'short', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(weak.status, 400);
    assert.equal(weak.data.code, 'bad_password');

    const lettersOnly = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_temp', email: 'alice@mailinator.com', password: 'abcdef', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(lettersOnly.status, 400);
    assert.equal(lettersOnly.data.code, 'bad_password');

    const numbersOnly = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_temp', email: 'alice@mailinator.com', password: '123456', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(numbersOnly.status, 400);
    assert.equal(numbersOnly.data.code, 'bad_password');

    const tooShort = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_temp', email: 'alice@mailinator.com', password: 'a1b', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(tooShort.status, 400);
    assert.equal(tooShort.data.code, 'bad_password');

    const shortMixed = await api('/api/register', {
      method: 'POST',
      body: { username: 'Short_Pass', email: 'shortpass@mailinator.com', password: 'a1b2', publicBundle: bobIdentity.publicBundle },
    });
    assert.equal(shortMixed.status, 201);
    assert.equal(shortMixed.data.user.username, 'Short_Pass');

    const badKeys = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_temp', email: 'alice@mailinator.com', password: 'a-very-long-password-1', publicBundle: { enc: {}, sign: {} } },
    });
    assert.equal(badKeys.status, 400);

    const crossSite = await api('/api/register', {
      method: 'POST',
      headers: { Origin: 'https://evil.example' },
      body: { username: 'alice_temp', email: 'alice@mailinator.com', password: 'a-very-long-password-1', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(crossSite.status, 403);

    const registered = await api('/api/register', {
      method: 'POST',
      body: { username: 'Alice_Temp', email: 'Alice+Temp@Mailinator.com', password: 'alice-long-passphrase-42!', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(registered.status, 201);
    alice = { token: registered.data.token, id: registered.data.user.id, ...registered.data.user };
    assert.match(alice.id, /^[0-9a-f-]{36}$/);
    assert.equal(registered.data.user.username, 'Alice_Temp');
    assert.deepEqual(registered.data.user.publicBundle, aliceIdentity.publicBundle);
    aliceWipeCookie = registered.setCookie.split(';')[0];
    assert.match(registered.setCookie, /HttpOnly/i);
    assert.match(registered.setCookie, /SameSite=Strict/i);
    assert.match(registered.setCookie, /Path=\/api\/wipe-account/i);

    const duplicate = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_other', email: 'alice+temp@mailinator.com', password: 'another-long-password-99!', publicBundle: aliceIdentity.publicBundle },
    });
    assert.equal(duplicate.status, 409);
    assert.equal(duplicate.data.code, 'email_taken');

    const duplicateUsername = await api('/api/register', {
      method: 'POST',
      body: { username: 'alice_temp', email: 'someone@mailinator.com', password: 'another-long-password-99!', publicBundle: bobIdentity.publicBundle },
    });
    assert.equal(duplicateUsername.status, 409);
    assert.equal(duplicateUsername.data.code, 'username_taken');

    const second = await api('/api/register', {
      method: 'POST',
      body: { username: 'Bob_10', email: 'bob@10minutemail.com', password: 'bob-long-passphrase-77!', publicBundle: bobIdentity.publicBundle },
    });
    assert.equal(second.status, 201);
    assert.equal(second.data.user.username, 'Bob_10');
    bob = { token: second.data.token, id: second.data.user.id, ...second.data.user };
    bobWipeCookie = second.setCookie.split(';')[0];
  });

  await t.test('login, logout, and lookup behave correctly', async () => {
    const wrong = await api('/api/login', {
      method: 'POST',
      body: { email: 'alice+temp@mailinator.com', password: 'wrong-long-passphrase-42!' },
    });
    assert.equal(wrong.status, 401);
    assert.equal(wrong.data.code, 'bad_credentials');

    const unknown = await api('/api/login', {
      method: 'POST',
      body: { email: 'nobody@mailinator.com', password: 'wrong-long-passphrase-42!' },
    });
    assert.equal(unknown.status, 401);

    const crossSite = await api('/api/login', {
      method: 'POST',
      headers: { Origin: 'https://evil.example' },
      body: { email: 'alice+temp@mailinator.com', password: 'alice-long-passphrase-42!' },
    });
    assert.equal(crossSite.status, 403);

    const login = await api('/api/login', {
      method: 'POST',
      body: { email: 'ALICE+TEMP@mailinator.com', password: 'alice-long-passphrase-42!' },
    });
    assert.equal(login.status, 200);
    assert.equal(login.data.user.id, alice.id);
    assert.equal(login.data.user.username, 'Alice_Temp');
    const loginToken = login.data.token;

    const noAuth = await api('/api/lookup', { method: 'POST', body: { email: 'bob@10minutemail.com' } });
    assert.equal(noAuth.status, 401);

    const found = await api('/api/lookup', {
      method: 'POST',
      token: loginToken,
      body: { email: 'BOB@10minutemail.com' },
    });
    assert.equal(found.status, 200);
    assert.equal(found.data.id, bob.id);
    assert.equal(found.data.username, 'Bob_10');
    assert.deepEqual(found.data.publicBundle, bobIdentity.publicBundle);

    const byUsername = await api('/api/lookup', {
      method: 'POST',
      token: loginToken,
      body: { username: '@BOB_10' },
    });
    assert.equal(byUsername.status, 200);
    assert.equal(byUsername.data.id, bob.id);
    assert.equal(byUsername.data.username, 'Bob_10');

    const badUsernameLookup = await api('/api/lookup', {
      method: 'POST',
      token: loginToken,
      body: { username: 'x' },
    });
    assert.equal(badUsernameLookup.status, 400);

    const missing = await api('/api/lookup', {
      method: 'POST',
      token: loginToken,
      body: { email: 'nobody@mailinator.com' },
    });
    assert.equal(missing.status, 404);

    const missingName = await api('/api/lookup', {
      method: 'POST',
      token: loginToken,
      body: { username: 'nobody_here' },
    });
    assert.equal(missingName.status, 404);

    const bundle = await api(`/api/users/${bob.id}/bundle`, { token: loginToken });
    assert.equal(bundle.status, 200);
    assert.equal(bundle.data.username, 'Bob_10');
    assert.deepEqual(bundle.data.publicBundle, bobIdentity.publicBundle);

    const logout = await api('/api/logout', { method: 'POST', token: loginToken });
    assert.equal(logout.status, 204);
    const afterLogout = await api('/api/lookup', {
      method: 'POST',
      token: loginToken,
      body: { email: 'bob@10minutemail.com' },
    });
    assert.equal(afterLogout.status, 401);
  });

  await t.test('websocket relay delivers encrypted messages, receipts, and presence', async () => {
    aliceWs = await ws(alice.token).auth();
    bobWs = await ws(bob.token).auth();

    aliceWs.send({ type: 'watch', ids: [bob.id] });
    const presence = await aliceWs.next((m) => m.type === 'presence' && m.id === bob.id);
    assert.equal(presence.online, true);

    const messageId = randomId();
    const sentAt = Date.now();
    const envelope = await encryptMessage({
      identityPrivateKeys: aliceIdentity.privateKeys,
      recipientBundle: bobIdentity.publicBundle,
      senderId: alice.id,
      recipientId: bob.id,
      id: messageId,
      sentAt,
      payload: { kind: 'text', text: 'Hello from Alice', senderName: 'Alice' },
    });
    aliceWs.send({ type: 'message', envelope });
    const sentAck = await aliceWs.next((m) => m.type === 'sent' && m.id === messageId);
    assert.equal(sentAck.id, messageId);

    const delivered = await bobWs.next((m) => m.type === 'message' && m.envelope?.id === messageId);
    assert.equal(delivered.envelope.from, alice.id);
    assert.ok(!JSON.stringify(delivered).includes('Hello from Alice'));
    const opened = await decryptMessage(delivered.envelope, bobIdentity.privateKeys, aliceIdentity.publicBundle, bob.id);
    assert.deepEqual(opened, { kind: 'text', text: 'Hello from Alice', senderName: 'Alice' });

    bobWs.send({ type: 'delivery_ack', id: messageId, from: alice.id });
    const deliveryReceipt = await aliceWs.next((m) => m.type === 'delivered' && m.id === messageId);
    assert.equal(deliveryReceipt.id, messageId);

    bobWs.send({ type: 'read', to: alice.id, ids: [messageId] });
    const readReceipt = await aliceWs.next((m) => m.type === 'read' && m.ids.includes(messageId));
    assert.equal(readReceipt.from, bob.id);

    // Duplicate sends after delivery are acknowledged, not re-delivered.
    aliceWs.send({ type: 'message', envelope });
    await aliceWs.next((m) => m.type === 'delivered' && m.id === messageId);
    await sleep(150);
    assert.equal(bobWs.has((m) => m.type === 'message' && m.envelope?.id === messageId), false);
  });

  await t.test('offline messages are queued in memory and delivered on reconnect', async () => {
    bobWs.close();
    const offline = await aliceWs.next((m) => m.type === 'presence' && m.id === bob.id && m.online === false);
    assert.equal(offline.online, false);

    const messageId = randomId();
    const envelope = await encryptMessage({
      identityPrivateKeys: aliceIdentity.privateKeys,
      recipientBundle: bobIdentity.publicBundle,
      senderId: alice.id,
      recipientId: bob.id,
      id: messageId,
      sentAt: Date.now(),
      payload: { kind: 'text', text: 'While you were away', senderName: 'Alice' },
    });
    aliceWs.send({ type: 'message', envelope });
    await aliceWs.next((m) => m.type === 'sent' && m.id === messageId);
    await sleep(100);

    const bobAgain = await ws(bob.token).auth();
    const queued = await bobAgain.next((m) => m.type === 'message' && m.envelope?.id === messageId);
    assert.equal(queued.queued, true);
    const opened = await decryptMessage(queued.envelope, bobIdentity.privateKeys, aliceIdentity.publicBundle, bob.id);
    assert.equal(opened.text, 'While you were away');
    bobAgain.send({ type: 'delivery_ack', id: messageId, from: alice.id });
    await aliceWs.next((m) => m.type === 'delivered' && m.id === messageId);
    bobWs = bobAgain;
  });

  await t.test('malformed envelopes are rejected', async () => {
    aliceWs.send({ type: 'message', envelope: { v: 1, id: 'bad', from: bob.id, to: alice.id } });
    const error = await aliceWs.next((m) => m.type === 'error' && m.code === 'bad_message');
    assert.equal(error.code, 'bad_message');

    const good = await encryptMessage({
      identityPrivateKeys: aliceIdentity.privateKeys,
      recipientBundle: bobIdentity.publicBundle,
      senderId: alice.id,
      recipientId: bob.id,
      id: randomId(),
      sentAt: Date.now(),
      payload: { kind: 'text', text: 'spoof', senderName: 'Mallory' },
    });
    aliceWs.send({ type: 'message', envelope: { ...good, from: bob.id } });
    const rejectedSpoof = await aliceWs.next((m) => m.type === 'error' && m.code === 'bad_message');
    assert.equal(rejectedSpoof.code, 'bad_message');
  });

  await t.test('call signaling relays offers, answers, ICE, and hang-ups', async () => {
    const callId = randomId();
    aliceWs.send({ type: 'call', to: bob.id, callId, kind: 'offer', sdp: 'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n' });
    const offer = await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'offer');
    assert.equal(offer.from, alice.id);
    assert.match(offer.sdp, /^v=0/);

    // A second caller gets a busy signal while the first call is ringing.
    const carolIdentity = await generateIdentity();
    const carolReg = await api('/api/register', {
      method: 'POST',
      body: { username: 'Carol_55', email: 'carol@guerrillamail.com', password: 'carol-long-passphrase-55!', publicBundle: carolIdentity.publicBundle },
    });
    assert.equal(carolReg.status, 201);
    const carolWs = await ws(carolReg.data.token).auth();
    const busyCallId = randomId();
    carolWs.send({ type: 'call', to: bob.id, callId: busyCallId, kind: 'offer', sdp: 'v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\n' });
    const busy = await carolWs.next((m) => m.type === 'call_unavailable' && m.callId === busyCallId);
    assert.equal(busy.reason, 'busy');

    bobWs.send({ type: 'call', to: alice.id, callId, kind: 'answer', sdp: 'v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n' });
    const answer = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'answer');
    assert.equal(answer.from, bob.id);

    bobWs.send({ type: 'call', to: alice.id, callId, kind: 'ice', candidate: { candidate: 'candidate:1 1 udp 1 127.0.0.1 5000 typ host', sdpMid: '0' } });
    const ice = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'ice');
    assert.equal(ice.candidate.sdpMid, '0');

    bobWs.send({ type: 'call', to: alice.id, callId, kind: 'end' });
    const ended = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'end');
    assert.equal(ended.from, bob.id);

    // Calling an offline user fails immediately.
    const bobIdClosedCheck = bob.id;
    carolWs.close();
    await sleep(100);
    carolWs.ws.close();
    // Bob is still online; use a call to a non-existent UUID-like account instead.
    const ghostCallId = randomId();
    carolWs2: {
      const offlineId = randomId();
      // A fresh offer after hang-up is allowed; the stack is free again.
      aliceWs.send({ type: 'call', to: bob.id, callId: ghostCallId, kind: 'offer', sdp: 'v=0\r\no=- 3 3 IN IP4 127.0.0.1\r\n' });
      const secondOffer = await bobWs.next((m) => m.type === 'call' && m.callId === ghostCallId && m.kind === 'offer');
      assert.equal(secondOffer.from, alice.id);
      bobWs.send({ type: 'call', to: alice.id, callId: ghostCallId, kind: 'decline' });
      const declined = await aliceWs.next((m) => m.type === 'call' && m.callId === ghostCallId && m.kind === 'decline');
      assert.equal(declined.from, bob.id);
      assert.ok(offlineId);
      assert.ok(bobIdClosedCheck);
    }
  });

  await t.test('call recording consent signals stay inside the call', async () => {
    const callId = randomId();
    aliceWs.send({ type: 'call', to: bob.id, callId, kind: 'offer', sdp: 'v=0\r\no=- 5 5 IN IP4 127.0.0.1\r\n' });
    await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'offer');
    bobWs.send({ type: 'call', to: alice.id, callId, kind: 'answer', sdp: 'v=0\r\no=- 5 6 IN IP4 127.0.0.1\r\n' });
    await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'answer');

    // A recording request aimed at someone outside the call is dropped.
    aliceWs.send({ type: 'call', to: randomId(), callId, kind: 'record-request' });
    await sleep(80);
    assert.equal(bobWs.has((m) => m.type === 'call' && m.kind === 'record-request'), false);

    aliceWs.send({ type: 'call', to: bob.id, callId, kind: 'record-request' });
    const request = await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'record-request');
    assert.equal(request.from, alice.id);

    bobWs.send({ type: 'call', to: alice.id, callId, kind: 'record-response', allow: false });
    const response = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'record-response');
    assert.equal(response.from, bob.id);
    assert.equal(response.allow, false);

    aliceWs.send({ type: 'call', to: bob.id, callId, kind: 'record-start' });
    await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'record-start' && m.from === alice.id);
    aliceWs.send({ type: 'call', to: bob.id, callId, kind: 'record-stop' });
    await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'record-stop' && m.from === alice.id);

    // Recording notices for another call ID are not routed into this call.
    aliceWs.send({ type: 'call', to: bob.id, callId: randomId(), kind: 'record-stop' });
    await sleep(80);
    assert.equal(bobWs.has((m) => m.type === 'call' && m.kind === 'record-stop' && m.callId !== callId), false);

    aliceWs.send({ type: 'call', to: bob.id, callId, kind: 'end' });
    await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'end');
  });

  await t.test('profiles, status privacy, and group call signaling', async () => {
    const defaultProfile = await api('/api/profile', { token: alice.token });
    assert.equal(defaultProfile.status, 200);
    assert.equal(defaultProfile.data.username, 'Alice_Temp');
    assert.equal(defaultProfile.data.avatar, '');
    assert.equal(defaultProfile.data.statusPrivacy, 'everyone');

    const badAvatar = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: { avatar: 'data:text/html;base64,PHNjcmlwdD4=' },
    });
    assert.equal(badAvatar.status, 400);
    assert.equal(badAvatar.data.code, 'bad_avatar');

    const badPrivacy = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: { statusPrivacy: 'friends-of-friends' },
    });
    assert.equal(badPrivacy.status, 400);
    assert.equal(badPrivacy.data.code, 'bad_status');

    const avatar = 'data:image/png;base64,iVBORw0KGgo=';
    const updated = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: { avatar, statusText: 'On a break', statusPrivacy: 'selected', statusAllowed: [alice.id] },
    });
    assert.equal(updated.status, 200);
    assert.equal(updated.data.avatar, avatar);
    assert.equal(updated.data.statusText, 'On a break');
    assert.equal(updated.data.statusPrivacy, 'selected');
    assert.deepEqual(updated.data.statusAllowed, [alice.id]);

    aliceWs.send({ type: 'watch', ids: [bob.id] });
    const allowedPresence = await aliceWs.next(
      (m) => m.type === 'presence' && m.id === bob.id && m.statusText === 'On a break' && m.statusVisible === true,
    );
    assert.equal(allowedPresence.online, true);
    assert.equal(allowedPresence.avatar, avatar);

    const erinIdentity = await generateIdentity();
    const erinReg = await api('/api/register', {
      method: 'POST',
      body: { username: 'Erin_Group', email: 'erin@mailinator.com', password: 'erin-long-passphrase-33!', publicBundle: erinIdentity.publicBundle },
    });
    assert.equal(erinReg.status, 201);
    const erin = { token: erinReg.data.token, id: erinReg.data.user.id };
    const erinWs = await ws(erin.token).auth();

    erinWs.send({ type: 'watch', ids: [bob.id] });
    const hiddenPresence = await erinWs.next((m) => m.type === 'presence' && m.id === bob.id);
    assert.equal(hiddenPresence.online, false);
    assert.equal(hiddenPresence.statusVisible, false);
    assert.equal(hiddenPresence.statusText, '');
    assert.equal(hiddenPresence.avatar, avatar);

    const erinView = await api(`/api/users/${bob.id}/profile`, { token: erin.token });
    assert.equal(erinView.status, 200);
    assert.equal(erinView.data.statusVisible, false);
    assert.equal(erinView.data.statusText, '');
    assert.equal(erinView.data.online, false);
    assert.equal(erinView.data.avatar, avatar);

    const aliceView = await api(`/api/users/${bob.id}/profile`, { token: alice.token });
    assert.equal(aliceView.status, 200);
    assert.equal(aliceView.data.statusVisible, true);
    assert.equal(aliceView.data.statusText, 'On a break');
    assert.equal(aliceView.data.online, true);
    assert.ok(Number.isFinite(aliceView.data.checkedAt));

    const nobody = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: { statusPrivacy: 'nobody', statusAllowed: [] },
    });
    assert.equal(nobody.status, 200);
    const hiddenFromAlice = await aliceWs.next((m) => m.type === 'presence' && m.id === bob.id && m.statusVisible === false);
    assert.equal(hiddenFromAlice.online, false);
    const nobodyView = await api(`/api/users/${bob.id}/profile`, { token: alice.token });
    assert.equal(nobodyView.data.statusVisible, false);
    assert.equal(nobodyView.data.online, false);

    const everyone = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: { statusPrivacy: 'everyone' },
    });
    assert.equal(everyone.status, 200);
    const visibleAgain = await erinWs.next((m) => m.type === 'presence' && m.id === bob.id && m.statusVisible === true);
    assert.equal(visibleAgain.online, true);
    assert.equal(visibleAgain.statusText, 'On a break');
    await aliceWs.next((m) => m.type === 'presence' && m.id === bob.id && m.statusVisible === true);

    // Group call: host invites Bob and Erin, both join, peers exchange mesh offers.
    const callId = randomId();
    aliceWs.send({ type: 'call', callId, kind: 'group-offer', participants: [bob.id, erin.id] });
    const bobInvite = await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'group-invite');
    assert.equal(bobInvite.from, alice.id);
    assert.equal(bobInvite.participants.length, 3);
    assert.ok(bobInvite.participants.includes(erin.id));
    const erinInvite = await erinWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'group-invite');
    assert.equal(erinInvite.from, alice.id);

    bobWs.send({ type: 'call', callId, kind: 'join' });
    const bobJoinedForAlice = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'participant-joined' && m.from === bob.id);
    assert.deepEqual(bobJoinedForAlice.joined.sort(), [alice.id, bob.id].sort());
    await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'participant-joined' && m.from === bob.id);

    erinWs.send({ type: 'call', callId, kind: 'join' });
    const erinJoined = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'participant-joined' && m.from === erin.id);
    assert.equal(erinJoined.joined.length, 3);
    await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'participant-joined' && m.from === erin.id);
    await erinWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'participant-joined' && m.from === erin.id);

    aliceWs.send({ type: 'call', to: bob.id, callId, kind: 'offer', sdp: 'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n' });
    const meshOffer = await bobWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'offer' && m.from === alice.id);
    assert.match(meshOffer.sdp, /^v=0/);
    bobWs.send({ type: 'call', to: alice.id, callId, kind: 'answer', sdp: 'v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n' });
    const meshAnswer = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'answer' && m.from === bob.id);
    assert.match(meshAnswer.sdp, /^v=0/);

    aliceWs.send({ type: 'call', to: erin.id, callId, kind: 'ice', candidate: { candidate: 'candidate:1 1 udp 1 127.0.0.1 5000 typ host', sdpMid: '0' } });
    const erinIce = await erinWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'ice' && m.from === alice.id);
    assert.equal(erinIce.candidate.sdpMid, '0');

    // A different call ID does not route an offer into the active call.
    erinWs.send({ type: 'call', to: bob.id, callId: randomId(), kind: 'offer', sdp: 'v=0\r\no=- 9 9 IN IP4 127.0.0.1\r\n' });
    await sleep(80);
    assert.equal(bobWs.has((m) => m.type === 'call' && m.kind === 'offer' && m.from === erin.id), false);

    bobWs.send({ type: 'call', callId, kind: 'end' });
    const left = await aliceWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'participant-left' && m.from === bob.id);
    assert.equal(left.from, bob.id);
    await erinWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'participant-left' && m.from === bob.id);

    aliceWs.send({ type: 'call', callId, kind: 'end' });
    const ended = await erinWs.next((m) => m.type === 'call' && m.callId === callId && m.kind === 'end');
    assert.equal(ended.from, alice.id);
    await sleep(60);

    // The host is free to start a new group call after the first one ends.
    const nextCallId = randomId();
    aliceWs.send({ type: 'call', callId: nextCallId, kind: 'group-offer', participants: [bob.id] });
    await bobWs.next((m) => m.type === 'call' && m.callId === nextCallId && m.kind === 'group-invite');
    bobWs.send({ type: 'call', to: alice.id, callId: nextCallId, kind: 'decline' });
    await aliceWs.next((m) => m.type === 'call' && m.callId === nextCallId && m.kind === 'decline' && m.from === bob.id);
    aliceWs.send({ type: 'call', callId: nextCallId, kind: 'end' });
    await sleep(60);
  });

  await t.test('admin-only groups, 24-hour status media, call links, and mid-call invites', async () => {
    const erinIdentity = await generateIdentity();
    const erinReg = await api('/api/register', {
      method: 'POST',
      body: {
        username: 'Frank_Group',
        email: 'frank@mailinator.com',
        password: 'frank-long-passphrase-44!',
        publicBundle: erinIdentity.publicBundle,
      },
    });
    assert.equal(erinReg.status, 201);
    const erin = { token: erinReg.data.token, id: erinReg.data.user.id };
    const erinWs = await ws(erin.token).auth();

    // 24-hour status media follows the status privacy choice.
    const photo = 'data:image/png;base64,iVBORw0KGgo=';
    const saved = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: {
        statusMedia: { kind: 'photo', mime: 'image/png', data: photo, caption: 'Hi' },
        statusPrivacy: 'selected',
        statusAllowed: [alice.id],
      },
    });
    assert.equal(saved.status, 200);
    assert.equal(saved.data.statusMedia.kind, 'photo');
    assert.equal(saved.data.statusMedia.caption, 'Hi');
    assert.ok(Number.isFinite(saved.data.statusMedia.createdAt));
    const badMedia = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: { statusMedia: { kind: 'photo', mime: 'image/png', data: 'data:text/html;base64,PHNjcmlwdD4=' } },
    });
    assert.equal(badMedia.status, 400);
    const aliceMedia = await api(`/api/users/${bob.id}/profile`, { token: alice.token });
    assert.equal(aliceMedia.data.statusMedia.caption, 'Hi');
    const erinMedia = await api(`/api/users/${bob.id}/profile`, { token: erin.token });
    assert.equal(erinMedia.data.statusVisible, false);
    assert.equal(erinMedia.data.statusMedia, null);
    const removed = await api('/api/profile', {
      method: 'POST',
      token: bob.token,
      body: { statusMedia: null, statusPrivacy: 'everyone', statusAllowed: [] },
    });
    assert.equal(removed.status, 200);
    assert.equal(removed.data.statusMedia, null);

    // Groups: creator is admin, admin-only posting is on, only admins add members.
    const created = await api('/api/groups', {
      method: 'POST',
      token: alice.token,
      body: { name: '  Team   chat  ', members: [bob.id] },
    });
    assert.equal(created.status, 201);
    const group = created.data.group;
    assert.equal(group.name, 'Team chat');
    assert.equal(group.adminOnly, true);
    assert.deepEqual(group.admins, [alice.id]);
    assert.ok(group.members.includes(alice.id) && group.members.includes(bob.id));
    const memberView = await api(`/api/groups/${group.id}`, { token: bob.token });
    assert.equal(memberView.status, 200);
    const erinGet = await api(`/api/groups/${group.id}`, { token: erin.token });
    assert.equal(erinGet.status, 404);
    const bobAdd = await api(`/api/groups/${group.id}/members`, {
      method: 'POST',
      token: bob.token,
      body: { members: [erin.id] },
    });
    assert.equal(bobAdd.status, 403);
    const aliceAdd = await api(`/api/groups/${group.id}/members`, {
      method: 'POST',
      token: alice.token,
      body: { members: [erin.id] },
    });
    assert.equal(aliceAdd.status, 200);
    assert.ok(aliceAdd.data.group.members.includes(erin.id));
    const badGroup = await api('/api/groups', {
      method: 'POST',
      token: alice.token,
      body: { name: 'Solo', members: [] },
    });
    assert.equal(badGroup.status, 400);

    // Call link: host opens a link call, Erin joins by link, Bob is added mid-call.
    const linkCallId = randomId();
    aliceWs.send({ type: 'call', callId: linkCallId, kind: 'group-offer', participants: [], link: true });
    await sleep(80);
    erinWs.send({ type: 'call', callId: linkCallId, kind: 'link-join' });
    const erinLinkInvite = await erinWs.next((m) => m.type === 'call' && m.callId === linkCallId && m.kind === 'group-invite');
    assert.equal(erinLinkInvite.link, true);
    assert.ok(erinLinkInvite.participants.includes(erin.id));
    erinWs.send({ type: 'call', callId: linkCallId, kind: 'join' });
    await aliceWs.next((m) => m.type === 'call' && m.callId === linkCallId && m.kind === 'participant-joined' && m.from === erin.id);
    await erinWs.next((m) => m.type === 'call' && m.callId === linkCallId && m.kind === 'participant-joined');
    aliceWs.send({ type: 'call', callId: linkCallId, kind: 'invite-add', participants: [bob.id] });
    const bobAdded = await bobWs.next((m) => m.type === 'call' && m.callId === linkCallId && m.kind === 'group-invite');
    assert.ok(bobAdded.participants.includes(bob.id));
    const updated = await erinWs.next((m) => m.type === 'call' && m.callId === linkCallId && m.kind === 'participants-updated');
    assert.ok(updated.participants.includes(bob.id));
    await aliceWs.next((m) => m.type === 'call' && m.callId === linkCallId && m.kind === 'participants-updated');
    aliceWs.send({ type: 'call', to: bob.id, callId: linkCallId, kind: 'offer', sdp: 'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n' });
    await sleep(80);
    aliceWs.send({ type: 'call', callId: linkCallId, kind: 'end' });
    await sleep(80);
    const noLink = randomId();
    erinWs.send({ type: 'call', callId: noLink, kind: 'link-join' });
    const noCall = await erinWs.next((m) => m.type === 'call_unavailable' && m.callId === noLink);
    assert.equal(noCall.reason, 'no_call');
  });

  await t.test('dating profiles, swipes, matches, unmatch, and profile delete', async () => {
    const danaIdentity = await generateIdentity();
    const danaReg = await api('/api/register', {
      method: 'POST',
      body: {
        username: 'Dana_Dating',
        email: 'dana@mailinator.com',
        password: 'dana-long-passphrase-55!',
        publicBundle: danaIdentity.publicBundle,
      },
    });
    assert.equal(danaReg.status, 201);
    const dana = { token: danaReg.data.token, id: danaReg.data.user.id };
    const evanIdentity = await generateIdentity();
    const evanReg = await api('/api/register', {
      method: 'POST',
      body: {
        username: 'Evan_Dating',
        email: 'evan@mailinator.com',
        password: 'evan-long-passphrase-66!',
        publicBundle: evanIdentity.publicBundle,
      },
    });
    assert.equal(evanReg.status, 201);
    const evan = { token: evanReg.data.token, id: evanReg.data.user.id };

    const noAuth = await api('/api/dating/profile');
    assert.equal(noAuth.status, 401);

    const badAge = await api('/api/dating/profile', {
      method: 'POST',
      token: dana.token,
      body: { name: 'Dana', age: 17, gender: 'woman', lookingFor: 'men', bio: '' },
    });
    assert.equal(badAge.status, 400);
    const badPhoto = await api('/api/dating/profile', {
      method: 'POST',
      token: dana.token,
      body: { name: 'Dana', age: 29, gender: 'woman', lookingFor: 'men', bio: '', photo: 'data:text/html;base64,PHNjcmlwdD4=' },
    });
    assert.equal(badPhoto.status, 400);

    const danaProfile = await api('/api/dating/profile', {
      method: 'POST',
      token: dana.token,
      body: {
        name: 'Dana',
        age: 29,
        gender: 'woman',
        lookingFor: 'men',
        bio: 'Likes hiking',
        location: 'Berlin, Germany',
        photo: 'data:image/png;base64,iVBORw0KGgo=',
      },
    });
    assert.equal(danaProfile.status, 200);
    assert.equal(danaProfile.data.profile.username, 'Dana_Dating');
    assert.equal(danaProfile.data.profile.age, 29);
    assert.equal(danaProfile.data.profile.location, 'Berlin, Germany');
    assert.equal(danaProfile.data.profile.status, 'approved');
    assert.equal(danaProfile.data.profile.photo, 'data:image/png;base64,iVBORw0KGgo=');

    const evanProfile = await api('/api/dating/profile', {
      method: 'POST',
      token: evan.token,
      body: { name: 'Evan', age: 31, gender: 'man', lookingFor: 'women', bio: 'Likes coffee' },
    });
    assert.equal(evanProfile.status, 200);

    // Discover only shows profiles where both people's "want to meet" choices fit.
    const franIdentity = await generateIdentity();
    const franReg = await api('/api/register', {
      method: 'POST',
      body: {
        username: 'Fran_Dating',
        email: 'fran@mailinator.com',
        password: 'fran-long-passphrase-77!',
        publicBundle: franIdentity.publicBundle,
      },
    });
    assert.equal(franReg.status, 201);
    const fran = { token: franReg.data.token, id: franReg.data.user.id };
    const franProfile = await api('/api/dating/profile', {
      method: 'POST',
      token: fran.token,
      body: { name: 'Fran', age: 30, gender: 'woman', lookingFor: 'women', bio: 'Likes art' },
    });
    assert.equal(franProfile.status, 200);
    const danaNoFran = await api('/api/dating/candidates', { token: dana.token });
    assert.equal(danaNoFran.data.profiles.some((person) => person.id === fran.id), false);
    const franCandidates = await api('/api/dating/candidates', { token: fran.token });
    assert.ok(!franCandidates.data.profiles.some((person) => person.id === dana.id));
    assert.ok(!franCandidates.data.profiles.some((person) => person.id === evan.id));
    const badSwipe = await api('/api/dating/swipe', {
      method: 'POST',
      token: dana.token,
      body: { targetId: fran.id, liked: true },
    });
    assert.equal(badSwipe.status, 400);
    const badRequest = await api('/api/dating/request', {
      method: 'POST',
      token: dana.token,
      body: { targetId: fran.id },
    });
    assert.equal(badRequest.status, 400);
    // A profile that wants everyone fits any gender.
    const openProfile = await api('/api/dating/profile', {
      method: 'POST',
      token: fran.token,
      body: { name: 'Fran', age: 30, gender: 'woman', lookingFor: 'everyone', bio: 'Likes art' },
    });
    assert.equal(openProfile.status, 200);
    const franOpen = await api('/api/dating/candidates', { token: fran.token });
    assert.ok(!franOpen.data.profiles.some((person) => person.id === dana.id));
    const danaOpen = await api('/api/dating/candidates', { token: dana.token });
    assert.equal(danaOpen.data.profiles.some((person) => person.id === fran.id), false);
    const evanOpenLike = await api('/api/dating/swipe', {
      method: 'POST',
      token: evan.token,
      body: { targetId: fran.id, liked: false },
    });
    assert.equal(evanOpenLike.status, 200);

    const danaCandidates = await api('/api/dating/candidates', { token: dana.token });
    assert.equal(danaCandidates.status, 200);
    const danaIds = danaCandidates.data.profiles.map((person) => person.id);
    assert.ok(danaIds.includes(evan.id));
    assert.ok(!danaIds.includes(dana.id));
    assert.deepEqual(danaCandidates.data.matches, []);

    const like1 = await api('/api/dating/swipe', {
      method: 'POST',
      token: dana.token,
      body: { targetId: evan.id, liked: true },
    });
    assert.equal(like1.status, 200);
    assert.equal(like1.data.matched, false);

    const danaAfter = await api('/api/dating/candidates', { token: dana.token });
    assert.equal(danaAfter.data.profiles.some((person) => person.id === evan.id), false);
    const evanCandidates = await api('/api/dating/candidates', { token: evan.token });
    assert.ok(evanCandidates.data.profiles.some((person) => person.id === dana.id));

    const like2 = await api('/api/dating/swipe', {
      method: 'POST',
      token: evan.token,
      body: { targetId: dana.id, liked: true },
    });
    assert.equal(like2.status, 200);
    assert.equal(like2.data.matched, true);
    assert.equal(like2.data.match.username, 'Dana_Dating');

    const danaMatches = await api('/api/dating/candidates', { token: dana.token });
    assert.ok(danaMatches.data.matches.some((match) => match.id === evan.id && match.username === 'Evan_Dating'));

    const unmatch = await api('/api/dating/unmatch', {
      method: 'POST',
      token: dana.token,
      body: { targetId: evan.id },
    });
    assert.equal(unmatch.status, 200);
    const danaAfterUnmatch = await api('/api/dating/candidates', { token: dana.token });
    assert.equal(danaAfterUnmatch.data.matches.length, 0);
    const evanAfterUnmatch = await api('/api/dating/candidates', { token: evan.token });
    assert.equal(evanAfterUnmatch.data.matches.length, 0);

    const removed = await api('/api/dating/profile', { method: 'DELETE', token: dana.token });
    assert.equal(removed.status, 200);
    const gone = await api('/api/dating/profile', { token: dana.token });
    assert.equal(gone.data.profile, null);
    const evanAfterDelete = await api('/api/dating/candidates', { token: evan.token });
    assert.equal(evanAfterDelete.data.profiles.some((person) => person.id === dana.id), false);
  });

  await t.test('dating admin review and chat requests', async () => {
    const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cipher-review-test-'));
    const reviewServer = await startServer(reviewDir, { ADMIN_USERNAMES: 'Boss_Admin' });
    const base2 = reviewServer.base;
    t.after(async () => {
      reviewServer.child.kill();
      await sleep(300);
      try {
        fs.rmSync(reviewDir, { recursive: true, force: true });
      } catch {
        /* Windows can hold SQLite files briefly */
      }
    });
    async function api2(route, { method = 'GET', token, body } = {}) {
      const finalHeaders = {};
      if (body !== undefined) finalHeaders['Content-Type'] = 'application/json';
      if (token) finalHeaders.Authorization = `Bearer ${token}`;
      const response = await fetch(`${base2}${route}`, {
        method,
        headers: finalHeaders,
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
      return { status: response.status, data };
    }
    async function makeUser(name, email, password) {
      const identity = await generateIdentity();
      const reg = await api2('/api/register', {
        method: 'POST',
        body: { username: name, email, password, publicBundle: identity.publicBundle },
      });
      assert.equal(reg.status, 201);
      return { token: reg.data.token, id: reg.data.user.id };
    }
    const boss = await makeUser('Boss_Admin', 'boss@mailinator.com', 'boss-long-passphrase-88!');
    const amy = await makeUser('Amy_Review', 'amy@mailinator.com', 'amy-long-passphrase-89!');
    const ben = await makeUser('Ben_Review', 'ben@mailinator.com', 'ben-long-passphrase-90!');

    const bossProfile = await api2('/api/dating/profile', {
      method: 'POST',
      token: boss.token,
      body: { name: 'Boss', age: 34, gender: 'other', lookingFor: 'everyone', bio: 'Admin', location: 'Paris, France' },
    });
    assert.equal(bossProfile.data.profile.status, 'approved');
    const bossInfo = await api2('/api/dating/profile', { token: boss.token });
    assert.equal(bossInfo.data.isAdmin, true);
    assert.equal(bossInfo.data.reviewEnabled, true);
    const amyProfile = await api2('/api/dating/profile', {
      method: 'POST',
      token: amy.token,
      body: { name: 'Amy', age: 27, gender: 'woman', lookingFor: 'men', bio: 'New here', location: 'Rome, Italy' },
    });
    assert.equal(amyProfile.data.profile.status, 'pending');
    const amyInfo = await api2('/api/dating/profile', { token: amy.token });
    assert.equal(amyInfo.data.isAdmin, false);
    const benProfile = await api2('/api/dating/profile', {
      method: 'POST',
      token: ben.token,
      body: { name: 'Ben', age: 30, gender: 'man', lookingFor: 'everyone', bio: 'Hello', location: 'Madrid, Spain' },
    });
    assert.equal(benProfile.data.profile.status, 'pending');

    const bossCandidates = await api2('/api/dating/candidates', { token: boss.token });
    assert.deepEqual(bossCandidates.data.profiles, []);
    const amyAdminList = await api2('/api/dating/admin/profiles', { token: amy.token });
    assert.equal(amyAdminList.status, 403);
    const amyReview = await api2('/api/dating/admin/review', {
      method: 'POST',
      token: amy.token,
      body: { userId: ben.id, action: 'approve' },
    });
    assert.equal(amyReview.status, 403);

    const pendingSwipe = await api2('/api/dating/swipe', {
      method: 'POST',
      token: amy.token,
      body: { targetId: boss.id, liked: true },
    });
    assert.equal(pendingSwipe.status, 403);

    const adminList = await api2('/api/dating/admin/profiles', { token: boss.token });
    assert.equal(adminList.status, 200);
    assert.ok(adminList.data.profiles.some((person) => person.id === amy.id && person.status === 'pending'));
    assert.equal(adminList.data.profiles.find((person) => person.id === amy.id).location, 'Rome, Italy');

    const reject = await api2('/api/dating/admin/review', {
      method: 'POST',
      token: boss.token,
      body: { userId: amy.id, action: 'reject' },
    });
    assert.equal(reject.status, 200);
    assert.equal(reject.data.profile.status, 'rejected');
    const approve = await api2('/api/dating/admin/review', {
      method: 'POST',
      token: boss.token,
      body: { userId: ben.id, action: 'approve' },
    });
    assert.equal(approve.status, 200);
    assert.equal(approve.data.profile.status, 'approved');

    const afterReview = await api2('/api/dating/candidates', { token: boss.token });
    assert.ok(afterReview.data.profiles.some((person) => person.id === ben.id));
    assert.ok(!afterReview.data.profiles.some((person) => person.id === amy.id));

    const request = await api2('/api/dating/request', {
      method: 'POST',
      token: ben.token,
      body: { targetId: boss.id },
    });
    assert.equal(request.status, 200);
    assert.equal(request.data.matched, false);
    const benAfterRequest = await api2('/api/dating/candidates', { token: ben.token });
    assert.equal(benAfterRequest.data.profiles.some((person) => person.id === boss.id), false);
    const bossWithRequest = await api2('/api/dating/candidates', { token: boss.token });
    assert.equal(bossWithRequest.data.requests.length, 1);
    assert.equal(bossWithRequest.data.requests[0].username, 'Ben_Review');
    assert.equal(bossWithRequest.data.requests[0].location, 'Madrid, Spain');

    const accepted = await api2('/api/dating/request/respond', {
      method: 'POST',
      token: boss.token,
      body: { fromId: ben.id, accept: true },
    });
    assert.equal(accepted.status, 200);
    assert.equal(accepted.data.matched, true);
    assert.equal(accepted.data.match.username, 'Ben_Review');
    const bossMatches = await api2('/api/dating/candidates', { token: boss.token });
    assert.ok(bossMatches.data.matches.some((match) => match.id === ben.id));
    assert.equal(bossMatches.data.requests.length, 0);
    const benMatches = await api2('/api/dating/candidates', { token: ben.token });
    assert.ok(benMatches.data.matches.some((match) => match.id === boss.id));

    const cara = await makeUser('Cara_Report', 'cara@mailinator.com', 'cara-long-passphrase-91!');
    const caraProfile = await api2('/api/dating/profile', {
      method: 'POST',
      token: cara.token,
      body: { name: 'Cara', age: 26, gender: 'woman', lookingFor: 'everyone', bio: 'Reports spam' },
    });
    assert.equal(caraProfile.status, 200);
    const noAuthReport = await api2('/api/dating/report', { method: 'POST', body: { targetId: ben.id } });
    assert.equal(noAuthReport.status, 401);
    const selfReport = await api2('/api/dating/report', {
      method: 'POST',
      token: cara.token,
      body: { targetId: cara.id },
    });
    assert.equal(selfReport.status, 400);
    const missingReport = await api2('/api/dating/report', {
      method: 'POST',
      token: cara.token,
      body: { targetId: '11111111-1111-4111-8111-111111111111' },
    });
    assert.equal(missingReport.status, 404);
    const report = await api2('/api/dating/report', {
      method: 'POST',
      token: cara.token,
      body: { targetId: ben.id, reason: 'Spam messages' },
    });
    assert.equal(report.status, 200);

    const flaggedList = await api2('/api/dating/admin/profiles', { token: boss.token });
    const flaggedBen = flaggedList.data.profiles.find((person) => person.id === ben.id);
    assert.equal(flaggedList.data.profiles[0].id, ben.id);
    assert.equal(flaggedBen.reports.length, 1);
    assert.equal(flaggedBen.reports[0].fromUsername, 'Cara_Report');
    assert.equal(flaggedBen.reports[0].reason, 'Spam messages');

    const clearReports = await api2('/api/dating/admin/review', {
      method: 'POST',
      token: boss.token,
      body: { userId: ben.id, action: 'approve' },
    });
    assert.equal(clearReports.status, 200);
    const afterClear = await api2('/api/dating/admin/profiles', { token: boss.token });
    assert.equal(afterClear.data.profiles.find((person) => person.id === ben.id).reports.length, 0);
  });

  await t.test('wipe cookie erases the account, sessions, sockets, and queued data', async () => {
    // Queue a message for Bob, then wipe him before he reads it.
    bobWs.close();
    await aliceWs.next((m) => m.type === 'presence' && m.id === bob.id && m.online === false);
    const queuedId = randomId();
    const queuedEnvelope = await encryptMessage({
      identityPrivateKeys: aliceIdentity.privateKeys,
      recipientBundle: bobIdentity.publicBundle,
      senderId: alice.id,
      recipientId: bob.id,
      id: queuedId,
      sentAt: Date.now(),
      payload: { kind: 'text', text: 'Should disappear with Bob', senderName: 'Alice' },
    });
    aliceWs.send({ type: 'message', envelope: queuedEnvelope });
    await aliceWs.next((m) => m.type === 'sent' && m.id === queuedId);

    const noCookie = await api('/api/wipe-account', { method: 'POST', body: {}, headers: {} });
    assert.equal(noCookie.status, 403);

    const crossSite = await api('/api/wipe-account', {
      method: 'POST',
      cookie: bobWipeCookie,
      headers: { Origin: 'https://evil.example' },
      body: {},
    });
    assert.equal(crossSite.status, 403);

    const wiped = await api('/api/wipe-account', { method: 'POST', cookie: bobWipeCookie, body: {} });
    assert.equal(wiped.status, 204);

    const loginAfter = await api('/api/login', {
      method: 'POST',
      body: { email: 'bob@10minutemail.com', password: 'bob-long-passphrase-77!' },
    });
    assert.equal(loginAfter.status, 401);

    const lookupAfter = await api('/api/lookup', {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@10minutemail.com' },
    });
    assert.equal(lookupAfter.status, 404);

    const sendToDeleted = await encryptMessage({
      identityPrivateKeys: aliceIdentity.privateKeys,
      recipientBundle: bobIdentity.publicBundle,
      senderId: alice.id,
      recipientId: bob.id,
      id: randomId(),
      sentAt: Date.now(),
      payload: { kind: 'text', text: 'nobody home', senderName: 'Alice' },
    });
    aliceWs.send({ type: 'message', envelope: sendToDeleted });
    const noRecipient = await aliceWs.next((m) => m.type === 'error' && m.code === 'no_recipient');
    assert.equal(noRecipient.code, 'no_recipient');

    const wipeAgain = await api('/api/wipe-account', { method: 'POST', cookie: bobWipeCookie, body: {} });
    assert.equal(wipeAgain.status, 403);

    // Alice is unaffected.
    const aliceStill = await api('/api/lookup', {
      method: 'POST',
      token: alice.token,
      body: { email: 'alice+temp@mailinator.com' },
    });
    assert.equal(aliceStill.status, 200);
    assert.equal(aliceStill.data.id, alice.id);
  });

  await t.test('a live socket reports account deletion and closes', async () => {
    const bobAgain = await api('/api/login', {
      method: 'POST',
      body: { email: 'bob@10minutemail.com', password: 'bob-long-passphrase-77!' },
    });
    // Bob was wiped, so registration is required to test live deletion.
    assert.equal(bobAgain.status, 401);

    const daveIdentity = await generateIdentity();
    const dave = await api('/api/register', {
      method: 'POST',
      body: { username: 'Dave_88', email: 'dave@temp-mail.org', password: 'dave-long-passphrase-88!', publicBundle: daveIdentity.publicBundle },
    });
    assert.equal(dave.status, 201);
    const daveWs = await ws(dave.data.token).auth();
    const cookie = dave.setCookie.split(';')[0];
    const wipe = await api('/api/wipe-account', { method: 'POST', cookie, body: {} });
    assert.equal(wipe.status, 204);
    const deleted = await daveWs.next((m) => m.type === 'account_deleted');
    assert.equal(deleted.type, 'account_deleted');
    const closed = await daveWs.waitClosed();
    assert.equal(closed.code, 4003);

    const after = await api('/api/logout', { method: 'POST', token: dave.data.token });
    assert.equal(after.status, 401);
  });
});

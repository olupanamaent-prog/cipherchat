import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateIdentity,
  createVaultKey,
  deriveKek,
  wrapVaultKey,
  unwrapVaultKey,
  encryptVault,
  decryptVault,
  encryptMessage,
  decryptMessage,
  computeSafetyNumber,
  bytesToB64,
  b64ToBytes,
  randomId,
} from '../public/crypto.js';


test('base64 helpers round trip binary data', () => {
  const bytes = new Uint8Array(1024);
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = i % 256;
  assert.deepEqual(b64ToBytes(bytesToB64(bytes)), bytes);
});

test('vault key wrap and unwrap round trips and fails with a wrong password', async () => {
  const salt = bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
  // Use a lower iteration count only in tests to keep them fast.
  const vaultKey = createVaultKey();
  const k1 = await deriveKek('correct horse battery staple', salt, 100_000);
  const k2 = await deriveKek('wrong horse battery staple', salt, 100_000);
  const wrapped = await wrapVaultKey(vaultKey, k1);
  const unwrapped = await unwrapVaultKey(wrapped, k1);
  assert.deepEqual(unwrapped, vaultKey);
  await assert.rejects(() => unwrapVaultKey(wrapped, k2));
});

test('vault content is authenticated and hidden at rest', async () => {
  const vaultKey = createVaultKey();
  const plaintext = JSON.stringify({ messages: [{ text: 'top secret launch code' }] });
  const blob = await encryptVault(plaintext, vaultKey);
  assert.ok(!blob.includes('top secret'));
  assert.equal(await decryptVault(blob, vaultKey), plaintext);
  const tampered = JSON.parse(blob);
  tampered.ct = (tampered.ct[0] === 'A' ? 'B' : 'A') + tampered.ct.slice(1);
  await assert.rejects(() => decryptVault(JSON.stringify(tampered), vaultKey));
  await assert.rejects(() => decryptVault(blob, createVaultKey()));
});

test('message encryption round trips for a recipient only', async () => {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const carol = await generateIdentity();
  const payload = {
    kind: 'text',
    text: 'Hello Bob. This message is private.',
    senderName: 'Alice',
  };
  const env = await encryptMessage({
    identityPrivateKeys: alice.privateKeys,
    recipientBundle: bob.publicBundle,
    senderId: 'alice-id',
    recipientId: 'bob-id',
    id: randomId(),
    sentAt: Date.now(),
    payload,
  });
  assert.equal(env.v, 1);
  assert.ok(!JSON.stringify(env).includes('Hello Bob'));
  const opened = await decryptMessage(env, bob.privateKeys, alice.publicBundle, 'bob-id');
  assert.deepEqual(opened, payload);
  await assert.rejects(() => decryptMessage(env, carol.privateKeys, alice.publicBundle, 'carol-id'));
  await assert.rejects(() => decryptMessage(env, bob.privateKeys, carol.publicBundle, 'bob-id'));
});

test('tampering with ciphertext, metadata, or signature is rejected', async () => {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const base = {
    identityPrivateKeys: alice.privateKeys,
    recipientBundle: bob.publicBundle,
    senderId: 'alice-id',
    recipientId: 'bob-id',
    id: randomId(),
    sentAt: Date.now(),
    payload: { kind: 'text', text: 'Original text', senderName: 'Alice' },
  };
  const env = await encryptMessage(base);

  const flipCt = { ...env, ct: (env.ct[0] === 'A' ? 'B' : 'A') + env.ct.slice(1) };
  await assert.rejects(() => decryptMessage(flipCt, bob.privateKeys, alice.publicBundle, 'bob-id'));

  const changedTime = { ...env, sentAt: env.sentAt + 1000 };
  await assert.rejects(() => decryptMessage(changedTime, bob.privateKeys, alice.publicBundle, 'bob-id'));

  const flipSig = { ...env, sig: (env.sig[0] === 'A' ? 'B' : 'A') + env.sig.slice(1) };
  await assert.rejects(() => decryptMessage(flipSig, bob.privateKeys, alice.publicBundle, 'bob-id'));
});

test('each message uses a fresh ephemeral key and random IV', async () => {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const common = {
    identityPrivateKeys: alice.privateKeys,
    recipientBundle: bob.publicBundle,
    senderId: 'alice-id',
    recipientId: 'bob-id',
    sentAt: 1_700_000_000_000,
    payload: { kind: 'text', text: 'same text', senderName: 'Alice' },
  };
  const one = await encryptMessage({ ...common, id: randomId() });
  const two = await encryptMessage({ ...common, id: randomId() });
  assert.notDeepEqual(one.epk, two.epk);
  assert.notEqual(one.iv, two.iv);
  assert.notEqual(one.ct, two.ct);
});

test('file payloads round trip through encryption', async () => {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const fileBytes = crypto.getRandomValues(new Uint8Array(60_000));
  const env = await encryptMessage({
    identityPrivateKeys: alice.privateKeys,
    recipientBundle: bob.publicBundle,
    senderId: 'alice-id',
    recipientId: 'bob-id',
    id: randomId(),
    sentAt: Date.now(),
    payload: {
      kind: 'file',
      senderName: 'Alice',
      file: { name: 'notes.txt', mime: 'text/plain', size: fileBytes.length, data: bytesToB64(fileBytes) },
    },
  });
  const opened = await decryptMessage(env, bob.privateKeys, alice.publicBundle, 'bob-id');
  assert.equal(opened.kind, 'file');
  assert.deepEqual(b64ToBytes(opened.file.data), fileBytes);
});

test('safety numbers match on both sides and change when a key changes', async () => {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const carol = await generateIdentity();
  const ab = await computeSafetyNumber('alice-id', alice.publicBundle, 'bob-id', bob.publicBundle);
  const ba = await computeSafetyNumber('bob-id', bob.publicBundle, 'alice-id', alice.publicBundle);
  const ac = await computeSafetyNumber('alice-id', alice.publicBundle, 'carol-id', carol.publicBundle);
  assert.equal(ab, ba);
  assert.notEqual(ab, ac);
  assert.match(ab, /^(\d{5} ){11}\d{5}$/);
  assert.equal((await computeSafetyNumber('alice-id', alice.publicBundle, 'bob-id', bob.publicBundle)), ab);
});

test('KDF rejects unsafe iteration counts', async () => {
  const salt = bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
  await assert.rejects(() => deriveKek('some long password', salt, 1));
  await assert.rejects(() => deriveKek('', salt, 100_000));
});

// Cipher client-side cryptography. This module runs in the browser and in Node tests.
// Private keys and plaintext never leave this module's caller except as ciphertext.

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const KDF_ITERATIONS = 600_000;
const KDF_MIN_ITERATIONS = 100_000;
const KDF_MAX_ITERATIONS = 2_000_000;
const P256_COORD = /^[A-Za-z0-9_-]{43}$/;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

export function bytesToB64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < view.length; i += step) {
    binary += String.fromCharCode(...view.subarray(i, i + step));
  }
  return btoa(binary);
}

export function b64ToBytes(value) {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function utf8(value) {
  return encoder.encode(value);
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function cleanPublicJwk(jwk) {
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

export function isValidPublicJwk(jwk) {
  return Boolean(
    jwk &&
      typeof jwk === 'object' &&
      jwk.kty === 'EC' &&
      jwk.crv === 'P-256' &&
      typeof jwk.x === 'string' &&
      typeof jwk.y === 'string' &&
      P256_COORD.test(jwk.x) &&
      P256_COORD.test(jwk.y) &&
      !('d' in jwk),
  );
}

export function normalizeBundle(bundle) {
  if (
    !bundle ||
    typeof bundle !== 'object' ||
    !isValidPublicJwk(bundle.enc) ||
    !isValidPublicJwk(bundle.sign)
  ) {
    throw new Error('Invalid public key bundle.');
  }
  return { enc: cleanPublicJwk(bundle.enc), sign: cleanPublicJwk(bundle.sign) };
}

function privateJwk(jwk) {
  if (
    !jwk ||
    typeof jwk.d !== 'string' ||
    jwk.kty !== 'EC' ||
    jwk.crv !== 'P-256' ||
    typeof jwk.x !== 'string' ||
    typeof jwk.y !== 'string' ||
    !P256_COORD.test(jwk.x) ||
    !P256_COORD.test(jwk.y)
  ) {
    throw new Error('Invalid private key.');
  }
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d };
}

export function randomId() {
  return globalThis.crypto.randomUUID();
}

export async function generateIdentity() {
  const encPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const signPair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const encPrivate = await subtle.exportKey('jwk', encPair.privateKey);
  const encPublic = await subtle.exportKey('jwk', encPair.publicKey);
  const signPrivate = await subtle.exportKey('jwk', signPair.privateKey);
  const signPublic = await subtle.exportKey('jwk', signPair.publicKey);

  return {
    privateKeys: {
      enc: privateJwk(encPrivate),
      sign: privateJwk(signPrivate),
    },
    publicBundle: {
      enc: cleanPublicJwk(encPublic),
      sign: cleanPublicJwk(signPublic),
    },
  };
}

// ---------- Password-derived vault protection ----------

export function createVaultKey() {
  return randomBytes(32);
}

export async function deriveKek(password, saltB64, iterations = KDF_ITERATIONS) {
  if (typeof password !== 'string' || password.length === 0) throw new Error('Password is required.');
  const count = Number(iterations);
  if (!Number.isInteger(count) || count < KDF_MIN_ITERATIONS || count > KDF_MAX_ITERATIONS) {
    throw new Error('Invalid key derivation settings.');
  }
  const baseKey = await subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: b64ToBytes(saltB64), iterations: count },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function wrapVaultKey(vaultKeyBytes, kek) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8('cipherchat/vault-key/v1'), tagLength: 128 },
    kek,
    vaultKeyBytes,
  );
  return { iv: bytesToB64(iv), ct: bytesToB64(new Uint8Array(ct)) };
}

export async function unwrapVaultKey(wrapped, kek) {
  if (!wrapped || typeof wrapped.iv !== 'string' || typeof wrapped.ct !== 'string') {
    throw new Error('Invalid wrapped key.');
  }
  const raw = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: b64ToBytes(wrapped.iv),
      additionalData: utf8('cipherchat/vault-key/v1'),
      tagLength: 128,
    },
    kek,
    b64ToBytes(wrapped.ct),
  );
  const bytes = new Uint8Array(raw);
  if (bytes.length !== 32) throw new Error('Invalid vault key.');
  return bytes;
}

export async function encryptVault(plaintext, vaultKeyBytes) {
  const key = await subtle.importKey('raw', vaultKeyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = randomBytes(12);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8('cipherchat/vault/v1'), tagLength: 128 },
    key,
    utf8(plaintext),
  );
  return JSON.stringify({ v: 1, iv: bytesToB64(iv), ct: bytesToB64(new Uint8Array(ct)) });
}

export async function decryptVault(serialized, vaultKeyBytes) {
  let record;
  try {
    record = JSON.parse(serialized);
  } catch {
    throw new Error('Vault data is damaged.');
  }
  if (!record || record.v !== 1 || typeof record.iv !== 'string' || typeof record.ct !== 'string') {
    throw new Error('Vault data is damaged.');
  }
  const key = await subtle.importKey('raw', vaultKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  const raw = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: b64ToBytes(record.iv),
      additionalData: utf8('cipherchat/vault/v1'),
      tagLength: 128,
    },
    key,
    b64ToBytes(record.ct),
  );
  return decoder.decode(raw);
}

// ---------- Message encryption ----------

function canonicalAad(env) {
  return utf8(
    [
      'cipherchat/v1/message',
      env.v,
      env.id,
      env.from,
      env.to,
      env.sentAt,
      env.epk.kty,
      env.epk.crv,
      env.epk.x,
      env.epk.y,
      env.salt,
      env.iv,
    ].join('|'),
  );
}

function canonicalEnvelope(env) {
  return utf8(
    [
      'cipherchat/v1/envelope',
      env.v,
      env.id,
      env.from,
      env.to,
      env.sentAt,
      env.epk.kty,
      env.epk.crv,
      env.epk.x,
      env.epk.y,
      env.salt,
      env.iv,
      env.ct,
    ].join('|'),
  );
}

function validEnvelopeShape(env) {
  if (!env || typeof env !== 'object' || env.v !== 1) return false;
  if (typeof env.id !== 'string' || env.id.length < 8 || env.id.length > 64) return false;
  if (typeof env.from !== 'string' || typeof env.to !== 'string') return false;
  if (!Number.isFinite(env.sentAt)) return false;
  if (!isValidPublicJwk(env.epk)) return false;
  if (typeof env.salt !== 'string' || typeof env.iv !== 'string' || typeof env.ct !== 'string') return false;
  if (typeof env.sig !== 'string') return false;
  if (!B64.test(env.salt) || !B64.test(env.iv) || !B64.test(env.ct) || !B64.test(env.sig)) return false;
  if (env.salt.length > 64 || env.iv.length > 64 || env.ct.length > 9_000_000 || env.sig.length > 256) return false;
  return true;
}

/**
 * Encrypt a payload for one recipient.
 * A fresh ephemeral ECDH key is used per message, the sender signs the whole
 * envelope with its identity signing key, and AES-256-GCM protects the payload.
 */
export async function encryptMessage({
  identityPrivateKeys,
  recipientBundle,
  senderId,
  recipientId,
  id,
  sentAt,
  payload,
}) {
  if (!id || !senderId || !recipientId || !Number.isFinite(sentAt)) {
    throw new Error('Missing message metadata.');
  }
  const recipient = normalizeBundle(recipientBundle);
  const recipientKey = await subtle.importKey(
    'jwk',
    cleanPublicJwk(recipient.enc),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const ephemeral = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ephemeralPublic = cleanPublicJwk(await subtle.exportKey('jwk', ephemeral.publicKey));

  const shared = await subtle.deriveBits({ name: 'ECDH', public: recipientKey }, ephemeral.privateKey, 256);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const hkdfKey = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const aesKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8('cipherchat/v1/message-key') },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const env = {
    v: 1,
    id,
    from: senderId,
    to: recipientId,
    sentAt,
    epk: ephemeralPublic,
    salt: bytesToB64(salt),
    iv: bytesToB64(iv),
    ct: '',
    sig: '',
  };
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: canonicalAad(env), tagLength: 128 },
    aesKey,
    utf8(JSON.stringify(payload)),
  );
  env.ct = bytesToB64(new Uint8Array(ciphertext));

  const signingKey = await subtle.importKey(
    'jwk',
    privateJwk(identityPrivateKeys.sign),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const signature = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, canonicalEnvelope(env));
  env.sig = bytesToB64(new Uint8Array(signature));

  // Ephemeral private key and derived AES key fall out of scope here.
  return env;
}

/**
 * Verify the sender signature first, then decrypt.
 * Throws one generic error for any authenticity or decryption failure.
 */
export async function decryptMessage(envelope, identityPrivateKeys, senderPublicBundle, myId) {
  const fail = () => new Error('Message could not be verified or decrypted.');
  try {
    if (!validEnvelopeShape(envelope)) throw fail();
    if (envelope.to !== myId) throw fail();
    if (envelope.from === myId) throw fail();
    const sender = normalizeBundle(senderPublicBundle);

    const signingKey = await subtle.importKey(
      'jwk',
      cleanPublicJwk(sender.sign),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const ok = await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      signingKey,
      b64ToBytes(envelope.sig),
      canonicalEnvelope(envelope),
    );
    if (!ok) throw fail();

    const privateKey = await subtle.importKey(
      'jwk',
      privateJwk(identityPrivateKeys.enc),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    );
    const ephemeralKey = await subtle.importKey(
      'jwk',
      cleanPublicJwk(envelope.epk),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    const shared = await subtle.deriveBits({ name: 'ECDH', public: ephemeralKey }, privateKey, 256);
    const hkdfKey = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    const aesKey = await subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: b64ToBytes(envelope.salt),
        info: utf8('cipherchat/v1/message-key'),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
    const plaintext = await subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(envelope.iv), additionalData: canonicalAad(envelope), tagLength: 128 },
      aesKey,
      b64ToBytes(envelope.ct),
    );
    return JSON.parse(decoder.decode(plaintext));
  } catch {
    throw fail();
  }
}

// ---------- Safety number ----------

/**
 * A symmetric 60-digit code derived from both identities' public keys.
 * Both users see the same code. Comparing it out-of-band defeats a server
 * that tries to substitute public keys.
 */
export async function computeSafetyNumber(userIdA, bundleA, userIdB, bundleB) {
  const a = normalizeBundle(bundleA);
  const b = normalizeBundle(bundleB);
  const entries = [
    [String(userIdA), a],
    [String(userIdB), b],
  ].sort((left, right) => (left[0] < right[0] ? -1 : left[0] > right[0] ? 1 : 0));

  const digests = [];
  for (const [id, bundle] of entries) {
    const material = JSON.stringify([
      'cipherchat/v1/identity',
      id,
      bundle.enc.x,
      bundle.enc.y,
      bundle.sign.x,
      bundle.sign.y,
    ]);
    digests.push(new Uint8Array(await subtle.digest('SHA-256', utf8(material))));
  }
  const seed = new Uint8Array(await subtle.digest('SHA-256', concatBytes(...digests)));

  const groups = [];
  let counter = 0;
  while (groups.length < 12) {
    const digest = new Uint8Array(
      await subtle.digest('SHA-256', concatBytes(seed, utf8(`:${counter}`))),
    );
    counter += 1;
    for (let i = 0; i + 4 <= digest.length && groups.length < 12; i += 4) {
      const n = ((digest[i] << 24) | (digest[i + 1] << 16) | (digest[i + 2] << 8) | digest[i + 3]) >>> 0;
      groups.push(String(n % 100000).padStart(5, '0'));
    }
  }
  return groups.join(' ');
}

export function b64ToBlob(base64, mime) {
  const bytes = b64ToBytes(base64);
  return new Blob([bytes], { type: mime || 'application/octet-stream' });
}

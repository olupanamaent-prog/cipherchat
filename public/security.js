// Local safety checks for outgoing/incoming files and links.
// These checks run in the browser. They are intentionally conservative and are
// NOT a replacement for a full antivirus engine.

export const MAX_FILE_BYTES = 4 * 1024 * 1024;
export const MAX_TEXT_LENGTH = 8000;

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

const DANGEROUS_EXTENSIONS = new Set([
  'exe', 'bat', 'cmd', 'com', 'scr', 'pif', 'msi', 'msp', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'wsf',
  'wsh', 'js', 'jse', 'mjs', 'cjs', 'jar', 'apk', 'aab', 'dex', 'dll', 'sys', 'cpl', 'hta', 'lnk',
  'reg', 'iso', 'img', 'vhd', 'vhdx', 'cab', 'inf', 'scf', 'url', 'chm', 'hxc', 'docm', 'xlsm',
  'pptm', 'dotm', 'xlam', 'xltm', 'ppam', 'potm', 'slk', 'xll', 'html', 'htm', 'xhtml', 'svg',
  'svgz', 'mht', 'mhtml', 'swf', 'sh', 'bash', 'zsh', 'command', 'app', 'dmg', 'pkg', 'deb', 'rpm',
  'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'cab', 'ace', 'arj', 'lzh',
]);

function ascii(bytes, start, end) {
  let out = '';
  for (let i = start; i < end && i < bytes.length; i += 1) out += String.fromCharCode(bytes[i]);
  return out;
}

function startsWithBytes(bytes, expected) {
  if (bytes.length < expected.length) return false;
  for (let i = 0; i < expected.length; i += 1) if (bytes[i] !== expected[i]) return false;
  return true;
}

function latin1(bytes, limit = bytes.length) {
  let out = '';
  const end = Math.min(bytes.length, limit);
  const step = 0x8000;
  for (let i = 0; i < end; i += step) {
    out += String.fromCharCode(...bytes.subarray(i, Math.min(end, i + step)));
  }
  return out;
}

const TYPES = {
  jpg: { mime: 'image/jpeg', kind: 'image', magic: (b) => startsWithBytes(b, [0xff, 0xd8, 0xff]) },
  jpeg: { mime: 'image/jpeg', kind: 'image', magic: (b) => startsWithBytes(b, [0xff, 0xd8, 0xff]) },
  png: {
    mime: 'image/png',
    kind: 'image',
    magic: (b) => startsWithBytes(b, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  },
  gif: { mime: 'image/gif', kind: 'image', magic: (b) => ['GIF87a', 'GIF89a'].includes(ascii(b, 0, 6)) },
  webp: {
    mime: 'image/webp',
    kind: 'image',
    magic: (b) => b.length >= 12 && ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 12) === 'WEBP',
  },
  pdf: { mime: 'application/pdf', kind: 'pdf', magic: (b) => ascii(b, 0, 5) === '%PDF-' },
  txt: { mime: 'text/plain', kind: 'text', magic: null },
  csv: { mime: 'text/csv', kind: 'text', magic: null },
  md: { mime: 'text/markdown', kind: 'text', magic: null },
  docx: {
    mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    kind: 'document',
    magic: (b) => startsWithBytes(b, [0x50, 0x4b, 0x03, 0x04]),
    zip: true,
  },
  xlsx: {
    mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    kind: 'document',
    magic: (b) => startsWithBytes(b, [0x50, 0x4b, 0x03, 0x04]),
    zip: true,
  },
  pptx: {
    mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    kind: 'document',
    magic: (b) => startsWithBytes(b, [0x50, 0x4b, 0x03, 0x04]),
    zip: true,
  },
  mp3: {
    mime: 'audio/mpeg',
    kind: 'audio',
    magic: (b) => ascii(b, 0, 3) === 'ID3' || (b.length > 1 && b[0] === 0xff && (b[1] & 0xe0) === 0xe0),
  },
  m4a: { mime: 'audio/mp4', kind: 'audio', magic: (b) => ascii(b, 4, 8) === 'ftyp' },
  mp4: { mime: 'video/mp4', kind: 'video', magic: (b) => ascii(b, 4, 8) === 'ftyp' },
  webm: { mime: 'video/webm', kind: 'video', magic: (b) => startsWithBytes(b, [0x1a, 0x45, 0xdf, 0xa3]) },
  weba: { mime: 'audio/webm', kind: 'audio', magic: (b) => startsWithBytes(b, [0x1a, 0x45, 0xdf, 0xa3]) },
  ogg: { mime: 'audio/ogg', kind: 'audio', magic: (b) => ascii(b, 0, 4) === 'OggS' },
  oga: { mime: 'audio/ogg', kind: 'audio', magic: (b) => ascii(b, 0, 4) === 'OggS' },
  wav: {
    mime: 'audio/wav',
    kind: 'audio',
    magic: (b) => b.length >= 12 && ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 12) === 'WAVE',
  },
};

export function sanitizeFilename(name) {
  let base = String(name ?? '').split(/[\\/]/).pop() || '';
  base = base
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '')
    .replace(/[<>:"|?*]/g, '_')
    .trim()
    .replace(/[. ]+$/g, '');
  if (!base || base === '.' || base === '..') base = 'file';
  if (base.length > 120) {
    const dot = base.lastIndexOf('.');
    const ext = dot > 0 ? base.slice(dot).slice(0, 16) : '';
    base = base.slice(0, 120 - ext.length) + ext;
  }
  return base;
}

function extensionOf(filename) {
  const match = /\.([a-z0-9]{1,12})$/i.exec(filename);
  return match ? match[1].toLowerCase() : '';
}

function blocked(reason, extra = {}) {
  return { ok: false, code: 'blocked', reason, ...extra };
}

/**
 * Inspect file bytes and extension. By default only an allowlist of inert
 * formats passes. With options.allowAny, a blocked type is accepted with a
 * clear warning, but empty files, oversized files, and the EICAR test signature
 * are still refused.
 * @param {{name: string, bytes: Uint8Array}} input
 * @param {{allowAny?: boolean}} [options]
 */
export function checkFile(input, options = {}) {
  const filename = sanitizeFilename(input?.name);
  let bytes = input?.bytes;
  if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes);
  if (!(bytes instanceof Uint8Array)) return blocked('The file could not be read.', { filename });
  if (bytes.length === 0) return blocked('Empty files are not allowed.', { filename });
  if (bytes.length > MAX_FILE_BYTES) {
    return blocked(`Files must be ${Math.round(MAX_FILE_BYTES / (1024 * 1024))} MB or smaller.`, { filename });
  }

  // Known test-virus signature. This catches the standard EICAR test file only.
  if (latin1(bytes).includes(EICAR)) {
    return blocked('EICAR virus test signature detected. The file was blocked.', { filename });
  }

  const strict = strictCheckFile(filename, bytes);
  if (strict.ok) return strict;
  if (!options?.allowAny) return strict;
  const ext = extensionOf(filename);
  const spec = TYPES[ext];
  return {
    ok: true,
    code: 'allowed_any',
    filename,
    ext,
    mime: spec?.mime || 'application/octet-stream',
    kind: spec?.kind || 'file',
    size: bytes.length,
    warning: `Accepted without a type check: ${strict.reason}`,
    label: 'Accepted because "Accept any files" is on. This file was not checked and may be dangerous.',
  };
}

function strictCheckFile(filename, bytes) {
  const ext = extensionOf(filename);
  if (!ext) return blocked('Files must have a clear extension, such as .jpg or .pdf.', { filename });
  if (DANGEROUS_EXTENSIONS.has(ext)) {
    return blocked(`Files ending in .${ext} can run code and are never allowed.`, { filename, ext });
  }
  const spec = TYPES[ext];
  if (!spec) {
    return blocked(
      `Files ending in .${ext} are not allowed. Share images, PDFs, Office documents, text, or audio/video.`,
      { filename, ext },
    );
  }
  if (spec.magic && !spec.magic(bytes)) {
    return blocked(`The file contents do not match its .${ext} extension.`, { filename, ext });
  }

  if (ext === 'pdf') {
    const body = latin1(bytes, Math.min(bytes.length, 3_000_000));
    const risky = /(\/javascript\b|\/js\b|\/launch\b|\/openaction\b|\/embeddedfile\b|\/richmedia\b|\/xfa\b|\/submitform\b|\/importdata\b)/i;
    const hit = risky.exec(body);
    if (hit) {
      return blocked(
        `This PDF contains active or embedded content (${hit[0].replace('/', '')}) and was blocked.`,
        { filename, ext },
      );
    }
  }

  if (spec.zip) {
    const body = latin1(bytes).toLowerCase();
    if (body.includes('vbaproject.bin') || body.includes('vbadata.xml') || body.includes('macros/')) {
      return blocked('This document contains macros and was blocked.', { filename, ext });
    }
  }

  if (spec.kind === 'text') {
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      return blocked('The text file is not valid UTF-8 and was blocked.', { filename, ext });
    }
    if (text.includes('\u0000')) return blocked('The text file contains binary data and was blocked.', { filename, ext });
    if (/<\s*(script|iframe|object|embed|html|body|svg|form)\b|javascript\s*:/i.test(text)) {
      return blocked('The text file contains active web content and was blocked.', { filename, ext });
    }
  }

  return {
    ok: true,
    code: 'passed',
    filename,
    ext,
    mime: spec.mime,
    kind: spec.kind,
    size: bytes.length,
    label: 'File check passed. No known threat found.',
  };
}

// ---------- Link inspection (no network requests are made) ----------

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'cutt.ly', 'is.gd', 'shorturl.at', 'ow.ly',
  'buff.ly', 'rebrand.ly', 'tiny.cc', 'lnkd.in', 'bl.ink', 's.id', 'v.gd', 'clck.ru', 'qr.ae',
  'adf.ly', 'bc.vc', 'soo.gd', 'shorte.st', 'trib.al', 't.ly', 'x.gd', 'surl.li', 'shorturl.asia',
]);

const RISKY_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'click', 'link', 'gq', 'tk', 'ml', 'cf', 'work', 'rest', 'cam', 'buzz',
  'monster', 'sbs', 'icu', 'cfd', 'quest', 'lol', 'autos', 'bond', 'club', 'cyou', 'hair', 'skin',
]);

const RISKY_DOWNLOAD = /\.(exe|scr|bat|cmd|msi|ps1|vbs|jar|apk|hta|lnk|iso|zip|rar|7z|docm|xlsm|pptm|js|jse|wsf|com|pif)$/i;
const SIGNIN_WORDS = /(login|signin|sign-in|verify|secure|account|update|wallet|recover|unlock|billing|banking)/i;

/**
 * Find URLs in text and flag common phishing signs. Never fetches anything.
 * @param {string} text
 */
export function scanText(text) {
  const source = String(text ?? '');
  const links = [];
  const pattern = /(?:https?:\/\/|www\.)[^\s<>"'`]+/gi;
  let match;
  while ((match = pattern.exec(source)) !== null) {
    const raw = match[0].replace(/[),.;:!?]+$/g, '');
    if (!raw) continue;
    const start = match.index;
    const reasons = [];
    let href = '';
    try {
      href = new URL(/^www\./i.test(raw) ? `https://${raw}` : raw).href;
      const url = new URL(href);
      if (!/^https?:$/.test(url.protocol)) reasons.push('This link type is not allowed.');
      if (url.protocol === 'http:') reasons.push('Not encrypted (no HTTPS).');
      if (url.username || url.password) reasons.push('The real destination is hidden.');
      const host = url.hostname.toLowerCase().replace(/\.$/, '');
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':') || host.startsWith('[')) {
        reasons.push('Uses a raw IP address instead of a domain name.');
      }
      if (host.includes('xn--')) reasons.push('Uses a look-alike domain.');
      if (SHORTENERS.has(host.replace(/^www\./, ''))) reasons.push('Shortened link hides the real destination.');
      if (url.port && url.port !== '443' && url.port !== '80') reasons.push('Uses an unusual network port.');
      const labels = host.split('.').filter(Boolean);
      const tld = labels[labels.length - 1] || '';
      if (RISKY_TLDS.has(tld)) reasons.push(`Uses .${tld}, a domain ending often linked to scams.`);
      if (labels.length > 4 || host.length > 48 || (host.match(/-/g) || []).length > 3) {
        reasons.push('The domain name looks unusual.');
      }
      if (RISKY_DOWNLOAD.test(url.pathname)) reasons.push('Points to a downloadable program or archive.');
      if (
        SIGNIN_WORDS.test(host) &&
        ((host.match(/-/g) || []).length > 0 || labels.length > 3 || url.pathname.length > 30)
      ) {
        reasons.push('Looks like a sign-in page on an unusual domain.');
      }
    } catch {
      reasons.push('This link is not valid.');
    }
    const unique = [...new Set(reasons)];
    links.push({ raw, href, start, end: start + raw.length, ok: unique.length === 0, reasons: unique });
  }
  return { links, hasSuspicious: links.some((link) => !link.ok) };
}

// ---------- Password rules and strength (purely local) ----------

export const MIN_PASSWORD_LENGTH = 4;
export const MAX_PASSWORD_LENGTH = 128;

export function passwordProblem(password) {
  const value = String(password ?? '');
  if (value.length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters, with both letters and numbers.`;
  }
  if (value.length > MAX_PASSWORD_LENGTH) {
    return `Use ${MAX_PASSWORD_LENGTH} characters or fewer.`;
  }
  const hasLetter = /[A-Za-z]/.test(value);
  const hasNumber = /\d/.test(value);
  if (!hasLetter && !hasNumber) return 'Use at least one letter and one number.';
  if (!hasLetter) return 'Add at least one letter.';
  if (!hasNumber) return 'Add at least one number.';
  return '';
}

export function passwordStrength(password, context = []) {
  const value = String(password ?? '');
  const problem = passwordProblem(value);
  if (problem) {
    return {
      score: 0,
      label: value ? 'Not allowed' : 'Password strength',
      ok: false,
      warnings: [problem],
    };
  }
  const lower = value.toLowerCase();
  const warnings = [];
  const common = [
    'password', '123456', '12345678', 'qwerty', 'letmein', 'admin', 'welcome', 'iloveyou', 'monkey',
    'dragon', 'abc123', '111111', '000000', 'whatsapp', 'cipher', 'football', 'master',
  ];
  const classes =
    Number(/[a-z]/.test(value)) + Number(/[A-Z]/.test(value)) + Number(/\d/.test(value)) + Number(/[^A-Za-z0-9]/.test(value));
  let score = 0;
  if (value.length >= 4) score += 1;
  if (value.length >= 8) score += 1;
  if (classes >= 3) score += 1;
  if (classes >= 4 && value.length >= 10) score += 1;

  if (common.some((word) => lower.includes(word))) {
    score = Math.min(score, 1);
    warnings.push('Avoid common words like "password" or "123456".');
  }
  if (/(.)\1{2,}/.test(value)) {
    score = Math.max(0, score - 1);
    warnings.push('Avoid long runs of the same character.');
  }
  for (const part of context) {
    const needle = String(part || '').toLowerCase();
    if (needle.length >= 4 && lower.includes(needle)) {
      score = Math.max(0, score - 1);
      warnings.push('Do not reuse your email name or username in the password.');
      break;
    }
  }
  if (value.length < 8) warnings.push('Use 8 or more characters for a stronger password.');
  if (classes < 3) warnings.push('Mix letters with numbers or symbols. 12 or more characters is stronger.');

  score = Math.max(0, Math.min(4, score));
  const labels = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'];
  return {
    score,
    label: labels[score],
    ok: true,
    warnings: [...new Set(warnings)],
  };
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

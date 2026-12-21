import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkFile,
  scanText,
  passwordStrength,
  sanitizeFilename,
  MAX_FILE_BYTES,
} from '../public/security.js';

const enc = new TextEncoder();
const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);

test('valid images, PDFs, and text pass the local file check', () => {
  assert.equal(checkFile({ name: 'photo.png', bytes: png }).ok, true);
  assert.equal(checkFile({ name: 'letter.pdf', bytes: enc.encode('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF') }).ok, true);
  assert.equal(checkFile({ name: 'notes.txt', bytes: enc.encode('hello world\nthis is fine') }).ok, true);
  const jpg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0]);
  const result = checkFile({ name: 'pic.jpg', bytes: jpg });
  assert.equal(result.ok, true);
  assert.equal(result.mime, 'image/jpeg');
});

test('executables, scripts, archives, and macro documents are blocked', () => {
  for (const name of ['setup.exe', 'run.bat', 'tool.ps1', 'app.apk', 'photo.jpg.exe', 'archive.zip', 'macro.docm', 'page.html', 'vector.svg']) {
    const result = checkFile({ name, bytes: enc.encode('harmless text') });
    assert.equal(result.ok, false, `${name} should be blocked`);
  }
});

test('magic bytes must match the extension', () => {
  const result = checkFile({ name: 'fake.jpg', bytes: enc.encode('MZ this is not a jpeg') });
  assert.equal(result.ok, false);
  assert.match(result.reason, /do not match/);
  const exeAsTxt = checkFile({ name: 'readme.txt', bytes: new Uint8Array([0x4d, 0x5a, 0x90, 0x00]) });
  assert.equal(exeAsTxt.ok, false);
});

test('EICAR test signature is detected in any file', () => {
  const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  const result = checkFile({ name: 'notes.txt', bytes: enc.encode(eicar) });
  assert.equal(result.ok, false);
  assert.match(result.reason, /EICAR/);
});

test('PDFs with active content and Office documents with macros are blocked', () => {
  const activePdf = checkFile({ name: 'invoice.pdf', bytes: enc.encode('%PDF-1.4\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>') });
  assert.equal(activePdf.ok, false);
  assert.match(activePdf.reason, /active or embedded/);

  const zipHeader = [0x50, 0x4b, 0x03, 0x04];
  const macroDoc = new Uint8Array([...zipHeader, ...enc.encode('word/vbaProject.bin')]);
  const result = checkFile({ name: 'report.docx', bytes: macroDoc });
  assert.equal(result.ok, false);
  assert.match(result.reason, /macros/);

  const plainDoc = new Uint8Array([...zipHeader, ...enc.encode('word/document.xml')]);
  assert.equal(checkFile({ name: 'report.docx', bytes: plainDoc }).ok, true);
});

test('text files with active web content and huge or empty files are blocked', () => {
  assert.equal(checkFile({ name: 'note.txt', bytes: enc.encode('<html><script>alert(1)</script></html>') }).ok, false);
  assert.equal(checkFile({ name: 'empty.txt', bytes: new Uint8Array() }).ok, false);
  assert.equal(checkFile({ name: 'huge.txt', bytes: new Uint8Array(MAX_FILE_BYTES + 1) }).ok, false);
  assert.equal(checkFile({ name: 'nul.txt', bytes: new Uint8Array([65, 0, 66]) }).ok, false);
});

test('accept-any option warns on blocked types but still blocks viruses and huge files', () => {
  const exe = checkFile({ name: 'setup.exe', bytes: enc.encode('harmless text') }, { allowAny: true });
  assert.equal(exe.ok, true);
  assert.equal(exe.code, 'allowed_any');
  assert.equal(exe.kind, 'file');
  assert.equal(exe.mime, 'application/octet-stream');
  assert.match(exe.warning, /without a type check/i);

  const page = checkFile({ name: 'page.html', bytes: enc.encode('<html><script>alert(1)</script></html>') }, { allowAny: true });
  assert.equal(page.ok, true);
  assert.equal(page.code, 'allowed_any');

  const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  assert.equal(checkFile({ name: 'notes.txt', bytes: enc.encode(eicar) }, { allowAny: true }).ok, false);
  assert.equal(checkFile({ name: 'huge.txt', bytes: new Uint8Array(MAX_FILE_BYTES + 1) }, { allowAny: true }).ok, false);

  const voice = checkFile({ name: 'voice.weba', bytes: new Uint8Array([0x1a, 0x45, 0xdf, 0xa3, 0, 0]) });
  assert.equal(voice.ok, true);
  assert.equal(voice.kind, 'audio');
  assert.equal(voice.mime, 'audio/webm');
});

test('filenames are stripped of paths and control characters', () => {
  assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('C:\\Users\\me\\photo.png'), 'photo.png');
  assert.equal(sanitizeFilename('bad\u0000name\u202e.txt'), 'badname.txt');
  assert.equal(sanitizeFilename('...'), 'file');
});

test('safe HTTPS links pass and suspicious links are flagged', () => {
  const good = scanText('Read https://example.com/docs/intro and https://www.wikipedia.org/.');
  assert.equal(good.links.length, 2);
  assert.ok(good.links.every((l) => l.ok));

  const cases = [
    ['http://example.com', /HTTPS/],
    ['https://192.168.1.20/login', /IP address/],
    ['https://bit.ly/abc123', /Shortened/],
    ['https://xn--exmple-cua.com/', /look-alike/],
    ['https://example.com/files/setup.exe', /program or archive/],
    ['https://paypa1-secure-login.xyz/verify-account', /scams|sign-in/],
    ['https://user:pass@example.com/', /destination is hidden/],
  ];
  for (const [url, expected] of cases) {
    const scan = scanText(`Open ${url} now`);
    assert.equal(scan.hasSuspicious, true, `${url} should be flagged`);
    assert.match(scan.links[0].reasons.join(' '), expected);
  }
  assert.equal(scanText('Meet me at 5? The price is $20.').links.length, 0);
  assert.equal(scanText('See https://example.com.').links[0].raw, 'https://example.com');
});

test('password rule needs 4+ characters with both letters and numbers', () => {
  assert.equal(passwordStrength('a1b').ok, false);
  assert.equal(passwordStrength('abc').ok, false);
  assert.equal(passwordStrength('123').ok, false);
  assert.equal(passwordStrength('abcd').ok, false);
  assert.equal(passwordStrength('1234').ok, false);
  assert.equal(passwordStrength('!!!!').ok, false);
  assert.match(passwordStrength('abc').warnings[0], /at least 4 characters/i);
  assert.match(passwordStrength('abcd').warnings[0], /number/i);
  assert.match(passwordStrength('1234').warnings[0], /letter/i);

  assert.equal(passwordStrength('a1b2').ok, true);
  assert.equal(passwordStrength('pass123').ok, true);
  assert.equal(passwordStrength('correct-horse-battery-9').ok, true);
  assert.ok(passwordStrength('correct-horse-battery-9').score >= 3);
  assert.equal(passwordStrength('password123').ok, true);
  assert.match(passwordStrength('password123').warnings.join(' '), /common words/i);
  const reused = passwordStrength('Alice-strong-pass-42', ['alice']);
  assert.equal(reused.warnings.some((w) => /reuse/i.test(w)), true);
});

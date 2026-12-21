import test from 'node:test';
import assert from 'node:assert/strict';
import {
  COUNTRIES,
  countryName,
  normalizeCountryCode,
  normalizeLocation,
  normalizeProxyPattern,
  parseProxyPatterns,
  normalizeProxyRules,
  patternMatchesHost,
  evaluateProxyHost,
  evaluateProxyLocation,
  evaluateProxyPolicy,
} from '../public/proxy-rules.js';

test('proxy rule patterns accept hosts, URLs, and wildcards', () => {
  assert.equal(normalizeProxyPattern('Proxy.Example.com'), 'proxy.example.com');
  assert.equal(normalizeProxyPattern('https://proxy.example.com/'), 'proxy.example.com');
  assert.equal(normalizeProxyPattern('http://127.0.0.1:8787'), '127.0.0.1');
  assert.equal(normalizeProxyPattern('*.Trusted.Example'), '*.trusted.example');
  assert.equal(normalizeProxyPattern('https://*.trusted.example'), '*.trusted.example');
  assert.equal(normalizeProxyPattern('localhost'), 'localhost');

  assert.equal(normalizeProxyPattern(''), null);
  assert.equal(normalizeProxyPattern('proxy.example.com/path'), null);
  assert.equal(normalizeProxyPattern('user:pass@proxy.example.com'), null);
  assert.equal(normalizeProxyPattern('*.localhost'), null);
  assert.equal(normalizeProxyPattern('bad host'), null);

  assert.equal(patternMatchesHost('proxy.example.com', 'proxy.example.com'), true);
  assert.equal(patternMatchesHost('proxy.example.com', 'other.example.com'), false);
  assert.equal(patternMatchesHost('*.example.com', 'proxy.example.com'), true);
  assert.equal(patternMatchesHost('*.example.com', 'a.b.example.com'), true);
  assert.equal(patternMatchesHost('*.example.com', 'example.com'), false);
  assert.equal(patternMatchesHost('*.example.com', 'notexample.com'), false);

  const parsed = parseProxyPatterns('good.example, bad host\n*.ok.example\ngood.example');
  assert.deepEqual(parsed.patterns, ['good.example', '*.ok.example']);
  assert.deepEqual(parsed.invalid, ['bad host']);
});

test('proxy locations map codes and names and reject unknown values', () => {
  assert.ok(COUNTRIES.length > 200);
  assert.equal(normalizeCountryCode('de'), 'DE');
  assert.equal(normalizeCountryCode('ZZ'), null);
  assert.equal(normalizeLocation('Germany'), 'DE');
  assert.equal(normalizeLocation('united kingdom'), 'GB');
  assert.equal(normalizeLocation('UK'), 'GB');
  assert.equal(normalizeLocation('usa'), 'US');
  assert.equal(normalizeLocation('Atlantis'), null);
  assert.equal(countryName('DE'), 'Germany');

  const rules = normalizeProxyRules({
    whitelist: ['allowed.example', 'bad host'],
    banned: ['banned.example'],
    bannedLocations: ['de', 'DE', 'zz', 'US'],
    blockUnknownLocation: 1,
  });
  assert.deepEqual(rules, {
    v: 1,
    whitelist: ['allowed.example'],
    banned: ['banned.example'],
    bannedLocations: ['DE', 'US'],
    blockUnknownLocation: true,
  });
});

test('proxy rules enforce whitelist, ban list, and banned locations', () => {
  const rules = {
    whitelist: ['allowed.example', '*.trusted.example'],
    banned: ['bad.allowed.example', '*.banned.example'],
    bannedLocations: ['DE', 'RU'],
    blockUnknownLocation: false,
  };

  assert.equal(evaluateProxyHost('https://allowed.example', rules).allowed, true);
  assert.equal(evaluateProxyHost('https://eu.allowed.example', rules).allowed, false);
  assert.equal(evaluateProxyHost('https://eu.allowed.example', rules).code, 'not_whitelisted');
  assert.equal(evaluateProxyHost('https://sub.trusted.example', rules).allowed, true);
  assert.equal(evaluateProxyHost('https://trusted.example', rules).allowed, false);
  assert.equal(evaluateProxyHost('https://bad.allowed.example', rules).allowed, false);
  assert.equal(evaluateProxyHost('https://bad.allowed.example', rules).code, 'banned_proxy');
  assert.equal(evaluateProxyHost('https://x.banned.example', rules).allowed, false);
  assert.equal(evaluateProxyHost('not a url', rules).code, 'bad_proxy');

  // A ban wins over the whitelist.
  const banWins = { whitelist: ['*.trusted.example'], banned: ['bad.trusted.example'] };
  assert.equal(evaluateProxyPolicy({ url: 'https://bad.trusted.example', location: 'US' }, banWins).code, 'banned_proxy');

  // With no whitelist, every proxy host is allowed unless it is banned.
  assert.equal(evaluateProxyHost('https://any.example', { banned: ['other.example'] }).allowed, true);

  assert.equal(evaluateProxyLocation('DE', rules).allowed, false);
  assert.equal(evaluateProxyLocation('DE', rules).code, 'banned_location');
  assert.match(evaluateProxyLocation('DE', rules).reason, /Germany/);
  assert.equal(evaluateProxyLocation('FR', rules).allowed, true);
  assert.equal(evaluateProxyLocation('', rules).allowed, true);
  assert.equal(evaluateProxyLocation('', { ...rules, blockUnknownLocation: true }).allowed, false);
  assert.equal(evaluateProxyLocation('', { ...rules, blockUnknownLocation: true }).code, 'unknown_location');

  assert.equal(evaluateProxyPolicy({ url: 'https://allowed.example', location: 'FR' }, rules).allowed, true);
  assert.equal(evaluateProxyPolicy({ url: 'https://allowed.example', location: 'RU' }, rules).code, 'banned_location');
});

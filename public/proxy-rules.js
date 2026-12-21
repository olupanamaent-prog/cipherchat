// Shared proxy-rule helpers for the browser app and the bundled proxy.
// Rules are local preferences: they decide which proxy hosts and announced
// locations this browser will use. They are not a server security boundary.

const ISO_CODES =
  'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(
    ' ',
  );

const CODE_SET = new Set(ISO_CODES);
const NAME_ALIASES = new Map([
  ['UK', 'GB'],
  ['GREAT BRITAIN', 'GB'],
  ['USA', 'US'],
  ['UNITED STATES OF AMERICA', 'US'],
  ['SOUTH KOREA', 'KR'],
  ['NORTH KOREA', 'KP'],
  ['RUSSIA', 'RU'],
  ['TURKEY', 'TR'],
  ['VIETNAM', 'VN'],
  ['CZECH REPUBLIC', 'CZ'],
  ['IVORY COAST', 'CI'],
  ['CAPE VERDE', 'CV'],
  ['SWAZILAND', 'SZ'],
  ['BURMA', 'MM'],
  ['LAOS', 'LA'],
  ['SYRIA', 'SY'],
  ['IRAN', 'IR'],
  ['VENEZUELA', 'VE'],
  ['BOLIVIA', 'BO'],
  ['TANZANIA', 'TZ'],
  ['MOLDOVA', 'MD'],
  ['BRUNEI', 'BN'],
  ['VATICAN CITY', 'VA'],
  ['PALESTINE', 'PS'],
]);

let displayNames = null;
try {
  displayNames = new Intl.DisplayNames(['en'], { type: 'region' });
} catch {
  displayNames = null;
}

export function countryName(code) {
  const normalized = normalizeCountryCode(code);
  if (!normalized) return '';
  try {
    const name = displayNames?.of(normalized);
    if (typeof name === 'string' && name && name !== normalized) return name;
  } catch {
    /* fall through to the code */
  }
  return normalized;
}

export const COUNTRIES = ISO_CODES.map((code) => ({ code, name: countryName(code) })).sort((a, b) =>
  a.name.localeCompare(b.name),
);

const COUNTRY_NAME_TO_CODE = new Map(COUNTRIES.map((country) => [country.name.toUpperCase(), country.code]));

export function normalizeCountryCode(value) {
  if (typeof value !== 'string') return null;
  const code = value.trim().toUpperCase();
  return /^[A-Z]{2}$/.test(code) && CODE_SET.has(code) ? code : null;
}

// Accepts an ISO code, a country name, or a common short name.
export function normalizeLocation(value) {
  if (typeof value !== 'string') return null;
  const raw = value.trim();
  if (!raw) return null;
  const direct = normalizeCountryCode(raw);
  if (direct) return direct;
  const upper = raw.toUpperCase().replace(/\s+/g, ' ');
  return NAME_ALIASES.get(upper) || COUNTRY_NAME_TO_CODE.get(upper) || null;
}

// ---------- Proxy host patterns ----------

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_BRACKET_RE = /^\[[0-9a-f:.]+\]$/i;

function isValidDomain(host) {
  if (!host || host.length > 253) return false;
  const labels = host.split('.');
  if (labels.length < 2) return false;
  if (!labels.every((label) => LABEL_RE.test(label))) return false;
  // Reject numeric-only endings such as "1.2.3".
  return /[a-z]/i.test(labels[labels.length - 1]);
}

// Accepts "proxy.example.com", "https://proxy.example.com", or "*.example.com".
// Rules match the host name only; ports are ignored.
export function normalizeProxyPattern(value) {
  if (typeof value !== 'string') return null;
  let raw = value.trim().toLowerCase().replace(/\/+$/, '');
  if (!raw) return null;
  let wildcard = false;
  if (raw.startsWith('*.')) {
    wildcard = true;
    raw = raw.slice(2);
  }
  raw = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  if (raw.startsWith('*.')) {
    wildcard = true;
    raw = raw.slice(2);
  }
  if (!raw || /[\s/?#@]/.test(raw)) return null;
  let parsed;
  try {
    parsed = new URL(`http://${raw}`);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) return null;
  if (wildcard) {
    if (host.startsWith('[') || IPV4_RE.test(host) || !isValidDomain(host)) return null;
    return `*.${host}`;
  }
  if (host.startsWith('[')) return IPV6_BRACKET_RE.test(host) ? host : null;
  if (IPV4_RE.test(host) || host === 'localhost' || isValidDomain(host)) return host;
  return null;
}

export function parseProxyPatterns(value, limit = 200) {
  const entries = Array.isArray(value)
    ? value
    : typeof value === 'string'
      ? value.split(/[\n,;]+/)
      : [];
  const patterns = [];
  const invalid = [];
  for (const entry of entries.slice(0, limit * 4)) {
    if (typeof entry !== 'string' || !entry.trim()) continue;
    const pattern = normalizeProxyPattern(entry);
    if (!pattern) {
      if (invalid.length < 8) invalid.push(entry.trim());
      continue;
    }
    if (!patterns.includes(pattern) && patterns.length < limit) patterns.push(pattern);
  }
  return { patterns, invalid };
}

export function patternMatchesHost(pattern, host) {
  if (typeof pattern !== 'string' || typeof host !== 'string') return false;
  const cleanHost = host.trim().toLowerCase().replace(/\.$/, '');
  if (!cleanHost) return false;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(2);
    return Boolean(suffix) && cleanHost !== suffix && cleanHost.endsWith(`.${suffix}`);
  }
  return cleanHost === pattern;
}

function hostFromProxyUrl(url) {
  if (typeof url !== 'string' || !url.trim()) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    return parsed.hostname.toLowerCase().replace(/\.$/, '') || null;
  } catch {
    return null;
  }
}

// ---------- Rules ----------

export function normalizeProxyRules(input) {
  const source = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const whitelist = parseProxyPatterns(source.whitelist);
  const banned = parseProxyPatterns(source.banned);
  const locations = [];
  if (Array.isArray(source.bannedLocations)) {
    for (const value of source.bannedLocations) {
      const code = normalizeCountryCode(value);
      if (code && !locations.includes(code)) locations.push(code);
    }
  }
  locations.sort();
  return {
    v: 1,
    whitelist: whitelist.patterns,
    banned: banned.patterns,
    bannedLocations: locations,
    blockUnknownLocation: Boolean(source.blockUnknownLocation),
  };
}

export function evaluateProxyHost(url, rulesInput) {
  const host = hostFromProxyUrl(url);
  if (!host) {
    return { allowed: false, code: 'bad_proxy', reason: 'The proxy address is not valid.' };
  }
  const rules = normalizeProxyRules(rulesInput);
  if (rules.banned.some((pattern) => patternMatchesHost(pattern, host))) {
    return {
      allowed: false,
      code: 'banned_proxy',
      reason: 'This proxy is on your banned list. Remove it from the list to use it.',
    };
  }
  if (rules.whitelist.length > 0 && !rules.whitelist.some((pattern) => patternMatchesHost(pattern, host))) {
    return {
      allowed: false,
      code: 'not_whitelisted',
      reason: 'This proxy is not on your whitelist. Add its host to the whitelist, or use another proxy.',
    };
  }
  return { allowed: true, code: 'allowed', reason: '' };
}

export function evaluateProxyLocation(location, rulesInput) {
  const rules = normalizeProxyRules(rulesInput);
  const code = normalizeCountryCode(location);
  if (code && rules.bannedLocations.includes(code)) {
    return {
      allowed: false,
      code: 'banned_location',
      reason: `Proxies in ${countryName(code)} are on your banned locations list.`,
    };
  }
  if (!code && rules.blockUnknownLocation) {
    return {
      allowed: false,
      code: 'unknown_location',
      reason: 'This proxy did not report a location, and your rules block proxies with no location.',
    };
  }
  return { allowed: true, code: 'allowed', reason: '' };
}

export function evaluateProxyPolicy({ url, location } = {}, rulesInput) {
  const host = evaluateProxyHost(url, rulesInput);
  if (!host.allowed) return host;
  return evaluateProxyLocation(location, rulesInput);
}

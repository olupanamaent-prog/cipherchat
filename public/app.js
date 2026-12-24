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
  b64ToBlob,
  randomId,
  KDF_ITERATIONS,
  normalizeBundle,
} from './crypto.js';
import {
  checkFile,
  scanText,
  passwordStrength,
  formatBytes,
  sanitizeFilename,
  MAX_FILE_BYTES,
  MAX_TEXT_LENGTH,
} from './security.js';
import {
  COUNTRIES,
  countryName,
  normalizeCountryCode,
  normalizeProxyRules,
  parseProxyPatterns,
  evaluateProxyHost,
  evaluateProxyLocation,
  evaluateProxyPolicy,
} from './proxy-rules.js';

// ---------- Constants & state ----------

const AUTO_LOCK_MS = 30_000;
const HISTORY_MS = 60 * 60 * 1000;
const MAX_ATTEMPTS = 3;
const ACCOUNT_KEY = 'cipher.account.v1';
const ATTEMPTS_KEY = 'cipher.attempts.v1';
const PROXY_KEY = 'cipher.proxy.v1';
const PROXY_RULES_KEY = 'cipher.proxy.rules.v1';
const ANY_FILES_KEY = 'cipher.files.any.v1';
const TURN_KEY = 'cipher.turn.v1';
const AI_KEY = 'cipher.ai.v1';
const NOTIFY_KEY = 'cipher.notify.v1';
const LOCAL_AI_PRESET = { url: 'http://localhost:11434/v1', model: 'qwen3.5:9b-uncensored', key: 'ollama' };
const STATUS_TTL_MS = 24 * 60 * 60 * 1000;
const GROUP_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DB_NAME = 'cipher-vault';
const DB_STORE = 'kv';
const VAULT_RECORD = 'vault';
const MAX_LOCAL_MESSAGES = 1000;
const EMAIL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?)+$/i;
const USERNAME_RE = /^[A-Za-z0-9_]{3,20}$/;
const AVATAR_DATA_RE = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const MAX_GROUP_PEOPLE = 32;
const MAX_VOICE_SECONDS = 300;
const VIEW_ONCE_SECONDS = 10;
const EDIT_WINDOW_MS = 15 * 60 * 1000;
const DELETE_WINDOW_MS = 60 * 60 * 1000;
const REACTION_EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

const state = {
  screen: 'auth',
  authTab: 'signup',
  account: null,
  vault: null,
  vaultKey: null,
  session: null, // { token, userId } — memory only
  ws: null,
  wsReady: false,
  wsIntentionalClose: false,
  wsAttempts: 0,
  reconnectTimer: null,
  online: new Set(),
  activeChatId: null,
  searchQuery: '',
  searchFilter: 'all',
  replyDraft: null,
  editing: null,
  pendingCallLink: null,
  pendingChatInvite: null,
  friendStatusMedia: new Map(),
  ownStatusMedia: null,
  composerFile: null,
  filePreviewError: null,
  acceptAnyFiles: storageGet(ANY_FILES_KEY) === '1',
  viewOnce: false,
  recording: null,
  lightboxOnClose: null,
  emojiOpen: false,
  call: null,
  idle: { lastActivity: Date.now(), hiddenAt: null, countdown: '' },
  saveChain: Promise.resolve(),
  blobUrls: new Map(),
  incomingChain: Promise.resolve(),
  purgeTimer: null,
  resendTimer: null,
  wiping: false,
  wipingRetry: false,
  modalToken: null,
  modalKind: null,
  wiped: { reason: null, serverOk: false },
};

const EMOJIS = ['😀', '😂', '🥰', '😍', '😎', '🤔', '🙌', '👍', '👏', '🙏', '🔥', '💚', '✨', '🎉', '😅', '😢', '😮', '😴', '🤝', '💬', '🔒', '🛡️', '⏳', '☕', '🌿', '🌙', '🚀', '❤️', '😉', '🤗', '😇', '🤐'];

const $ = (selector, root = document) => root.querySelector(selector);

const dom = {
  authScreen: $('#auth-screen'),
  lockScreen: $('#lock-screen'),
  wipedScreen: $('#wiped-screen'),
  appScreen: $('#app-screen'),
  toastRegion: $('#toast-region'),
  authCard: $('#auth-card'),
  authNotice: $('#auth-notice'),
  authTitle: $('#auth-title'),
  authSubtitle: $('#auth-subtitle'),
  authTabs: [...document.querySelectorAll('[data-auth-tab]')],
  signupForm: $('#signup-form'),
  signinForm: $('#signin-form'),
  signupUsername: $('#signup-username'),
  signupEmail: $('#signup-email'),
  signupPassword: $('#signup-password'),
  signupConfirm: $('#signup-confirm'),
  signupError: $('#signup-error'),
  signupSubmit: $('#signup-submit'),
  strength: $('#signup-strength'),
  strengthLabel: $('#signup-strength-label'),
  strengthHint: $('#signup-strength-hint'),
  signinEmail: $('#signin-email'),
  signinPassword: $('#signin-password'),
  signinError: $('#signin-error'),
  signinSubmit: $('#signin-submit'),
  lockAvatar: $('#lock-avatar'),
  lockEmail: $('#lock-email'),
  lockCard: $('#lock-card'),
  unlockForm: $('#unlock-form'),
  unlockPassword: $('#unlock-password'),
  unlockError: $('#unlock-error'),
  unlockSubmit: $('#unlock-submit'),
  lockPips: [...document.querySelectorAll('#lock-pips .pip')],
  lockAttemptsText: $('#lock-attempts-text'),
  wipedTitle: $('#wiped-title'),
  wipedMessage: $('#wiped-message'),
  wipedServer: $('#wiped-server'),
  wipedRetry: $('#wiped-retry'),
  wipedContinue: $('#wiped-continue'),
  meAvatar: $('#me-avatar'),
  profileBtn: $('#profile-btn'),
  newGroupBtn: $('#new-group-btn'),
  addContactBtn: $('#add-contact-btn'),
  notifyPrompt: $('#notify-prompt'),
  notifyEnableBtn: $('#notify-enable-btn'),
  notifyDismissBtn: $('#notify-dismiss-btn'),
  settingsBtn: $('#settings-btn'),
  chatSearch: $('#chat-search'),
  chatFilters: $('#chat-filters'),
  pinnedBar: $('#pinned-bar'),
  replyBar: $('#reply-bar'),
  replyBarTitle: $('#reply-bar-title'),
  replyBarPreview: $('#reply-bar-preview'),
  replyCancel: $('#reply-cancel'),
  scanBtn: $('#scan-btn'),
  aiBtn: $('#ai-btn'),
  chatList: $('#chat-list'),
  lockCountdown: $('#lock-countdown'),
  lockNowBtn: $('#lock-now-btn'),
  chatEmpty: $('#chat-empty'),
  emptyAddBtn: $('#empty-add-btn'),
  chatView: $('#chat-view'),
  backBtn: $('#back-btn'),
  chatPeerBtn: $('#chat-peer-btn'),
  chatAvatar: $('#chat-avatar'),
  chatOnlineDot: $('#chat-online-dot'),
  chatName: $('#chat-name'),
  chatStatus: $('#chat-status'),
  callBtn: $('#call-btn'),
  groupCallBtn: $('#group-call-btn'),
  chatInfoBtn: $('#chat-info-btn'),
  requestBanner: $('#request-banner'),
  requestBannerText: $('#request-banner-text'),
  acceptRequestBtn: $('#accept-request-btn'),
  blockRequestBtn: $('#block-request-btn'),
  blockedBanner: $('#blocked-banner'),
  groupLockBanner: $('#group-lock-banner'),
  unblockBtn: $('#unblock-btn'),
  messages: $('#messages'),
  composeArea: $('#compose-area'),
  composeHint: $('.compose-hint'),
  filePreview: $('#file-preview'),
  emojiPanel: $('#emoji-panel'),
  composeForm: $('#compose-form'),
  emojiBtn: $('#emoji-btn'),
  attachBtn: $('#attach-btn'),
  voiceBtn: $('#voice-btn'),
  viewOnceBtn: $('#view-once-btn'),
  recordingBar: $('#recording-bar'),
  recordingTime: $('#recording-time'),
  recordingStop: $('#recording-stop'),
  recordingCancel: $('#recording-cancel'),
  fileInput: $('#file-input'),
  messageInput: $('#message-input'),
  sendBtn: $('#send-btn'),
  modalRoot: $('#modal-root'),
  callRoot: $('#call-root'),
  lightboxRoot: $('#lightbox-root'),
  remoteAudio: $('#remote-audio'),
};

// ---------- Small helpers ----------

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (key === 'attrs') {
      for (const [name, val] of Object.entries(value)) {
        if (val === true) node.setAttribute(name, '');
        else if (val !== false && val !== null && val !== undefined) node.setAttribute(name, String(val));
      }
    } else if (key === 'on') {
      for (const [eventName, handler] of Object.entries(value)) node.addEventListener(eventName, handler);
    } else if (key in node && key !== 'list' && key !== 'form') {
      try {
        node[key] = value;
      } catch {
        node.setAttribute(key, value);
      }
    } else {
      node.setAttribute(key, value);
    }
  }
  appendChildren(node, children);
  return node;
}

function appendChildren(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
}

function clearNode(node) {
  if (node) node.replaceChildren();
}

function showOnly(screen) {
  for (const node of [dom.authScreen, dom.lockScreen, dom.wipedScreen, dom.appScreen]) {
    node.classList.toggle('hidden', node !== screen);
  }
}

function storageGet(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function storageSet(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* storage may be unavailable in private windows */
  }
}

function storageRemove(key) {
  try {
    localStorage.removeItem(key);
  } catch {
    /* ignore */
  }
}

// ---------- New message notifications ----------

const NOTIFY_DISMISS_KEY = 'cipher.notify.dismissed';

function notificationsEnabled() {
  return storageGet(NOTIFY_KEY) === '1' && typeof Notification !== 'undefined' && Notification.permission === 'granted';
}

function updateNotifyPrompt() {
  if (!dom.notifyPrompt) return;
  const supported = typeof Notification !== 'undefined' && globalThis.isSecureContext;
  const show =
    supported &&
    state.screen === 'app' &&
    !notificationsEnabled() &&
    Notification.permission !== 'denied' &&
    storageGet(NOTIFY_DISMISS_KEY) !== '1';
  dom.notifyPrompt.classList.toggle('hidden', !show);
  if (dom.notifyEnableBtn) {
    dom.notifyEnableBtn.textContent = Notification.permission === 'granted' ? 'Turn on' : 'Enable';
  }
}

async function requestMessageNotifications() {
  if (typeof Notification === 'undefined' || !globalThis.isSecureContext) {
    toast('This browser cannot show notifications here. Use HTTPS or localhost.', 'warn', 4200);
    return;
  }
  let permission = Notification.permission;
  if (permission === 'default') {
    try {
      permission = await Notification.requestPermission();
    } catch {
      permission = Notification.permission;
    }
  }
  if (permission === 'granted') {
    storageSet(NOTIFY_KEY, '1');
    toast('Message notifications are on. You get them when Cipher is open and the vault is unlocked.', 'success', 4200);
  } else {
    storageRemove(NOTIFY_KEY);
    toast('Notifications are blocked. Allow them for this site in your browser settings, then enable again.', 'warn', 5000);
  }
}

function messageNotificationPreview(message) {
  if (message.kind === 'file') {
    if (message.viewOnce) return 'View-once photo or note';
    if (message.file?.voice) return 'Voice note';
    const mime = String(message.file?.mime || '');
    const kind = mime.startsWith('image/') ? 'Photo' : mime.startsWith('video/') ? 'Video' : mime.startsWith('audio/') ? 'Audio' : 'File';
    const caption = String(message.caption || '').replace(/\s+/g, ' ').trim();
    return caption ? `${kind}: ${caption.slice(0, 100)}` : kind;
  }
  const text = String(message.text || '').replace(/\s+/g, ' ').trim();
  if (!text) return 'New message';
  return text.length > 120 ? `${text.slice(0, 117)}...` : text;
}

async function showMessageNotification(chat, message, senderName) {
  if (!notificationsEnabled()) return;
  const title = chat.group ? `${chat.name} \u2014 ${senderName || 'Member'}` : chat.name || senderName || 'Cipher';
  const options = {
    body: messageNotificationPreview(message),
    icon: '/icons/icon-192.png',
    badge: '/icons/icon-192.png',
    tag: `cipher-chat-${chat.id}`,
    renotify: true,
    data: { chatId: chat.id },
  };
  try {
    if (navigator.serviceWorker) {
      const reg = await navigator.serviceWorker.ready;
      if (reg && typeof reg.showNotification === 'function') {
        await reg.showNotification(title, options);
        return;
      }
    }
  } catch {
    /* fall back to the window Notification */
  }
  try {
    const note = new Notification(title, options);
    note.onclick = () => {
      window.focus();
      note.close();
      if (state.screen === 'app' && getChatInfo(chat.id)) openChat(chat.id);
    };
  } catch {
    /* the browser refused to show it */
  }
}

function toast(message, kind = 'info', timeout = 3800) {
  const iconName = kind === 'success' ? 'check' : kind === 'error' ? 'alert' : kind === 'warn' ? 'alert' : 'info';
  const node = el('div', { class: `toast ${kind}` }, icon(iconName), el('span', { text: message }));
  dom.toastRegion.append(node);
  while (dom.toastRegion.children.length > 3) dom.toastRegion.firstElementChild.remove();
  setTimeout(() => node.remove(), timeout);
}

function isMobile() {
  return window.matchMedia('(max-width: 860px)').matches;
}

function normalizeEmail(value) {
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  if (email.length < 6 || email.length > 254) return null;
  if (!EMAIL_RE.test(email)) return null;
  const at = email.lastIndexOf('@');
  const local = email.slice(0, at);
  if (!local || local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return null;
  return email;
}

function normalizeUsername(value) {
  if (typeof value !== 'string') return null;
  const username = value.trim().replace(/^@+/, '');
  return USERNAME_RE.test(username) ? username : null;
}

function normalizeProxyUrl(value) {
  if (typeof value !== 'string') return null;
  const raw = value.trim();
  if (!raw) return '';
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.username || url.password) return null;
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol === 'http:' && !local) return null;
  if (url.pathname && url.pathname !== '/') return null;
  if (url.search || url.hash) return null;
  return url.origin;
}

function readProxyRules() {
  const raw = storageGet(PROXY_RULES_KEY);
  if (!raw) return normalizeProxyRules(null);
  try {
    return normalizeProxyRules(JSON.parse(raw));
  } catch {
    return normalizeProxyRules(null);
  }
}

function writeProxyRules(input) {
  const rules = normalizeProxyRules(input);
  storageSet(PROXY_RULES_KEY, JSON.stringify(rules));
  return rules;
}

function getProxyRecord() {
  const raw = storageGet(PROXY_KEY);
  if (!raw) return null;
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!data || data.v !== 1) return null;
  const url = normalizeProxyUrl(data.url);
  if (!url) return null;
  const location = normalizeCountryCode(data.location) || '';
  const policy = evaluateProxyPolicy({ url, location }, readProxyRules());
  return { url, location, allowed: policy.allowed, code: policy.code, reason: policy.reason };
}

function getProxyUrl() {
  const record = getProxyRecord();
  return record?.allowed ? record.url : '';
}

function proxyLocationFromResponse(response, data) {
  const header = response?.headers?.get?.('x-cipher-proxy-location');
  return normalizeCountryCode(header) || normalizeCountryCode(data?.location) || '';
}

function enforceSavedProxyRules() {
  const record = getProxyRecord();
  if (!record || record.allowed) return false;
  storageRemove(PROXY_KEY);
  toast(`Saved proxy removed: ${record.reason} Cipher is using a direct connection.`, 'warn', 5600);
  if (state.screen === 'app' && state.session) restartConnectionForProxy();
  return true;
}

function proxyWsUrl(base) {
  const url = new URL(base);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.pathname = '/ws';
  return url.toString();
}

function restartConnectionForProxy() {
  clearTimeout(state.reconnectTimer);
  state.reconnectTimer = null;
  state.wsAttempts = 0;
  closeWs();
  if (state.screen === 'app' && state.session) connectWs();
}

// ---------- Optional STUN/TURN relay for calls ----------

function readTurnConfig() {
  const raw = storageGet(TURN_KEY);
  const empty = { urls: [], username: '', credential: '' };
  if (!raw) return empty;
  try {
    const data = JSON.parse(raw);
    if (!data || typeof data !== 'object') return empty;
    return {
      urls: Array.isArray(data.urls) ? data.urls.filter((item) => typeof item === 'string').slice(0, 12) : [],
      username: typeof data.username === 'string' ? data.username.slice(0, 256) : '',
      credential: typeof data.credential === 'string' ? data.credential.slice(0, 256) : '',
    };
  } catch {
    return empty;
  }
}

function isValidIceUrl(value) {
  const text = String(value || '').trim();
  if (!text || text.length > 400) return false;
  if (!/^(stun|stuns|turn|turns):/i.test(text)) return false;
  if (/\s/.test(text)) return false;
  try {
    new URL(text);
    return true;
  } catch {
    return false;
  }
}

function buildIceServers() {
  const config = readTurnConfig();
  if (!config.urls.length) return [];
  const server = { urls: config.urls };
  if (config.username || config.credential) {
    server.username = config.username;
    server.credential = config.credential;
  }
  return [server];
}

function sanitizeDisplayName(value) {
  return Array.from(
    String(value ?? '')
      .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '')
      .replace(/\s+/g, ' ')
      .trim(),
  )
    .slice(0, 40)
    .join('');
}

function nameFromEmail(email) {
  const local = String(email || '').split('@')[0] || '';
  const words = local
    .split(/[._+-]+/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1));
  return sanitizeDisplayName(words.slice(0, 3).join(' ')) || 'Private user';
}

function initials(name, email = '') {
  const source = (name || '').trim() || (email.split('@')[0] || '').replace(/[._+-]+/g, ' ');
  const words = source.split(/\s+/).filter(Boolean);
  if (words.length === 0) return 'C';
  const first = Array.from(words[0])[0] || '';
  const second = words.length > 1 ? Array.from(words[1])[0] || '' : '';
  return (first + second).toUpperCase() || 'C';
}

function colorFor(value) {
  let hash = 0;
  for (const char of String(value || 'cipher')) hash = (hash * 31 + char.codePointAt(0)) >>> 0;
  return hash % 8;
}

function avatarImageSrc(value) {
  return typeof value === 'string' && AVATAR_DATA_RE.test(value) ? value : '';
}

function paintAvatarContents(node, name, options = {}) {
  const self = Boolean(options.self);
  const picture = avatarImageSrc(options.avatar);
  node.replaceChildren();
  if (picture) {
    node.append(el('img', { class: 'avatar-img', src: picture, alt: '' }));
  } else if (self) {
    node.append(icon('bookmark'));
  } else {
    node.textContent = initials(name, options.email || '');
  }
}

function avatarEl(name, id, extraClass = '', options = {}) {
  const self = Boolean(options.self);
  const node = el('span', {
    class: `avatar ${extraClass} ${self ? 'avatar-self' : `av-${colorFor(id || name)}`}`.replace(/\s+/g, ' ').trim(),
  });
  paintAvatarContents(node, name, options);
  return node;
}

function paintAvatar(node, name, id, options = {}) {
  const self = Boolean(options.self);
  node.className = `avatar ${options.size || 'avatar-sm'} ${self ? 'avatar-self' : `av-${colorFor(id || name)}`}`;
  paintAvatarContents(node, name, options);
}

function formatTime(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function dayKey(timestamp) {
  const date = new Date(timestamp);
  return `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
}

function dayLabel(timestamp) {
  if (dayKey(timestamp) === dayKey(Date.now())) return 'Today';
  if (dayKey(timestamp) === dayKey(Date.now() - 86_400_000)) return 'Yesterday';
  return new Date(timestamp).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}

function formatDuration(totalSeconds) {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = seconds % 60;
  if (hours > 0) return `${hours}:${String(minutes).padStart(2, '0')}:${String(rest).padStart(2, '0')}`;
  return `${String(minutes).padStart(2, '0')}:${String(rest).padStart(2, '0')}`;
}

function showError(node, message) {
  node.textContent = message;
  node.classList.remove('hidden');
}

function hideError(node) {
  node.textContent = '';
  node.classList.add('hidden');
}

function setBusy(button, busy, label) {
  if (!button) return;
  button.disabled = busy;
  if (busy) button.setAttribute('aria-busy', 'true');
  else button.removeAttribute('aria-busy');
  const span = button.querySelector('span');
  if (span && label) span.textContent = label;
}

function shake(node) {
  node.classList.remove('shake');
  void node.offsetWidth;
  node.classList.add('shake');
}

async function apiFetch(path, { method = 'GET', body, token, keepalive = false, direct = false } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const authToken = token !== undefined ? token : state.session?.token;
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  const proxy = direct ? '' : getProxyUrl();
  let response;
  try {
    response = await fetch(`${proxy}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: proxy ? 'omit' : 'same-origin',
      cache: 'no-store',
      keepalive,
    });
  } catch {
    const error = new Error(
      proxy
        ? 'Cannot reach the server through your proxy. Check the proxy address and your connection.'
        : 'Cannot reach the server. Check your connection and try again.',
    );
    error.network = true;
    throw error;
  }
  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    const error = new Error(data?.error || 'Something went wrong. Try again.');
    error.status = response.status;
    error.code = data?.code;
    throw error;
  }
  return data;
}

async function fetchWithTimeout(url, options, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, cache: 'no-store', signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// ---------- Local storage: account record, attempts, encrypted vault ----------

function readAccount() {
  const raw = storageGet(ACCOUNT_KEY);
  if (!raw) return null;
  try {
    const account = JSON.parse(raw);
    if (!account || account.v !== 1 || typeof account.email !== 'string') return null;
    if (!account.kdf || typeof account.kdf.salt !== 'string') return null;
    if (!account.wrappedVaultKey || typeof account.wrappedVaultKey.iv !== 'string') return null;
    return account;
  } catch {
    return null;
  }
}

function writeAccount(account) {
  storageSet(ACCOUNT_KEY, JSON.stringify(account));
}

function getAttempts() {
  const value = Number(storageGet(ATTEMPTS_KEY));
  if (!Number.isFinite(value) || value <= 0) return 0;
  return Math.min(MAX_ATTEMPTS, Math.floor(value));
}

function setAttempts(value) {
  if (value <= 0) storageRemove(ATTEMPTS_KEY);
  else storageSet(ATTEMPTS_KEY, String(Math.min(MAX_ATTEMPTS, Math.floor(value))));
}

function idbRequest(mode, operation) {
  return new Promise((resolve, reject) => {
    let open;
    try {
      open = indexedDB.open(DB_NAME, 1);
    } catch {
      reject(new Error('Local encrypted storage is not available.'));
      return;
    }
    open.onupgradeneeded = () => {
      const db = open.result;
      if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE);
    };
    open.onerror = () => reject(open.error || new Error('Local encrypted storage failed.'));
    open.onsuccess = () => {
      const db = open.result;
      let request;
      let transaction;
      try {
        transaction = db.transaction(DB_STORE, mode);
        request = operation(transaction.objectStore(DB_STORE));
      } catch (error) {
        db.close();
        reject(error);
        return;
      }
      transaction.oncomplete = () => {
        db.close();
        resolve(request ? request.result : undefined);
      };
      transaction.onerror = () => {
        db.close();
        reject(transaction.error || new Error('Local encrypted storage failed.'));
      };
      transaction.onabort = () => {
        db.close();
        reject(transaction.error || new Error('Local encrypted storage failed.'));
      };
    };
  });
}

function idbGet(key) {
  return idbRequest('readonly', (store) => store.get(key));
}

function idbPut(key, value) {
  return idbRequest('readwrite', (store) => store.put(value, key));
}

function deleteVaultDatabase() {
  return new Promise((resolve) => {
    try {
      const request = indexedDB.deleteDatabase(DB_NAME);
      request.onsuccess = request.onerror = request.onblocked = () => resolve();
    } catch {
      resolve();
    }
  });
}

function makeVault({ id, email, username, identity }) {
  const displayName = username || nameFromEmail(email);
  return {
    v: 1,
    profile: { id, email, username: displayName, name: displayName, createdAt: Date.now() },
    identity,
    contacts: [],
    groups: [],
    messages: [],
  };
}

function persistVault() {
  if (!state.vault || !state.vaultKey) return Promise.resolve();
  const snapshot = JSON.stringify(state.vault);
  const key = state.vaultKey;
  state.saveChain = state.saveChain
    .catch(() => {})
    .then(async () => {
      const encrypted = await encryptVault(snapshot, key);
      await idbPut(VAULT_RECORD, encrypted);
    })
    .catch(() => {
      toast('Could not save encrypted data on this device.', 'error');
    });
  return state.saveChain;
}

// ---------- Auth screen ----------

function setAuthTab(tab) {
  state.authTab = tab === 'signin' ? 'signin' : 'signup';
  for (const button of dom.authTabs) {
    const active = button.dataset.authTab === state.authTab;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
  }
  dom.signupForm.classList.toggle('hidden', state.authTab !== 'signup');
  dom.signinForm.classList.toggle('hidden', state.authTab !== 'signin');
  dom.authTitle.textContent = state.authTab === 'signup' ? 'Create your private account' : 'Welcome back';
  dom.authSubtitle.textContent =
    state.authTab === 'signup'
      ? 'Choose a username and use any email — a temporary inbox is welcome. Your encryption keys are made on this device.'
      : 'Unlock your account on this device. If this browser has no encrypted vault, read the note below.';
  hideError(dom.signupError);
  hideError(dom.signinError);
}

function showAuth(tab = 'signup', options = {}) {
  state.screen = 'auth';
  state.activeChatId = null;
  closeModal();
  closeLightbox();
  closeWs();
  showOnly(dom.authScreen);
  setAuthTab(tab);
  if (options.notice) {
    dom.authNotice.textContent = options.notice;
    dom.authNotice.classList.remove('hidden');
    dom.authNotice.classList.toggle('warn', Boolean(options.warn));
  } else {
    dom.authNotice.textContent = '';
    dom.authNotice.classList.add('hidden');
  }
  dom.authScreen.scrollTop = 0;
}

function updateStrengthUI(value) {
  const email = normalizeEmail(dom.signupEmail.value) || '';
  const local = email.split('@')[0] || '';
  const username = normalizeUsername(dom.signupUsername.value) || '';
  const result = passwordStrength(value, [local, username]);
  dom.strength.dataset.score = String(value ? result.score : 0);
  if (!value) {
    dom.strengthLabel.textContent = 'Password strength';
    dom.strengthHint.textContent = 'At least 4 characters, with letters and numbers';
    return;
  }
  dom.strengthLabel.textContent = result.label;
  dom.strengthHint.textContent = result.warnings[0] || 'Strong passphrase — keep it safe.';
}

async function handleSignup(event) {
  event.preventDefault();
  if (dom.signupSubmit.getAttribute('aria-busy') === 'true') return;
  hideError(dom.signupError);

  const username = normalizeUsername(dom.signupUsername.value);
  const email = normalizeEmail(dom.signupEmail.value);
  const password = dom.signupPassword.value;
  const confirm = dom.signupConfirm.value;
  if (!username) {
    showError(dom.signupError, 'Choose a username with 3 to 20 letters, numbers, or underscores.');
    dom.signupUsername.focus();
    return;
  }
  if (!email) {
    showError(dom.signupError, 'Enter a valid email address. Temporary inboxes are welcome.');
    dom.signupEmail.focus();
    return;
  }
  const strength = passwordStrength(password, [email.split('@')[0], username]);
  if (!strength.ok) {
    showError(dom.signupError, strength.warnings[0] || 'Use at least 4 characters, with both letters and numbers.');
    dom.signupPassword.focus();
    return;
  }
  if (password !== confirm) {
    showError(dom.signupError, 'The passwords do not match.');
    dom.signupConfirm.focus();
    return;
  }

  setBusy(dom.signupSubmit, true, 'Creating your vault…');
  let ready = false;
  try {
    const identity = await generateIdentity();
    const vaultKey = createVaultKey();
    const salt = bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
    const kdf = { salt, iterations: KDF_ITERATIONS };
    const kek = await deriveKek(password, salt, KDF_ITERATIONS);
    const wrappedVaultKey = await wrapVaultKey(vaultKey, kek);

    const data = await apiFetch('/api/register', {
      method: 'POST',
      token: null,
      direct: true,
      body: { username, email, password, publicBundle: identity.publicBundle },
    });

    const account = { v: 1, email, kdf, wrappedVaultKey };
    const vault = makeVault({ id: data.user.id, email, username: data.user.username || username, identity });
    writeAccount(account);
    setAttempts(0);
    state.account = account;
    state.vault = vault;
    state.vaultKey = vaultKey;
    state.session = { token: data.token, userId: data.user.id };
    await persistVault();
    ready = true;
  } catch (error) {
    if (error.status === 409) {
      showError(dom.signupError, error.message || 'That email or username is already in use.');
    } else if (error.network) {
      showError(dom.signupError, error.message);
    } else if (error.status) {
      showError(dom.signupError, error.message);
    } else {
      showError(dom.signupError, 'Could not create the encrypted vault in this browser. Allow site storage and try again.');
    }
  } finally {
    setBusy(dom.signupSubmit, false, 'Create private account');
  }
  if (!ready) return;
  dom.signupForm.reset();
  updateStrengthUI('');
  await enterApp({ fresh: true });
}

function handleSignin(event) {
  event.preventDefault();
  hideError(dom.signinError);
  const email = normalizeEmail(dom.signinEmail.value);
  if (!email) {
    showError(dom.signinError, 'Enter a valid email address.');
    return;
  }
  if (!dom.signinPassword.value) {
    showError(dom.signinError, 'Enter your password.');
    return;
  }
  const local = readAccount();
  if (local && local.email === email) {
    showLockScreen();
    return;
  }
  showError(
    dom.signinError,
    'This browser has no encrypted vault for that email. Keys never leave the device that made them, so sign in only works there. Create a new account here, or return to your original browser.',
  );
}

// ---------- Lock screen ----------

function updateLockAttemptsUI() {
  const attempts = getAttempts();
  const left = Math.max(0, MAX_ATTEMPTS - attempts);
  dom.lockPips.forEach((pip, index) => pip.classList.toggle('used', index < attempts));
  dom.lockAttemptsText.textContent =
    left === 0
      ? 'No attempts left.'
      : `${left} attempt${left === 1 ? '' : 's'} left before everything is erased.`;
}

function showLockScreen() {
  const account = readAccount();
  if (!account) {
    showAuth('signup');
    return;
  }
  if (getAttempts() >= MAX_ATTEMPTS) {
    state.account = account;
    wipeEverything('failed_attempts');
    return;
  }
  state.screen = 'lock';
  state.account = account;
  closeModal();
  closeLightbox();
  paintAvatar(dom.lockAvatar, '', account.email, { size: 'avatar-xl', email: account.email });
  dom.lockEmail.textContent = account.email;
  dom.unlockForm.reset();
  hideError(dom.unlockError);
  setBusy(dom.unlockSubmit, false, 'Unlock Cipher');
  dom.lockCard.classList.remove('shake');
  updateLockAttemptsUI();
  showOnly(dom.lockScreen);
  setTimeout(() => {
    if (state.screen === 'lock') dom.unlockPassword.focus();
  }, 40);
}

async function registerFailedAttempt() {
  const attempts = Math.min(getAttempts() + 1, MAX_ATTEMPTS);
  setAttempts(attempts);
  updateLockAttemptsUI();
  dom.unlockPassword.value = '';
  shake(dom.lockCard);
  if (attempts >= MAX_ATTEMPTS) {
    await wipeEverything('failed_attempts');
    return;
  }
  const left = MAX_ATTEMPTS - attempts;
  showError(dom.unlockError, `Wrong password. ${left} attempt${left === 1 ? '' : 's'} left before all data is erased.`);
  dom.unlockPassword.focus();
}

async function handleUnlock(event) {
  event.preventDefault();
  if (dom.unlockSubmit.getAttribute('aria-busy') === 'true' || state.screen !== 'lock') return;
  hideError(dom.unlockError);
  const password = dom.unlockPassword.value;
  if (!password) {
    showError(dom.unlockError, 'Enter your password.');
    return;
  }
  const account = readAccount();
  if (!account) {
    showAuth('signup');
    return;
  }

  setBusy(dom.unlockSubmit, true, 'Unlocking…');
  try {
    let data;
    try {
      data = await apiFetch('/api/login', {
        method: 'POST',
        token: null,
        body: { email: account.email, password },
      });
    } catch (error) {
      if (error.status === 401) {
        await registerFailedAttempt();
        return;
      }
      throw error;
    }

    const kek = await deriveKek(password, account.kdf.salt, account.kdf.iterations || KDF_ITERATIONS);
    let vaultKey;
    try {
      vaultKey = await unwrapVaultKey(account.wrappedVaultKey, kek);
    } catch {
      await registerFailedAttempt();
      return;
    }

    const serialized = await idbGet(VAULT_RECORD);
    if (!serialized) {
      await wipeEverything('vault_missing');
      return;
    }
    let vault;
    try {
      vault = JSON.parse(await decryptVault(serialized, vaultKey));
    } catch {
      await registerFailedAttempt();
      return;
    }
    if (!vault || vault.v !== 1 || vault.profile?.id !== data.user.id || !vault.identity?.privateKeys) {
      showError(dom.unlockError, 'The encrypted vault does not match this account.');
      return;
    }

    let profileChanged = false;
    if (!vault.profile.username) {
      vault.profile.username =
        sanitizeDisplayName(data.user?.username || '') || sanitizeDisplayName(vault.profile.name) || nameFromEmail(vault.profile.email || account.email);
      vault.profile.name = vault.profile.username;
      profileChanged = true;
    }

    setAttempts(0);
    state.account = account;
    state.vault = vault;
    state.vaultKey = vaultKey;
    state.session = { token: data.token, userId: data.user.id };
    if (profileChanged) await persistVault();
    dom.unlockForm.reset();
    hideError(dom.unlockError);
    await enterApp({ fresh: false });
  } catch (error) {
    showError(dom.unlockError, error.message || 'Could not unlock. Try again.');
  } finally {
    if (state.screen === 'lock') setBusy(dom.unlockSubmit, false, 'Unlock Cipher');
  }
}

// ---------- Wipe, erase, and lock lifecycle ----------

function clearSecretMemory() {
  for (const url of state.blobUrls.values()) {
    try {
      URL.revokeObjectURL(url);
    } catch {
      /* ignore */
    }
  }
  state.blobUrls.clear();
  state.vault = null;
  state.vaultKey = null;
  state.session = null;
  state.online.clear();
  state.activeChatId = null;
  state.searchQuery = '';
  state.composerFile = null;
  state.filePreviewError = null;
  state.viewOnce = false;
  cancelVoiceRecording(true);
  state.emojiOpen = false;
  state.incomingChain = Promise.resolve();
  state.lightboxOnClose = null;
  clearInterval(state.purgeTimer);
  clearInterval(state.resendTimer);
  state.purgeTimer = null;
  state.resendTimer = null;

  clearNode(dom.messages);
  clearNode(dom.chatList);
  clearNode(dom.modalRoot);
  clearNode(dom.callRoot);
  clearNode(dom.lightboxRoot);
  state.modalToken = null;
  state.modalKind = null;
  clearNode(dom.filePreview);
  dom.filePreview.classList.add('hidden');
  dom.filePreview.classList.remove('error');
  dom.fileInput.value = '';
  dom.messageInput.value = '';
  dom.messageInput.style.height = 'auto';
  dom.chatSearch.value = '';
  dom.emojiPanel.classList.add('hidden');
  dom.appScreen.classList.remove('chat-open');
  dom.remoteAudio.srcObject = null;
  dom.lockCountdown.textContent = 'Auto-lock in 30s';
  state.idle.countdown = '';
}

async function wipeEverything(reason) {
  if (state.wiping) return;
  state.wiping = true;
  state.screen = 'wiping';
  closeWs();
  endCall({ notify: false, silent: true });
  clearSecretMemory();
  state.account = null;
  storageRemove(ACCOUNT_KEY);
  storageRemove(ATTEMPTS_KEY);
  storageRemove(PROXY_KEY);
  storageRemove(PROXY_RULES_KEY);
  storageRemove(ANY_FILES_KEY);
  state.acceptAnyFiles = false;
  state.viewOnce = false;

  dom.wipedTitle.textContent = 'Erasing everything…';
  dom.wipedMessage.textContent = 'Shredding local keys and asking the server to erase the account.';
  dom.wipedServer.classList.add('hidden');
  dom.wipedRetry.classList.add('hidden');
  dom.wipedContinue.classList.add('hidden');
  showOnly(dom.wipedScreen);

  let serverOk = false;
  try {
    const response = await fetchWithTimeout(
      '/api/wipe-account',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
        credentials: 'same-origin',
        keepalive: true,
      },
      4500,
    );
    serverOk = response.status === 204;
  } catch {
    serverOk = false;
  }

  await state.saveChain.catch(() => {});
  state.saveChain = Promise.resolve();
  await deleteVaultDatabase();
  state.wiping = false;
  showWipedScreen({ reason, serverOk });
}

function showWipedScreen({ reason, serverOk }) {
  state.screen = 'wiped';
  state.wiped = { reason, serverOk };
  const texts = {
    failed_attempts: {
      title: 'Everything is gone.',
      message: 'Three wrong password attempts erased all chats, keys, and local data on this device.',
    },
    user_request: {
      title: 'Everything is gone.',
      message: 'Your account, chats, keys, and local data were erased.',
    },
    remote: {
      title: 'Account erased.',
      message: 'Your account was erased from another session. All local data on this device was cleared too.',
    },
    vault_missing: {
      title: 'Vault reset.',
      message: 'The encrypted vault was missing from this browser, so the account and its data were erased.',
    },
  };
  const copy = texts[reason] || { title: 'Everything is gone.', message: 'All chats, keys, and local data were erased.' };
  dom.wipedTitle.textContent = copy.title;
  dom.wipedMessage.textContent = copy.message;
  dom.wipedContinue.classList.remove('hidden');
  setBusy(dom.wipedRetry, false, 'Retry server erase');
  dom.wipedServer.classList.remove('hidden', 'warn');
  if (serverOk) {
    dom.wipedServer.textContent = 'The account and any waiting messages were also erased from the server. Nothing is left behind.';
    dom.wipedRetry.classList.add('hidden');
  } else {
    dom.wipedServer.textContent =
      'Local data is gone. The server erase could not be confirmed. Retry now if you are online — the remaining account record holds no readable messages.';
    dom.wipedServer.classList.add('warn');
    dom.wipedRetry.classList.remove('hidden');
  }
  showOnly(dom.wipedScreen);
}

async function retryServerWipe() {
  if (state.wipingRetry || state.screen !== 'wiped') return;
  state.wipingRetry = true;
  setBusy(dom.wipedRetry, true, 'Retrying…');
  try {
    const response = await fetchWithTimeout(
      '/api/wipe-account',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
        credentials: 'same-origin',
      },
      4500,
    );
    if (response.status === 204) {
      state.wiped.serverOk = true;
      dom.wipedServer.textContent = 'The account and any waiting messages were also erased from the server. Nothing is left behind.';
      dom.wipedServer.classList.remove('warn');
      dom.wipedRetry.classList.add('hidden');
      toast('Server erase confirmed. Everything is gone.', 'success');
    } else {
      dom.wipedServer.textContent = `Server erase was not confirmed (HTTP ${response.status}). Local data is already gone.`;
      dom.wipedServer.classList.add('warn');
      dom.wipedRetry.classList.remove('hidden');
      toast('Server erase still could not be confirmed.', 'warn');
    }
  } catch {
    dom.wipedServer.textContent = 'Server erase was not confirmed because the server could not be reached. Local data is already gone.';
    dom.wipedServer.classList.add('warn');
    dom.wipedRetry.classList.remove('hidden');
    toast('Cannot reach the server. Try again when you are online.', 'warn');
  } finally {
    state.wipingRetry = false;
    setBusy(dom.wipedRetry, false, 'Retry server erase');
  }
}

async function handleRemoteDelete() {
  if (state.wiping || state.screen === 'wiped') return;
  state.wiping = true;
  state.screen = 'wiping';
  closeWs();
  endCall({ notify: false, silent: true });
  clearSecretMemory();
  state.account = null;
  storageRemove(ACCOUNT_KEY);
  storageRemove(ATTEMPTS_KEY);
  storageRemove(PROXY_KEY);
  storageRemove(PROXY_RULES_KEY);
  storageRemove(ANY_FILES_KEY);
  state.acceptAnyFiles = false;
  state.viewOnce = false;
  await state.saveChain.catch(() => {});
  state.saveChain = Promise.resolve();
  await deleteVaultDatabase();
  state.wiping = false;
  showWipedScreen({ reason: 'remote', serverOk: true });
}

function lockNow() {
  if (state.screen !== 'app') return;
  const token = state.session?.token || null;
  const logout = token ? apiFetch('/api/logout', { method: 'POST', token, keepalive: true }).catch(() => {}) : null;
  endCall({ notify: false, silent: true });
  closeWs();
  clearSecretMemory();
  if (logout) void logout;
  showLockScreen();
}

function resetIdle() {
  if (state.screen === 'app') state.idle.lastActivity = Date.now();
}

function lockTick() {
  if (state.screen !== 'app') return;
  const remaining = AUTO_LOCK_MS - (Date.now() - state.idle.lastActivity);
  if (remaining <= 0) {
    lockNow();
    return;
  }
  const text = `Auto-lock in ${Math.max(1, Math.ceil(remaining / 1000))}s`;
  if (text !== state.idle.countdown) {
    state.idle.countdown = text;
    dom.lockCountdown.textContent = text;
  }
}

// ---------- App lifecycle ----------

function chooseDefaultChat() {
  if (isMobile()) return null;
  let best = null;
  let bestTs = 0;
  for (const contact of state.vault.contacts) {
    const messages = getMessages(contact.id);
    const timestamp = messages.length ? messages[messages.length - 1].sentAt : 0;
    if (timestamp > bestTs) {
      best = contact.id;
      bestTs = timestamp;
    }
  }
  return best || state.vault.profile.id;
}

function purgeTick() {
  if (state.screen !== 'app' || !state.vault) return;
  if (!pruneMessages()) return;
  persistVault();
  renderChatList();
  renderChatView(false);
}

async function enterApp({ fresh = false } = {}) {
  state.screen = 'app';
  showOnly(dom.appScreen);
  state.idle.lastActivity = Date.now();
  state.idle.hiddenAt = null;
  state.idle.countdown = '';
  if (pruneMessages()) persistVault();
  vaultSettings();
  if (!Array.isArray(state.vault.groups)) state.vault.groups = [];
  if (!state.activeChatId || !getChatInfo(state.activeChatId)) state.activeChatId = chooseDefaultChat();
  if (state.activeChatId && !isSelfChat(state.activeChatId)) markChatRead(state.activeChatId);
  resetComposer();
  renderProfile();
  renderChatList();
  renderChatView(true);

  clearInterval(state.purgeTimer);
  state.purgeTimer = setInterval(purgeTick, 5000);
  clearInterval(state.resendTimer);
  state.resendTimer = setInterval(() => {
    if (state.screen === 'app' && state.wsReady) resendUndelivered();
  }, 20000);

  connectWs();
  if (fresh) {
    setTimeout(() => {
      if (state.screen !== 'app' || !state.vault) return;
      // A dating chat link asks to add a contact. Let that request win this slot.
      if (state.pendingChatInvite) {
        maybeOpenPendingChatInvite();
        return;
      }
      if (dom.modalRoot.firstChild) return;
      openAddContactModal();
    }, 260);
  }
}

// ---------- Chat and message model ----------

function getContact(id) {
  return state.vault?.contacts.find((contact) => contact.id === id) || null;
}

function isSelfChat(id) {
  return Boolean(state.vault && id === state.vault.profile.id);
}

function getGroup(id) {
  if (!state.vault || !Array.isArray(state.vault.groups)) return null;
  return state.vault.groups.find((group) => group.id === id) || null;
}

function isGroupAdmin(group) {
  return Boolean(group && state.vault && Array.isArray(group.admins) && group.admins.includes(state.vault.profile.id));
}

function getChatInfo(id) {
  if (!state.vault || !id) return null;
  const group = getGroup(id);
  if (group) {
    return {
      id,
      group: true,
      self: false,
      name: group.name,
      email: `Group · ${group.members.length} ${group.members.length === 1 ? 'member' : 'members'}`,
      username: '',
      avatar: '',
      verified: false,
      blocked: false,
      request: false,
      admins: group.admins,
      adminOnly: group.adminOnly !== false,
      createdBy: group.createdBy,
    };
  }
  if (isSelfChat(id)) {
    return {
      id,
      self: true,
      name: 'Saved messages',
      email: 'Only on this device',
      verified: true,
      blocked: false,
      request: false,
    };
  }
  const contact = getContact(id);
  return contact ? { ...contact, self: false } : null;
}

function getMessages(chatId) {
  if (!state.vault) return [];
  return state.vault.messages.filter((message) => message.chatId === chatId).sort((a, b) => a.sentAt - b.sentAt);
}

function revokeBlobFor(messageId) {
  const url = state.blobUrls.get(messageId);
  if (!url) return;
  try {
    URL.revokeObjectURL(url);
  } catch {
    /* ignore */
  }
  state.blobUrls.delete(messageId);
}

function getBlobUrl(message) {
  if (!message?.file?.data) return null;
  const cached = state.blobUrls.get(message.id);
  if (cached) return cached;
  try {
    const url = URL.createObjectURL(b64ToBlob(message.file.data, message.file.mime));
    state.blobUrls.set(message.id, url);
    return url;
  } catch {
    return null;
  }
}

// In the Android wrapper, blob downloads are saved through the native Downloads folder.
function wireDownload(anchor, message) {
  anchor.addEventListener('click', (event) => {
    const bridge = window.CipherAndroid;
    if (!bridge || typeof bridge.saveBase64 !== 'function' || !message?.file?.data) return;
    try {
      bridge.saveBase64(
        sanitizeFilename(anchor.getAttribute('download') || message.file.name || 'file'),
        message.file.mime || 'application/octet-stream',
        message.file.data,
      );
      event.preventDefault();
    } catch {
      /* Fall back to the normal link. */
    }
  });
}

function pruneMessages() {
  if (!state.vault) return false;
  const now = Date.now();
  let removed = false;
  const kept = [];
  for (const message of state.vault.messages) {
    if (!message || typeof message.sentAt !== 'number' || message.sentAt + HISTORY_MS <= now) {
      if (message?.id) revokeBlobFor(message.id);
      removed = true;
    } else {
      kept.push(message);
    }
  }
  if (kept.length > MAX_LOCAL_MESSAGES) {
    kept.sort((a, b) => a.sentAt - b.sentAt);
    const dropped = kept.splice(0, kept.length - MAX_LOCAL_MESSAGES);
    for (const message of dropped) revokeBlobFor(message.id);
    removed = true;
  }
  if (removed) state.vault.messages = kept;
  return removed;
}

function previewText(message) {
  if (!message) return '';
  if (message.kind === 'blocked') return 'Blocked file';
  if (message.kind === 'file') {
    if (message.viewOnce) {
      if (message.file?.kind === 'image') return 'View-once photo';
      if (message.file?.kind === 'audio') return 'View-once voice note';
    }
    const caption = (message.caption || '').replace(/\s+/g, ' ').trim();
    if (caption) return caption;
    if (message.file?.kind === 'image') return 'Photo';
    if (message.file?.voice) return 'Voice note';
    if (message.file?.kind === 'video') return 'Video';
    if (message.file?.kind === 'audio') return 'Audio';
    return sanitizeFilename(message.file?.name || 'File');
  }
  return (message.text || '').replace(/\s+/g, ' ').trim();
}

function tickElement(message) {
  if (!state.vault || message.from !== state.vault.profile.id) return null;
  const tick = el('span', { class: 'ticks' });
  if (message.failed) {
    tick.classList.add('failed');
    tick.title = 'Not delivered';
    tick.append(icon('alert'));
    return tick;
  }
  if (isSelfChat(message.chatId)) {
    tick.classList.add('self');
    tick.title = 'Saved';
    tick.append(icon('check-check'));
    return tick;
  }
  if (message.status === 'read') {
    tick.classList.add('read');
    tick.title = 'Read';
    tick.append(icon('check-check'));
  } else if (message.status === 'delivered') {
    tick.title = 'Delivered';
    tick.append(icon('check-check'));
  } else if (message.status === 'sent') {
    tick.title = 'Sent';
    tick.append(icon('check'));
  } else {
    tick.title = 'Waiting to send';
    tick.append(icon('clock'));
  }
  return tick;
}

function sendReadReceipts(to, ids) {
  if (!state.wsReady || !ids.length) return;
  sendWs({ type: 'read', to, ids: ids.slice(0, 200) });
}

function markChatRead(chatId) {
  if (!state.vault || isSelfChat(chatId)) return 0;
  const ids = [];
  for (const message of state.vault.messages) {
    if (message.chatId === chatId && message.from === chatId && !message.read) {
      message.read = true;
      ids.push(message.id);
    }
  }
  if (!ids.length) return 0;
  persistVault();
  if (!getChatInfo(chatId)?.group) sendReadReceipts(chatId, ids);
  return ids.length;
}

function sendReadReceiptsForActiveChat() {
  if (!state.vault || !state.wsReady || !state.activeChatId || isSelfChat(state.activeChatId)) return;
  const chat = getChatInfo(state.activeChatId);
  if (!chat || chat.blocked || chat.request || chat.group || document.visibilityState === 'hidden') return;
  const ids = state.vault.messages
    .filter((message) => message.chatId === chat.id && message.from === chat.id && message.read)
    .slice(-200)
    .map((message) => message.id);
  if (ids.length) sendReadReceipts(chat.id, ids);
}

function markOutgoingStatus(ids, status, onlyChatId = null) {
  if (!state.vault || !Array.isArray(ids) || !ids.length) return;
  const rank = { pending: 0, sent: 1, delivered: 2, read: 3 };
  const mine = state.vault.profile.id;
  let changed = false;
  for (const id of ids) {
    if (typeof id !== 'string') continue;
    const message = state.vault.messages.find((item) => item.id === id);
    if (!message || message.from !== mine) continue;
    if (onlyChatId && message.chatId !== onlyChatId) continue;
    if ((rank[status] ?? 0) > (rank[message.status] ?? 0)) {
      message.status = status;
      if (status === 'read') message.read = true;
      message.failed = false;
      changed = true;
    }
    if (message.viewOnce && message.file?.data && (message.status === 'delivered' || message.status === 'read')) {
      delete message.file.data;
      revokeBlobFor(message.id);
      message.viewOnceSenderCleared = true;
      changed = true;
    }
  }
  if (!changed) return;
  persistVault();
  renderChatList();
  if (state.activeChatId) renderChatView(false);
}

function openChat(id) {
  if (!state.vault) return;
  const info = getChatInfo(id);
  if (!info) return;
  if (state.activeChatId !== id) resetComposer();
  state.activeChatId = id;
  state.emojiOpen = false;
  dom.emojiPanel.classList.add('hidden');
  dom.emojiBtn.classList.remove('active');
  dom.appScreen.classList.add('chat-open');
  if (!info.self) markChatRead(id);
  renderChatList();
  renderChatView(true);
  resetIdle();
}

function closeChat() {
  state.activeChatId = null;
  resetComposer();
  dom.appScreen.classList.remove('chat-open');
  renderChatList();
  renderChatView(false);
  resetIdle();
}

// ---------- Rendering: sidebar ----------

function renderProfile() {
  if (!state.vault) return;
  paintAvatar(dom.meAvatar, state.vault.profile.username || state.vault.profile.name, state.vault.profile.id, {
    size: 'avatar-sm',
    email: state.vault.profile.email,
    avatar: state.vault.profile.avatar,
  });
}

function chatItemEl(chat) {
  const active = state.activeChatId === chat.id;
  const button = el('button', {
    class: `chat-item${active ? ' active' : ''}`,
    type: 'button',
    attrs: { 'aria-current': active ? 'true' : 'false' },
  });
  const holder = el('span', { class: 'avatar-holder' });
  holder.append(
    avatarEl(chat.name, chat.id, 'avatar-sm', {
      self: chat.self,
      email: chat.email || '',
      avatar: chat.self ? state.vault.profile.avatar : chat.avatar,
    }),
  );
  if (!chat.self && !chat.blocked && state.online.has(chat.id)) holder.append(el('span', { class: 'avatar-dot' }));

  const body = el('span', { class: 'chat-item-body' });
  const top = el('span', { class: 'chat-item-top' });
  top.append(el('span', { class: 'chat-item-name', text: chat.name }));
  if (chat.group) top.append(el('span', { class: 'pin-tag', text: 'Group' }));
  if (chat.request) top.append(el('span', { class: 'pin-tag', text: 'New' }));
  else if (chat.blocked) top.append(el('span', { class: 'pin-tag blocked', text: 'Blocked' }));
  if (chat.last) top.append(el('span', { class: 'chat-item-time', text: formatTime(chat.last.sentAt) }));

  const bottom = el('span', { class: 'chat-item-bottom' });
  const preview = el('span', { class: 'chat-item-preview' });
  if (chat.last) {
    const tick = tickElement(chat.last);
    if (tick) preview.append(tick);
    if (chat.last.kind === 'blocked') preview.append(icon('alert'));
    preview.append(el('span', { text: chat.matchPreview || previewText(chat.last) }));
  } else {
    preview.append(el('span', { text: chat.self ? 'Notes to yourself — only on this device' : 'Tap to start an encrypted chat' }));
  }
  bottom.append(preview);
  if (chat.unread > 0) bottom.append(el('span', { class: 'unread-badge', text: chat.unread > 99 ? '99+' : String(chat.unread) }));
  body.append(top, bottom);
  button.append(holder, body);
  button.addEventListener('click', () => openChat(chat.id));
  return button;
}

function renderChatList() {
  if (!state.vault) return;
  updateNotifyPrompt();
  clearNode(dom.chatList);
  const profile = state.vault.profile;
  const chats = [
    { id: profile.id, self: true, name: 'Saved messages', email: profile.email, username: profile.username, blocked: false, request: false, verified: true },
    ...state.vault.contacts.map((contact) => ({ ...contact, self: false })),
    ...(state.vault.groups || []).map((group) => ({
      id: group.id,
      group: true,
      self: false,
      name: group.name,
      username: '',
      email: `Group · ${group.members.length} members`,
      avatar: '',
      blocked: false,
      request: false,
      verified: false,
    })),
  ];
  const handle = `@${(profile.username || '').toLowerCase()}`;
  for (const chat of chats) {
    const messages = getMessages(chat.id);
    chat.messages = messages;
    chat.last = messages.length ? messages[messages.length - 1] : null;
    chat.lastTs = chat.last ? chat.last.sentAt : 0;
    chat.unread = messages.filter((message) => message.from !== profile.id && !message.read).length;
    chat.hasStarred = messages.some((message) => message.starred);
    chat.mentionsMe =
      Boolean(profile.username) &&
      messages.some((message) => message.from !== profile.id && typeof message.text === 'string' && message.text.toLowerCase().includes(handle));
    chat.matchPreview = '';
  }
  const query = state.searchQuery.trim().toLowerCase();
  const filtered = chats.filter((chat) => {
    if (state.searchFilter === 'unread' && !(chat.unread > 0)) return false;
    if (state.searchFilter === 'starred' && !chat.hasStarred) return false;
    if (state.searchFilter === 'mentions' && !chat.mentionsMe) return false;
    if (!query) return true;
    const haystack = `${chat.name || ''} ${chat.username || ''} ${chat.email || ''}`.toLowerCase();
    if (haystack.includes(query)) return true;
    const matched = chat.messages.find((message) => messageMatchesQuery(message, query));
    if (matched) {
      chat.matchPreview = `${matched.from === profile.id ? 'You' : chat.name || 'Contact'}: ${previewText(matched)}`;
      return true;
    }
    return false;
  });
  filtered.sort((a, b) => {
    if (a.self) return -1;
    if (b.self) return 1;
    if (a.lastTs !== b.lastTs) return b.lastTs - a.lastTs;
    return (a.name || '').localeCompare(b.name || '');
  });
  if (!filtered.length) {
    dom.chatList.append(el('p', { class: 'chat-list-empty', text: 'No chats match your search or filter.' }));
    return;
  }
  for (const chat of filtered) dom.chatList.append(chatItemEl(chat));
}

// ---------- Rendering: conversation ----------

function setComposeHint(text) {
  clearNode(dom.composeHint);
  dom.composeHint.append(icon('lock'), el('span', { text }));
}

function renderChatView(forceScroll = false) {
  if (!state.vault) return;
  const info = getChatInfo(state.activeChatId);
  if (!info) {
    dom.chatView.classList.add('hidden');
    dom.chatEmpty.classList.remove('hidden');
    clearNode(dom.messages);
    if (dom.pinnedBar) dom.pinnedBar.classList.add('hidden');
    return;
  }
  dom.chatEmpty.classList.add('hidden');
  dom.chatView.classList.remove('hidden');

  paintAvatar(dom.chatAvatar, info.name, info.id, {
    size: 'avatar-sm',
    self: info.self,
    email: info.email || '',
    avatar: info.self ? state.vault.profile.avatar : info.avatar,
  });
  dom.chatName.textContent = info.name;
  dom.chatOnlineDot.classList.toggle('hidden', info.self || info.blocked || !state.online.has(info.id));

  const statusText = info.self
    ? 'Only on this device'
    : info.group
      ? info.adminOnly
        ? 'Admin-only group · End-to-end encrypted'
        : 'Group · End-to-end encrypted'
      : info.blocked
        ? 'Blocked'
        : info.verified
          ? 'Verified · End-to-end encrypted'
          : 'End-to-end encrypted';
  clearNode(dom.chatStatus);
  dom.chatStatus.append(
    icon(info.blocked ? 'ban' : !info.self && info.verified ? 'shield-check' : 'lock'),
    el('span', { text: statusText }),
  );
  if (!info.self && !info.blocked && state.online.has(info.id)) {
    dom.chatStatus.append(document.createTextNode(' · '), el('span', { class: 'online-text', text: 'online' }));
  }

  dom.callBtn.disabled = info.self || info.blocked || info.request || info.group;
  dom.callBtn.title = dom.callBtn.disabled ? 'Calls need an accepted contact' : 'Encrypted call';
  dom.chatPeerBtn.setAttribute(
    'aria-label',
    info.self ? 'Saved messages info' : info.group ? 'Group info' : 'Contact info',
  );

  dom.requestBanner.classList.toggle('hidden', !info.request);
  if (info.request) {
    dom.requestBannerText.textContent = `New sender — not in your contacts. Verify ${info.name}'s safety number before you share anything.`;
  }
  dom.blockedBanner.classList.toggle('hidden', !info.blocked);
  const group = info.group ? getGroup(info.id) : null;
  const canPost = !info.group || info.adminOnly === false || isGroupAdmin(group);
  if (dom.groupLockBanner) dom.groupLockBanner.classList.toggle('hidden', !(info.group && !canPost));

  const canCompose = !info.blocked && !info.request && canPost;
  dom.composeArea.classList.toggle('hidden', !canCompose);
  setComposeHint(
    info.self
      ? 'Saved on this device only. Notes disappear 1 hour after they are written.'
      : info.group
        ? 'Encrypted on your device for every member. Messages disappear 1 hour after they are sent.'
        : 'Encrypted on your device. Messages disappear 1 hour after they are sent.',
  );
  dom.messageInput.placeholder = info.self ? 'Message yourself' : info.group ? `Message ${info.name}` : 'Type a message';

  renderMessages(forceScroll);
  updatePinnedBar();
  updateSendButton();
}

function renderMessages(forceScroll = false) {
  const info = getChatInfo(state.activeChatId) || {};
  const list = dom.messages;
  const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 140;
  clearNode(list);

  list.append(
    el(
      'div',
      { class: 'system-note' },
      icon('lock'),
      el('span', {
        text: info.self
          ? 'Saved messages are encrypted on this device and disappear 1 hour after they are written.'
          : 'Messages and calls are end-to-end encrypted. No one outside this chat — not even Cipher — can read or listen to them. Messages disappear 1 hour after they are sent.',
      }),
    ),
  );

  const messages = getMessages(state.activeChatId);
  if (!messages.length) {
    list.append(
      el('div', {
        class: 'messages-empty',
        text: info.self
          ? 'Write a private note to yourself. It disappears in one hour.'
          : 'No messages yet. Say hello — your first message will disappear in one hour.',
      }),
    );
    list.scrollTop = list.scrollHeight;
    return;
  }

  const mine = state.vault.profile.id;
  let lastDay = '';
  let previous = null;
  for (const message of messages) {
    const day = dayLabel(message.sentAt);
    if (day !== lastDay) {
      list.append(el('div', { class: 'day-chip', text: day }));
      lastDay = day;
      previous = null;
    }
    const first = !previous || previous.from !== message.from || message.sentAt - previous.sentAt > 5 * 60 * 1000;
    list.append(renderMessage(message, first, message.from === mine));
    previous = message;
  }
  if (forceScroll || nearBottom) list.scrollTop = list.scrollHeight;
}

function openLightbox(message) {
  if (!message?.file?.mime?.startsWith('image/')) return;
  const url = getBlobUrl(message);
  if (!url) return;
  closeLightbox();
  const box = el('div', {
    class: 'lightbox',
    attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Image preview' },
  });
  const bar = el('div', { class: 'lightbox-bar' });
  bar.append(el('span', { class: 'lightbox-name', text: message.file.name }));
  const actions = el('div', { class: 'lightbox-actions' });
  const download = el('a', {
    class: 'icon-btn',
    href: url,
    download: sanitizeFilename(message.file.name),
    attrs: { 'aria-label': 'Download image', title: 'Download' },
  });
  download.append(icon('download'));
  wireDownload(download, message);
  const close = el('button', {
    class: 'icon-btn',
    type: 'button',
    attrs: { 'aria-label': 'Close preview', title: 'Close' },
    on: { click: closeLightbox },
  });
  close.append(icon('x'));
  actions.append(download, close);
  bar.append(actions);
  const body = el('div', { class: 'lightbox-body' });
  body.append(el('img', { src: url, alt: message.file.name || 'Shared image' }));
  box.append(bar, body);
  box.addEventListener('mousedown', (event) => {
    if (event.target === box || event.target === body) closeLightbox();
  });
  dom.lightboxRoot.append(box);
}

function closeLightbox() {
  const callback = state.lightboxOnClose;
  state.lightboxOnClose = null;
  clearNode(dom.lightboxRoot);
  if (callback) callback();
}

function viewOnceLabel(message) {
  return message?.file?.kind === 'image' ? 'View-once photo' : 'View-once voice note';
}

function consumeViewOnce(message) {
  if (!state.vault || !message || !message.viewOnce || message.viewOnceConsumed) return;
  message.viewOnceConsumed = true;
  message.viewOnceConsumedAt = Date.now();
  revokeBlobFor(message.id);
  if (message.file) delete message.file.data;
  persistVault();
  renderChatList();
  if (state.activeChatId === message.chatId) renderChatView(false);
}

function openViewOncePhoto(message) {
  if (!state.vault || !message?.file?.data || message.viewOnceConsumed) return;
  const url = getBlobUrl(message);
  if (!url) {
    consumeViewOnce(message);
    return;
  }
  closeLightbox();
  let left = VIEW_ONCE_SECONDS;
  let interval = null;
  const count = el('span', { class: 'lightbox-count', text: `${left}s` });
  const box = el('div', {
    class: 'lightbox view-once-view',
    attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'View-once photo' },
  });
  const bar = el('div', { class: 'lightbox-bar' });
  bar.append(el('span', { class: 'lightbox-name' }, 'View once · closes in ', count));
  const close = el('button', {
    class: 'icon-btn',
    type: 'button',
    attrs: { 'aria-label': 'Close preview', title: 'Close' },
    on: { click: closeLightbox },
  });
  close.append(icon('x'));
  bar.append(el('div', { class: 'lightbox-actions' }, close));
  const body = el('div', { class: 'lightbox-body' });
  body.append(el('img', { src: url, alt: 'View-once photo' }));
  box.append(bar, body);
  box.addEventListener('mousedown', (event) => {
    if (event.target === box || event.target === body) closeLightbox();
  });
  state.lightboxOnClose = () => {
    clearInterval(interval);
    consumeViewOnce(message);
  };
  dom.lightboxRoot.append(box);
  interval = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      closeLightbox();
      return;
    }
    count.textContent = `${left}s`;
  }, 1000);
}

function openViewOnceVoice(message) {
  if (!state.vault || !message?.file?.data || message.viewOnceConsumed) return;
  const url = getBlobUrl(message);
  if (!url) {
    consumeViewOnce(message);
    return;
  }
  closeLightbox();
  let finished = false;
  const audio = new Audio(url);
  audio.preload = 'auto';
  const status = el('p', { class: 'view-once-audio-status', text: 'Playing voice note once…' });
  const finish = () => {
    if (finished) return;
    finished = true;
    try {
      audio.pause();
    } catch {
      /* ignore */
    }
    closeLightbox();
  };
  const box = el('div', {
    class: 'lightbox view-once-view',
    attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'View-once voice note' },
  });
  const bar = el('div', { class: 'lightbox-bar' });
  bar.append(el('span', { class: 'lightbox-name', text: 'View-once voice note' }));
  const close = el('button', {
    class: 'icon-btn',
    type: 'button',
    attrs: { 'aria-label': 'Close voice note', title: 'Close' },
    on: { click: closeLightbox },
  });
  close.append(icon('x'));
  bar.append(el('div', { class: 'lightbox-actions' }, close));
  const body = el('div', { class: 'lightbox-body view-once-audio-body' });
  const disc = el('div', { class: 'view-once-audio-disc' }, icon('mic'));
  const durationText = message.file.duration ? ` · ${formatDuration(message.file.duration)}` : '';
  body.append(disc, el('h3', { text: 'Voice note' }), status, el('p', { class: 'view-once-audio-hint', text: `Plays once. It is removed when it ends or when you close this screen.${durationText}` }));
  box.append(bar, body);
  state.lightboxOnClose = () => {
    try {
      audio.pause();
    } catch {
      /* ignore */
    }
    consumeViewOnce(message);
  };
  dom.lightboxRoot.append(box);
  audio.addEventListener('ended', finish);
  audio.addEventListener('error', () => {
    status.textContent = 'This voice note could not be played.';
    setTimeout(finish, 900);
  });
  const started = audio.play();
  if (started && typeof started.catch === 'function') {
    started.catch(() => {
      status.textContent = 'Your browser blocked playback. Close this screen and try again.';
    });
  }
}

function openViewOnceMessage(message) {
  if (!message || message.viewOnceConsumed) return;
  if (message.file?.kind === 'image') openViewOncePhoto(message);
  else if (message.file?.kind === 'audio') openViewOnceVoice(message);
}

function appendFormattedText(parent, text) {
  const pattern = /(\*\*[^*\n]+\*\*|~~[^~\n]+~~|\*[^*\n]+\*|_[^_\n]+_)/g;
  let last = 0;
  let match;
  while ((match = pattern.exec(text))) {
    if (match.index > last) parent.append(document.createTextNode(text.slice(last, match.index)));
    const token = match[0];
    if (token.startsWith('**')) parent.append(el('strong', { text: token.slice(2, -2) }));
    else if (token.startsWith('~~')) parent.append(el('del', { text: token.slice(2, -2) }));
    else parent.append(el('em', { text: token.slice(1, -1) }));
    last = match.index + token.length;
  }
  if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
}

function fillTextWithLinks(container, text) {
  const source = text || '';
  const scan = scanText(source);
  const fragment = document.createDocumentFragment();
  let cursor = 0;
  for (const link of scan.links) {
    if (link.start < cursor || link.start >= source.length) continue;
    if (link.start > cursor) appendFormattedText(fragment, source.slice(cursor, link.start));
    if (link.ok) {
      fragment.append(
        el('a', {
          href: link.href,
          target: '_blank',
          rel: 'noopener noreferrer nofollow',
          text: link.raw,
          attrs: { title: 'Open link in a new tab' },
        }),
      );
    } else {
      fragment.append(
        el('span', {
          class: 'blocked-link',
          text: link.raw,
          attrs: { title: `${link.reasons.join(' ')} (link disabled)` },
        }),
      );
    }
    cursor = link.end;
  }
  if (cursor < source.length) appendFormattedText(fragment, source.slice(cursor));
  container.append(fragment);
  return scan;
}

function renderMessage(message, first, outgoing) {
  const row = el('div', {
    class: `msg-row ${outgoing ? 'out' : 'in'}${first ? ' first' : ''}`,
    dataset: { id: message.id },
  });
  let bubble;

  if (message.kind === 'file' && message.viewOnce) {
    bubble = el('div', { class: 'bubble view-once-bubble' });
    const label = viewOnceLabel(message);
    const card = el('div', { class: 'view-once-card' });
    if (outgoing) {
      card.classList.add('static');
      card.append(
        el('span', { class: 'view-once-icon' }, icon('eye')),
        el('div', { class: 'view-once-text' }, el('strong', { text: `${label} sent` }), el('span', { text: 'Your contact can open it one time.' })),
      );
    } else if (message.viewOnceConsumed || !message.file?.data) {
      card.classList.add('consumed', 'static');
      card.append(
        el('span', { class: 'view-once-icon' }, icon('eye-off')),
        el('div', { class: 'view-once-text' }, el('strong', { text: 'Opened' }), el('span', { text: 'This view-once item is gone.' })),
      );
    } else {
      const open = el('button', {
        class: 'view-once-open',
        type: 'button',
        on: { click: () => openViewOnceMessage(message) },
      });
      open.append(
        el('span', { class: 'view-once-icon' }, icon('eye')),
        el('span', { class: 'view-once-text' },
          el('strong', { text: label }),
          el('span', {
            text:
              message.file?.kind === 'image'
                ? 'Tap to view once. It closes after 10 seconds.'
                : 'Tap to play once. It is removed after playing.',
          }),
        ),
      );
      card.append(open);
    }
    bubble.append(card);
    if (message.caption) bubble.append(el('div', { class: 'bubble-caption', text: message.caption }));
  } else if (message.kind === 'file' && message.file?.mime?.startsWith('image/')) {
    bubble = el('div', { class: 'bubble image-bubble' });
    const url = getBlobUrl(message);
    if (url) {
      const image = el('img', {
        class: 'msg-image',
        src: url,
        alt: message.file.name || 'Shared image',
        loading: 'lazy',
        attrs: { title: 'Open image', role: 'button', tabindex: '0' },
      });
      image.addEventListener('click', () => openLightbox(message));
      image.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          openLightbox(message);
        }
      });
      bubble.append(image);
    } else {
      bubble.append(el('div', { class: 'bubble-text', text: message.mediaCleared ? 'Photo removed to save space.' : 'Image could not be displayed.' }));
    }
    if (message.caption) bubble.append(el('div', { class: 'bubble-caption', text: message.caption }));
  } else if (message.kind === 'file' && message.file?.kind === 'audio') {
    bubble = el('div', { class: 'bubble voice-bubble' });
    const url = getBlobUrl(message);
    const metaText = [
      message.file.voice && message.file.duration ? formatDuration(message.file.duration) : '',
      formatBytes(message.file.size || 0),
      message.file.unchecked ? 'Not checked' : 'Checked',
    ]
      .filter(Boolean)
      .join(' · ');
    bubble.append(
      el(
        'div',
        { class: 'voice-head' },
        el('span', { class: 'voice-icon' }, icon('mic')),
        el(
          'span',
          { class: 'file-meta' },
          el('span', { class: 'file-name', text: message.file.voice ? 'Voice note' : message.file.name || 'Audio' }),
          el('span', { class: 'file-size', text: metaText }),
        ),
      ),
    );
    if (url) {
      const audio = el('audio', { class: 'voice-player', src: url, controls: true, preload: 'metadata' });
      const speeds = [1, 1.5, 2];
      let speedIndex = 0;
      const speedBtn = el('button', {
        class: 'speed-btn',
        type: 'button',
        text: '1x',
        attrs: { 'aria-label': 'Change playback speed', title: 'Playback speed' },
      });
      speedBtn.addEventListener('click', () => {
        speedIndex = (speedIndex + 1) % speeds.length;
        audio.playbackRate = speeds[speedIndex];
        speedBtn.textContent = `${speeds[speedIndex]}x`;
      });
      audio.addEventListener('ratechange', () => {
        const index = speeds.indexOf(audio.playbackRate);
        if (index >= 0) {
          speedIndex = index;
          speedBtn.textContent = `${speeds[index]}x`;
        }
      });
      bubble.append(el('div', { class: 'voice-controls' }, audio, speedBtn));
    } else {
      bubble.append(el('div', { class: 'bubble-text', text: message.mediaCleared ? 'Audio removed to save space.' : 'Audio could not be played.' }));
    }
    if (message.caption) bubble.append(el('div', { class: 'bubble-caption', text: message.caption }));
  } else if (message.kind === 'file' && message.file?.kind === 'video') {
    bubble = el('div', { class: 'bubble media-bubble video-bubble' });
    const url = getBlobUrl(message);
    if (url) {
      bubble.append(
        el('video', {
          class: 'msg-video',
          src: url,
          controls: true,
          preload: 'metadata',
          attrs: { playsinline: true },
        }),
      );
    } else {
      bubble.append(el('div', { class: 'bubble-text', text: message.mediaCleared ? 'Video removed to save space.' : 'Video could not be displayed.' }));
    }
    bubble.append(
      el('div', { class: 'media-meta', text: `${formatBytes(message.file.size || 0)} · ${message.file.unchecked ? 'Not checked' : 'Checked'}` }),
    );
    if (message.caption) bubble.append(el('div', { class: 'bubble-caption', text: message.caption }));
  } else if (message.kind === 'file') {
    bubble = el('div', { class: 'bubble' });
    const card = el('div', { class: 'file-card' });
    const iconBox = el('span', { class: 'file-icon-box' });
    const iconName = message.file?.kind === 'audio' ? 'mic' : message.file?.kind === 'video' ? 'image' : 'file';
    iconBox.append(icon(iconName));
    const meta = el('span', { class: 'file-meta' });
    meta.append(
      el('span', { class: 'file-name', text: message.file?.name || 'File', attrs: { title: message.file?.name || 'File' } }),
      el('span', { class: 'file-size' }, `${formatBytes(message.file?.size || 0)} · `, el('span', { class: 'file-check', text: message.file?.unchecked ? 'Not checked' : 'Checked' })),
    );
    card.append(iconBox, meta);
    const url = getBlobUrl(message);
    if (url) {
      const download = el('a', {
        class: 'file-download',
        href: url,
        download: sanitizeFilename(message.file?.name || 'file'),
        attrs: { 'aria-label': `Download ${message.file?.name || 'file'}`, title: 'Download file' },
      });
      download.append(icon('download'));
  wireDownload(download, message);
      card.append(download);
    }
    bubble.append(card);
    if (message.caption) bubble.append(el('div', { class: 'bubble-caption', text: message.caption }));
  } else if (message.kind === 'blocked') {
    bubble = el('div', { class: 'bubble' });
    const box = el('div', { class: 'blocked-file' });
    box.append(
      icon('alert'),
      el('div', {}, el('strong', { text: 'File blocked' }), el('span', { text: `${message.fileName || 'File'} — ${message.blockedReason || 'Failed the safety check.'}` })),
    );
    bubble.append(box);
  } else {
    bubble = el('div', { class: 'bubble' });
    const textBox = el('div', { class: 'bubble-text' });
    const scan = fillTextWithLinks(textBox, message.text || '');
    bubble.append(textBox);
    if (scan.hasSuspicious) {
      const reasons = [...new Set(scan.links.filter((link) => !link.ok).flatMap((link) => link.reasons))];
      const alertBox = el('div', { class: 'link-alert' });
      alertBox.append(icon('alert'), el('span', { text: `Suspicious link disabled. ${reasons.join(' ')}` }));
      bubble.append(alertBox);
    }
  }

  if (message.replyTo) {
    bubble.prepend(
      el(
        'div',
        { class: 'bubble-quote' },
        el('strong', { text: message.replyTo.fromName || 'Reply' }),
        el('span', { text: message.replyTo.text || '' }),
      ),
    );
  }

  const meta = el('div', { class: 'bubble-meta' });
  meta.append(el('span', { text: formatTime(message.sentAt) }));
  if (message.editedAt) {
    meta.append(el('span', { class: 'edited-tag', text: 'edited', attrs: { title: `Edited at ${formatTime(message.editedAt)}` } }));
  }
  if (message.starred) {
    meta.append(el('span', { class: 'star-mark', attrs: { title: 'Starred' } }, icon('star')));
  }
  if (outgoing) {
    const tick = tickElement(message);
    if (tick) meta.append(tick);
  }
  meta.append(
    el(
      'button',
      {
        class: 'msg-more',
        type: 'button',
        attrs: { 'aria-label': 'Message actions', title: 'Message actions' },
        on: {
          click: (event) => {
            event.stopPropagation();
            openMessageActions(message);
          },
        },
      },
      icon('more'),
    ),
  );
  bubble.append(meta);
  if (Array.isArray(message.reactions) && message.reactions.length) bubble.append(renderReactions(message));
  row.append(bubble);
  return row;
}

// ---------- Composer, files, emoji ----------

function autoGrowInput() {
  dom.messageInput.style.height = 'auto';
  dom.messageInput.style.height = `${Math.min(dom.messageInput.scrollHeight, 132)}px`;
}

function updateSendButton() {
  if (!state.vault) {
    dom.sendBtn.disabled = true;
    return;
  }
  const info = getChatInfo(state.activeChatId);
  const allowed = Boolean(info && !info.blocked && !info.request);
  const hasContent = dom.messageInput.value.trim().length > 0 || Boolean(state.composerFile);
  dom.sendBtn.disabled = !(allowed && hasContent);
}

function hideFilePreview() {
  clearNode(dom.filePreview);
  dom.filePreview.classList.add('hidden');
  dom.filePreview.classList.remove('error');
}

function clearComposerFile() {
  state.composerFile = null;
  state.filePreviewError = null;
  state.fileSelectionToken = Symbol('cleared');
  dom.fileInput.value = '';
  hideFilePreview();
  updateViewOnceUI();
  updateSendButton();
}

function canBeViewOnce(file) {
  return Boolean(file && (file.mime?.startsWith('image/') || file.kind === 'audio'));
}

function updateViewOnceUI() {
  if (!dom.viewOnceBtn) return;
  const eligible = canBeViewOnce(state.composerFile);
  dom.viewOnceBtn.classList.toggle('active', state.viewOnce);
  dom.viewOnceBtn.setAttribute('aria-pressed', String(state.viewOnce));
  dom.viewOnceBtn.title = state.viewOnce
    ? eligible
      ? 'View once is on for this file'
      : 'View once is on. Add a photo or voice note.'
    : 'Send a photo or voice note as view once';
}

function previewRemoveButton(label = 'Remove file') {
  const button = el('button', {
    class: 'icon-btn',
    type: 'button',
    attrs: { 'aria-label': label, title: label },
    on: { click: clearComposerFile },
  });
  button.append(icon('x'));
  return button;
}

function renderSafeFilePreview() {
  const file = state.composerFile;
  if (!file) return;
  clearNode(dom.filePreview);
  dom.filePreview.classList.remove('hidden', 'error');
  dom.filePreview.classList.toggle('warn', Boolean(file.unchecked));
  const viewOnceOn = state.viewOnce && canBeViewOnce(file);
  const status = file.unchecked
    ? `Allowed without a type check — this file may be dangerous · ${formatBytes(file.size)}`
    : file.voice
      ? `${file.duration ? `${formatDuration(file.duration)} · ` : ''}Voice note · ${formatBytes(file.size)}`
      : `Checked — no known threat found · ${formatBytes(file.size)}`;
  dom.filePreview.append(
    icon(file.unchecked ? 'alert' : 'shield-check'),
    el(
      'div',
      { class: 'file-preview-text' },
      el('span', { class: 'file-preview-name', text: file.voice ? 'Voice note' : file.name, attrs: { title: file.name } }),
      el('span', { class: 'file-preview-status', text: `${status}${viewOnceOn ? ' · View once' : ''}` }),
    ),
    previewRemoveButton(),
  );
  if (file.mime?.startsWith('image/') && typeof file.data === 'string' && file.data.startsWith('data:image/')) {
    const touchRow = el('div', { class: 'touchup-row' });
    for (const [mode, label] of [['enhance', 'Enhance'], ['bw', 'Black & white'], ['warm', 'Warm']]) {
      const button = el('button', { class: 'btn btn-secondary btn-xs', type: 'button', text: label });
      button.addEventListener('click', () => void touchUpComposerImage(mode));
      touchRow.append(button);
    }
    touchRow.append(el('span', { class: 'field-hint', text: 'Touch-up runs on this device.' }));
    dom.filePreview.append(touchRow);
  }
  updateViewOnceUI();
}

function showFilePreviewError(name, message) {
  state.composerFile = null;
  clearNode(dom.filePreview);
  dom.filePreview.classList.remove('hidden', 'warn');
  dom.filePreview.classList.add('error');
  dom.filePreview.append(
    icon('alert'),
    el(
      'div',
      { class: 'file-preview-text' },
      el('span', { class: 'file-preview-name', text: name || 'File', attrs: { title: name || 'File' } }),
      el('span', { class: 'file-preview-status', text: message }),
    ),
    previewRemoveButton(),
  );
  updateViewOnceUI();
  updateSendButton();
}

async function handleFileSelection(file) {
  if (!file || !state.vault) return;
  state.composerFile = null;
  const token = Symbol('file');
  state.fileSelectionToken = token;
  dom.fileInput.value = '';
  if (file.size > MAX_FILE_BYTES) {
    showFilePreviewError(sanitizeFilename(file.name), `Files must be ${formatBytes(MAX_FILE_BYTES)} or smaller.`);
    return;
  }
  let scan;
  let bytes;
  try {
    const buffer = await file.arrayBuffer();
    if (state.fileSelectionToken !== token) return;
    bytes = new Uint8Array(buffer);
    scan = checkFile({ name: file.name, bytes }, { allowAny: state.acceptAnyFiles });
  } catch {
    if (state.fileSelectionToken === token) showFilePreviewError(sanitizeFilename(file.name), 'The file could not be read.');
    return;
  }
  if (state.fileSelectionToken !== token) return;
  if (!scan.ok) {
    const canAllow = !state.acceptAnyFiles && !/EICAR|MB or smaller|Empty files/.test(scan.reason || '');
    showFilePreviewError(
      scan.filename || sanitizeFilename(file.name),
      `${scan.reason}${canAllow ? ' Turn on "Accept any files" in Settings to allow blocked file types.' : ''}`,
    );
    toast(`File blocked: ${scan.reason}`, 'error', 5200);
    return;
  }
  state.composerFile = {
    name: scan.filename,
    mime: scan.mime,
    kind: scan.kind,
    size: scan.size,
    data: bytesToB64(bytes),
    ...(scan.code === 'allowed_any' ? { unchecked: true } : {}),
  };
  state.filePreviewError = null;
  renderSafeFilePreview();
  updateSendButton();
  dom.messageInput.focus();
}

// ---------- Voice notes (recorded in the browser) ----------

function voiceFormatChoice() {
  const candidates = [
    { type: 'audio/webm;codecs=opus', ext: 'weba', mime: 'audio/webm' },
    { type: 'audio/webm', ext: 'weba', mime: 'audio/webm' },
    { type: 'audio/ogg;codecs=opus', ext: 'ogg', mime: 'audio/ogg' },
    { type: 'audio/ogg', ext: 'ogg', mime: 'audio/ogg' },
    { type: 'audio/mp4', ext: 'm4a', mime: 'audio/mp4' },
  ];
  if (typeof MediaRecorder !== 'undefined' && typeof MediaRecorder.isTypeSupported === 'function') {
    for (const choice of candidates) {
      if (MediaRecorder.isTypeSupported(choice.type)) return choice;
    }
  }
  return { type: '', ext: 'weba', mime: 'audio/webm' };
}

function setRecordingUI(recording) {
  if (!dom.recordingBar) return;
  dom.recordingBar.classList.toggle('hidden', !recording);
  if (recording) dom.recordingTime.textContent = '0:00';
}

async function startVoiceRecording() {
  if (!state.vault || state.screen !== 'app' || state.recording) return;
  const info = getChatInfo(state.activeChatId);
  if (!info || info.blocked || info.request) return;
  if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
    toast('This browser cannot record voice notes.', 'error');
    return;
  }
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  } catch (error) {
    toast(micErrorMessage(error), 'error');
    return;
  }
  if (state.recording || state.screen !== 'app' || !state.vault || state.activeChatId !== info.id) {
    for (const track of stream.getTracks()) track.stop();
    return;
  }
  const choice = voiceFormatChoice();
  let recorder;
  try {
    recorder = new MediaRecorder(stream, choice.type ? { mimeType: choice.type } : undefined);
  } catch {
    try {
      recorder = new MediaRecorder(stream);
    } catch {
      for (const track of stream.getTracks()) track.stop();
      toast('This browser cannot record voice notes.', 'error');
      return;
    }
  }
  const rec = {
    recorder,
    stream,
    chunks: [],
    bytes: 0,
    startedAt: Date.now(),
    timer: null,
    cancelled: false,
    mime: recorder.mimeType || choice.mime,
  };
  state.recording = rec;
  recorder.addEventListener('dataavailable', (event) => {
    if (!event.data || event.data.size === 0) return;
    rec.chunks.push(event.data);
    rec.bytes += event.data.size;
    if (rec.bytes > MAX_FILE_BYTES - 64 * 1024 && rec.recorder.state !== 'inactive') {
      toast('Voice note reached the size limit. It will be attached now.', 'info', 3200);
      try {
        rec.recorder.stop();
      } catch {
        /* ignore */
      }
    }
  });
  recorder.addEventListener('stop', () => {
    void finishVoiceRecording(rec);
  });
  recorder.addEventListener('error', () => {
    toast('Voice recording failed.', 'error');
    cancelVoiceRecording(true);
  });
  try {
    recorder.start(250);
  } catch {
    for (const track of stream.getTracks()) track.stop();
    state.recording = null;
    toast('Could not start recording.', 'error');
    return;
  }
  setRecordingUI(true);
  rec.timer = setInterval(() => {
    if (state.recording !== rec) return;
    const elapsed = Math.floor((Date.now() - rec.startedAt) / 1000);
    dom.recordingTime.textContent = formatDuration(elapsed);
    if (elapsed >= MAX_VOICE_SECONDS && rec.recorder.state !== 'inactive') {
      toast('Voice notes are limited to 5 minutes.', 'info');
      try {
        rec.recorder.stop();
      } catch {
        /* ignore */
      }
    }
    resetIdle();
  }, 250);
  updateViewOnceUI();
  resetIdle();
}

function stopVoiceRecording() {
  const rec = state.recording;
  if (!rec) return;
  if (rec.recorder.state === 'inactive') return;
  try {
    rec.recorder.stop();
  } catch {
    cancelVoiceRecording(true);
  }
}

function cancelVoiceRecording(silent = false) {
  const rec = state.recording;
  if (!rec) {
    if (dom.recordingBar) dom.recordingBar.classList.add('hidden');
    return;
  }
  rec.cancelled = true;
  state.recording = null;
  clearInterval(rec.timer);
  try {
    if (rec.recorder.state !== 'inactive') rec.recorder.stop();
  } catch {
    /* ignore */
  }
  for (const track of rec.stream.getTracks()) {
    try {
      track.stop();
    } catch {
      /* ignore */
    }
  }
  if (dom.recordingBar) dom.recordingBar.classList.add('hidden');
  if (!silent) toast('Recording cancelled.', 'info');
}

async function finishVoiceRecording(rec) {
  clearInterval(rec.timer);
  if (state.recording === rec) state.recording = null;
  for (const track of rec.stream.getTracks()) {
    try {
      track.stop();
    } catch {
      /* ignore */
    }
  }
  if (dom.recordingBar) dom.recordingBar.classList.add('hidden');
  if (rec.cancelled) return;
  const durationMs = Date.now() - rec.startedAt;
  const actualType = rec.recorder.mimeType || rec.mime || 'audio/webm';
  const blob = new Blob(rec.chunks, { type: actualType });
  if (!blob.size) {
    toast('The recording was empty. Try again.', 'warn');
    return;
  }
  if (state.screen !== 'app' || !state.vault) return;
  let ext = 'weba';
  if (/ogg/i.test(actualType)) ext = 'ogg';
  else if (/mp4|m4a|aac/i.test(actualType)) ext = 'm4a';
  const stamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
  const name = `voice-${stamp}.${ext}`;
  let bytes;
  try {
    bytes = new Uint8Array(await blob.arrayBuffer());
  } catch {
    toast('The recording could not be saved.', 'error');
    return;
  }
  const scan = checkFile({ name, bytes }, { allowAny: state.acceptAnyFiles });
  if (!scan.ok) {
    showFilePreviewError(scan.filename || name, scan.reason);
    toast(`Voice note blocked: ${scan.reason}`, 'error', 5200);
    return;
  }
  state.composerFile = {
    name: scan.filename,
    mime: scan.mime,
    kind: 'audio',
    voice: true,
    duration: Math.max(1, Math.round(durationMs / 1000)),
    size: scan.size,
    data: bytesToB64(bytes),
    ...(scan.code === 'allowed_any' ? { unchecked: true } : {}),
  };
  state.filePreviewError = null;
  renderSafeFilePreview();
  updateViewOnceUI();
  updateSendButton();
  dom.messageInput.focus();
}

function resetComposer() {
  dom.messageInput.value = '';
  autoGrowInput();
  dom.emojiPanel.classList.add('hidden');
  dom.emojiBtn.classList.remove('active');
  dom.emojiBtn.setAttribute('aria-expanded', 'false');
  state.emojiOpen = false;
  state.viewOnce = false;
  state.replyDraft = null;
  state.editing = null;
  updateReplyBar();
  clearComposerFile();
  updateViewOnceUI();
  updateSendButton();
}

function setEmojiOpen(open) {
  state.emojiOpen = Boolean(open);
  dom.emojiPanel.classList.toggle('hidden', !state.emojiOpen);
  dom.emojiBtn.classList.toggle('active', state.emojiOpen);
  dom.emojiBtn.setAttribute('aria-expanded', String(state.emojiOpen));
}

function buildEmojiPanel() {
  clearNode(dom.emojiPanel);
  for (const emoji of EMOJIS) {
    dom.emojiPanel.append(
      el('button', {
        class: 'emoji-btn',
        type: 'button',
        text: emoji,
        attrs: { role: 'menuitem', 'aria-label': `Insert ${emoji}` },
        on: { click: () => insertEmoji(emoji) },
      }),
    );
  }
}

function insertEmoji(emoji) {
  const input = dom.messageInput;
  const start = input.selectionStart ?? input.value.length;
  const end = input.selectionEnd ?? input.value.length;
  input.value = input.value.slice(0, start) + emoji + input.value.slice(end);
  const caret = start + emoji.length;
  input.setSelectionRange(caret, caret);
  input.focus();
  autoGrowInput();
  updateSendButton();
  setEmojiOpen(false);
}

async function sendEnvelopeForMessage(message, contactArg = null) {
  if (!state.vault || state.screen !== 'app' || !state.vaultKey || message.failed) return;
  const contact = contactArg || getContact(message.chatId);
  if (!contact || contact.blocked || !contact.publicBundle) return;
  const profile = state.vault.profile;
  const payload = { kind: message.kind, senderName: profile.username || profile.name || nameFromEmail(profile.email) };
  if (message.kind === 'file') {
    payload.file = {
      name: message.file.name,
      mime: message.file.mime,
      size: message.file.size,
      kind: message.file.kind,
      data: message.file.data,
    };
    if (message.file.voice) payload.file.voice = true;
    if (message.file.duration) payload.file.duration = message.file.duration;
    if (message.file.unchecked) payload.file.unchecked = true;
    if (message.viewOnce) payload.viewOnce = true;
    if (message.caption) payload.caption = message.caption.slice(0, 300);
  } else {
    payload.text = message.text;
  }

  if (message.replyTo) {
    payload.replyTo = {
      id: String(message.replyTo.id || '').slice(0, 64),
      fromName: String(message.replyTo.fromName || 'Contact').slice(0, 60),
      text: String(message.replyTo.text || '').slice(0, 160),
    };
  }

  let envelope;
  try {
    envelope = await encryptMessage({
      identityPrivateKeys: state.vault.identity.privateKeys,
      recipientBundle: contact.publicBundle,
      senderId: profile.id,
      recipientId: contact.id,
      id: message.id,
      sentAt: message.sentAt,
      payload,
    });
  } catch {
    toast('A message could not be encrypted and was not sent.', 'error');
    return;
  }
  if (state.screen !== 'app' || !state.vault || !state.vaultKey || !state.wsReady) return;
  const current = getContact(message.chatId);
  if (!current || current.blocked || message.failed) return;
  sendWs({ type: 'message', envelope });
}

function resendUndelivered() {
  if (!state.vault || state.screen !== 'app' || !state.wsReady) return;
  const profile = state.vault.profile;
  const cutoff = Date.now() - HISTORY_MS;
  const pending = state.vault.messages.filter(
    (message) =>
      message.from === profile.id &&
      message.chatId !== profile.id &&
      !message.failed &&
      message.sentAt > cutoff &&
      message.status !== 'delivered' &&
      message.status !== 'read',
  );
  void (async () => {
    for (const message of pending) {
      if (state.screen !== 'app' || !state.vault || !state.wsReady) break;
      const contact = getContact(message.chatId);
      if (!contact || contact.blocked) continue;
      await sendEnvelopeForMessage(message, contact);
    }
  })();
}

function submitComposer() {
  if (!state.vault || state.screen !== 'app') return;
  const info = getChatInfo(state.activeChatId);
  if (!info || info.blocked || info.request) return;
  if (info.group && info.adminOnly !== false && !isGroupAdmin(getGroup(info.id))) {
    toast('Only group admins can send messages in this group.', 'warn');
    return;
  }
  if (state.editing) {
    submitEdit();
    return;
  }
  const text = dom.messageInput.value.replace(/\r\n/g, '\n').trim();
  const file = state.composerFile;
  const replyDraft = state.replyDraft;
  if (!text && !file) return;
  if (text.length > MAX_TEXT_LENGTH) {
    toast(`Messages are limited to ${MAX_TEXT_LENGTH} characters.`, 'warn');
    return;
  }
  if (file && text.length > 300) {
    toast('File captions are limited to 300 characters.', 'warn');
    return;
  }
  if (text) {
    const scan = scanText(text);
    if (scan.hasSuspicious) {
      toast('Suspicious link detected. It will not be clickable, and your contact will see a warning.', 'warn', 5200);
    }
  }

  const profile = state.vault.profile;
  const message = {
    id: randomId(),
    chatId: info.id,
    from: profile.id,
    to: info.self ? profile.id : info.id,
    sentAt: Date.now(),
    kind: file ? 'file' : 'text',
    status: 'pending',
    read: false,
  };
  if (file) {
    message.file = {
      name: file.name,
      mime: file.mime,
      size: file.size,
      kind: file.kind,
      data: file.data,
      ...(file.voice ? { voice: true } : {}),
      ...(file.duration ? { duration: file.duration } : {}),
      ...(file.unchecked ? { unchecked: true } : {}),
    };
    if (state.viewOnce && canBeViewOnce(file)) message.viewOnce = true;
    if (text) message.caption = text;
  } else {
    message.text = text;
  }

  if (replyDraft) {
    message.replyTo = { id: replyDraft.id, fromName: replyDraft.fromName, text: replyDraft.text };
  }
  resetComposer();
  state.vault.messages.push(message);
  if (info.self) {
    message.status = 'read';
    message.read = true;
    if (message.viewOnce && message.file) {
      delete message.file.data;
      message.viewOnceConsumed = true;
    }
  } else if (info.group) {
    message.status = 'sent';
  }
  pruneMessages();
  persistVault();
  renderChatList();
  renderChatView(true);
  if (info.group) void sendGroupMessage(message, getGroup(info.id));
  else if (!info.self) void sendEnvelopeForMessage(message, info);
  resetIdle();
}

// ---------- Groups, call links, status media, AI helpers ----------

async function fetchGroupFromServer(groupId) {
  if (!state.vault || !state.session?.token || !GROUP_ID_RE.test(groupId)) return null;
  try {
    const data = await apiFetch(`/api/groups/${encodeURIComponent(groupId)}`, { token: state.session.token });
    const g = data?.group;
    if (!g || typeof g.id !== 'string' || !Array.isArray(g.members)) return null;
    const me = state.vault.profile;
    const members = [];
    for (const id of g.members) {
      if (typeof id !== 'string') continue;
      if (id === me.id) {
        members.push({ id, name: me.username || me.name || 'You', username: me.username || '', publicBundle: state.vault.identity.publicBundle });
        continue;
      }
      const contact = getContact(id);
      if (contact && contact.publicBundle) {
        members.push({ id, name: contact.name, username: contact.username || '', publicBundle: contact.publicBundle });
        continue;
      }
      try {
        const bundle = await apiFetch(`/api/users/${encodeURIComponent(id)}/bundle`, { token: state.session.token });
        const name = sanitizeDisplayName(bundle.username) || 'Member';
        members.push({ id, name, username: name, publicBundle: normalizeBundle(bundle.publicBundle) });
      } catch {
        /* account may be gone */
      }
    }
    const group = {
      id: g.id,
      name: sanitizeDisplayName(g.name) || 'Group',
      adminOnly: g.adminOnly !== false,
      admins: Array.isArray(g.admins) ? g.admins.filter((value) => typeof value === 'string') : [],
      createdBy: typeof g.createdBy === 'string' ? g.createdBy : '',
      createdAt: Number(g.createdAt) || Date.now(),
      members,
    };
    if (!Array.isArray(state.vault.groups)) state.vault.groups = [];
    const index = state.vault.groups.findIndex((item) => item.id === group.id);
    if (index >= 0) state.vault.groups[index] = group;
    else state.vault.groups.push(group);
    persistVault();
    return group;
  } catch {
    return null;
  }
}

async function sendGroupMessage(message, group) {
  if (!state.vault || state.screen !== 'app' || !state.vaultKey || !group) return;
  const profile = state.vault.profile;
  const me = profile.id;
  const payload = {
    kind: message.kind,
    senderName: profile.username || profile.name || nameFromEmail(profile.email),
    groupId: group.id,
    msgId: message.id,
  };
  if (message.kind === 'file') {
    payload.file = {
      name: message.file.name,
      mime: message.file.mime,
      size: message.file.size,
      kind: message.file.kind,
      data: message.file.data,
    };
    if (message.file.voice) payload.file.voice = true;
    if (message.file.duration) payload.file.duration = message.file.duration;
    if (message.file.unchecked) payload.file.unchecked = true;
    if (message.viewOnce) payload.viewOnce = true;
    if (message.caption) payload.caption = message.caption.slice(0, 300);
  } else {
    payload.text = message.text;
  }
  if (message.replyTo) {
    payload.replyTo = {
      id: String(message.replyTo.id || '').slice(0, 64),
      fromName: String(message.replyTo.fromName || 'Contact').slice(0, 60),
      text: String(message.replyTo.text || '').slice(0, 160),
    };
  }
  let delivered = 0;
  for (const member of group.members) {
    if (!member || member.id === me || !member.publicBundle) continue;
    try {
      const envelope = await encryptMessage({
        identityPrivateKeys: state.vault.identity.privateKeys,
        recipientBundle: member.publicBundle,
        senderId: me,
        recipientId: member.id,
        id: randomId(),
        sentAt: message.sentAt,
        payload,
      });
      if (!state.vault || state.screen !== 'app' || !state.wsReady) return;
      if (sendWs({ type: 'message', envelope })) delivered += 1;
    } catch {
      /* skip one member if encryption fails */
    }
  }
  if (!delivered && group.members.some((member) => member.id !== me)) {
    toast('The group message could not be sent to anyone.', 'warn');
  }
}

function openNewGroupModal() {
  if (!state.vault) return;
  const contacts = state.vault.contacts.filter((contact) => !contact.blocked && !contact.request);
  if (!contacts.length) {
    toast('Add and accept a contact before you create a group.', 'info', 3600);
    return;
  }
  const errorBox = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const nameInput = el('input', { id: 'new-group-name', type: 'text', placeholder: 'e.g. Family', maxLength: 40, autocomplete: 'off' });
  const nameField = el(
    'div',
    { class: 'field' },
    el('label', { htmlFor: 'new-group-name', text: 'Group name' }),
    el('div', { class: 'input-wrap' }, nameInput),
    el('p', { class: 'field-hint', text: 'The name and the member list are stored on the server. Messages stay end-to-end encrypted.' }),
  );
  const list = el('div', { class: 'call-pick-list' });
  const boxes = [];
  for (const contact of contacts) {
    const box = el('input', { type: 'checkbox', value: contact.id });
    boxes.push(box);
    list.append(
      el(
        'label',
        { class: 'check-row call-pick-row' },
        box,
        el(
          'span',
          { class: 'call-pick-person' },
          el('strong', { text: contact.name }),
          el('span', { class: 'field-hint', text: contact.username ? `@${contact.username}` : contact.email || '' }),
        ),
      ),
    );
  }
  const createBtn = el('button', { class: 'btn btn-primary', type: 'submit' }, icon('users-plus'), el('span', { text: 'Create group' }));
  const cancelBtn = el('button', { class: 'btn btn-secondary', type: 'button', text: 'Cancel', on: { click: closeModal } });
  const form = el(
    'form',
    { class: 'modal-form', attrs: { novalidate: true } },
    nameField,
    el('p', { class: 'field-hint', text: 'Only you (the admin) can post in this group. Choose 1 to 31 contacts.' }),
    list,
    errorBox,
    el('div', { class: 'modal-actions' }, cancelBtn, createBtn),
  );
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (createBtn.getAttribute('aria-busy') === 'true') return;
    hideError(errorBox);
    const name = nameInput.value.trim();
    const selected = boxes.filter((box) => box.checked).map((box) => box.value);
    if (!name) {
      showError(errorBox, 'Enter a group name.');
      return;
    }
    if (!selected.length) {
      showError(errorBox, 'Choose at least one contact.');
      return;
    }
    setBusy(createBtn, true, 'Creating…');
    try {
      const chosen = contacts.filter((contact) => selected.includes(contact.id));
      const data = await apiFetch('/api/groups', { method: 'POST', body: { name, members: selected } });
      const g = data.group;
      const profile = state.vault.profile;
      const group = {
        id: g.id,
        name: sanitizeDisplayName(g.name) || name,
        adminOnly: g.adminOnly !== false,
        admins: Array.isArray(g.admins) ? g.admins : [profile.id],
        createdBy: g.createdBy || profile.id,
        createdAt: Number(g.createdAt) || Date.now(),
        members: [
          { id: profile.id, name: profile.username || profile.name || 'You', username: profile.username || '', publicBundle: state.vault.identity.publicBundle },
          ...chosen.map((contact) => ({ id: contact.id, name: contact.name, username: contact.username || '', publicBundle: contact.publicBundle })),
        ],
      };
      if (!Array.isArray(state.vault.groups)) state.vault.groups = [];
      state.vault.groups.push(group);
      persistVault();
      renderChatList();
      closeModal();
      openChat(group.id);
      toast('Group created. Only admins can post messages.', 'success', 3600);
    } catch (error) {
      showError(errorBox, error.message || 'The group could not be created.');
      setBusy(createBtn, false, 'Create group');
    }
  });
  openModal([modalHeader('New group', 'Create an admin-only group. As the creator, you are the first admin.'), form], 'new-group');
  resetIdle();
}

function openGroupInfoModal(chat) {
  const group = getGroup(chat.id);
  if (!group) return;
  const me = state.vault.profile.id;
  const admin = isGroupAdmin(group);
  const content = [
    modalHeader('Group info'),
    el(
      'div',
      { class: 'contact-hero' },
      avatarEl(group.name, group.id, 'avatar-lg', {}),
      el('h2', { text: group.name }),
      el('p', { class: 'peer-email', text: `Group · ${group.members.length} members` }),
      el('span', { class: 'verified-chip' }, icon('shield'), el('span', { text: 'Admin-only posting' })),
    ),
  ];
  const list = el('div', { class: 'storage-list' });
  for (const member of group.members) {
    const memberAdmin = group.admins.includes(member.id);
    list.append(
      el(
        'div',
        { class: 'storage-row' },
        avatarEl(member.name, member.id, 'avatar-sm', {}),
        el(
          'div',
          { class: 'storage-meta' },
          el('strong', { text: member.id === me ? `${member.name} (you)` : member.name }),
          el('span', { text: [member.username ? `@${member.username}` : '', memberAdmin ? 'Admin' : 'Member'].filter(Boolean).join(' · ') }),
        ),
      ),
    );
  }
  content.push(el('div', { class: 'field' }, el('label', { text: 'Members' }), list));
  content.push(
    el(
      'div',
      { class: 'info-rows' },
      infoRow(
        'lock',
        'Admin-only posting',
        admin ? 'You are an admin. You can post messages and add members.' : 'Only admins can post messages in this group.',
      ),
      infoRow('key', 'Encrypted per member', 'Each message is encrypted separately for every member. The server sees the group name and member list.'),
      infoRow('clock', 'Disappears in 1 hour', 'Group messages and files are removed 1 hour after sending.'),
    ),
  );
  const actions = el('div', { class: 'modal-actions' });
  if (admin) {
    const addBtn = el('button', { class: 'btn btn-secondary', type: 'button' }, icon('users-plus'), el('span', { text: 'Add members' }));
    addBtn.addEventListener('click', () => openAddGroupMembersModal(group));
    actions.append(addBtn);
  }
  const leaveBtn = el('button', { class: 'btn btn-danger', type: 'button' }, icon('trash'), el('span', { text: 'Leave group' }));
  leaveBtn.addEventListener('click', () => {
    state.vault.groups = state.vault.groups.filter((item) => item.id !== group.id);
    state.vault.messages = state.vault.messages.filter((message) => message.chatId !== group.id);
    persistVault();
    closeModal();
    closeChat();
    renderChatList();
    toast('You left the group on this device.', 'info');
  });
  actions.append(leaveBtn, el('button', { class: 'btn btn-secondary', type: 'button', text: 'Close', on: { click: closeModal } }));
  content.push(actions);
  openModal(content, 'group-info');
}

function openAddGroupMembersModal(group) {
  if (!isGroupAdmin(group)) {
    toast('Only a group admin can add members.', 'warn');
    return;
  }
  const memberIds = new Set(group.members.map((member) => member.id));
  const candidates = state.vault.contacts.filter((contact) => !contact.blocked && !contact.request && !memberIds.has(contact.id));
  if (!candidates.length) {
    toast('All accepted contacts are already in this group.', 'info');
    return;
  }
  const errorBox = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const list = el('div', { class: 'call-pick-list' });
  const boxes = [];
  for (const contact of candidates) {
    const box = el('input', { type: 'checkbox', value: contact.id });
    boxes.push(box);
    list.append(
      el(
        'label',
        { class: 'check-row call-pick-row' },
        box,
        el(
          'span',
          { class: 'call-pick-person' },
          el('strong', { text: contact.name }),
          el('span', { class: 'field-hint', text: contact.username ? `@${contact.username}` : '' }),
        ),
      ),
    );
  }
  const addBtn = el('button', { class: 'btn btn-primary', type: 'submit' }, icon('users-plus'), el('span', { text: 'Add to group' }));
  const form = el(
    'form',
    { class: 'modal-form', attrs: { novalidate: true } },
    el('p', { class: 'field-hint', text: 'New members can read new messages. Only admins can post.' }),
    list,
    errorBox,
    el('div', { class: 'modal-actions' }, el('button', { class: 'btn btn-secondary', type: 'button', text: 'Cancel', on: { click: closeModal } }), addBtn),
  );
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (addBtn.getAttribute('aria-busy') === 'true') return;
    hideError(errorBox);
    const selected = boxes.filter((box) => box.checked).map((box) => box.value);
    if (!selected.length) {
      showError(errorBox, 'Choose at least one contact.');
      return;
    }
    setBusy(addBtn, true, 'Adding…');
    try {
      const data = await apiFetch(`/api/groups/${encodeURIComponent(group.id)}/members`, { method: 'POST', body: { members: selected } });
      const chosen = candidates.filter((contact) => selected.includes(contact.id));
      for (const contact of chosen) {
        if (!group.members.some((member) => member.id === contact.id)) {
          group.members.push({ id: contact.id, name: contact.name, username: contact.username || '', publicBundle: contact.publicBundle });
        }
      }
      if (Array.isArray(data?.group?.members)) {
        for (const id of data.group.members) {
          if (group.members.some((member) => member.id === id)) continue;
          try {
            const bundle = await apiFetch(`/api/users/${encodeURIComponent(id)}/bundle`);
            const name = sanitizeDisplayName(bundle.username) || 'Member';
            group.members.push({ id, name, username: name, publicBundle: normalizeBundle(bundle.publicBundle) });
          } catch {
            /* skip missing account */
          }
        }
      }
      persistVault();
      renderChatList();
      if (state.activeChatId === group.id) renderChatView(false);
      closeModal();
      toast('Members added.', 'success');
    } catch (error) {
      showError(errorBox, error.message || 'Members could not be added.');
      setBusy(addBtn, false, 'Add to group');
    }
  });
  openModal([modalHeader('Add members', group.name), form], 'group-add');
}

// ---------- Call links ----------

function captureCallLinkFromUrl() {
  try {
    const url = new URL(location.href);
    const id = url.searchParams.get('call');
    if (id && GROUP_ID_RE.test(id)) {
      state.pendingCallLink = id;
      url.searchParams.delete('call');
      history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
    }
    const add = url.searchParams.get('add');
    if (add && add.length <= 64) {
      state.pendingChatInvite = add;
      url.searchParams.delete('add');
      history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
    }
  } catch {
    /* ignore */
  }
}

function maybeOpenPendingChatInvite() {
  if (!state.pendingChatInvite) return;
  if (state.screen !== 'app' || !state.vault || !state.wsReady) return;
  const invite = state.pendingChatInvite;
  state.pendingChatInvite = null;
  const handle = invite.replace(/^@+/, '').trim().toLowerCase();
  if (!handle) return;
  const existing = state.vault.contacts.find((contact) => (contact.username || '').trim().toLowerCase() === handle);
  if (existing) {
    openChat(existing.id);
    return;
  }
  openAddContactModal(invite.startsWith('@') ? invite : `@${invite}`);
}

function maybeJoinPendingCallLink() {
  if (!state.pendingCallLink) return;
  if (state.screen !== 'app' || !state.vault || !state.wsReady) return;
  const id = state.pendingCallLink;
  state.pendingCallLink = null;
  if (state.call) {
    toast('You are already in a call.', 'info');
    return;
  }
  sendWs({ type: 'call', callId: id, kind: 'link-join' });
}

function callLinkUrl(callSession) {
  return `${location.origin}${location.pathname}?call=${callSession.id}`;
}

function callLinkNode(callSession) {
  if (!callSession.link) return null;
  const link = callLinkUrl(callSession);
  const copy = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('link'), el('span', { text: 'Copy link' }));
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(link);
      toast('Call link copied. Anyone signed in to Cipher can join while this call is active.', 'success', 4200);
    } catch {
      toast('Could not copy the link. Copy it from the address bar.', 'warn');
    }
  });
  return el('div', { class: 'call-link-box' }, el('strong', { text: 'Call link' }), el('span', { class: 'call-link-url', text: link }), copy);
}

function openAddCallPeopleModal(callSession) {
  if (!state.vault) return;
  const contacts = state.vault.contacts.filter(
    (contact) => !contact.blocked && !contact.request && !callSession.participants.has(contact.id) && contact.id !== state.vault.profile.id,
  );
  if (!contacts.length) {
    toast('All accepted contacts are already in this call or invited.', 'info');
    return;
  }
  const room = MAX_GROUP_PEOPLE - callSession.participants.size;
  if (room <= 0) {
    toast('This call already has 32 people.', 'info');
    return;
  }
  const errorBox = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const list = el('div', { class: 'call-pick-list' });
  const boxes = [];
  for (const contact of contacts) {
    const box = el('input', { type: 'checkbox', value: contact.id });
    box.addEventListener('change', () => {
      const selected = boxes.filter((item) => item.checked).length;
      for (const item of boxes) if (!item.checked) item.disabled = selected >= room;
    });
    boxes.push(box);
    const online = state.online.has(contact.id) ? 'online' : 'offline or status hidden';
    list.append(
      el(
        'label',
        { class: 'check-row call-pick-row' },
        box,
        el(
          'span',
          { class: 'call-pick-person' },
          el('strong', { text: contact.name }),
          el('span', { class: 'field-hint', text: contact.username ? `@${contact.username} · ${online}` : online }),
        ),
      ),
    );
  }
  const addBtn = el('button', { class: 'btn btn-primary', type: 'submit' }, icon('users-plus'), el('span', { text: 'Add to call' }));
  const form = el(
    'form',
    { class: 'modal-form', attrs: { novalidate: true } },
    el('p', { class: 'field-hint', text: 'Choose contacts to invite to this call. They must be online. Up to 32 people can join.' }),
    list,
    errorBox,
    el('div', { class: 'modal-actions' }, el('button', { class: 'btn btn-secondary', type: 'button', text: 'Cancel', on: { click: closeModal } }), addBtn),
  );
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    hideError(errorBox);
    const selected = boxes.filter((box) => box.checked).map((box) => box.value).slice(0, room);
    if (!selected.length) {
      showError(errorBox, 'Choose at least one contact.');
      return;
    }
    if (!sendCallSignal(callSession, 'invite-add', { participants: selected })) {
      showError(errorBox, 'Not connected. Try again.');
      return;
    }
    for (const id of selected) {
      callSession.participants.add(id);
      callSession.invitees.add(id);
    }
    closeModal();
    renderCallOverlay();
    toast('Invites sent.', 'success');
  });
  openModal([modalHeader('Add people to call', `${callSession.participants.size} people in this call`), form], 'call-add');
}

// ---------- 24-hour status media ----------

function statusTimeLeft(media) {
  if (!media || !Number.isFinite(media.createdAt)) return '';
  const left = media.createdAt + STATUS_TTL_MS - Date.now();
  if (left <= 0) return '';
  const hours = Math.floor(left / 3600000);
  const mins = Math.max(1, Math.round((left % 3600000) / 60000));
  return hours >= 1 ? `${hours}h ${mins}m left` : `${mins}m left`;
}

function statusMediaNode(media) {
  if (!media || !media.data) return null;
  const box = el('div', { class: 'status-media-box' });
  if (media.kind === 'video') {
    box.append(el('video', { class: 'status-media', src: media.data, controls: true, attrs: { playsinline: true } }));
  } else {
    box.append(el('img', { class: 'status-media', src: media.data, alt: media.caption || 'Status photo' }));
  }
  if (media.caption) box.append(el('p', { class: 'status-media-caption', text: media.caption }));
  box.append(el('p', { class: 'field-hint', text: `Status · ${statusTimeLeft(media) || 'expires soon'}` }));
  return box;
}

async function prepareStatusMedia(file) {
  if (!file) return null;
  const type = String(file.type || '');
  const allowedImage = ['image/png', 'image/jpeg', 'image/webp'].includes(type);
  const allowedVideo = ['video/mp4', 'video/webm'].includes(type);
  if (!allowedImage && !allowedVideo) throw new Error('Choose a PNG, JPEG, or WebP photo, or an MP4 or WebM video.');
  if (allowedVideo && file.size > 4 * 1024 * 1024) throw new Error('Status videos must be 4 MB or smaller. Use a short clip.');
  if (allowedImage) {
    let source;
    let width;
    let height;
    try {
      source = await createImageBitmap(file);
      width = source.width;
      height = source.height;
    } catch {
      throw new Error('This image could not be read.');
    }
    const scale = Math.min(1, 1280 / Math.max(width, height));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(width * scale));
    canvas.height = Math.max(1, Math.round(height * scale));
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('This browser cannot resize the picture.');
    ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
    if (typeof source.close === 'function') source.close();
    let data = '';
    for (const quality of [0.85, 0.7, 0.55, 0.4]) {
      data = canvas.toDataURL('image/jpeg', quality);
      if (data.length <= 1_600_000) break;
    }
    if (data.length > 6_000_000) throw new Error('This picture is too large. Choose a smaller one.');
    return { kind: 'photo', mime: 'image/jpeg', data, caption: '', createdAt: Date.now() };
  }
  const data = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('The video could not be read.'));
    reader.readAsDataURL(file);
  });
  if (!data.startsWith(`data:${type};base64,`) || data.length > 6_000_000) throw new Error('This video is too large or not valid.');
  return { kind: 'video', mime: type, data, caption: '', createdAt: Date.now() };
}

// ---------- AI tools (optional, user-supplied provider) ----------

function readAiConfig() {
  try {
    const raw = JSON.parse(storageGet(AI_KEY) || 'null');
    if (!raw || typeof raw !== 'object') return { url: '', key: '', model: '' };
    return { url: String(raw.url || ''), key: String(raw.key || ''), model: String(raw.model || '') };
  } catch {
    return { url: '', key: '', model: '' };
  }
}

function writeAiConfig(cfg) {
  if (!cfg.url && !cfg.key && !cfg.model) storageRemove(AI_KEY);
  else storageSet(AI_KEY, JSON.stringify(cfg));
}

function aiReady(cfg = readAiConfig()) {
  return Boolean(cfg.url && cfg.key && cfg.model);
}

async function askAi(messages, cfg = readAiConfig()) {
  if (!aiReady(cfg)) throw new Error('AI tools are off. Add an AI address, key, and model in Settings.');
  const url = `${cfg.url.replace(/\/+$/, '')}/chat/completions`;
  if (!/^https:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/)/i.test(url)) {
    throw new Error('The AI address must start with https://');
  }
  const controller = new AbortController();
  // Local models can need time to load on the first request.
  const timer = setTimeout(() => controller.abort(), 90_000);
  try {
    // Thinking models such as Qwen3 spend the reply budget on hidden reasoning.
    // Ask them to answer directly when the provider supports reasoning_effort.
    const thinking = /qwen3/i.test(cfg.model);
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cfg.key}` },
      body: JSON.stringify({
        model: cfg.model,
        messages,
        max_tokens: 500,
        temperature: 0.4,
        ...(thinking ? { reasoning_effort: 'none' } : {}),
      }),
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`The AI service refused the request (${response.status}). Check your key and model.`);
    const data = await response.json();
    const answer = data?.choices?.[0]?.message;
    const text = answer?.content;
    if (typeof text === 'string' && text.trim()) return text.trim();
    if (typeof answer?.reasoning === 'string' && answer.reasoning.trim()) {
      throw new Error('The model only sent hidden reasoning. Turn on reasoning_effort: none support or use a non-thinking model.');
    }
    throw new Error('The AI service sent no text.');
  } catch (error) {
    if (error?.name === 'AbortError') {
      throw new Error('The AI service did not answer in 90 seconds. A local model may still be loading. Try again.');
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function openAiToolsModal() {
  const info = getChatInfo(state.activeChatId);
  if (!info || state.screen !== 'app') return;
  const cfg = readAiConfig();
  const resultBox = el('div', { class: 'ai-result' });
  const errorBox = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const content = [modalHeader('AI tools', 'Optional help for your writing. Cipher sends text only when you press a button.')];
  if (!aiReady(cfg)) {
    content.push(el('p', { class: 'confirm-copy', text: 'AI tools are off. Add an OpenAI-compatible address, API key, and model in Settings. Cipher has no built-in AI service.' }));
    const openBtn = el('button', { class: 'btn btn-primary', type: 'button' }, icon('sliders'), el('span', { text: 'Open AI settings' }));
    openBtn.addEventListener('click', () => {
      closeModal();
      openSettingsModal();
      setTimeout(() => document.getElementById('settings-ai-url')?.focus(), 80);
    });
    const localBtn = el(
      'button',
      { class: 'btn btn-secondary', type: 'button' },
      icon('sparkle'),
      el('span', { text: 'Use local Ollama (qwen3.5:9b-uncensored)' }),
    );
    localBtn.addEventListener('click', () => {
      writeAiConfig({ ...LOCAL_AI_PRESET });
      toast('AI tools now use qwen3.5:9b-uncensored on localhost. Ollama must run on this computer.', 'success', 4200);
      openAiToolsModal();
    });
    content.push(
      el('p', {
        class: 'field-hint',
        text: 'The local button uses http://localhost:11434/v1. Ollama must run on this computer and allow the Cipher site origin (OLLAMA_ORIGINS).',
      }),
      el(
        'div',
        { class: 'modal-actions' },
        el('button', { class: 'btn btn-secondary', type: 'button', text: 'Close', on: { click: closeModal } }),
        localBtn,
        openBtn,
      ),
    );
    openModal(content, 'ai');
    return;
  }
  content.push(el('p', { class: 'field-hint', text: `Provider: ${cfg.model} at ${cfg.url}. The text you pick is sent to that provider. Do not use it for secrets.` }));
  const actions = el('div', { class: 'action-list' });
  const run = async (label, messages, place, trigger) => {
    resetIdle();
    hideError(errorBox);
    clearNode(resultBox);
    for (const button of actions.querySelectorAll('button')) button.disabled = true;
    if (trigger) setBusy(trigger, true, label);
    resultBox.append(el('p', { class: 'field-hint', text: 'Thinking…' }));
    try {
      const text = await askAi(messages, cfg);
      clearNode(resultBox);
      if (place === 'composer') {
        dom.messageInput.value = text;
        autoGrowInput();
        updateSendButton();
        closeModal();
        dom.messageInput.focus();
        toast('AI text placed in the message box. Review it before you send.', 'info', 3600);
      } else {
        const suggestions = text
          .split(/\n+/)
          .map((line) => line.replace(/^\s*(\d+[.)]|[-*•])\s*/, '').trim())
          .filter(Boolean)
          .slice(0, 3);
        for (const suggestion of suggestions) {
          const button = el('button', { class: 'btn btn-secondary action-btn', type: 'button', text: suggestion });
          button.addEventListener('click', () => {
            dom.messageInput.value = suggestion;
            autoGrowInput();
            updateSendButton();
            closeModal();
            dom.messageInput.focus();
          });
          resultBox.append(button);
        }
        if (!suggestions.length) resultBox.append(el('p', { class: 'field-hint', text: 'No suggestions. Try again.' }));
      }
    } catch (error) {
      clearNode(resultBox);
      showError(errorBox, error.message || 'The AI request failed.');
    } finally {
      for (const button of actions.querySelectorAll('button')) {
        button.disabled = false;
        button.removeAttribute('aria-busy');
      }
      // A slow local model can take longer than the idle lock timer.
      resetIdle();
    }
  };
  const addTool = (label, prompt) => {
    const button = el('button', { class: 'btn btn-secondary action-btn', type: 'button' }, icon('sparkle'), el('span', { text: label }));
    button.addEventListener('click', () => {
      const draft = dom.messageInput.value.trim();
      if (!draft) {
        showError(errorBox, 'Type a draft message first.');
        return;
      }
      void run(
        label,
        [
          { role: 'system', content: 'You help write short chat messages. Reply with the message text only.' },
          { role: 'user', content: prompt.replace('{text}', draft) },
        ],
        'composer',
        button,
      );
    });
    actions.append(button);
  };
  addTool('Improve my message', 'Rewrite this chat message so it is clear and natural. Keep the meaning and the language. Reply with the message only: {text}');
  addTool('Make it shorter', 'Make this chat message shorter. Keep the meaning. Reply with the message only: {text}');
  addTool('Make it friendlier', 'Rewrite this chat message in a friendly tone. Keep the meaning. Reply with the message only: {text}');
  const suggestBtn = el('button', { class: 'btn btn-secondary action-btn', type: 'button' }, icon('sparkle'), el('span', { text: 'Suggest 3 replies' }));
  suggestBtn.addEventListener('click', () => {
    const messages = getMessages(info.id)
      .filter((message) => message.kind === 'text' && typeof message.text === 'string')
      .slice(-4);
    const context = messages.length
      ? messages.map((message) => `${message.from === state.vault.profile.id ? 'Me' : 'Them'}: ${message.text}`).join('\n')
      : dom.messageInput.value.trim() || '(no messages yet)';
    void run(
      'Suggest 3 replies',
      [
        { role: 'system', content: 'You suggest short chat replies. Reply with three short lines, one reply per line. No numbering.' },
        { role: 'user', content: `Suggest replies to this conversation:\n${context}` },
      ],
      'suggest',
      suggestBtn,
    );
  });
  actions.append(suggestBtn);
  content.push(
    el('p', {
      class: 'field-hint',
      text: 'Draft help uses the text in your message box. Reply suggestions use up to the last 4 text messages in this chat. The text is sent to your AI provider only when you press a button.',
    }),
    actions,
    errorBox,
    resultBox,
  );
  content.push(el('div', { class: 'modal-actions' }, el('button', { class: 'btn btn-secondary', type: 'button', text: 'Close', on: { click: closeModal } })));
  openModal(content, 'ai');
  resetIdle();
}

async function touchUpComposerImage(mode) {
  const file = state.composerFile;
  if (!file || !file.mime?.startsWith('image/')) return;
  try {
    const img = new Image();
    img.src = file.data;
    await img.decode();
    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      toast('This browser cannot edit images.', 'warn');
      return;
    }
    const filters = {
      enhance: 'contrast(1.12) saturate(1.15) brightness(1.05)',
      bw: 'grayscale(1) contrast(1.1)',
      warm: 'sepia(0.25) saturate(1.25) brightness(1.04)',
    };
    ctx.filter = filters[mode] || 'none';
    ctx.drawImage(img, 0, 0);
    const data = canvas.toDataURL('image/jpeg', 0.9);
    const bytes = b64ToBytes(data.split(',')[1] || '');
    file.data = data;
    file.mime = 'image/jpeg';
    file.size = bytes.length;
    file.name = sanitizeFilename((file.name || 'photo').replace(/\.[a-z0-9]+$/i, '') + '.jpg');
    renderSafeFilePreview();
    updateSendButton();
    toast('Photo touch-up applied on your device.', 'success', 2400);
  } catch {
    toast('The photo could not be touched up.', 'warn');
  }
}

// ---------- Message actions, replies, edits, reactions, stars, pins ----------

function vaultSettings() {
  if (!state.vault) return { allowExports: true };
  if (!state.vault.settings || typeof state.vault.settings !== 'object') state.vault.settings = {};
  if (typeof state.vault.settings.allowExports !== 'boolean') state.vault.settings.allowExports = true;
  return state.vault.settings;
}

function findMessage(chatId, id) {
  if (!state.vault) return null;
  return state.vault.messages.find((message) => message.id === id && message.chatId === chatId) || null;
}

function messageMatchesQuery(message, query) {
  const text = `${message.text || ''} ${message.caption || ''} ${previewText(message)}`.toLowerCase();
  if (text.includes(query)) return true;
  const date = new Date(message.sentAt);
  const keys = [
    Number.isNaN(date.getTime()) ? '' : date.toISOString().slice(0, 10),
    Number.isNaN(date.getTime())
      ? ''
      : `${String(date.getDate()).padStart(2, '0')}/${String(date.getMonth() + 1).padStart(2, '0')}/${date.getFullYear()}`,
    dayLabel(message.sentAt).toLowerCase(),
  ];
  return keys.some((key) => key && key.includes(query));
}

function updateReplyBar() {
  if (!dom.replyBar) return;
  const editing = state.editing;
  const reply = state.replyDraft;
  if (!editing && !reply) {
    dom.replyBar.classList.add('hidden');
    return;
  }
  dom.replyBar.classList.remove('hidden');
  dom.replyBarTitle.textContent = editing ? 'Editing message' : `Replying to ${reply.fromName}`;
  dom.replyBarPreview.textContent = editing ? 'You can edit a message for 15 minutes after you send it.' : reply.text || '';
}

function updatePinnedBar() {
  if (!dom.pinnedBar) return;
  const info = getChatInfo(state.activeChatId);
  const pinned = info ? getMessages(state.activeChatId).filter((message) => message.pinned) : [];
  clearNode(dom.pinnedBar);
  dom.pinnedBar.classList.toggle('hidden', pinned.length === 0 || !info);
  if (!pinned.length || !info) return;
  const latest = pinned[pinned.length - 1];
  dom.pinnedBar.append(
    icon('pin'),
    el(
      'div',
      { class: 'pinned-bar-text' },
      el('strong', { text: pinned.length > 1 ? `${pinned.length} pinned messages` : 'Pinned message' }),
      el('span', { text: `${latest.from === state.vault.profile.id ? 'You' : info.name}: ${previewText(latest).slice(0, 140)}` }),
    ),
    el('button', {
      class: 'btn btn-secondary btn-xs',
      type: 'button',
      text: 'Unpin all',
      on: {
        click: () => {
          for (const message of pinned) message.pinned = false;
          persistVault();
          updatePinnedBar();
          toast('Pins removed.', 'info');
        },
      },
    }),
  );
}

function beginReply(message) {
  if (!state.vault) return;
  state.editing = null;
  state.replyDraft = {
    id: message.id,
    fromName: message.from === state.vault.profile.id ? 'You' : getChatInfo(message.chatId)?.name || 'Contact',
    text: previewText(message).slice(0, 120),
  };
  closeModal();
  updateReplyBar();
  dom.messageInput.focus();
}

function beginEditMessage(message) {
  if (!message || message.kind !== 'text') return;
  if (Date.now() - message.sentAt > EDIT_WINDOW_MS) {
    toast('Messages can only be edited within 15 minutes of sending.', 'warn');
    closeModal();
    return;
  }
  state.replyDraft = null;
  state.editing = { id: message.id, chatId: message.chatId };
  closeModal();
  dom.messageInput.value = message.text || '';
  autoGrowInput();
  updateReplyBar();
  updateSendButton();
  dom.messageInput.focus();
}

function cancelEdit() {
  state.editing = null;
  dom.messageInput.value = '';
  autoGrowInput();
  updateReplyBar();
  updateSendButton();
}

function submitEdit() {
  if (!state.vault || !state.editing) return;
  const message = findMessage(state.activeChatId, state.editing.id);
  if (!message || message.kind !== 'text') {
    cancelEdit();
    return;
  }
  const text = dom.messageInput.value.replace(/\r\n/g, '\n').trim();
  if (!text) {
    toast('A message cannot be empty.', 'warn');
    return;
  }
  if (text.length > MAX_TEXT_LENGTH) {
    toast(`Messages are limited to ${MAX_TEXT_LENGTH} characters.`, 'warn');
    return;
  }
  if (Date.now() - message.sentAt > EDIT_WINDOW_MS) {
    toast('Messages can only be edited within 15 minutes of sending.', 'warn');
    cancelEdit();
    return;
  }
  const previous = message.text;
  message.text = text;
  message.editedAt = Date.now();
  cancelEdit();
  persistVault();
  renderChatList();
  renderChatView(false);
  if (!isSelfChat(message.chatId)) {
    void sendControl(message.chatId, { kind: 'edit', targetId: message.id, text, previous });
  }
  resetIdle();
}

async function sendControl(chatId, payload) {
  if (!state.vault || state.screen !== 'app' || !state.vaultKey) return false;
  const contact = getContact(chatId);
  if (!contact || contact.blocked || !contact.publicBundle) return false;
  if (!state.wsReady) {
    toast('Not connected. This change applies on this device only.', 'warn');
    return false;
  }
  const profile = state.vault.profile;
  const fullPayload = { ...payload, senderName: profile.username || profile.name || nameFromEmail(profile.email) };
  try {
    const envelope = await encryptMessage({
      identityPrivateKeys: state.vault.identity.privateKeys,
      recipientBundle: contact.publicBundle,
      senderId: profile.id,
      recipientId: contact.id,
      id: randomId(),
      sentAt: Date.now(),
      payload: fullPayload,
    });
    if (!state.vault || state.screen !== 'app' || !state.wsReady) return false;
    const current = getContact(chatId);
    if (!current || current.blocked) return false;
    sendWs({ type: 'message', envelope });
    return true;
  } catch {
    toast('The change could not be sent.', 'error');
    return false;
  }
}

function applyReactionTo(message, fromId, emoji) {
  const list = Array.isArray(message.reactions) ? message.reactions : [];
  const others = list.filter((reaction) => reaction && reaction.from !== fromId);
  if (emoji) others.push({ from: fromId, emoji });
  if (others.length) message.reactions = others;
  else delete message.reactions;
}

function toggleReaction(chatId, messageId, emoji) {
  if (!state.vault) return;
  const message = findMessage(chatId, messageId);
  closeModal();
  if (!message) return;
  const me = state.vault.profile.id;
  const list = Array.isArray(message.reactions) ? message.reactions : [];
  const mine = list.find((reaction) => reaction.from === me);
  const remove = Boolean(mine && mine.emoji === emoji);
  applyReactionTo(message, me, remove ? '' : emoji);
  persistVault();
  if (!isSelfChat(chatId)) void sendControl(chatId, { kind: 'reaction', targetId: message.id, emoji: remove ? '' : emoji });
  renderChatList();
  renderChatView(false);
}

function renderReactions(message) {
  const box = el('div', { class: 'bubble-reactions' });
  const counts = new Map();
  for (const reaction of message.reactions) counts.set(reaction.emoji, (counts.get(reaction.emoji) || 0) + 1);
  const me = state.vault?.profile.id;
  for (const [emoji, count] of counts) {
    const mine = message.reactions.some((reaction) => reaction.from === me && reaction.emoji === emoji);
    box.append(
      el('button', {
        class: `reaction-chip${mine ? ' mine' : ''}`,
        type: 'button',
        text: count > 1 ? `${emoji} ${count}` : emoji,
        attrs: { 'aria-label': `React with ${emoji}`, title: emoji },
        on: {
          click: (event) => {
            event.stopPropagation();
            toggleReaction(message.chatId, message.id, emoji);
          },
        },
      }),
    );
  }
  return box;
}

function removeMessageLocally(id) {
  if (!state.vault) return false;
  const index = state.vault.messages.findIndex((message) => message.id === id);
  if (index < 0) return false;
  revokeBlobFor(id);
  state.vault.messages.splice(index, 1);
  persistVault();
  return true;
}

function deleteMessage(message, forEveryone) {
  if (!state.vault || !message) return;
  const mine = message.from === state.vault.profile.id;
  const chatId = message.chatId;
  const id = message.id;
  closeModal();
  removeMessageLocally(id);
  renderChatList();
  renderChatView(false);
  if (forEveryone && mine && !isSelfChat(chatId)) void sendControl(chatId, { kind: 'delete', targetId: id });
  toast(forEveryone ? 'Message deleted for everyone.' : 'Message deleted on this device.', 'success');
}

function applyControl(envelope, contact, payload) {
  if (!state.vault || !payload) return;
  const targetId = typeof payload.targetId === 'string' ? payload.targetId : '';
  const message = targetId ? state.vault.messages.find((item) => item.id === targetId && item.chatId === envelope.from) : null;
  if (!targetId) return;
  const repaint = () => {
    renderChatList();
    if (state.activeChatId === envelope.from) renderChatView(false);
  };
  if (payload.kind === 'edit') {
    if (!message || message.from !== envelope.from || message.kind !== 'text') return;
    if (Date.now() - message.sentAt > EDIT_WINDOW_MS + 60_000) return;
    if (typeof payload.text !== 'string' || !payload.text.trim()) return;
    message.text = payload.text.slice(0, MAX_TEXT_LENGTH);
    message.editedAt = Date.now();
    persistVault();
    repaint();
    return;
  }
  if (payload.kind === 'delete') {
    if (!message || message.from !== envelope.from) return;
    if (Date.now() - message.sentAt > DELETE_WINDOW_MS + 60_000) return;
    removeMessageLocally(targetId);
    repaint();
    return;
  }
  if (payload.kind === 'reaction') {
    if (!message) return;
    const emoji = typeof payload.emoji === 'string' ? payload.emoji.slice(0, 8) : '';
    const allowed = emoji === '' || REACTION_EMOJIS.includes(emoji);
    if (!allowed) return;
    applyReactionTo(message, envelope.from, emoji);
    persistVault();
    repaint();
  }
}

function openMessageActions(message) {
  if (!state.vault) return;
  const fresh = findMessage(message.chatId, message.id);
  if (!fresh) return;
  const mine = fresh.from === state.vault.profile.id;
  const age = Date.now() - fresh.sentAt;
  const selfChat = isSelfChat(fresh.chatId);
  const groupChat = Boolean(getGroup(fresh.chatId));
  const content = [modalHeader('Message actions')];
  if (!groupChat) {
    const picker = el('div', { class: 'reaction-picker' });
    for (const emoji of REACTION_EMOJIS) {
      picker.append(
        el('button', {
          class: 'reaction-option',
          type: 'button',
          text: emoji,
          attrs: { 'aria-label': `React with ${emoji}` },
          on: { click: () => toggleReaction(fresh.chatId, fresh.id, emoji) },
        }),
      );
    }
    content.push(el('p', { class: 'field-hint', text: 'React with an emoji' }), picker);
  }
  const list = el('div', { class: 'action-list' });
  const addAction = (iconName, label, handler, options = {}) => {
    const button = el(
      'button',
      { class: `btn ${options.danger ? 'btn-danger' : 'btn-secondary'} action-btn`, type: 'button' },
      icon(iconName),
      el('span', { text: label }),
    );
    button.addEventListener('click', handler);
    list.append(button);
  };
  addAction('reply', 'Reply', () => beginReply(fresh));
  addAction('star', fresh.starred ? 'Remove star' : 'Star message', () => {
    fresh.starred = !fresh.starred;
    persistVault();
    closeModal();
    renderChatList();
    renderChatView(false);
    toast(fresh.starred ? 'Message starred.' : 'Star removed.', 'info');
  });
  addAction('pin', fresh.pinned ? 'Unpin message' : 'Pin in this chat', () => {
    fresh.pinned = !fresh.pinned;
    persistVault();
    closeModal();
    renderChatView(false);
    toast(fresh.pinned ? 'Message pinned.' : 'Message unpinned.', 'info');
  });
  if (fresh.kind === 'text' && typeof fresh.text === 'string') {
    addAction('copy', 'Copy text', async () => {
      try {
        await navigator.clipboard.writeText(fresh.text);
        toast('Text copied.', 'success');
      } catch {
        toast('Could not copy the text.', 'warn');
      }
      closeModal();
    });
  }
  if (!groupChat && mine && fresh.kind === 'text' && age <= EDIT_WINDOW_MS) addAction('edit', 'Edit message', () => beginEditMessage(fresh));
  if (!groupChat && mine && !selfChat && age <= DELETE_WINDOW_MS) {
    addAction('trash', 'Delete for everyone', () => deleteMessage(fresh, true), { danger: true });
  } else {
    addAction('trash', 'Delete from this device', () => deleteMessage(fresh, false), { danger: true });
  }
  content.push(
    list,
    el('div', { class: 'modal-actions' }, el('button', { class: 'btn btn-secondary', type: 'button', text: 'Cancel', on: { click: closeModal } })),
  );
  openModal(content, 'actions');
}

function exportChatText(chatId) {
  const info = getChatInfo(chatId);
  if (!info || !state.vault) return;
  if (!vaultSettings().allowExports) {
    toast('Chat exports are off. Turn them on in Settings, under Advanced chat privacy.', 'warn');
    return;
  }
  const messages = getMessages(chatId);
  const lines = [
    'Cipher chat export',
    `Chat: ${info.name}`,
    `Exported: ${new Date().toLocaleString()}`,
    'Messages are shown in plain text. Keep this file safe.',
    '',
  ];
  for (const message of messages) {
    const who = message.from === state.vault.profile.id ? 'You' : info.name || 'Contact';
    const when = new Date(message.sentAt).toLocaleString();
    let body;
    if (message.kind === 'file') {
      const kindLabel = message.file?.kind === 'image' ? 'Photo' : message.file?.voice ? 'Voice note' : message.file?.kind || 'File';
      const caption = message.caption ? ` — ${message.caption}` : '';
      body = message.mediaCleared
        ? `[${kindLabel}: ${message.file?.name || 'file'} — media removed]`
        : `[${kindLabel}: ${message.file?.name || 'file'}${caption}]`;
    } else if (message.kind === 'blocked') {
      body = `[Blocked file: ${message.fileName || 'File'}]`;
    } else {
      body = `${message.text || ''}${message.editedAt ? ' (edited)' : ''}`;
    }
    if (message.replyTo) lines.push(`  > Replying to ${message.replyTo.fromName}: ${message.replyTo.text}`);
    lines.push(`[${when}] ${who}: ${body}`);
    if (Array.isArray(message.reactions) && message.reactions.length) {
      const counts = new Map();
      for (const reaction of message.reactions) counts.set(reaction.emoji, (counts.get(reaction.emoji) || 0) + 1);
      lines.push(`  Reactions: ${[...counts].map(([emoji, count]) => (count > 1 ? `${emoji} ${count}` : emoji)).join(' ')}`);
    }
  }
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = el('a', {
    href: url,
    download: `cipher-chat-${sanitizeFilename(info.name || 'chat')}-${new Date().toISOString().slice(0, 10)}.txt`,
  });
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  closeModal();
  toast('Chat exported as a plain-text file. Keep it safe.', 'success', 4200);
}

function openChatStorageModal(chatId) {
  const info = getChatInfo(chatId);
  if (!info) return;
  const files = getMessages(chatId).filter((message) => message.kind === 'file' && message.file && message.file.data);
  const total = files.reduce((sum, message) => sum + (message.file.size || 0), 0);
  const content = [
    modalHeader('Chat storage', `${info.name} · ${files.length} file${files.length === 1 ? '' : 's'} · ${formatBytes(total)}`),
  ];
  if (!files.length) {
    content.push(el('p', { class: 'confirm-copy', text: 'No photos, videos, voice notes, or files are stored in this chat.' }));
  } else {
    const list = el('div', { class: 'storage-list' });
    for (const message of files) {
      const remove = el('button', {
        class: 'btn btn-secondary btn-xs',
        type: 'button',
        text: 'Remove',
        on: {
          click: () => {
            delete message.file.data;
            message.mediaCleared = true;
            revokeBlobFor(message.id);
            persistVault();
            renderChatView(false);
            openChatStorageModal(chatId);
          },
        },
      });
      const kindIcon = message.file.kind === 'image' || message.file.kind === 'video' ? 'image' : message.file.kind === 'audio' ? 'mic' : 'file';
      list.append(
        el(
          'div',
          { class: 'storage-row' },
          icon(kindIcon),
          el(
            'div',
            { class: 'storage-meta' },
            el('strong', { text: message.file.name || 'File' }),
            el('span', { text: `${formatBytes(message.file.size || 0)} · ${dayLabel(message.sentAt)}` }),
          ),
          remove,
        ),
      );
    }
    const clearAll = el('button', { class: 'btn btn-danger', type: 'button' }, icon('trash'), el('span', { text: 'Clear all media in this chat' }));
    clearAll.addEventListener('click', () => {
      for (const message of files) {
        delete message.file.data;
        message.mediaCleared = true;
        revokeBlobFor(message.id);
      }
      persistVault();
      renderChatView(false);
      openChatStorageModal(chatId);
      toast('Media removed from this chat on this device.', 'success');
    });
    content.push(
      list,
      el('p', { class: 'field-hint', text: 'Removing media deletes the file data on this device only. Text messages stay, and the other person is not affected.' }),
      el('div', { class: 'modal-actions' }, clearAll),
    );
  }
  content.push(el('div', { class: 'modal-actions' }, el('button', { class: 'btn btn-secondary', type: 'button', text: 'Close', on: { click: closeModal } })));
  openModal(content, 'storage');
}

// ---------- Modals, contacts, settings ----------

function closeModal() {
  clearNode(dom.modalRoot);
  state.modalKind = null;
  state.modalToken = null;
}

function openModal(content, kind = 'generic') {
  closeLightbox();
  clearNode(dom.modalRoot);
  state.modalKind = kind;
  state.modalToken = Symbol(kind);
  const modal = el(
    'div',
    {
      class: `modal${kind === 'settings' ? ' wide' : ''}`,
      attrs: { role: 'dialog', 'aria-modal': 'true', tabindex: '-1' },
    },
    content,
  );
  const backdrop = el('div', { class: 'modal-backdrop' }, modal);
  backdrop.addEventListener('mousedown', (event) => {
    if (event.target === backdrop) closeModal();
  });
  dom.modalRoot.append(backdrop);
  const target = modal.querySelector('input, .btn-primary, .btn-danger, button');
  if (target) {
    setTimeout(() => {
      if (dom.modalRoot.contains(modal)) target.focus();
    }, 30);
  }
  return modal;
}

function modalHeader(title, subtitle = '') {
  const left = el('div', {}, el('h2', { text: title }));
  if (subtitle) left.append(el('p', { class: 'modal-sub', text: subtitle }));
  const close = el('button', {
    class: 'icon-btn modal-close',
    type: 'button',
    attrs: { 'aria-label': 'Close dialog', title: 'Close' },
    on: { click: closeModal },
  });
  close.append(icon('x'));
  return el('div', { class: 'modal-head' }, left, close);
}

function modalField({
  id,
  label,
  type = 'text',
  placeholder = '',
  iconName = '',
  maxLength,
  autocomplete = 'off',
  value = '',
  hint = '',
  inputMode = '',
}) {
  const input = el('input', {
    id,
    type,
    placeholder,
    maxLength,
    autocomplete,
    value,
    attrs: { spellcheck: 'false' },
  });
  if (inputMode) input.inputMode = inputMode;
  const wrap = el('div', { class: 'input-wrap' });
  if (iconName) {
    const fieldIcon = icon(iconName);
    fieldIcon.classList.add('field-icon');
    wrap.append(fieldIcon);
  }
  wrap.append(input);
  const field = el('div', { class: 'field' }, el('label', { htmlFor: id, text: label }), wrap);
  if (hint) field.append(el('p', { class: 'field-hint', text: hint }));
  return { field, input };
}

function infoRow(iconName, title, text) {
  return el(
    'div',
    { class: 'info-row' },
    icon(iconName),
    el('div', {}, el('strong', { text: title }), document.createTextNode(` ${text}`)),
  );
}

async function runDeviceSafetyCheck() {
  const box = document.getElementById('safety-check-results');
  if (!box) return;
  clearNode(box);
  const add = (kind, text) => box.append(el('div', { class: `safety-check ${kind}`, text }));
  const local = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(location.hostname);
  const secure = location.protocol === 'https:' || Boolean(globalThis.isSecureContext) || local;
  add(
    secure ? 'ok' : 'bad',
    secure
      ? 'Connection: the page uses HTTPS, so traffic is encrypted on the way to the server.'
      : 'Connection: the page does not use HTTPS. Do not sign in. Close this page.',
  );
  add(
    globalThis.crypto?.subtle ? 'ok' : 'bad',
    globalThis.crypto?.subtle
      ? 'Encryption tools: Web Crypto is available in this browser.'
      : 'Encryption tools: Web Crypto is not available. Do not use Cipher in this browser.',
  );
  add(
    window.top === window.self ? 'ok' : 'warn',
    window.top === window.self
      ? 'Window: Cipher runs in its own window, not inside another page.'
      : 'Window: Cipher is shown inside another page. This is unusual. Close it and open the server address directly.',
  );
  add(
    state.screen === 'app' ? 'ok' : 'warn',
    state.screen === 'app'
      ? 'Auto-lock: on. Cipher locks after 30 seconds without activity, and erases all data after 3 wrong passwords.'
      : 'Auto-lock: the vault is locked right now.',
  );
  if (navigator.permissions?.query) {
    for (const [name, label] of [
      ['microphone', 'Microphone'],
      ['camera', 'Camera'],
    ]) {
      try {
        const status = await navigator.permissions.query({ name });
        if (status.state === 'granted') {
          add(
            state.call ? 'ok' : 'warn',
            state.call
              ? `${label} permission: allowed for the current call. Cipher uses it only during calls and voice notes.`
              : `${label} permission: allowed in this browser. Cipher needs it only during calls and voice notes. Reset it in your browser site settings if you do not need it.`,
          );
        } else {
          add('ok', `${label} permission: ${status.state}. Cipher asks only when a call or voice note needs it.`);
        }
      } catch {
        /* this browser does not report this permission */
      }
    }
  }
  add(
    'warn',
    'Malware and spy apps: Cipher cannot see, scan, block, or remove other apps or programs on this device. A web page cannot do that. If you think a device has spyware, stop using Cipher on it until it is clean.',
  );
}

function openSafetyGuideModal() {
  const results = el('div', { class: 'safety-check-list', attrs: { id: 'safety-check-results' } });
  const checkBtn = el(
    'button',
    { class: 'btn btn-primary btn-xs', type: 'button' },
    icon('shield-check'),
    el('span', { text: 'Check this device' }),
  );
  checkBtn.addEventListener('click', () => void runDeviceSafetyCheck());
  const block = (title, ...children) => el('section', {}, el('h3', { text: title }), ...children);
  const p = (text) => el('p', { text });
  const ul = (...items) => el('ul', {}, ...items.map((text) => el('li', { text })));
  const guide = el(
    'div',
    { class: 'safety-guide' },
    block(
      '1. Use a strong password',
      p('Use a long password with letters, numbers, and symbols. Your password unlocks your vault on this device. Three wrong tries erase everything. There is no password reset.'),
      p('Do not reuse a password from another site. Do not share it in a chat.'),
    ),
    block(
      '2. Check your device for spy apps',
      p('Cipher cannot detect, block, or remove malware or spy apps. A web page can only see its own page. It cannot read the list of apps or programs on your device. If you think a device has spyware, stop using Cipher on it until it is clean.'),
      p('Use these steps to check a phone or computer:'),
      ul(
        'Install apps only from the official store or the official website of the maker.',
        'On Android, open Settings, then Security, and check Play Protect, device admin apps, and accessibility services.',
        'On Windows, run a full scan with Windows Security, and remove apps you do not know.',
        'Keep the operating system and browser updated. Use a screen lock with a PIN you do not share.',
        'Never type your Cipher password while a screen-sharing or remote-control session is active that you did not start.',
      ),
    ),
    block(
      '3. Run the device check',
      p('This check looks only at what Cipher can see in this browser: HTTPS, encryption support, window, auto-lock, and microphone and camera permission. It cannot find spy apps.'),
      el('div', { class: 'modal-actions' }, checkBtn),
      results,
    ),
    block(
      '4. Verify people before you trust them',
      p('Open a contact and compare the 60-digit safety number in person, or by a phone call you trust. If the numbers match, no one sits in the middle of the chat. If they change without a reason, stop and check.'),
    ),
    block(
      '5. What Cipher protects and what it does not',
      ul(
        'Protected: message text, files, and call audio between you and your contact, end to end.',
        'Visible to the server or host: who talks to whom, when, message sizes, and IP addresses.',
        'Visible to your contact: messages you send them. They can take a screenshot or use another device to record the screen or audio, and Cipher cannot detect that.',
        'Your device: anyone with your unlocked device, browser, or password can read your chats.',
        'Lost device or forgotten password: the account cannot be recovered.',
      ),
    ),
    block(
      '6. Calls and recording',
      p('Cipher asks the other person before anyone records a call inside this app. The other person gets an Allow / Deny request, and a warning stays on screen while recording is on. If they deny, recording does not start.'),
      p('Cipher cannot detect recording done outside this app, for example with another phone, a voice recorder, or screen recording software on the device. Do not say anything sensitive unless you trust the other side.'),
    ),
    block(
      '7. Files and links',
      p('Cipher blocks programs, scripts, archives, HTML files, and macro documents by default. This is a simple check, not antivirus. Do not turn on "Accept any files" unless you truly trust the sender. Open links only after you check where they go.'),
    ),
    block(
      '8. If something feels wrong',
      ul(
        'Press Lock now, or close the tab, to lock the vault at once.',
        'Block the contact in the chat.',
        'Open Settings, then Danger zone, to erase the account and all data.',
        'If your server or your Render or Neon account may be compromised, move to a new server and create a new account.',
      ),
    ),
  );
  openModal([modalHeader('How to use Cipher safely', 'Simple rules that protect you — and limits you should know.'), guide], 'safety-guide');
  resetIdle();
}

function blockInsecureConnection() {
  for (const node of document.querySelectorAll('.screen, #app-screen, #modal-root, #call-root, #lightbox-root')) {
    node.classList.add('hidden');
  }
  const card = el(
    'div',
    { class: 'insecure-card', attrs: { role: 'alert' } },
    icon('alert'),
    el('h1', { text: 'Cipher blocked this connection' }),
    el('p', {
      text: `This page is not using HTTPS (${location.origin}). Without HTTPS, other people on the network can read what you type and your password.`,
    }),
    el('p', {
      text: 'Open the HTTPS address of your Cipher server instead, for example https://cipherchat-dtlq.onrender.com. HTTP is allowed only on localhost for development.',
    }),
    el('p', { text: 'Cipher stopped here to protect you. Nothing was sent to the server.' }),
  );
  document.body.append(el('div', { class: 'insecure-block' }, card));
}

function watchContacts() {
  if (!state.vault || !state.wsReady) return;
  const ids = state.vault.contacts.filter((contact) => !contact.blocked).map((contact) => contact.id);
  sendWs({ type: 'watch', ids });
}

function openAddContactModal(prefill = '') {
  if (!state.vault) return;
  const errorBox = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const queryField = modalField({
    id: 'contact-email-input',
    label: 'Email or username',
    type: 'text',
    placeholder: 'their@email.com or @username',
    iconName: 'user',
    maxLength: 254,
    hint: 'They must already use Cipher. Enter their email, or their @username.',
  });
  if (typeof prefill === 'string' && prefill) queryField.input.value = prefill;
  const nameField = modalField({
    id: 'contact-name-input',
    label: 'Name (optional)',
    type: 'text',
    placeholder: 'How you want to see them',
    iconName: 'user',
    maxLength: 40,
  });
  const addBtn = el('button', { class: 'btn btn-primary', type: 'submit' }, el('span', { text: 'Start chat' }), icon('arrow-right'));
  const cancelBtn = el('button', { class: 'btn btn-secondary', type: 'button', text: 'Cancel', on: { click: closeModal } });
  const form = el('form', { class: 'modal-form', attrs: { novalidate: true } }, queryField.field, nameField.field, errorBox, el('div', { class: 'modal-actions' }, cancelBtn, addBtn));

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (addBtn.getAttribute('aria-busy') === 'true') return;
    hideError(errorBox);
    const rawQuery = queryField.input.value.trim();
    let query = null;
    if (rawQuery.startsWith('@')) {
      const username = normalizeUsername(rawQuery);
      if (username) query = { username };
    } else {
      const email = normalizeEmail(rawQuery);
      if (email) query = { email };
      else {
        const username = normalizeUsername(rawQuery);
        if (username) query = { username };
      }
    }
    if (!query) {
      showError(errorBox, 'Enter a valid email address or a username with 3 to 20 letters, numbers, or underscores.');
      queryField.input.focus();
      return;
    }
    setBusy(addBtn, true, 'Looking up keys…');
    try {
      const data = await apiFetch('/api/lookup', { method: 'POST', body: query });
      if (!state.vault) return;
      const publicBundle = normalizeBundle(data.publicBundle);
      if (data.id === state.vault.profile.id) {
        closeModal();
        openChat(data.id);
        toast('That is you — opening Saved messages.', 'info');
        return;
      }
      const existing = getContact(data.id);
      if (existing) {
        closeModal();
        openChat(existing.id);
        if (existing.blocked) toast('This contact is blocked. Unblock them to send messages.', 'warn');
        return;
      }
      const username = sanitizeDisplayName(data.username || '') || query.username || '';
      const chosenName = sanitizeDisplayName(nameField.input.value) || username || nameFromEmail(query.email || '');
      const contact = {
        id: data.id,
        email: query.email || null,
        username,
        name: chosenName,
        publicBundle,
        verified: false,
        blocked: false,
        request: false,
        addedAt: Date.now(),
      };
      state.vault.contacts.push(contact);
      persistVault();
      watchContacts();
      renderChatList();
      closeModal();
      openChat(contact.id);
      toast('Secure chat ready. Say hello.', 'success');
    } catch (error) {
      if (error.status === 404) {
        showError(errorBox, 'No Cipher account matches that email or username. Ask them to create one first.');
      } else if (error.status === 400) {
        showError(errorBox, 'Enter a valid email address or username.');
      } else if (error.network) {
        showError(errorBox, error.message);
      } else {
        showError(errorBox, 'Their encryption keys could not be verified. Try again.');
      }
    } finally {
      if (dom.modalRoot.firstChild) setBusy(addBtn, false, 'Start chat');
    }
  });

  openModal(
    [
      modalHeader(
        'New private chat',
        'Add someone by email or @username. Cipher looks up their public keys so only the two of you can read the conversation.',
      ),
      form,
    ],
    'add-contact',
  );
}

function cleanStatusValue(value) {
  return Array.from(
    String(value ?? '')
      .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '')
      .replace(/\s+/g, ' ')
      .trim(),
  )
    .slice(0, 80)
    .join('');
}

function contactStatusLine(chat) {
  if (!chat) return '';
  if (chat.self) return 'Only on this device';
  if (chat.statusVisible === false) return 'Status is hidden from you.';
  const parts = [];
  if (state.online.has(chat.id)) parts.push('Online now');
  else if (chat.statusCheckedAt) parts.push('Offline');
  if (chat.statusText) parts.push(`“${chat.statusText}”`);
  if (!parts.length) return 'Status not checked yet. Select Check status.';
  if (chat.statusCheckedAt) parts.push(`Checked ${formatTime(chat.statusCheckedAt)}`);
  return parts.join(' · ');
}

async function checkFriendStatus(chatId, resultEl = null, button = null) {
  if (!state.vault) return;
  const contact = getContact(chatId);
  if (!contact) return;
  if (button?.getAttribute('aria-busy') === 'true') return;
  setBusy(button, true, 'Checking…');
  try {
    const data = await apiFetch(`/api/users/${encodeURIComponent(chatId)}/profile`);
    if (!state.vault) return;
    const current = getContact(chatId);
    if (!current) return;
    current.avatar = avatarImageSrc(data.avatar) || '';
    current.statusVisible = data.statusVisible !== false;
    current.statusText = current.statusVisible ? cleanStatusValue(data.statusText) : '';
    current.statusCheckedAt = Number(data.checkedAt) || Date.now();
    if (current.statusVisible && data.statusMedia && typeof data.statusMedia.data === 'string') {
      state.friendStatusMedia.set(chatId, data.statusMedia);
    } else {
      state.friendStatusMedia.delete(chatId);
    }
    if (current.statusVisible && data.online) state.online.add(chatId);
    else state.online.delete(chatId);
    persistVault();
    renderChatList();
    if (state.activeChatId === chatId) renderChatView(false);
    if (resultEl) resultEl.textContent = contactStatusLine(current);
    const summary = current.statusVisible
      ? `${current.name} is ${data.online ? 'online' : 'offline'}${current.statusText ? ` · ${current.statusText}` : ''}`
      : `${current.name} does not share status with you`;
    toast(summary, 'info', 3600);
  } catch (error) {
    if (resultEl) resultEl.textContent = 'Could not check status.';
    toast(error.message || 'Could not check status.', 'error');
  } finally {
    setBusy(button, false, 'Check status');
  }
}

function openContactModal() {
  if (!state.vault) return;
  const chat = getChatInfo(state.activeChatId);
  if (!chat) return;
  if (chat.group) {
    openGroupInfoModal(chat);
    return;
  }

  const codeEl = el('div', { class: 'safety-code', text: 'Calculating…' });
  const chip = el(
    'span',
    { class: `verified-chip${chat.verified || chat.self ? '' : ' unverified'}` },
    icon(chat.verified || chat.self ? 'shield-check' : 'clock'),
    el('span', { text: chat.self ? 'Local only' : chat.verified ? 'Verified' : 'Not verified yet' }),
  );

  const contactLine = chat.self
    ? 'Only on this device'
    : [chat.username ? `@${chat.username}` : '', chat.email || ''].filter(Boolean).join(' · ') ||
      (chat.request ? 'New message request' : 'Added from a message request');
  const content = [
    modalHeader('Contact info'),
    el(
      'div',
      { class: 'contact-hero' },
      avatarEl(chat.name, chat.id, 'avatar-lg', {
        self: chat.self,
        email: chat.email || '',
        avatar: chat.self ? state.vault.profile.avatar : chat.avatar,
      }),
      el('h2', { text: chat.name }),
      el('p', { class: 'peer-email', text: contactLine }),
      chip,
    ),
  ];

  if (!chat.self) {
    const statusResult = el('p', { class: 'field-hint friend-status-line', id: 'friend-status-result', text: contactStatusLine(chat) });
    const checkBtn = el(
      'button',
      { class: 'btn btn-secondary btn-xs', type: 'button' },
      icon('refresh'),
      el('span', { text: 'Check status' }),
    );
    const friendMediaBox = el('div', { class: 'friend-status-media' });
    const paintFriendMedia = () => {
      clearNode(friendMediaBox);
      const node = statusMediaNode(state.friendStatusMedia.get(chat.id));
      if (node) friendMediaBox.append(node);
    };
    paintFriendMedia();
    checkBtn.addEventListener('click', async () => {
      await checkFriendStatus(chat.id, statusResult, checkBtn);
      paintFriendMedia();
    });
    content.push(
      el(
        'div',
        { class: 'friend-status-box' },
        el('div', { class: 'safety-label' }, icon('user'), el('span', { text: 'Friend status' })),
        statusResult,
        friendMediaBox,
        el('div', { class: 'friend-status-actions' }, checkBtn),
      ),
      el(
        'div',
        { class: 'safety-box' },
        el('div', { class: 'safety-label' }, icon('shield-check'), el('span', { text: 'Safety number' })),
        codeEl,
        el('p', {
          class: 'safety-help',
          text: 'Compare these 60 digits with your contact in person or in a call you trust. If they match, nobody is intercepting this chat — not even the server.',
        }),
      ),
    );
  }

  const rows = el('div', { class: 'info-rows' });
  rows.append(
    infoRow('lock', 'End-to-end encrypted', `Only you and ${chat.self ? 'this device' : chat.name} can read these messages.`),
    infoRow('clock', 'Disappears in 1 hour', 'Messages and files are deleted on this device and on the relay 60 minutes after sending.'),
  );
  if (!chat.self) rows.append(infoRow('key', 'Keys stay on device', 'Private keys never leave the browser that created them.'));
  content.push(rows);

  const actions = el('div', { class: 'modal-actions' });
  if (!chat.self) {
    const verifyBtn = el(
      'button',
      { class: 'btn btn-secondary', type: 'button' },
      icon('shield-check'),
      el('span', { text: chat.verified ? 'Remove verification' : 'Mark as verified' }),
    );
    verifyBtn.addEventListener('click', () => {
      const contact = getContact(chat.id);
      if (!contact) return;
      contact.verified = !contact.verified;
      persistVault();
      renderChatList();
      renderChatView(false);
      openContactModal();
      toast(contact.verified ? 'Contact marked as verified.' : 'Verification removed.', contact.verified ? 'success' : 'info');
    });
    const blockBtn = el(
      'button',
      { class: `btn ${chat.blocked ? 'btn-secondary' : 'btn-danger'}`, type: 'button' },
      icon('ban'),
      el('span', { text: chat.blocked ? 'Unblock' : 'Block' }),
    );
    blockBtn.addEventListener('click', () => {
      if (chat.blocked) unblockContact(chat.id, true);
      else blockContact(chat.id, true);
    });
    actions.append(verifyBtn, blockBtn);
  }
  const storageBtn = el('button', { class: 'btn btn-secondary', type: 'button' }, icon('file'), el('span', { text: 'Chat storage' }));
  storageBtn.addEventListener('click', () => openChatStorageModal(chat.id));
  const exportBtn = el('button', { class: 'btn btn-secondary', type: 'button' }, icon('download'), el('span', { text: 'Export chat' }));
  exportBtn.disabled = !vaultSettings().allowExports;
  exportBtn.title = exportBtn.disabled
    ? 'Exports are off. Turn them on in Settings, under Advanced chat privacy.'
    : 'Export this chat as a plain-text file';
  exportBtn.addEventListener('click', () => exportChatText(chat.id));
  actions.append(storageBtn, exportBtn);
  actions.append(el('button', { class: 'btn btn-secondary', type: 'button', text: 'Close', on: { click: closeModal } }));
  content.push(actions);

  openModal(content, 'contact');
  const token = state.modalToken;
  if (!chat.self) {
    computeSafetyNumber(state.vault.profile.id, state.vault.identity.publicBundle, chat.id, chat.publicBundle)
      .then((code) => {
        if (state.modalToken === token && state.modalKind === 'contact') codeEl.textContent = code;
      })
      .catch(() => {
        if (state.modalToken === token) codeEl.textContent = 'Could not calculate the safety number.';
      });
  }
}

function blockContact(id, closeAfter = false) {
  const contact = getContact(id);
  if (!contact) return;
  contact.blocked = true;
  contact.request = false;
  state.online.delete(id);
  persistVault();
  watchContacts();
  renderChatList();
  if (state.activeChatId === id) renderChatView(false);
  if (closeAfter) closeModal();
  toast('Contact blocked. New messages from them are ignored.', 'info');
}

function unblockContact(id, closeAfter = false) {
  const contact = getContact(id);
  if (!contact) return;
  contact.blocked = false;
  persistVault();
  watchContacts();
  renderChatList();
  if (state.activeChatId === id) renderChatView(false);
  if (closeAfter) closeModal();
  toast('Contact unblocked. You can message again.', 'success');
}

function acceptRequest() {
  const contact = getContact(state.activeChatId);
  if (!contact || !contact.request) return;
  contact.request = false;
  persistVault();
  watchContacts();
  renderChatList();
  renderChatView(false);
  toast('Contact accepted. You can reply now.', 'success');
  resetIdle();
}

function openConfirmEraseModal() {
  const cancelBtn = el('button', { class: 'btn btn-secondary', type: 'button', text: 'Cancel', on: { click: closeModal } });
  const eraseBtn = el('button', { class: 'btn btn-danger', type: 'button' }, icon('trash'), el('span', { text: 'Erase everything' }));
  eraseBtn.addEventListener('click', () => {
    closeModal();
    void wipeEverything('user_request');
  });
  openModal(
    [
      modalHeader('Erase everything?'),
      el(
        'p',
        { class: 'confirm-copy' },
        'This deletes ',
        el('strong', { text: 'all chats, keys, local data, and your account on the server' }),
        '. It cannot be undone. There is no backup and no password reset.',
      ),
      el('div', { class: 'modal-actions' }, cancelBtn, eraseBtn),
    ],
    'confirm-erase',
  );
}

function proxyRulesField({ id, label, placeholder, value, hint }) {
  const input = el('textarea', {
    id,
    placeholder,
    rows: 3,
    maxLength: 4000,
    attrs: { spellcheck: 'false', autocapitalize: 'none' },
  });
  input.value = value || '';
  const field = el('div', { class: 'field' }, el('label', { htmlFor: id, text: label }), input);
  if (hint) field.append(el('p', { class: 'field-hint', text: hint }));
  return { field, input };
}

async function makeAvatarData(file) {
  if (!file || !String(file.type || '').startsWith('image/')) {
    throw new Error('Choose a PNG, JPEG, or WebP image.');
  }
  if (file.size > 12 * 1024 * 1024) throw new Error('Choose an image smaller than 12 MB.');
  let source = null;
  let width = 0;
  let height = 0;
  if (typeof createImageBitmap === 'function') {
    try {
      source = await createImageBitmap(file);
      width = source.width;
      height = source.height;
    } catch {
      source = null;
    }
  }
  if (!source) {
    source = await new Promise((resolve, reject) => {
      const img = new Image();
      const url = URL.createObjectURL(file);
      img.onload = () => {
        URL.revokeObjectURL(url);
        resolve(img);
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        reject(new Error('This image could not be read.'));
      };
      img.src = url;
    });
    width = source.naturalWidth || source.width;
    height = source.naturalHeight || source.height;
  }
  if (!width || !height) throw new Error('This image could not be read.');
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('This browser cannot resize the picture.');
  const side = Math.min(width, height);
  const sx = (width - side) / 2;
  const sy = (height - side) / 2;
  ctx.fillStyle = '#111b21';
  ctx.fillRect(0, 0, size, size);
  ctx.drawImage(source, sx, sy, side, side, 0, 0, size, size);
  if (typeof source.close === 'function') source.close();
  for (const quality of [0.82, 0.68, 0.55, 0.4]) {
    const data = canvas.toDataURL('image/jpeg', quality);
    if (data.length <= 29000) return data;
  }
  throw new Error('This picture is too complex. Choose a smaller or simpler image.');
}

function openSettingsModal() {
  if (!state.vault) return;
  const profile = state.vault.profile;
  const username = profile.username || profile.name || nameFromEmail(profile.email);
  let pendingAvatar = avatarImageSrc(profile.avatar) || '';

  const profilePic = avatarEl(username, profile.id, 'avatar-lg', {
    self: true,
    avatar: pendingAvatar,
    email: profile.email,
  });
  const picInput = el('input', {
    type: 'file',
    accept: 'image/png,image/jpeg,image/webp',
    class: 'visually-hidden',
    attrs: { 'aria-hidden': 'true', tabindex: '-1' },
  });
  const profileError = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const uploadPicBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('upload'), el('span', { text: 'Upload picture' }));
  uploadPicBtn.addEventListener('click', () => picInput.click());
  const removePicBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('trash'), el('span', { text: 'Remove picture' }));
  removePicBtn.addEventListener('click', () => {
    pendingAvatar = '';
    paintAvatar(profilePic, username, profile.id, { size: 'avatar-lg', self: true, avatar: '', email: profile.email });
    hideError(profileError);
  });
  picInput.addEventListener('change', async () => {
    const file = picInput.files?.[0];
    picInput.value = '';
    if (!file) return;
    hideError(profileError);
    try {
      pendingAvatar = await makeAvatarData(file);
      if (!state.vault) return;
      paintAvatar(profilePic, username, profile.id, { size: 'avatar-lg', self: true, avatar: pendingAvatar, email: profile.email });
      toast('Picture ready. Select Save profile to keep it.', 'info', 3000);
    } catch (error) {
      showError(profileError, error.message || 'This image could not be used.');
    }
  });
  const pictureRow = el(
    'div', { class: 'profile-picture-row' },
    profilePic,
    el(
      'div', { class: 'profile-picture-text' },
      el('strong', { text: 'Profile picture' }),
      el('p', { class: 'field-hint', text: 'A square picture is cropped and shrunk to 128 pixels on this device before it is saved.' }),
      el('div', { class: 'profile-picture-actions' }, uploadPicBtn, removePicBtn, picInput),
    ),
  );

  const statusInput = el('input', {
    id: 'settings-status-input',
    type: 'text',
    placeholder: 'e.g. On a break',
    maxLength: 80,
    autocomplete: 'off',
    value: cleanStatusValue(profile.statusText || ''),
  });
  const statusField = el(
    'div', { class: 'field' },
    el('label', { htmlFor: 'settings-status-input', text: 'Status text' }),
    statusInput,
    el('p', { class: 'field-hint', text: 'Up to 80 characters. Contacts can see this when they check your status.' }),
  );

  const privacySelect = el('select', { id: 'settings-status-privacy' });
  for (const [value, label] of [
    ['everyone', 'Everyone on Cipher'],
    ['selected', 'Only contacts I choose'],
    ['nobody', 'Nobody'],
  ]) {
    privacySelect.append(el('option', { value, text: label }));
  }
  privacySelect.value = ['everyone', 'selected', 'nobody'].includes(profile.statusPrivacy) ? profile.statusPrivacy : 'everyone';
  const allowedNow = new Set(Array.isArray(profile.statusAllowed) ? profile.statusAllowed : []);
  const allowedBox = el('div', { class: 'status-contacts-box' });
  if (state.vault.contacts.length === 0) {
    allowedBox.append(el('p', { class: 'field-hint', text: 'Add contacts first, then choose who can see your status.' }));
  } else {
    for (const contact of state.vault.contacts) {
      const box = el('input', { type: 'checkbox', value: contact.id });
      box.checked = allowedNow.has(contact.id);
      allowedBox.append(
        el(
          'label',
          { class: 'check-row' },
          box,
          el('span', { text: `${contact.name}${contact.username ? ` (@${contact.username})` : ''}` }),
        ),
      );
    }
  }
  const syncAllowedBox = () => allowedBox.classList.toggle('hidden', privacySelect.value !== 'selected');
  privacySelect.addEventListener('change', syncAllowedBox);
  syncAllowedBox();
  const privacyField = el(
    'div', { class: 'field' },
    el('label', { htmlFor: 'settings-status-privacy', text: 'Who can see your status' }),
    privacySelect,
    el('p', {
      class: 'field-hint',
      text: 'Status includes online now and your status text. This is checked by the server. Other people still see your profile picture and username.',
    }),
  );

  let pendingStatusMedia; // undefined: keep server value, null: remove, object: set
  const statusMediaPreview = el('div', { class: 'status-media-preview' });
  const statusMediaCaption = el('input', { id: 'settings-status-caption', type: 'text', maxLength: 100, placeholder: 'Caption (optional)', autocomplete: 'off' });
  const statusMediaInput = el('input', {
    type: 'file',
    accept: 'image/png,image/jpeg,image/webp,video/mp4,video/webm',
    class: 'visually-hidden',
    attrs: { 'aria-hidden': 'true', tabindex: '-1' },
  });
  const statusError = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const pickStatusBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('camera'), el('span', { text: 'Choose photo or video' }));
  pickStatusBtn.addEventListener('click', () => statusMediaInput.click());
  const removeStatusBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('trash'), el('span', { text: 'Remove status' }));
  removeStatusBtn.addEventListener('click', () => {
    pendingStatusMedia = null;
    clearNode(statusMediaPreview);
    statusMediaPreview.append(el('p', { class: 'field-hint', text: 'Status media will be removed when you select Save profile.' }));
    hideError(statusError);
  });
  const paintStatusMedia = () => {
    clearNode(statusMediaPreview);
    const media = pendingStatusMedia === undefined ? state.ownStatusMedia : pendingStatusMedia;
    if (!media) {
      statusMediaPreview.append(el('p', { class: 'field-hint', text: 'No photo or video status yet.' }));
      return;
    }
    const node = statusMediaNode(media);
    if (node) statusMediaPreview.append(node);
  };
  const loadOwnStatus = async () => {
    try {
      if (!state.session?.token) return;
      const data = await apiFetch('/api/profile', { token: state.session.token });
      state.ownStatusMedia = data?.statusMedia || null;
      if (pendingStatusMedia === undefined) paintStatusMedia();
    } catch {
      /* ignore */
    }
  };
  statusMediaInput.addEventListener('change', async () => {
    const file = statusMediaInput.files?.[0];
    statusMediaInput.value = '';
    if (!file) return;
    hideError(statusError);
    try {
      const media = await prepareStatusMedia(file);
      pendingStatusMedia = media;
      statusMediaCaption.value = media.caption || '';
      paintStatusMedia();
      toast('Status media ready. Select Save profile to post it.', 'info', 3000);
    } catch (error) {
      showError(statusError, error.message || 'This file could not be used.');
    }
  });
  statusMediaCaption.addEventListener('input', () => {
    const media = pendingStatusMedia === undefined ? state.ownStatusMedia : pendingStatusMedia;
    if (!media) return;
    const next = { ...media, caption: statusMediaCaption.value };
    state.ownStatusMedia = next;
    pendingStatusMedia = next;
  });
  paintStatusMedia();
  void loadOwnStatus();
  const statusMediaField = el(
    'div',
    { class: 'field' },
    el('label', { text: 'Photo or video status (24 hours)' }),
    statusMediaPreview,
    el('div', { class: 'profile-picture-actions' }, pickStatusBtn, removeStatusBtn, statusMediaInput),
    el('label', { htmlFor: 'settings-status-caption', text: 'Caption' }),
    statusMediaCaption,
    el('p', {
      class: 'field-hint',
      text: 'Photo or video status expires 24 hours after posting. People who can see your status can open it. The server stores this media so contacts can load it — it is not end-to-end encrypted.',
    }),
    statusError,
  );

  const saveProfileBtn = el('button', { class: 'btn btn-primary btn-xs', type: 'submit' }, icon('check'), el('span', { text: 'Save profile' }));
  const profileForm = el(
    'form',
    { class: 'modal-form profile-form', attrs: { novalidate: true } },
    pictureRow,
    statusField,
    statusMediaField,
    privacyField,
    allowedBox,
    profileError,
    el('div', { class: 'modal-actions' }, saveProfileBtn),
  );
  profileForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (saveProfileBtn.getAttribute('aria-busy') === 'true') return;
    hideError(profileError);
    setBusy(saveProfileBtn, true, 'Saving…');
    try {
      const statusAllowed = [...allowedBox.querySelectorAll('input[type="checkbox"]:checked')].map((input) => input.value);
      const data = await apiFetch('/api/profile', {
        method: 'POST',
        body: {
          avatar: pendingAvatar,
          statusText: statusInput.value,
          statusPrivacy: privacySelect.value,
          statusAllowed,
          ...(pendingStatusMedia !== undefined ? { statusMedia: pendingStatusMedia } : {}),
        },
      });
      if (!state.vault) return;
      const p = state.vault.profile;
      p.avatar = avatarImageSrc(data.avatar) || '';
      p.statusText = cleanStatusValue(data.statusText);
      p.statusPrivacy = ['everyone', 'selected', 'nobody'].includes(data.statusPrivacy) ? data.statusPrivacy : 'everyone';
      p.statusAllowed = Array.isArray(data.statusAllowed) ? data.statusAllowed : [];
      if (data.statusMedia !== undefined) state.ownStatusMedia = data.statusMedia || null;
      await persistVault();
      renderProfile();
      renderChatList();
      if (state.activeChatId) renderChatView(false);
      closeModal();
      toast('Profile saved. Contacts will see the change when they check your status.', 'success');
    } catch (error) {
      showError(profileError, error.message || 'Profile could not be saved. Try again.');
      setBusy(saveProfileBtn, false, 'Save profile');
    }
  });

  const profileRows = el(
    'div',
    { class: 'info-rows' },
    infoRow('user', 'Username', `@${username} — public and permanent. Contacts can find you by this username or email.`),
    infoRow('mail', 'Email', profile.email),
  );
  const profileSection = el(
    'div',
    { class: 'settings-section' },
    el('div', { class: 'settings-title', text: 'Profile' }),
    profileForm,
    profileRows,
  );

  const currentRecord = getProxyRecord();
  const currentProxy = currentRecord?.allowed ? currentRecord.url : '';
  const currentLocation = currentRecord?.location || '';
  const currentProxyLabel = currentProxy
    ? `Proxy ${currentProxy}${currentLocation ? ` (${countryName(currentLocation)})` : ' (location not reported)'}`
    : 'Direct';
  const proxyError = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const proxyField = modalField({
    id: 'settings-proxy-input',
    label: 'Proxy address',
    type: 'url',
    placeholder: 'https://proxy.example.com',
    iconName: 'globe',
    maxLength: 300,
    value: currentProxy || '',
    hint: 'Optional. Use an HTTPS proxy you trust. HTTP is allowed only for localhost.',
  });
  proxyField.input.addEventListener('input', () => hideError(proxyError));
  const proxyState = el('p', {
    class: 'field-hint',
    text: `Current route: ${currentProxyLabel}`,
  });
  const saveProxyBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'submit' }, icon('globe'), el('span', { text: 'Save proxy' }));
  const useDirect = () => {
    if (!getProxyUrl()) {
      closeModal();
      return;
    }
    storageRemove(PROXY_KEY);
    closeModal();
    toast('Direct connection restored.', 'info');
    restartConnectionForProxy();
  };
  const directBtn = el(
    'button',
    { class: 'btn btn-secondary btn-xs', type: 'button', disabled: !currentProxy, on: { click: useDirect } },
    icon('refresh'),
    el('span', { text: 'Use direct' }),
  );
  const proxyNote = el('p', {
    class: 'field-hint',
    text: 'The proxy carries sign-in, contact lookup, messages, and call setup. This page still loads from Cipher. Calls connect directly between peers. Use only a proxy you trust: it can see your IP address, connection data, and login request. A proxy location is reported by the proxy and can be wrong.',
  });
  const proxyForm = el(
    'form',
    { class: 'modal-form', attrs: { novalidate: true } },
    proxyField.field,
    proxyError,
    proxyState,
    el('div', { class: 'modal-actions' }, directBtn, saveProxyBtn),
    proxyNote,
  );
  proxyForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (saveProxyBtn.getAttribute('aria-busy') === 'true') return;
    hideError(proxyError);
    const raw = proxyField.input.value.trim();
    if (!raw) {
      showError(proxyError, 'Enter a proxy address, or choose Use direct.');
      proxyField.input.focus();
      return;
    }
    const normalized = normalizeProxyUrl(raw);
    if (!normalized) {
      showError(proxyError, 'Enter an HTTPS proxy address like https://proxy.example.com. HTTP is allowed only for localhost.');
      proxyField.input.focus();
      return;
    }
    const hostCheck = evaluateProxyHost(normalized, readProxyRules());
    if (!hostCheck.allowed) {
      showError(proxyError, hostCheck.reason);
      proxyField.input.focus();
      return;
    }
    setBusy(saveProxyBtn, true, 'Checking proxy…');
    let ok = false;
    let foundLocation = '';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const response = await fetch(`${normalized}/api/health`, {
        method: 'GET',
        mode: 'cors',
        cache: 'no-store',
        signal: controller.signal,
      });
      const data = await response.json().catch(() => null);
      ok = response.ok && data?.ok === true;
      if (ok) foundLocation = proxyLocationFromResponse(response, data);
    } catch {
      ok = false;
    }
    clearTimeout(timer);
    if (!state.vault) return;
    setBusy(saveProxyBtn, false, 'Save proxy');
    if (!ok) {
      showError(proxyError, 'The proxy did not answer as a Cipher proxy. Check the address and try again.');
      return;
    }
    const locationCheck = evaluateProxyLocation(foundLocation, readProxyRules());
    if (!locationCheck.allowed) {
      showError(proxyError, locationCheck.reason);
      return;
    }
    storageSet(PROXY_KEY, JSON.stringify({ v: 1, url: normalized, location: foundLocation }));
    closeModal();
    toast(
      foundLocation
        ? `Proxy saved (${countryName(foundLocation)}). Reconnecting through it…`
        : 'Proxy saved. Reconnecting through it…',
      'success',
    );
    restartConnectionForProxy();
  });

  const turnConfig = readTurnConfig();
  const turnError = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const turnUrlsField = proxyRulesField({
    id: 'settings-turn-urls',
    label: 'Call relay addresses (STUN / TURN)',
    placeholder: 'turn:turn.example.com:3478\nturns:turn.example.com:5349\nstun:stun.example.com:3478',
    value: turnConfig.urls.join('\n'),
    hint: 'Optional. One address per line. Use turn: or turns: for a relay that forwards call audio when a direct connection is blocked. stun: only helps find a direct route. Use a relay you trust: it can see your IP address and when you call, but call audio stays encrypted end to end.',
  });
  const turnUserField = modalField({
    id: 'settings-turn-username',
    label: 'TURN username',
    maxLength: 256,
    value: turnConfig.username,
    hint: 'Only needed when your TURN relay asks for a login.',
  });
  const turnCredentialField = modalField({
    id: 'settings-turn-credential',
    label: 'TURN password',
    type: 'password',
    maxLength: 256,
    value: turnConfig.credential,
    hint: 'Saved only in this browser and sent only to your TURN relay.',
  });
  for (const input of [turnUrlsField.input, turnUserField.input, turnCredentialField.input]) {
    input.addEventListener('input', () => hideError(turnError));
  }
  const saveTurnBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'submit' }, icon('globe'), el('span', { text: 'Save call relay' }));
  const clearTurnBtn = el(
    'button',
    {
      class: 'btn btn-secondary btn-xs',
      type: 'button',
      disabled: !turnConfig.urls.length && !turnConfig.username && !turnConfig.credential,
      on: {
        click: () => {
          storageRemove(TURN_KEY);
          closeModal();
          toast('Call relay settings removed. Calls use direct connections only.', 'info');
        },
      },
    },
    icon('refresh'),
    el('span', { text: 'Clear' }),
  );
  const turnForm = el(
    'form',
    { class: 'modal-form', attrs: { novalidate: true } },
    el('div', { class: 'proxy-rules-head' }, icon('phone'), el('span', { text: 'Call relay (STUN / TURN)' })),
    el('p', { class: 'field-hint', text: 'Changes apply to your next call. Without a relay, calls use direct connections only.' }),
    turnUrlsField.field,
    turnUserField.field,
    turnCredentialField.field,
    turnError,
    el('div', { class: 'modal-actions' }, clearTurnBtn, saveTurnBtn),
  );
  turnForm.addEventListener('submit', (event) => {
    event.preventDefault();
    hideError(turnError);
    const rawLines = turnUrlsField.input.value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const urls = [...new Set(rawLines)];
    const bad = urls.find((line) => !isValidIceUrl(line));
    if (bad) {
      showError(turnError, `Use addresses that start with stun:, stuns:, turn:, or turns:. Check: ${bad}`);
      turnUrlsField.input.focus();
      return;
    }
    if (urls.length > 12) {
      showError(turnError, 'Add 12 relay addresses or fewer.');
      turnUrlsField.input.focus();
      return;
    }
    const username = turnUserField.input.value.trim();
    const credential = turnCredentialField.input.value;
    if ((username && !credential) || (!username && credential)) {
      showError(turnError, 'Enter both the TURN username and the TURN password, or leave both empty.');
      return;
    }
    if (!urls.length && (username || credential)) {
      showError(turnError, 'Add a TURN address before you add a username or password.');
      return;
    }
    if (urls.length || username || credential) {
      storageSet(TURN_KEY, JSON.stringify({ urls, username, credential }));
    } else {
      storageRemove(TURN_KEY);
    }
    closeModal();
    toast(urls.length ? 'Call relay saved. New calls will use it.' : 'Call relay cleared. Calls use direct connections only.', 'success');
  });

  const currentRules = readProxyRules();
  const rulesError = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const whitelistField = proxyRulesField({
    id: 'settings-proxy-whitelist',
    label: 'Allowed proxies (whitelist)',
    placeholder: 'proxy.example.com\n*.trusted.example',
    value: currentRules.whitelist.join('\n'),
    hint: 'One host per line, or a subdomain pattern like *.example.com. When this list has entries, only these proxies are allowed.',
  });
  const bannedField = proxyRulesField({
    id: 'settings-proxy-ban',
    label: 'Banned proxies',
    placeholder: 'bad-proxy.example\n*.untrusted.example',
    value: currentRules.banned.join('\n'),
    hint: 'One host per line, or a subdomain pattern like *.example.com. Banned proxies are always refused, even if they are whitelisted.',
  });
  const locationsSelect = el('select', {
    id: 'settings-proxy-locations',
    multiple: true,
    size: 6,
    attrs: { 'aria-label': 'Banned locations' },
  });
  for (const country of COUNTRIES) {
    const option = el('option', { value: country.code, text: country.name });
    option.selected = currentRules.bannedLocations.includes(country.code);
    locationsSelect.append(option);
  }
  const locationsField = el(
    'div',
    { class: 'field' },
    el('label', { htmlFor: 'settings-proxy-locations', text: 'Banned locations' }),
    locationsSelect,
    el('p', {
      class: 'field-hint',
      text: 'Select one or more countries. Hold Ctrl or Command to select more than one. Cipher blocks proxies that report a banned location.',
    }),
  );
  const blockUnknownInput = el('input', { id: 'settings-proxy-block-unknown', type: 'checkbox' });
  blockUnknownInput.checked = currentRules.blockUnknownLocation;
  const blockUnknownRow = el(
    'label',
    { class: 'check-row', htmlFor: 'settings-proxy-block-unknown' },
    blockUnknownInput,
    el('span', { text: 'Also block proxies that do not report a location' }),
  );
  for (const input of [whitelistField.input, bannedField.input]) {
    input.addEventListener('input', () => hideError(rulesError));
  }
  locationsSelect.addEventListener('change', () => hideError(rulesError));
  const saveRulesBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'submit' }, icon('shield'), el('span', { text: 'Save proxy rules' }));
  const rulesForm = el(
    'form',
    { class: 'modal-form proxy-rules-form', attrs: { novalidate: true } },
    el('div', { class: 'proxy-rules-head' }, icon('shield'), el('span', { text: 'Proxy rules' })),
    el('p', { class: 'field-hint', text: 'Rules apply only in this browser. They are checked when you save or load a proxy.' }),
    whitelistField.field,
    bannedField.field,
    locationsField,
    blockUnknownRow,
    rulesError,
    el('div', { class: 'modal-actions' }, saveRulesBtn),
  );
  rulesForm.addEventListener('submit', (event) => {
    event.preventDefault();
    hideError(rulesError);
    const whitelist = parseProxyPatterns(whitelistField.input.value);
    const banned = parseProxyPatterns(bannedField.input.value);
    const invalid = [...whitelist.invalid, ...banned.invalid];
    if (invalid.length > 0) {
      showError(rulesError, `Use host names like proxy.example.com or *.example.com. Check: ${invalid[0]}`);
      return;
    }
    const bannedLocations = [...locationsSelect.selectedOptions].map((option) => option.value).filter(Boolean);
    writeProxyRules({
      whitelist: whitelist.patterns,
      banned: banned.patterns,
      bannedLocations,
      blockUnknownLocation: blockUnknownInput.checked,
    });
    const record = getProxyRecord();
    if (record && !record.allowed) {
      storageRemove(PROXY_KEY);
      closeModal();
      toast('Proxy rules saved. Your current proxy is blocked, so Cipher switched to a direct connection.', 'warn', 5600);
      restartConnectionForProxy();
      return;
    }
    closeModal();
    toast('Proxy rules saved.', 'success');
  });
  const networkSection = el(
    'div',
    { class: 'settings-section' },
    el('div', { class: 'settings-title' }, icon('globe'), el('span', { text: 'Network & privacy' })),
    proxyForm,
    turnForm,
    rulesForm,
  );
  const changeNativeServer = window.CipherAndroid?.changeServer
    ? () => window.CipherAndroid.changeServer()
    : window.cipherDesktop?.changeServer
      ? () => window.cipherDesktop.changeServer()
      : null;
  if (changeNativeServer) {
    const changeServerBtn = el(
      'button',
      { class: 'btn btn-secondary btn-xs', type: 'button' },
      icon('refresh'),
      el('span', { text: 'Change server' }),
    );
    changeServerBtn.addEventListener('click', () => {
      closeModal();
      changeNativeServer();
    });
    networkSection.append(
      el('div', { class: 'field' },
        infoRow('globe', 'App server', `This app connects to ${location.origin}. Change the address to use another Cipher server.`),
        el('div', { class: 'modal-actions' }, changeServerBtn),
      ),
    );
  }

  const anyFilesInput = el('input', { id: 'settings-accept-any', type: 'checkbox' });
  anyFilesInput.checked = state.acceptAnyFiles;
  anyFilesInput.addEventListener('change', () => {
    state.acceptAnyFiles = anyFilesInput.checked;
    if (state.acceptAnyFiles) storageSet(ANY_FILES_KEY, '1');
    else storageRemove(ANY_FILES_KEY);
    updateViewOnceUI();
    toast(
      state.acceptAnyFiles
        ? 'Accept any files is on. Blocked file types can now be sent and received, without a type check.'
        : 'Accept any files is off. File type checks are on.',
      state.acceptAnyFiles ? 'warn' : 'info',
      4200,
    );
  });
  const filesSection = el(
    'div',
    { class: 'settings-section' },
    el('div', { class: 'settings-title' }, icon('file'), el('span', { text: 'Files & media' })),
    el(
      'label',
      { class: 'check-row', htmlFor: 'settings-accept-any' },
      anyFilesInput,
      el('span', { text: 'Accept any files' }),
    ),
    el('p', {
      class: 'field-hint',
      text: 'Off by default. When on, blocked types such as programs, scripts, archives, HTML, and macro documents can be sent and received without a type check, up to 4 MB. The EICAR test virus, empty files, and oversized files are still refused. Both people need this option on. Only accept files from people you trust.',
    }),
    infoRow('mic', 'Voice notes and short videos', `Hold a voice note up to 5 minutes. Send photos, videos, and other files up to ${formatBytes(MAX_FILE_BYTES)}.`),
    infoRow('eye', 'View once', 'Turn on View once before you send a photo or voice note. The other person can open it one time. Then it is removed from their copy.'),
  );

  const exportInput = el('input', { id: 'settings-allow-exports', type: 'checkbox' });
  exportInput.checked = vaultSettings().allowExports;
  exportInput.addEventListener('change', () => {
    vaultSettings().allowExports = exportInput.checked;
    persistVault();
    toast(
      exportInput.checked ? 'Chat exports are on.' : 'Chat exports are off. Export buttons are disabled.',
      'info',
      3600,
    );
  });
  const privacySection = el(
    'div',
    { class: 'settings-section' },
    el('div', { class: 'settings-title' }, icon('lock'), el('span', { text: 'Advanced chat privacy' })),
    el('label', { class: 'check-row', htmlFor: 'settings-allow-exports' }, exportInput, el('span', { text: 'Allow chat exports' })),
    el('p', {
      class: 'field-hint',
      text: 'When off, Cipher does not let you export chats as files on this device. Auto-downloads are always off, and Cipher never sends chats to AI services.',
    }),
    infoRow('edit', 'Formatting', 'In messages, **text** makes bold, *text* makes italics, and ~~text~~ makes strikethrough.'),
    infoRow('clock', 'Edit and delete limits', 'You can edit a text message for 15 minutes after you send it. You can delete it for everyone for 1 hour after you send it.'),
  );

  const aiCfg = readAiConfig();
  const aiUrlInput = el('input', { id: 'settings-ai-url', type: 'url', placeholder: 'https://api.openai.com/v1', value: aiCfg.url, autocomplete: 'off' });
  const aiModelInput = el('input', { id: 'settings-ai-model', type: 'text', placeholder: 'gpt-4o-mini', value: aiCfg.model, autocomplete: 'off' });
  const aiKeyInput = el('input', { id: 'settings-ai-key', type: 'password', placeholder: 'Paste your API key', value: aiCfg.key, autocomplete: 'off' });
  const aiMsg = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const saveAiBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'submit' }, icon('check'), el('span', { text: 'Save AI settings' }));
  const clearAiBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('trash'), el('span', { text: 'Turn off AI tools' }));
  const localAiBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('sparkle'), el('span', { text: 'Fill local Ollama (qwen3.5:9b-uncensored)' }));
  localAiBtn.addEventListener('click', () => {
    aiUrlInput.value = LOCAL_AI_PRESET.url;
    aiModelInput.value = LOCAL_AI_PRESET.model;
    aiKeyInput.value = LOCAL_AI_PRESET.key;
    hideError(aiMsg);
  });
  const aiForm = el(
    'form',
    { class: 'modal-form', attrs: { novalidate: true } },
    el('div', { class: 'field' }, el('label', { htmlFor: 'settings-ai-url', text: 'AI address' }), el('div', { class: 'input-wrap' }, aiUrlInput)),
    el('div', { class: 'field' }, el('label', { htmlFor: 'settings-ai-model', text: 'Model' }), el('div', { class: 'input-wrap' }, aiModelInput)),
    el('div', { class: 'field' }, el('label', { htmlFor: 'settings-ai-key', text: 'API key' }), el('div', { class: 'input-wrap' }, aiKeyInput)),
    el('p', {
      class: 'field-hint',
      text: 'Cipher has no AI service of its own. Use any OpenAI-compatible chat completions address. The key is saved only in this browser. The text you pick in AI tools is sent to that provider.',
    }),
    aiMsg,
    el('div', { class: 'modal-actions' }, clearAiBtn, localAiBtn, saveAiBtn),
  );
  aiForm.addEventListener('submit', (event) => {
    event.preventDefault();
    hideError(aiMsg);
    const url = aiUrlInput.value.trim();
    const model = aiModelInput.value.trim();
    const key = aiKeyInput.value.trim();
    if (!url || !model || !key) {
      showError(aiMsg, 'Fill the AI address, model, and API key. Or select Turn off AI tools.');
      return;
    }
    if (!/^https:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/)/i.test(url)) {
      showError(aiMsg, 'Use an https:// address (http is allowed only for localhost).');
      return;
    }
    writeAiConfig({ url: url.replace(/\/+$/, ''), model, key });
    toast('AI settings saved in this browser.', 'success');
    closeModal();
  });
  clearAiBtn.addEventListener('click', () => {
    writeAiConfig({ url: '', key: '', model: '' });
    aiUrlInput.value = '';
    aiModelInput.value = '';
    aiKeyInput.value = '';
    toast('AI tools are off.', 'info');
  });
  const notifyStatus = el('p', { class: 'field-hint' });
  const enableNotifyBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('bell'), el('span', { text: 'Enable notifications' }));
  const disableNotifyBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('trash'), el('span', { text: 'Turn off in Cipher' }));
  const paintNotify = () => {
    const supported = typeof Notification !== 'undefined';
    const permission = supported ? Notification.permission : 'unsupported';
    const enabled = notificationsEnabled();
    notifyStatus.textContent = !supported
      ? 'This browser does not support notifications.'
      : permission === 'denied'
        ? 'Notifications are blocked in this browser. Allow them for this site in the browser settings, then enable again.'
        : enabled
          ? 'On. New messages show a browser notification when you are not looking at that chat.'
          : permission === 'granted'
            ? 'The browser allows notifications, but Cipher notifications are off.'
            : 'Off. Select Enable notifications to turn them on.';
    enableNotifyBtn.disabled = !supported;
    disableNotifyBtn.classList.toggle('hidden', !enabled);
  };
  enableNotifyBtn.addEventListener('click', async () => {
    await requestMessageNotifications();
    paintNotify();
    updateNotifyPrompt();
  });
  disableNotifyBtn.addEventListener('click', () => {
    storageRemove(NOTIFY_KEY);
    toast('Message notifications are off in Cipher.', 'info');
    paintNotify();
    updateNotifyPrompt();
  });
  paintNotify();
  const notifySection = el(
    'div',
    { class: 'settings-section' },
    el('div', { class: 'settings-title' }, icon('bell'), el('span', { text: 'New message notifications' })),
    el('p', {
      class: 'field-hint',
      text: 'Cipher has no push server. Notifications work only while Cipher is open in a browser tab or installed app and the vault is unlocked. The message text shows in the notification, so anyone who sees your screen or lock screen can read it.',
    }),
    notifyStatus,
    el('div', { class: 'modal-actions' }, disableNotifyBtn, enableNotifyBtn),
  );

  const aiSection = el(
    'div',
    { class: 'settings-section' },
    el('div', { class: 'settings-title' }, icon('sparkle'), el('span', { text: 'AI tools (optional)' })),
    el('p', {
      class: 'field-hint',
      text: 'When on, the sparkle button in a chat opens writing help and reply suggestions. Cipher never sends chats to AI by itself. Anything you send goes to the provider you choose here.',
    }),
    aiForm,
  );

  const securityRows = el(
    'div',
    { class: 'info-rows' },
    infoRow('shield-check', 'End-to-end encryption', 'Messages use ECDH P-256 and AES-256-GCM with a fresh key per message. Calls use WebRTC DTLS-SRTP.'),
    infoRow('key', 'Keys only on this device', 'Your private keys are wrapped by your password and never sent to the server.'),
    infoRow('lock', 'Auto-lock after 30 seconds', 'Three wrong passwords erase everything on this device and the account on the server.'),
    infoRow('clock', 'History erased after 1 hour', 'Messages, files, and call logs are removed automatically.'),
    infoRow('eye-off', 'Zero data collection', 'No analytics, no ads, and no tracking cookies.'),
    infoRow('phone', 'Private calls', 'Audio calls, including group calls, travel peer-to-peer. The relay only passes connection setup messages.'),
  );
  const security = el('div', { class: 'settings-section' }, el('div', { class: 'settings-title', text: 'Security checklist' }), securityRows);

  const guideBtn = el('button', { class: 'btn btn-secondary btn-xs', type: 'button' }, icon('shield-check'), el('span', { text: 'Open safety guide' }));
  guideBtn.addEventListener('click', openSafetyGuideModal);
  const guideSection = el(
    'div',
    { class: 'settings-section' },
    el('div', { class: 'settings-title' }, icon('shield-check'), el('span', { text: 'How to use Cipher safely' })),
    el('p', {
      class: 'field-hint',
      text: 'What Cipher protects, what it cannot protect, and how to keep your account safe. Open the guide and run the device check.',
    }),
    el('div', { class: 'modal-actions' }, guideBtn),
  );

  const eraseBtn = el('button', { class: 'btn btn-danger', type: 'button' }, icon('trash'), el('span', { text: 'Erase account & all data' }));
  eraseBtn.addEventListener('click', openConfirmEraseModal);
  const danger = el(
    'div',
    { class: 'danger-zone' },
    el('h3', {}, icon('alert'), el('span', { text: 'Danger zone' })),
    el('p', {
      text: 'Deletes your keys, chats, local vault, account record, and any waiting messages. This cannot be undone.',
    }),
    eraseBtn,
  );

  openModal(
    [modalHeader('Settings & security', 'Your vault, your keys, your rules.'), profileSection, filesSection, privacySection, notifySection, aiSection, networkSection, guideSection, security, danger],
    'settings',
  );
}

// ---------- WebSocket connection ----------

function sendWs(object) {
  const ws = state.ws;
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  if (ws.bufferedAmount > 7_500_000) return false;
  try {
    ws.send(JSON.stringify(object));
    return true;
  } catch {
    return false;
  }
}

function closeWs() {
  state.wsIntentionalClose = true;
  clearTimeout(state.reconnectTimer);
  state.reconnectTimer = null;
  const ws = state.ws;
  state.ws = null;
  state.wsReady = false;
  if (ws) {
    ws.onopen = null;
    ws.onmessage = null;
    ws.onclose = null;
    ws.onerror = null;
    try {
      ws.close();
    } catch {
      /* ignore */
    }
  }
}

function scheduleReconnect() {
  if (state.screen !== 'app' || !state.session) return;
  clearTimeout(state.reconnectTimer);
  const delay = Math.min(8000, 600 * 2 ** Math.min(state.wsAttempts, 4));
  state.wsAttempts += 1;
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = null;
    if (state.screen === 'app' && state.session) connectWs();
  }, delay);
}

function connectWs() {
  if (state.screen !== 'app' || !state.session) return;
  if (state.ws && (state.ws.readyState === WebSocket.OPEN || state.ws.readyState === WebSocket.CONNECTING)) return;
  clearTimeout(state.reconnectTimer);
  state.reconnectTimer = null;
  state.wsIntentionalClose = false;

  const proxy = getProxyUrl();
  const wsUrl = proxy ? proxyWsUrl(proxy) : `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/ws`;
  let ws;
  try {
    ws = new WebSocket(wsUrl);
  } catch {
    scheduleReconnect();
    return;
  }
  state.ws = ws;
  state.wsReady = false;
  let authTimer = null;

  ws.onopen = () => {
    if (state.ws !== ws) return;
    try {
      ws.send(JSON.stringify({ type: 'auth', token: state.session?.token }));
    } catch {
      /* close handler will reconnect */
    }
    authTimer = setTimeout(() => {
      if (state.ws === ws && !state.wsReady) {
        try {
          ws.close();
        } catch {
          /* ignore */
        }
      }
    }, 7000);
  };

  ws.onmessage = (event) => {
    if (state.ws !== ws) return;
    let message;
    try {
      message = JSON.parse(event.data);
    } catch {
      return;
    }
    if (!message || typeof message !== 'object') return;
    if (message.type === 'ready') {
      clearTimeout(authTimer);
      handleWsReady();
    } else {
      handleWsMessage(message);
    }
  };

  ws.onclose = (event) => {
    clearTimeout(authTimer);
    if (state.ws !== ws) return;
    state.ws = null;
    state.wsReady = false;
    if (state.wsIntentionalClose || state.screen !== 'app' || !state.session) return;
    if (event.code === 4001) {
      lockNow();
      return;
    }
    if (event.code === 4003) {
      void handleRemoteDelete();
      return;
    }
    if (state.wsAttempts === 0) toast('Connection lost. Reconnecting…', 'warn', 3000);
    scheduleReconnect();
  };

  ws.onerror = () => {
    try {
      ws.close();
    } catch {
      /* ignore */
    }
  };
}

function handleWsReady() {
  const reconnected = state.wsAttempts > 0;
  state.wsAttempts = 0;
  state.wsReady = true;
  watchContacts();
  sendReadReceiptsForActiveChat();
  resendUndelivered();
  maybeJoinPendingCallLink();
  maybeOpenPendingChatInvite();
  if (reconnected) toast('Connected again. End-to-end encryption is active.', 'success', 2600);
}

function handleWsError(message) {
  if (message.code === 'unauthorized') {
    lockNow();
    return;
  }
  if (message.code === 'no_recipient' && typeof message.id === 'string' && state.vault) {
    const item = state.vault.messages.find((entry) => entry.id === message.id);
    if (item && item.from === state.vault.profile.id && item.status !== 'delivered' && item.status !== 'read') {
      item.failed = true;
      persistVault();
      renderChatList();
      if (state.activeChatId) renderChatView(false);
    }
    toast('This account no longer exists. The message was not delivered.', 'error');
    return;
  }
  if (message.code === 'queue_full') {
    toast(message.message || 'Recipient is unavailable. Cipher will retry for one hour.', 'warn', 4500);
    return;
  }
  if (message.code === 'rate_limited') return;
  if (message.code === 'invite_failed') {
    toast(message.message || 'Could not invite that person.', 'warn', 4200);
    return;
  }
  toast(message.message || 'A message could not be sent.', 'error');
}

function handleWsMessage(message) {
  if (!state.vault && message.type !== 'account_deleted') return;
  switch (message.type) {
    case 'message':
      if (message.envelope) {
        state.incomingChain = state.incomingChain
          .then(() => processIncomingEnvelope(message.envelope))
          .catch(() => {});
      }
      break;
    case 'sent':
      markOutgoingStatus([message.id], 'sent');
      break;
    case 'delivered':
      markOutgoingStatus([message.id], 'delivered');
      break;
    case 'read':
      if (Array.isArray(message.ids)) {
        markOutgoingStatus(message.ids, 'read', typeof message.from === 'string' ? message.from : null);
      }
      break;
    case 'presence':
      if (typeof message.id === 'string' && state.vault) {
        const contact = getContact(message.id);
        if (contact) {
          if (message.avatar !== undefined) contact.avatar = avatarImageSrc(message.avatar) || '';
          if (message.statusText !== undefined) contact.statusText = cleanStatusValue(message.statusText);
          if (message.statusVisible !== undefined) contact.statusVisible = Boolean(message.statusVisible);
          else if (message.statusHidden) contact.statusVisible = false;
          contact.statusCheckedAt = Date.now();
          persistVault();
        }
        if (message.online && contact?.statusVisible !== false) state.online.add(message.id);
        else state.online.delete(message.id);
        renderChatList();
        if (state.activeChatId === message.id) renderChatView(false);
        const statusEl = document.getElementById('friend-status-result');
        if (statusEl && state.activeChatId === message.id) statusEl.textContent = contactStatusLine(getChatInfo(message.id));
      }
      break;
    case 'call':
      void handleCallSignal(message).catch(() => {});
      break;
    case 'call_unavailable':
      handleCallUnavailable(message);
      break;
    case 'account_deleted':
      void handleRemoteDelete();
      break;
    case 'error':
      handleWsError(message);
      break;
    default:
      break;
  }
}

// ---------- Incoming messages ----------

async function processIncomingEnvelope(envelope) {
  if (!state.vault || state.screen !== 'app' || !state.session) return;
  if (!envelope || typeof envelope !== 'object' || envelope.to !== state.vault.profile.id) return;
  const profile = state.vault.profile;

  const existing = state.vault.messages.find((message) => message.id === envelope.id);
  if (existing) {
    if (existing.from !== profile.id && state.wsReady) {
      sendWs({ type: 'delivery_ack', id: existing.id, from: existing.from });
      if (existing.read) sendReadReceipts(existing.from, [existing.id]);
    }
    return;
  }

  let contact = getContact(envelope.from);
  if (contact?.blocked) return;
  let senderBundle = contact?.publicBundle || null;
  let senderAccountName = '';
  if (!contact) {
    try {
      const data = await apiFetch(`/api/users/${encodeURIComponent(envelope.from)}/bundle`);
      if (!state.vault || state.screen !== 'app' || !state.session || data.id !== envelope.from) return;
      senderBundle = normalizeBundle(data.publicBundle);
      senderAccountName = sanitizeDisplayName(data.username || '');
    } catch {
      return;
    }
  }

  let payload;
  try {
    payload = await decryptMessage(envelope, state.vault.identity.privateKeys, senderBundle, profile.id);
  } catch {
    if (state.screen === 'app') toast('A message could not be verified and was not delivered.', 'error');
    return;
  }
  if (!state.vault || state.screen !== 'app' || !state.session) return;
  if (state.vault.messages.some((message) => message.id === envelope.id)) {
    if (state.wsReady) sendWs({ type: 'delivery_ack', id: envelope.id, from: envelope.from });
    return;
  }

  let group = null;
  let groupMsgId = null;
  if (payload && typeof payload.groupId === 'string' && GROUP_ID_RE.test(payload.groupId)) {
    const found = getGroup(payload.groupId) || (await fetchGroupFromServer(payload.groupId));
    if (!found || !state.vault) return;
    if (!found.members.some((member) => member.id === envelope.from)) return;
    if (found.adminOnly !== false && !found.admins.includes(envelope.from)) {
      if (state.wsReady) sendWs({ type: 'delivery_ack', id: envelope.id, from: envelope.from });
      return;
    }
    if (payload.kind !== 'text' && payload.kind !== 'file') {
      if (state.wsReady) sendWs({ type: 'delivery_ack', id: envelope.id, from: envelope.from });
      return;
    }
    groupMsgId = typeof payload.msgId === 'string' && GROUP_ID_RE.test(payload.msgId) ? payload.msgId : envelope.id;
    if (state.vault.messages.some((message) => message.id === groupMsgId)) {
      if (state.wsReady) sendWs({ type: 'delivery_ack', id: envelope.id, from: envelope.from });
      return;
    }
    group = found;
  }

  if (!group) {
    contact = getContact(envelope.from);
    if (contact?.blocked) return;
  }
  if (!group && !contact) {
    const payloadName = sanitizeDisplayName(payload?.senderName) || '';
    const username = senderAccountName || payloadName || 'New sender';
    const senderName = payloadName || username;
    contact = {
      id: envelope.from,
      email: null,
      username,
      name: senderName,
      publicBundle: normalizeBundle(senderBundle),
      verified: false,
      blocked: false,
      request: true,
      addedAt: Date.now(),
    };
    state.vault.contacts.push(contact);
  } else if (!group && contact && !contact.username) {
    contact.username = sanitizeDisplayName(payload?.senderName) || '';
  }

  if (!group && payload && (payload.kind === 'edit' || payload.kind === 'delete' || payload.kind === 'reaction')) {
    applyControl(envelope, contact, payload);
    if (state.wsReady) sendWs({ type: 'delivery_ack', id: envelope.id, from: envelope.from });
    return;
  }

  const sentAt = Number.isFinite(envelope.sentAt) ? envelope.sentAt : Date.now();
  let message;
  if (payload?.kind === 'text' && typeof payload.text === 'string' && payload.text.length > 0) {
    message = {
      id: envelope.id,
      chatId: envelope.from,
      from: envelope.from,
      to: profile.id,
      sentAt,
      kind: 'text',
      text: payload.text.slice(0, MAX_TEXT_LENGTH),
      status: 'delivered',
      read: false,
    };
  } else if (payload?.kind === 'file' && payload.file && typeof payload.file === 'object') {
    const rawName = sanitizeFilename(payload.file.name || 'file');
    let file = null;
    let blockedReason = null;
    try {
      const bytes = b64ToBytes(String(payload.file.data || ''));
      const allowAny = state.acceptAnyFiles && payload.file.unchecked === true;
      const scan = checkFile({ name: rawName, bytes }, { allowAny });
      if (scan.ok) {
        file = {
          name: scan.filename,
          mime: scan.mime,
          size: scan.size,
          kind: scan.kind,
          data: bytesToB64(bytes),
          ...(payload.file.voice === true ? { voice: true } : {}),
          ...(Number.isFinite(payload.file.duration) && payload.file.duration > 0 ? { duration: Math.min(3600, Math.round(payload.file.duration)) } : {}),
          ...(scan.code === 'allowed_any' ? { unchecked: true } : {}),
        };
      } else {
        blockedReason = scan.reason;
      }
    } catch {
      blockedReason = 'The file could not be read and was blocked.';
    }
    const caption = typeof payload.caption === 'string' ? payload.caption.slice(0, 300) : '';
    if (file) {
      const viewOnce = payload.viewOnce === true && (file.kind === 'image' || file.kind === 'audio');
      message = {
        id: envelope.id,
        chatId: envelope.from,
        from: envelope.from,
        to: profile.id,
        sentAt,
        kind: 'file',
        file,
        ...(viewOnce ? { viewOnce: true } : {}),
        ...(caption ? { caption } : {}),
        status: 'delivered',
        read: false,
      };
    } else {
      message = {
        id: envelope.id,
        chatId: envelope.from,
        from: envelope.from,
        to: profile.id,
        sentAt,
        kind: 'blocked',
        fileName: rawName,
        blockedReason: blockedReason || 'The file failed the safety check.',
        status: 'delivered',
        read: false,
      };
    }
  } else {
    if (state.wsReady) sendWs({ type: 'delivery_ack', id: envelope.id, from: envelope.from });
    toast('An unsupported message was ignored.', 'warn');
    return;
  }

  if (
    message &&
    payload?.replyTo &&
    typeof payload.replyTo === 'object' &&
    typeof payload.replyTo.id === 'string' &&
    typeof payload.replyTo.text === 'string'
  ) {
    message.replyTo = {
      id: payload.replyTo.id.slice(0, 64),
      fromName: sanitizeDisplayName(payload.replyTo.fromName) || contact?.name || 'Contact',
      text: payload.replyTo.text.slice(0, 160),
    };
  }

  if (group) {
    message.id = groupMsgId;
    message.chatId = group.id;
    message.to = group.id;
  }

  state.vault.messages.push(message);
  pruneMessages();
  persistVault();
  if (state.wsReady) sendWs({ type: 'delivery_ack', id: envelope.id, from: message.from });

  const active = state.activeChatId === message.chatId && document.visibilityState !== 'hidden';
  if (active) {
    message.read = true;
    persistVault();
    if (!group && !contact?.request) sendReadReceipts(envelope.from, [message.id]);
  }
  renderChatList();
  if (state.activeChatId === message.chatId) renderChatView(true);
  else if (!group && contact?.request) toast(`New message request from ${contact.name}.`, 'info', 3200);

  if (!(active && document.hasFocus())) {
    const senderName = sanitizeDisplayName(payload?.senderName) || contact?.name || 'Contact';
    const notifyChat = group ? { id: group.id, name: group.name, group: true } : { id: message.chatId, name: contact?.name || senderName };
    void showMessageNotification(notifyChat, message, group ? senderName : notifyChat.name);
  }
}

// ---------- Encrypted audio calls (WebRTC DTLS-SRTP, peer-to-peer) ----------

function micErrorMessage(error) {
  const name = error?.name || '';
  if (name === 'NotAllowedError' || name === 'PermissionDeniedError' || name === 'SecurityError') {
    return 'Microphone access was denied. Allow the microphone to make calls.';
  }
  if (name === 'NotFoundError' || name === 'DevicesNotFoundError') return 'No microphone was found on this device.';
  if (name === 'NotReadableError' || name === 'TrackStartError') return 'The microphone is busy or unavailable.';
  return 'Could not start the microphone.';
}

function callPeerInfo(peerId) {
  const contact = getContact(peerId);
  if (contact) return { id: peerId, name: contact.name, contact, avatar: contact.avatar || '' };
  const profile = state.vault?.profile;
  return {
    id: peerId,
    name: profile && peerId === profile.id ? profile.username || profile.name || 'You' : 'Unknown caller',
    contact: null,
    avatar: profile && peerId === profile.id ? profile.avatar || '' : '',
  };
}

function sendCallSignal(callSession, kind, extra = {}) {
  const signal = { type: 'call', callId: callSession.id, kind, ...extra };
  if (!signal.to && callSession.mode !== 'group') signal.to = callSession.peerId;
  return sendWs(signal);
}

// ---------- Screen sharing ----------

async function addScreenToPeer(callSession, pc, track, peerId) {
  if (!pc || pc.signalingState === 'closed') return;
  try {
    const sender = pc.addTrack(track, new MediaStream([track]));
    callSession.screenSenders = callSession.screenSenders || [];
    callSession.screenSenders.push({ pc, sender });
    if (pc.signalingState !== 'stable') return;
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    if (state.call !== callSession) return;
    if (callSession.mode === 'group') {
      if (peerId) sendCallSignal(callSession, 'offer', { to: peerId, sdp: pc.localDescription.sdp });
    } else {
      sendCallSignal(callSession, 'offer', { sdp: pc.localDescription.sdp });
    }
  } catch {
    /* one peer could not renegotiate */
  }
}

async function toggleScreenShare() {
  const callSession = state.call;
  if (!callSession) return;
  if (callSession.screenStream) {
    stopScreenShare(callSession);
    return;
  }
  if (!navigator.mediaDevices?.getDisplayMedia || typeof RTCPeerConnection === 'undefined') {
    toast('This browser cannot share the screen.', 'error');
    return;
  }
  let stream;
  try {
    stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
  } catch (error) {
    if (error?.name !== 'NotAllowedError') toast('Could not start screen sharing.', 'error');
    return;
  }
  if (state.call !== callSession) {
    for (const track of stream.getTracks()) track.stop();
    return;
  }
  const track = stream.getVideoTracks()[0];
  if (!track) {
    for (const item of stream.getTracks()) item.stop();
    return;
  }
  callSession.screenStream = stream;
  if (callSession.mode === 'group') {
    for (const [peerId, entry] of callSession.peers) await addScreenToPeer(callSession, entry.pc, track, peerId);
  } else if (callSession.pc) {
    await addScreenToPeer(callSession, callSession.pc, track, null);
  }
  track.addEventListener('ended', () => {
    if (state.call === callSession) stopScreenShare(callSession);
  });
  renderCallOverlay();
  toast('You are sharing your screen. Everyone in this call can see it.', 'info', 3600);
}

async function stopScreenShare(callSession) {
  if (!callSession?.screenStream) return;
  for (const track of callSession.screenStream.getTracks()) {
    try {
      track.stop();
    } catch {
      /* ignore */
    }
  }
  callSession.screenStream = null;
  for (const item of callSession.screenSenders || []) {
    try {
      item.pc.removeTrack(item.sender);
    } catch {
      /* ignore */
    }
  }
  callSession.screenSenders = [];
  const pcs =
    callSession.mode === 'group'
      ? [...callSession.peers.entries()].map(([id, entry]) => [id, entry.pc])
      : callSession.pc
        ? [[null, callSession.pc]]
        : [];
  for (const [peerId, pc] of pcs) {
    if (!pc || pc.signalingState !== 'stable') continue;
    try {
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      if (state.call !== callSession) return;
      if (callSession.mode === 'group') {
        if (peerId) sendCallSignal(callSession, 'offer', { to: peerId, sdp: pc.localDescription.sdp });
      } else {
        sendCallSignal(callSession, 'offer', { sdp: pc.localDescription.sdp });
      }
    } catch {
      /* ignore one peer */
    }
  }
  if (state.call === callSession) renderCallOverlay();
}

function callScreenNodes(callSession) {
  const nodes = [];
  if (callSession.screenStream) {
    const video = el('video', { class: 'call-screen-video local', autoplay: true, muted: true, attrs: { playsinline: true } });
    video.srcObject = callSession.screenStream;
    nodes.push(el('div', { class: 'call-screen-tile' }, video, el('span', { class: 'call-screen-label', text: 'Your screen' })));
  }
  if (callSession.mode === 'group') {
    for (const [id, entry] of callSession.peers || []) {
      if (!entry.remoteScreen) continue;
      const video = el('video', { class: 'call-screen-video', autoplay: true, muted: true, attrs: { playsinline: true } });
      video.srcObject = entry.remoteScreen;
      nodes.push(
        el('div', { class: 'call-screen-tile' }, video, el('span', { class: 'call-screen-label', text: `${callPeerInfo(id).name} is sharing` })),
      );
    }
  } else if (callSession.remoteScreen) {
    const video = el('video', { class: 'call-screen-video', autoplay: true, muted: true, attrs: { playsinline: true } });
    video.srcObject = callSession.remoteScreen;
    nodes.push(
      el(
        'div',
        { class: 'call-screen-tile' },
        video,
        el('span', { class: 'call-screen-label', text: `${callPeerInfo(callSession.peerId).name} is sharing` }),
      ),
    );
  }
  return nodes.length ? el('div', { class: 'call-screen-grid' }, nodes) : null;
}

function callShareButton(callSession) {
  const sharing = Boolean(callSession.screenStream);
  const button = el('button', {
    class: `call-btn small${sharing ? ' active sharing' : ''}`,
    type: 'button',
    attrs: { 'aria-label': sharing ? 'Stop sharing screen' : 'Share screen', title: sharing ? 'Stop sharing' : 'Share screen' },
  });
  button.append(icon('monitor'));
  button.addEventListener('click', () => {
    void toggleScreenShare();
    resetIdle();
  });
  return button;
}

function callAddPeopleButton(callSession) {
  if (callSession.mode !== 'group' || !callSession.joined.has(state.vault?.profile.id)) return null;
  const button = el('button', {
    class: 'call-btn small',
    type: 'button',
    attrs: { 'aria-label': 'Add people to this call', title: 'Add people' },
  });
  button.append(icon('users-plus'));
  button.addEventListener('click', () => openAddCallPeopleModal(callSession));
  return button;
}

// ---------- Call recording (consent first, then local capture) ----------

function ensureCallRecord(callSession) {
  if (!callSession.record) {
    callSession.record = {
      incoming: new Map(), // requester id -> 'pending' | 'allowed' | 'denied'
      outgoing: null, // { pending: Set, approved: Set } while waiting for permission
      recording: false,
      recordingBy: null,
      recorder: null,
      recordCtx: null,
    };
  }
  return callSession.record;
}

function requestCallRecording() {
  const callSession = state.call;
  if (!callSession) return;
  const rec = ensureCallRecord(callSession);
  if (rec.recording || rec.outgoing) return;
  const AudioCtor = window.AudioContext || window.webkitAudioContext;
  if (typeof MediaRecorder === 'undefined' || !AudioCtor) {
    toast('This browser cannot record calls.', 'error');
    return;
  }
  const targets =
    callSession.mode === 'group'
      ? [...callSession.joined].filter((id) => id !== state.vault?.profile.id)
      : [callSession.peerId];
  if (!targets.length) {
    toast('Wait until someone joins before you record.', 'info');
    return;
  }
  rec.outgoing = { pending: new Set(targets), approved: new Set() };
  for (const id of targets) sendCallSignal(callSession, 'record-request', { to: id });
  renderCallOverlay();
  toast('Recording needs permission. Waiting for the other person to allow it.', 'info', 4400);
  resetIdle();
}

function respondToRecordingRequest(callSession, fromId, allow) {
  const rec = ensureCallRecord(callSession);
  if (rec.incoming.get(fromId) !== 'pending') return;
  rec.incoming.set(fromId, allow ? 'allowed' : 'denied');
  if (allow) rec.recordingBy = fromId;
  sendCallSignal(callSession, 'record-response', { to: fromId, allow: Boolean(allow) });
  toast(
    allow
      ? `${callPeerInfo(fromId).name} can now record this call. A warning stays on screen while recording is on.`
      : `You declined recording for ${callPeerInfo(fromId).name}.`,
    allow ? 'warn' : 'info',
    4600,
  );
  renderCallOverlay();
  resetIdle();
}

function startCallRecording(callSession) {
  const rec = ensureCallRecord(callSession);
  if (rec.recording) return;
  const AudioCtor = window.AudioContext || window.webkitAudioContext;
  if (typeof MediaRecorder === 'undefined' || !AudioCtor || !callSession.localStream) {
    rec.outgoing = null;
    sendCallSignal(callSession, 'record-stop');
    renderCallOverlay();
    toast('This browser cannot record calls.', 'error');
    return;
  }
  try {
    const ctx = new AudioCtor();
    if (ctx.state === 'suspended') ctx.resume().catch(() => {});
    const destination = ctx.createMediaStreamDestination();
    ctx.createMediaStreamSource(callSession.localStream).connect(destination);
    const remotes = [];
    if (callSession.mode === 'group') {
      for (const entry of callSession.peers.values()) if (entry.remoteStream) remotes.push(entry.remoteStream);
    } else if (callSession.remoteStream) {
      remotes.push(callSession.remoteStream);
    }
    for (const stream of remotes) {
      try {
        ctx.createMediaStreamSource(stream).connect(destination);
      } catch {
        /* ignore one bad stream */
      }
    }
    const candidates = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg;codecs=opus'];
    const mimeType =
      candidates.find((type) => typeof MediaRecorder.isTypeSupported === 'function' && MediaRecorder.isTypeSupported(type)) || '';
    const recorder = mimeType
      ? new MediaRecorder(destination.stream, { mimeType })
      : new MediaRecorder(destination.stream);
    const chunks = [];
    recorder.ondataavailable = (event) => {
      if (event.data && event.data.size) chunks.push(event.data);
    };
    recorder.onstop = () => {
      try {
        ctx.close();
      } catch {
        /* ignore */
      }
      if (!chunks.length) return;
      const type = recorder.mimeType || 'audio/webm';
      const blob = new Blob(chunks, { type });
      const url = URL.createObjectURL(blob);
      const ext = type.includes('mp4') ? 'm4a' : type.includes('ogg') ? 'ogg' : 'webm';
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const link = el('a', { href: url, download: `cipher-call-recording-${stamp}.${ext}` });
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      toast('Call recording saved to your device.', 'success', 4400);
    };
    recorder.start(1000);
    rec.recording = true;
    rec.recorder = recorder;
    rec.recordCtx = ctx;
    rec.outgoing = null;
    sendCallSignal(callSession, 'record-start');
    renderCallOverlay();
    toast('Recording started. Everyone in this call can see it.', 'warn', 4400);
  } catch {
    rec.outgoing = null;
    sendCallSignal(callSession, 'record-stop');
    renderCallOverlay();
    toast('Could not start recording on this device.', 'error');
  }
}

function stopCallRecording(callSession, { notify = true } = {}) {
  const rec = callSession?.record;
  if (!rec || !rec.recording) return;
  rec.recording = false;
  if (notify) sendCallSignal(callSession, 'record-stop');
  const recorder = rec.recorder;
  rec.recorder = null;
  rec.recordCtx = null;
  try {
    recorder?.stop();
  } catch {
    /* ignore */
  }
  if (state.call === callSession) renderCallOverlay();
}

function recordActionButton(callSession) {
  const rec = callSession.record;
  if (rec?.recording) {
    const button = el('button', {
      class: 'call-btn small record active',
      type: 'button',
      attrs: { 'aria-label': 'Stop recording this call', title: 'Stop recording' },
    });
    button.append(icon('record'));
    button.addEventListener('click', () => {
      stopCallRecording(callSession);
      resetIdle();
    });
    return button;
  }
  if (rec?.outgoing) return null;
  const button = el('button', {
    class: 'call-btn small record',
    type: 'button',
    attrs: { 'aria-label': 'Ask to record this call', title: 'Record call (needs permission)' },
  });
  button.append(icon('record'));
  button.addEventListener('click', requestCallRecording);
  return button;
}

function callRecordNodes(callSession) {
  const rec = callSession.record;
  const nodes = [];
  if (!rec) return nodes;
  if (rec.recordingBy) {
    nodes.push(
      el(
        'div',
        { class: 'call-recording-banner', attrs: { role: 'status' } },
        icon('record'),
        el('span', { text: `${callPeerInfo(rec.recordingBy).name} is recording this call` }),
      ),
    );
  }
  if (rec.recording) {
    nodes.push(
      el(
        'div',
        { class: 'call-recording-banner', attrs: { role: 'status' } },
        icon('record'),
        el('span', { text: 'You are recording this call' }),
      ),
    );
  }
  for (const [fromId, status] of rec.incoming) {
    if (status !== 'pending') continue;
    const allow = el('button', { class: 'btn btn-primary btn-xs', type: 'button', text: 'Allow recording' });
    const deny = el('button', { class: 'btn btn-secondary btn-xs', type: 'button', text: 'Deny' });
    allow.addEventListener('click', () => respondToRecordingRequest(callSession, fromId, true));
    deny.addEventListener('click', () => respondToRecordingRequest(callSession, fromId, false));
    nodes.push(
      el(
        'div',
        { class: 'call-record-request', attrs: { role: 'alert' } },
        el('p', {
          class: 'call-record-text',
          text: `${callPeerInfo(fromId).name} wants to record this call. The recording is saved on their device.`,
        }),
        el('div', { class: 'call-record-actions' }, deny, allow),
      ),
    );
  }
  if (rec.outgoing) {
    nodes.push(el('p', { class: 'call-record-wait', text: 'Waiting for permission to record…' }));
  }
  return nodes;
}

function closePeerEntry(entry) {
  if (!entry) return;
  if (entry.pc) {
    const pc = entry.pc;
    pc.onicecandidate = null;
    pc.ontrack = null;
    pc.onconnectionstatechange = null;
    try {
      pc.close();
    } catch {
      /* ignore */
    }
  }
  entry.remoteScreen = null;
  if (entry.audioEl) {
    try {
      entry.audioEl.pause();
    } catch {
      /* ignore */
    }
    entry.audioEl.srcObject = null;
    entry.audioEl = null;
  }
}

function cleanupCall(callSession, { signalKind = null } = {}) {
  if (!callSession) return;
  if (signalKind) sendCallSignal(callSession, signalKind);
  if (state.call === callSession) state.call = null;
  if (callSession.timeout) {
    clearTimeout(callSession.timeout);
    callSession.timeout = null;
  }
  if (callSession.timer) {
    clearInterval(callSession.timer);
    callSession.timer = null;
  }
  if (callSession.record?.recording) {
    sendCallSignal(callSession, 'record-stop');
    stopCallRecording(callSession, { notify: false });
  }
  if (callSession.localStream) {
    for (const track of callSession.localStream.getTracks()) {
      try {
        track.stop();
      } catch {
        /* ignore */
      }
    }
    callSession.localStream = null;
  }
  if (callSession.screenStream) {
    for (const track of callSession.screenStream.getTracks()) {
      try {
        track.stop();
      } catch {
        /* ignore */
      }
    }
    callSession.screenStream = null;
  }
  callSession.screenSenders = [];
  callSession.remoteScreen = null;
  if (callSession.peers instanceof Map) {
    for (const entry of callSession.peers.values()) closePeerEntry(entry);
    callSession.peers.clear();
  }
  if (callSession.pc) {
    const pc = callSession.pc;
    callSession.pc = null;
    pc.onicecandidate = null;
    pc.ontrack = null;
    pc.onconnectionstatechange = null;
    try {
      pc.close();
    } catch {
      /* ignore */
    }
  }
  dom.remoteAudio.srcObject = null;
  clearNode(dom.callRoot);
}

function endCall({ notify = false } = {}) {
  if (!state.call) return;
  cleanupCall(state.call, { signalKind: notify ? 'end' : null });
}

function statusTextForCall(callSession) {
  if (callSession.status === 'active') {
    return formatDuration((Date.now() - callSession.startedAt) / 1000);
  }
  if (callSession.status === 'connecting') return 'Connecting…';
  if (callSession.mode === 'group') {
    if (callSession.direction === 'in') {
      const host = callPeerInfo(callSession.hostId);
      return `Group call from ${host.name}`;
    }
    return callSession.joined.size > 1 ? 'Waiting for others…' : 'Calling…';
  }
  if (callSession.direction === 'in') return 'Incoming encrypted call';
  return 'Calling…';
}

function startCallTimer(callSession) {
  if (callSession.timer) clearInterval(callSession.timer);
  callSession.timer = setInterval(() => {
    if (state.call !== callSession || callSession.status !== 'active') return;
    const statusEl = document.getElementById('call-status-text');
    if (statusEl) statusEl.textContent = formatDuration((Date.now() - callSession.startedAt) / 1000);
  }, 500);
}

function renderGroupCallOverlay(callSession) {
  const myId = state.vault?.profile.id;
  const incomingRinging = callSession.direction === 'in' && callSession.status === 'ringing';
  const statusEl = el('p', {
    class: 'call-status',
    text: statusTextForCall(callSession),
    attrs: { id: 'call-status-text' },
  });
  const actions = el('div', { class: 'call-actions' });
  if (incomingRinging) {
    const decline = el('button', {
      class: 'call-btn decline',
      type: 'button',
      attrs: { 'aria-label': 'Decline group call', title: 'Decline' },
    });
    decline.append(icon('phone-off'));
    decline.addEventListener('click', declineCall);
    const accept = el('button', {
      class: 'call-btn accept',
      type: 'button',
      attrs: { 'aria-label': 'Accept group call', title: 'Join call' },
    });
    accept.append(icon('phone'));
    accept.addEventListener('click', acceptCall);
    actions.append(decline, accept);
  } else {
    if (callSession.status === 'connecting' || callSession.status === 'active') {
      const mute = el('button', {
        class: `call-btn small mute${callSession.muted ? ' active' : ''}`,
        type: 'button',
        attrs: {
          'aria-label': callSession.muted ? 'Unmute microphone' : 'Mute microphone',
          title: callSession.muted ? 'Unmute' : 'Mute',
        },
      });
      mute.append(icon(callSession.muted ? 'mic-off' : 'mic'));
      mute.addEventListener('click', toggleMute);
      actions.append(mute);
      const recordBtn = recordActionButton(callSession);
      if (recordBtn) actions.append(recordBtn);
      const addPeopleBtn = callAddPeopleButton(callSession);
      if (addPeopleBtn) actions.append(addPeopleBtn);
      actions.append(callShareButton(callSession));
    }
    const end = el('button', {
      class: 'call-btn decline',
      type: 'button',
      attrs: {
        'aria-label': callSession.direction === 'in' ? 'Leave group call' : 'End group call',
        title: callSession.direction === 'in' ? 'Leave call' : 'End call',
      },
    });
    end.append(icon('phone-off'));
    end.addEventListener('click', endCurrentCall);
    actions.append(end);
  }

  const list = el('div', { class: 'group-call-list' });
  for (const id of callSession.participants) {
    const self = id === myId;
    const profile = state.vault?.profile;
    const info = self
      ? { name: profile?.username || 'You', avatar: profile?.avatar || '', contact: null }
      : callPeerInfo(id);
    let stateLabel = self ? 'Not joined' : 'Invited';
    if (callSession.joined.has(id)) {
      if (self) stateLabel = 'Joined';
      else {
        const entry = callSession.peers?.get(id);
        stateLabel = entry?.connected ? 'Connected' : 'Connecting…';
      }
    } else if (callSession.direction === 'out') {
      stateLabel = 'Ringing…';
    }
    const good = stateLabel === 'Connected' || stateLabel === 'Joined';
    list.append(
      el(
        'div',
        { class: 'group-call-person' },
        avatarEl(info.name, id, 'avatar-sm', { avatar: info.avatar, email: info.contact?.email || '' }),
        el('span', { class: 'group-call-person-name', text: self ? `${info.name} (you)` : info.name }),
        el('span', { class: `group-call-person-state${good ? ' ok' : ''}`, text: stateLabel }),
      ),
    );
  }

  const host = callPeerInfo(callSession.hostId);
  const screenGrid = callScreenNodes(callSession);
  const linkNode = callLinkNode(callSession);
  const card = el(
    'div',
    { class: 'call-card group-call-card' },
    el('div', { class: 'call-avatar-ring group-ring' }, icon('users')),
    el('h2', { class: 'call-name', text: incomingRinging ? host.name : 'Group call' }),
    statusEl,
    el('div', { class: 'call-enc' }, icon('lock'), el('span', { text: 'End-to-end encrypted' })),
    el('p', {
      class: 'group-call-count',
      text: `${callSession.joined.size} of ${callSession.participants.size} joined · up to ${MAX_GROUP_PEOPLE} people`,
    }),
    ...(screenGrid ? [screenGrid] : []),
    ...callRecordNodes(callSession),
    ...(linkNode ? [linkNode] : []),
    list,
    actions,
    el('p', {
      class: 'call-note',
      text: 'Group audio connects each pair of participants with WebRTC DTLS-SRTP. A STUN/TURN relay set in Settings can forward audio when a direct connection is blocked. The relay only passes connection setup messages.',
    }),
    el('p', {
      class: 'call-note',
      text: 'Cipher asks permission before anyone records inside this app. It cannot detect recording done with another device or app.',
    }),
  );
  const backdrop = el(
    'div',
    { class: 'call-backdrop', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Encrypted group call' } },
    card,
  );
  dom.callRoot.append(backdrop);
}

function renderCallOverlay() {
  clearNode(dom.callRoot);
  const callSession = state.call;
  if (!callSession || state.screen !== 'app') return;
  if (callSession.mode === 'group') {
    renderGroupCallOverlay(callSession);
    return;
  }
  const peer = callPeerInfo(callSession.peerId);
  const statusEl = el('p', {
    class: 'call-status',
    text: statusTextForCall(callSession),
    attrs: { id: 'call-status-text' },
  });
  const actions = el('div', { class: 'call-actions' });

  if (callSession.direction === 'in' && callSession.status === 'ringing') {
    const decline = el('button', {
      class: 'call-btn decline',
      type: 'button',
      attrs: { 'aria-label': 'Decline call', title: 'Decline' },
    });
    decline.append(icon('phone-off'));
    decline.addEventListener('click', declineCall);
    const accept = el('button', {
      class: 'call-btn accept',
      type: 'button',
      attrs: { 'aria-label': 'Accept call', title: 'Accept' },
    });
    accept.append(icon('phone'));
    accept.addEventListener('click', acceptCall);
    actions.append(decline, accept);
  } else {
    if (callSession.status === 'connecting' || callSession.status === 'active') {
      const mute = el('button', {
        class: `call-btn small mute${callSession.muted ? ' active' : ''}`,
        type: 'button',
        attrs: {
          'aria-label': callSession.muted ? 'Unmute microphone' : 'Mute microphone',
          title: callSession.muted ? 'Unmute' : 'Mute',
        },
      });
      mute.append(icon(callSession.muted ? 'mic-off' : 'mic'));
      mute.addEventListener('click', toggleMute);
      actions.append(mute);
      const recordBtn = recordActionButton(callSession);
      if (recordBtn) actions.append(recordBtn);
      actions.append(callShareButton(callSession));
    }
    const end = el('button', {
      class: 'call-btn decline',
      type: 'button',
      attrs: {
        'aria-label': callSession.direction === 'in' ? 'Decline call' : 'Cancel call',
        title: 'End call',
      },
    });
    end.append(icon('phone-off'));
    end.addEventListener('click', endCurrentCall);
    actions.append(end);
  }

  const screenGrid = callScreenNodes(callSession);
  const card = el(
    'div',
    { class: 'call-card' },
    el('div', { class: 'call-avatar-ring' }, avatarEl(peer.name, peer.id, 'avatar-sm', { avatar: peer.avatar, email: peer.contact?.email || '' })),
    el('h2', { class: 'call-name', text: peer.name }),
    statusEl,
    el('div', { class: 'call-enc' }, icon('lock'), el('span', { text: 'End-to-end encrypted' })),
    ...(screenGrid ? [screenGrid] : []),
    ...callRecordNodes(callSession),
    actions,
    el('p', {
      class: 'call-note',
      text: 'Audio travels between devices with WebRTC DTLS-SRTP. A STUN/TURN relay set in Settings can forward audio when a direct connection is blocked. The relay only passes connection setup messages.',
    }),
    el('p', {
      class: 'call-note',
      text: 'Cipher asks permission before anyone records inside this app. It cannot detect recording done with another device or app.',
    }),
  );
  const backdrop = el(
    'div',
    { class: 'call-backdrop', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Encrypted call' } },
    card,
  );
  dom.callRoot.append(backdrop);
}

function flushPendingCandidates(callSession) {
  const pc = callSession.pc;
  if (!pc) return;
  const queued = callSession.pendingCandidates.splice(0);
  for (const candidate of queued) {
    pc.addIceCandidate(candidate).catch(() => {});
  }
}

function setupPeerConnection(callSession) {
  const pc = new RTCPeerConnection({ iceServers: buildIceServers() });
  callSession.pc = pc;
  for (const track of callSession.localStream.getTracks()) pc.addTrack(track, callSession.localStream);
  pc.onicecandidate = (event) => {
    if (state.call !== callSession || !event.candidate) return;
    sendCallSignal(callSession, 'ice', { candidate: event.candidate.toJSON() });
  };
  pc.ontrack = (event) => {
    if (state.call !== callSession) return;
    const stream = event.streams[0] || new MediaStream([event.track]);
    if (event.track.kind === 'video') {
      callSession.remoteScreen = stream;
      renderCallOverlay();
      return;
    }
    callSession.remoteStream = stream;
    dom.remoteAudio.srcObject = stream;
    dom.remoteAudio.play().catch(() => {});
  };
  pc.onconnectionstatechange = () => {
    if (state.call !== callSession) return;
    const connection = pc.connectionState;
    if (connection === 'connected') {
      if (callSession.status !== 'active') {
        callSession.status = 'active';
        callSession.startedAt = Date.now();
        startCallTimer(callSession);
        renderCallOverlay();
      }
    } else if (connection === 'failed') {
      toast('Call could not connect. A direct connection may be blocked by your network.', 'error');
      cleanupCall(callSession, { signalKind: 'end' });
    }
  };
}

function ensureGroupPeer(callSession, peerId) {
  if (callSession.peers.has(peerId)) return callSession.peers.get(peerId);
  const pc = new RTCPeerConnection({ iceServers: buildIceServers() });
  const entry = { pc, pendingCandidates: [], connected: false, audioEl: null, remoteScreen: null };
  callSession.peers.set(peerId, entry);
  for (const track of callSession.localStream?.getTracks() || []) pc.addTrack(track, callSession.localStream);
  if (callSession.screenStream) {
    for (const track of callSession.screenStream.getVideoTracks()) pc.addTrack(track, callSession.screenStream);
  }
  pc.onicecandidate = (event) => {
    if (state.call !== callSession || !event.candidate) return;
    sendCallSignal(callSession, 'ice', { to: peerId, candidate: event.candidate.toJSON() });
  };
  pc.ontrack = (event) => {
    if (state.call !== callSession) return;
    const stream = event.streams[0] || new MediaStream([event.track]);
    if (event.track.kind === 'video') {
      entry.remoteScreen = stream;
      renderCallOverlay();
      return;
    }
    entry.remoteStream = stream;
    let audio = entry.audioEl;
    if (!audio) {
      audio = new Audio();
      audio.autoplay = true;
      audio.setAttribute('playsinline', '');
      entry.audioEl = audio;
    }
    audio.srcObject = stream;
    audio.play().catch(() => {
      const resume = () => {
        audio.play().catch(() => {});
        window.removeEventListener('pointerdown', resume, true);
      };
      window.addEventListener('pointerdown', resume, true);
    });
  };
  pc.onconnectionstatechange = () => {
    if (state.call !== callSession) return;
    const connection = pc.connectionState;
    entry.connected = connection === 'connected';
    if (connection === 'connected' && callSession.status !== 'active') {
      callSession.status = 'active';
      callSession.startedAt = callSession.startedAt || Date.now();
      startCallTimer(callSession);
    }
    if (connection === 'failed') {
      toast(`Connection to ${callPeerInfo(peerId).name} failed. A direct connection may be blocked by your network.`, 'warn', 4500);
    }
    renderCallOverlay();
  };
  return entry;
}

function flushPeerCandidates(entry) {
  if (!entry) return;
  const queued = entry.pendingCandidates.splice(0);
  for (const candidate of queued) entry.pc.addIceCandidate(candidate).catch(() => {});
}

async function initiateGroupOffer(callSession, peerId) {
  if (state.call !== callSession || !callSession.localStream || callSession.peers.has(peerId)) return;
  const entry = ensureGroupPeer(callSession, peerId);
  try {
    const offer = await entry.pc.createOffer();
    await entry.pc.setLocalDescription(offer);
    if (state.call !== callSession) return;
    sendCallSignal(callSession, 'offer', { to: peerId, sdp: entry.pc.localDescription.sdp });
  } catch {
    toast('Could not connect to a call participant.', 'error');
  }
}

function openGroupCallModal() {
  if (!state.vault) return;
  if (state.call) {
    toast('You are already in a call.', 'info');
    return;
  }
  if (!state.wsReady) {
    toast('You are offline. Reconnect before starting a call.', 'warn');
    return;
  }
  const contacts = state.vault.contacts.filter((contact) => !contact.blocked && !contact.request);
  const errorBox = el('div', { class: 'form-error hidden', attrs: { role: 'alert' } });
  const list = el('div', { class: 'call-pick-list' });
  const boxes = [];
  const startBtn = el('button', { class: 'btn btn-primary', type: 'submit', disabled: true }, icon('users'), el('span', { text: 'Start group call' }));
  const syncSelection = () => {
    const selected = boxes.filter((box) => box.checked);
    startBtn.disabled = selected.length === 0;
    for (const box of boxes) {
      if (!box.checked) box.disabled = selected.length >= MAX_GROUP_PEOPLE - 1;
    }
    hideError(errorBox);
  };
  for (const contact of contacts) {
    const box = el('input', { type: 'checkbox', value: contact.id });
    box.addEventListener('change', syncSelection);
    boxes.push(box);
    const online = state.online.has(contact.id) ? 'online' : 'offline or status hidden';
    list.append(
      el(
        'label',
        { class: 'check-row call-pick-row' },
        box,
        el(
          'span',
          { class: 'call-pick-person' },
          el('strong', { text: contact.name }),
          el('span', { class: 'field-hint', text: contact.username ? `@${contact.username} · ${online}` : online }),
        ),
      ),
    );
  }
  const cancelBtn = el('button', { class: 'btn btn-secondary', type: 'button', text: 'Cancel', on: { click: closeModal } });
  const linkBtn = el('button', { class: 'btn btn-secondary', type: 'button' }, icon('link'), el('span', { text: 'Create call link' }));
  linkBtn.addEventListener('click', () => {
    closeModal();
    void startGroupCall([], { link: true });
  });
  const form = el(
    'form',
    { class: 'modal-form', attrs: { novalidate: true } },
    el('p', {
      class: 'field-hint call-pick-hint',
      text: `Choose 1 to ${MAX_GROUP_PEOPLE - 1} accepted contacts, or create a call link that others open to join. Audio and optional screen sharing. People you pick must be online.`,
    }),
    list,
    errorBox,
    el('div', { class: 'modal-actions' }, cancelBtn, linkBtn, startBtn),
  );
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    const selected = boxes.filter((box) => box.checked).map((box) => box.value);
    if (!selected.length) {
      showError(errorBox, 'Choose at least one contact.');
      return;
    }
    if (selected.length > MAX_GROUP_PEOPLE - 1) {
      showError(errorBox, `A group call can have up to ${MAX_GROUP_PEOPLE} people, including you.`);
      return;
    }
    closeModal();
    void startGroupCall(selected);
  });
  openModal(
    [
      modalHeader('Conference call', 'Start an encrypted group audio call. Each participant connects directly to the others.'),
      form,
    ],
    'group-call',
  );
  resetIdle();
}

async function startGroupCall(peerIds, options = {}) {
  if (state.screen !== 'app' || !state.vault || state.call) return;
  if (!state.wsReady) {
    toast('You are offline. Reconnect before starting a call.', 'warn');
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia || typeof RTCPeerConnection === 'undefined') {
    toast('This browser cannot make encrypted calls.', 'error');
    return;
  }
  const profile = state.vault.profile;
  const isLink = options.link === true;
  const ids = [...new Set(peerIds)].filter((id) => typeof id === 'string' && id !== profile.id).slice(0, MAX_GROUP_PEOPLE - 1);
  if (!ids.length && !isLink) return;
  const callSession = {
    mode: 'group',
    id: randomId(),
    link: isLink,
    hostId: profile.id,
    peerId: profile.id,
    direction: 'out',
    status: 'ringing',
    participants: new Set([profile.id, ...ids]),
    joined: new Set([profile.id]),
    invitees: new Set(ids),
    peers: new Map(),
    localStream: null,
    startedAt: null,
    timer: null,
    timeout: null,
    muted: false,
  };
  state.call = callSession;
  renderCallOverlay();
  try {
    callSession.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  } catch (error) {
    if (state.call === callSession) {
      cleanupCall(callSession);
      toast(micErrorMessage(error), 'error');
    }
    return;
  }
  if (state.call !== callSession || state.screen !== 'app') {
    for (const track of callSession.localStream.getTracks()) track.stop();
    return;
  }
  if (!sendWs({ type: 'call', callId: callSession.id, kind: 'group-offer', participants: ids, ...(isLink ? { link: true } : {}) })) {
    toast('Could not start the group call. Reconnect and try again.', 'warn');
    cleanupCall(callSession);
    return;
  }
  if (isLink) {
    toast('Call link ready. Select Copy link to share it.', 'info', 3600);
  } else {
    callSession.timeout = setTimeout(() => {
      if (state.call === callSession && callSession.joined.size <= 1) {
        toast('No one answered the group call.', 'info');
        cleanupCall(callSession, { signalKind: 'end' });
      }
    }, 40_000);
  }
  resetIdle();
}

async function startCall() {
  if (state.screen !== 'app' || !state.vault || state.call) return;
  const chat = getChatInfo(state.activeChatId);
  if (!chat || chat.self) {
    toast('Open a contact to start a call.', 'info');
    return;
  }
  if (chat.blocked || chat.request) {
    toast('Accept or unblock this contact before calling.', 'info');
    return;
  }
  if (!state.wsReady) {
    toast('You are offline. Reconnect before starting a call.', 'warn');
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia || typeof RTCPeerConnection === 'undefined') {
    toast('This browser cannot make encrypted calls.', 'error');
    return;
  }

  const callSession = {
    mode: 'direct',
    id: randomId(),
    peerId: chat.id,
    direction: 'out',
    status: 'ringing',
    pc: null,
    localStream: null,
    remoteStream: null,
    pendingCandidates: [],
    offerSdp: null,
    startedAt: null,
    timer: null,
    timeout: null,
    muted: false,
  };
  state.call = callSession;
  callSession.timeout = setTimeout(() => {
    if (state.call === callSession && callSession.status === 'ringing') {
      toast(`${chat.name} did not answer.`, 'info');
      cleanupCall(callSession, { signalKind: 'end' });
    }
  }, 40_000);
  renderCallOverlay();

  try {
    callSession.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  } catch (error) {
    if (state.call === callSession) {
      cleanupCall(callSession);
      toast(micErrorMessage(error), 'error');
    }
    return;
  }
  if (state.call !== callSession || state.screen !== 'app') {
    for (const track of callSession.localStream.getTracks()) track.stop();
    return;
  }

  try {
    setupPeerConnection(callSession);
    const offer = await callSession.pc.createOffer();
    await callSession.pc.setLocalDescription(offer);
    if (state.call !== callSession) return;
    sendCallSignal(callSession, 'offer', { sdp: callSession.pc.localDescription.sdp });
  } catch {
    toast('Could not start the encrypted call.', 'error');
    if (state.call === callSession) cleanupCall(callSession, { signalKind: 'end' });
  }
}

async function acceptCall() {
  const callSession = state.call;
  if (!callSession || callSession.direction !== 'in' || callSession.status !== 'ringing') return;
  if (callSession.timeout) {
    clearTimeout(callSession.timeout);
    callSession.timeout = null;
  }
  if (!navigator.mediaDevices?.getUserMedia || typeof RTCPeerConnection === 'undefined') {
    cleanupCall(callSession, { signalKind: 'decline' });
    toast('This browser cannot make encrypted calls.', 'error');
    return;
  }
  try {
    callSession.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  } catch (error) {
    if (state.call === callSession) {
      cleanupCall(callSession, { signalKind: 'decline' });
      toast(micErrorMessage(error), 'error');
    }
    return;
  }
  if (state.call !== callSession || state.screen !== 'app') {
    for (const track of callSession.localStream.getTracks()) track.stop();
    return;
  }
  if (callSession.mode === 'group') {
    const myId = state.vault?.profile.id;
    if (myId) callSession.joined.add(myId);
    callSession.status = 'connecting';
    renderCallOverlay();
    sendCallSignal(callSession, 'join');
    resetIdle();
    return;
  }
  try {
    setupPeerConnection(callSession);
    await callSession.pc.setRemoteDescription({ type: 'offer', sdp: callSession.offerSdp });
    flushPendingCandidates(callSession);
    const answer = await callSession.pc.createAnswer();
    await callSession.pc.setLocalDescription(answer);
    if (state.call !== callSession) return;
    callSession.status = 'connecting';
    renderCallOverlay();
    sendCallSignal(callSession, 'answer', { sdp: callSession.pc.localDescription.sdp });
  } catch {
    toast('Could not answer the call.', 'error');
    if (state.call === callSession) cleanupCall(callSession, { signalKind: 'end' });
  }
}

function declineCall() {
  const callSession = state.call;
  if (!callSession) return;
  cleanupCall(callSession, { signalKind: callSession.direction === 'in' ? 'decline' : 'end' });
}

function endCurrentCall() {
  if (!state.call) return;
  cleanupCall(state.call, { signalKind: 'end' });
}

function toggleMute() {
  const callSession = state.call;
  if (!callSession || !callSession.localStream) return;
  callSession.muted = !callSession.muted;
  for (const track of callSession.localStream.getAudioTracks()) track.enabled = !callSession.muted;
  renderCallOverlay();
  resetIdle();
}

function handleCallUnavailable(message) {
  const callSession = state.call;
  if (message.reason === 'no_call') {
    toast('This call link is not active. The call may have ended.', 'info', 4200);
    return;
  }
  if (message.reason === 'full') {
    toast('This call is full (up to 32 people).', 'info', 4200);
    return;
  }
  if (!callSession || callSession.id !== message.callId || callSession.direction !== 'out') return;
  if (callSession.mode === 'group') {
    cleanupCall(callSession);
    toast(
      `The group call was not started: someone you chose is ${message.reason === 'busy' ? 'on another call' : 'offline'}.`,
      'info',
      4200,
    );
    return;
  }
  const peer = callPeerInfo(callSession.peerId);
  cleanupCall(callSession);
  toast(`${peer.name} is ${message.reason === 'busy' ? 'on another call' : 'offline'}.`, 'info');
}

async function handleCallSignal(message) {
  if (!message || typeof message.callId !== 'string' || typeof message.from !== 'string' || typeof message.kind !== 'string') return;
  const current = state.call;
  const myId = state.vault?.profile.id;

  if (
    message.kind === 'record-request' ||
    message.kind === 'record-response' ||
    message.kind === 'record-start' ||
    message.kind === 'record-stop'
  ) {
    if (!current || current.id !== message.callId) return;
    if (current.mode === 'direct' && current.peerId !== message.from) return;
    const rec = ensureCallRecord(current);
    if (message.kind === 'record-request') {
      if (current.mode === 'group' && (!current.joined.has(message.from) || !current.joined.has(myId))) return;
      if (rec.incoming.get(message.from) === 'allowed') return;
      rec.incoming.set(message.from, 'pending');
      toast(`${callPeerInfo(message.from).name} wants to record this call.`, 'warn', 6500);
      renderCallOverlay();
      resetIdle();
      return;
    }
    if (message.kind === 'record-response') {
      if (!rec.outgoing || !rec.outgoing.pending.has(message.from)) return;
      rec.outgoing.pending.delete(message.from);
      const name = callPeerInfo(message.from).name;
      if (message.allow !== true) {
        const approved = [...rec.outgoing.approved];
        rec.outgoing = null;
        rec.recordingBy = null;
        for (const id of approved) sendCallSignal(current, 'record-stop', { to: id });
        sendCallSignal(current, 'record-stop', { to: message.from });
        toast(`${name} declined call recording.`, 'info', 4400);
        renderCallOverlay();
        return;
      }
      rec.outgoing.approved.add(message.from);
      if (rec.outgoing.pending.size === 0) startCallRecording(current);
      else renderCallOverlay();
      return;
    }
    if (message.kind === 'record-start') {
      rec.recordingBy = message.from;
      toast(`${callPeerInfo(message.from).name} started recording this call.`, 'warn', 5200);
      renderCallOverlay();
      return;
    }
    if (message.kind === 'record-stop') {
      if (rec.recordingBy === message.from) {
        rec.recordingBy = null;
        toast(`${callPeerInfo(message.from).name} stopped recording.`, 'info', 3600);
        renderCallOverlay();
      }
      return;
    }
  }

  if (message.kind === 'group-invite') {
    if (current) {
      if (current.id !== message.callId) sendWs({ type: 'call', to: message.from, callId: message.callId, kind: 'busy' });
      return;
    }
    const set = new Set((Array.isArray(message.participants) ? message.participants : []).filter((id) => typeof id === 'string'));
    set.add(message.from);
    if (myId) set.add(myId);
    const incoming = {
      mode: 'group',
      id: message.callId,
      hostId: message.from,
      peerId: message.from,
      direction: 'in',
      status: 'ringing',
      participants: set,
      joined: new Set(),
      invitees: new Set([...set].filter((id) => id !== message.from && id !== myId)),
      link: message.link === true,
      peers: new Map(),
      localStream: null,
      startedAt: null,
      timer: null,
      timeout: null,
      muted: false,
    };
    state.call = incoming;
    incoming.timeout = setTimeout(() => {
      if (state.call === incoming && incoming.status === 'ringing') cleanupCall(incoming, { signalKind: 'decline' });
    }, 35_000);
    renderCallOverlay();
    return;
  }

  if (message.kind === 'offer') {
    if (typeof message.sdp !== 'string' || message.sdp.length < 20) return;
    if (current && current.mode === 'group' && current.id === message.callId) {
      if (message.from === myId) return;
      const entry = ensureGroupPeer(current, message.from);
      try {
        await entry.pc.setRemoteDescription({ type: 'offer', sdp: message.sdp });
        flushPeerCandidates(entry);
        const answer = await entry.pc.createAnswer();
        await entry.pc.setLocalDescription(answer);
        if (state.call !== current) return;
        sendCallSignal(current, 'answer', { to: message.from, sdp: entry.pc.localDescription.sdp });
        renderCallOverlay();
      } catch {
        toast('Could not connect to a call participant.', 'error');
      }
      return;
    }
    // A running 1-to-1 call can renegotiate (for example when screen sharing starts or stops).
    if (current && current.mode === 'direct' && current.id === message.callId && current.pc && message.from === current.peerId) {
      try {
        await current.pc.setRemoteDescription({ type: 'offer', sdp: message.sdp });
        flushPendingCandidates(current);
        const answer = await current.pc.createAnswer();
        await current.pc.setLocalDescription(answer);
        if (state.call !== current) return;
        sendCallSignal(current, 'answer', { sdp: current.pc.localDescription.sdp });
      } catch {
        toast('Could not update the call.', 'error');
      }
      return;
    }
    if (current) {
      if (current.id !== message.callId) {
        sendWs({ type: 'call', to: message.from, callId: message.callId, kind: 'busy' });
      }
      return;
    }
    const incoming = {
      mode: 'direct',
      id: message.callId,
      peerId: message.from,
      direction: 'in',
      status: 'ringing',
      pc: null,
      localStream: null,
      remoteStream: null,
      pendingCandidates: [],
      offerSdp: message.sdp,
      startedAt: null,
      timer: null,
      timeout: null,
      muted: false,
    };
    state.call = incoming;
    incoming.timeout = setTimeout(() => {
      if (state.call === incoming && incoming.status === 'ringing') cleanupCall(incoming, { signalKind: 'end' });
    }, 35_000);
    renderCallOverlay();
    return;
  }

  if (!current || current.id !== message.callId) return;

  if (current.mode === 'group') {
    if (message.kind === 'participants-updated') {
      if (Array.isArray(message.participants)) {
        current.participants = new Set(message.participants.filter((id) => typeof id === 'string'));
      }
      if (Array.isArray(message.joined)) {
        current.joined = new Set(message.joined.filter((id) => typeof id === 'string'));
      }
      if (myId) current.participants.add(myId);
      for (const id of current.joined) current.participants.add(id);
      current.invitees = new Set([...current.participants].filter((id) => id !== myId && !current.joined.has(id)));
      renderCallOverlay();
      return;
    }
    if (message.kind === 'participant-joined') {
      if (Array.isArray(message.joined)) {
        current.joined = new Set(message.joined.filter((id) => typeof id === 'string'));
      }
      if (Array.isArray(message.participants)) {
        current.participants = new Set(message.participants.filter((id) => typeof id === 'string'));
      }
      current.participants.add(message.from);
      if (myId) current.participants.add(myId);
      for (const id of current.joined) current.participants.add(id);
      current.invitees = new Set([...current.participants].filter((id) => id !== myId && !current.joined.has(id)));
      if (current.record?.recording) {
        stopCallRecording(current);
        toast('Recording stopped because a new person joined the call.', 'warn', 4400);
      }
      if (message.from !== myId) {
        if (current.timeout) {
          clearTimeout(current.timeout);
          current.timeout = null;
        }
        if (!(current.direction === 'in' && !current.joined.has(myId))) void initiateGroupOffer(current, message.from);
      }
      renderCallOverlay();
      return;
    }
    if (message.kind === 'participant-left') {
      current.joined.delete(message.from);
      current.invitees.delete(message.from);
      current.participants.delete(message.from);
      const entry = current.peers.get(message.from);
      if (entry) {
        current.peers.delete(message.from);
        closePeerEntry(entry);
      }
      current.record?.incoming.delete(message.from);
      if (current.record?.recordingBy === message.from) {
        current.record.recordingBy = null;
        toast(`${callPeerInfo(message.from).name} left the call. The recording warning was cleared.`, 'info', 4000);
      }
      if (current.direction === 'out' && current.joined.size <= 1 && current.invitees.size === 0) {
        toast('Everyone left the call.', 'info');
        cleanupCall(current, { signalKind: 'end' });
        return;
      }
      renderCallOverlay();
      return;
    }
    if (message.kind === 'decline') {
      current.invitees.delete(message.from);
      current.joined.delete(message.from);
      current.participants.delete(message.from);
      const entry = current.peers.get(message.from);
      if (entry) {
        current.peers.delete(message.from);
        closePeerEntry(entry);
      }
      if (current.direction === 'out' && current.joined.size <= 1 && current.invitees.size === 0) {
        toast('No one joined the group call.', 'info');
        cleanupCall(current, { signalKind: 'end' });
        return;
      }
      renderCallOverlay();
      return;
    }
    if (message.kind === 'answer') {
      if (typeof message.sdp !== 'string' || message.sdp.length < 20) return;
      const entry = current.peers.get(message.from);
      if (!entry) return;
      try {
        await entry.pc.setRemoteDescription({ type: 'answer', sdp: message.sdp });
        flushPeerCandidates(entry);
      } catch {
        toast('A participant could not connect.', 'warn');
      }
      return;
    }
    if (message.kind === 'ice') {
      if (!message.candidate) return;
      let entry = current.peers.get(message.from);
      if (!entry) {
        if (!current.localStream) return;
        entry = ensureGroupPeer(current, message.from);
      }
      if (!entry.pc.remoteDescription?.type) entry.pendingCandidates.push(message.candidate);
      else entry.pc.addIceCandidate(message.candidate).catch(() => {});
      return;
    }
    if (message.kind === 'end') {
      if (current.direction === 'in') toast('The group call ended.', 'info');
      cleanupCall(current);
      return;
    }
    return;
  }

  if (current.peerId !== message.from) return;

  if (message.kind === 'answer') {
    if (!current.pc || typeof message.sdp !== 'string' || message.sdp.length < 20) return;
    current.pc
      .setRemoteDescription({ type: 'answer', sdp: message.sdp })
      .then(() => {
        if (state.call !== current) return;
        flushPendingCandidates(current);
        if (current.status === 'ringing') {
          current.status = 'connecting';
          renderCallOverlay();
        }
      })
      .catch(() => {
        toast('Call could not connect.', 'error');
        if (state.call === current) cleanupCall(current, { signalKind: 'end' });
      });
    return;
  }

  if (message.kind === 'ice') {
    if (!message.candidate) return;
    if (!current.pc || !current.pc.remoteDescription?.type) {
      current.pendingCandidates.push(message.candidate);
    } else {
      current.pc.addIceCandidate(message.candidate).catch(() => {});
    }
    return;
  }

  if (message.kind === 'decline') {
    if (current.direction === 'out') toast(`${callPeerInfo(current.peerId).name} declined the call.`, 'info');
    cleanupCall(current);
    return;
  }
  if (message.kind === 'busy') {
    if (current.direction === 'out') toast(`${callPeerInfo(current.peerId).name} is on another call.`, 'info');
    cleanupCall(current);
    return;
  }
  if (message.kind === 'end') cleanupCall(current);
}

// ---------- Event wiring & boot ----------

function bindPasswordToggles() {
  for (const button of document.querySelectorAll('[data-toggle-password]')) {
    button.addEventListener('click', () => {
      const input = document.getElementById(button.dataset.togglePassword);
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      const use = button.querySelector('use');
      if (use) use.setAttribute('href', show ? '#i-eye-off' : '#i-eye');
    });
  }
}

function bindEvents() {
  // Auth
  for (const button of dom.authTabs) {
    button.addEventListener('click', () => setAuthTab(button.dataset.authTab));
  }
  dom.signupForm.addEventListener('submit', handleSignup);
  dom.signinForm.addEventListener('submit', handleSignin);
  dom.signupPassword.addEventListener('input', () => {
    updateStrengthUI(dom.signupPassword.value);
    hideError(dom.signupError);
  });
  dom.signupUsername.addEventListener('input', () => {
    if (dom.signupPassword.value) updateStrengthUI(dom.signupPassword.value);
    hideError(dom.signupError);
  });
  dom.signupEmail.addEventListener('input', () => {
    if (dom.signupPassword.value) updateStrengthUI(dom.signupPassword.value);
    hideError(dom.signupError);
  });
  dom.signupConfirm.addEventListener('input', () => hideError(dom.signupError));
  dom.signinEmail.addEventListener('input', () => hideError(dom.signinError));
  dom.signinPassword.addEventListener('input', () => hideError(dom.signinError));
  bindPasswordToggles();
  $('#auth-safety-btn')?.addEventListener('click', openSafetyGuideModal);

  // Lock and wipe screens
  dom.unlockForm.addEventListener('submit', handleUnlock);
  dom.unlockPassword.addEventListener('input', () => hideError(dom.unlockError));
  dom.wipedContinue.addEventListener('click', () => {
    const reason = state.wiped.reason;
    dom.wipedServer.classList.add('hidden');
    dom.wipedRetry.classList.add('hidden');
    dom.wipedContinue.classList.remove('hidden');
    showAuth('signup', {
      notice:
        reason === 'failed_attempts'
          ? 'All old data was erased after three wrong passwords. Create a new private account to start again.'
          : 'Your old account was erased. Create a new private account to start again.',
    });
  });
  dom.wipedRetry.addEventListener('click', retryServerWipe);

  // Sidebar
  dom.profileBtn.addEventListener('click', openSettingsModal);
  dom.settingsBtn.addEventListener('click', openSettingsModal);
  dom.addContactBtn.addEventListener('click', openAddContactModal);
  if (dom.notifyEnableBtn) {
    dom.notifyEnableBtn.addEventListener('click', async () => {
      await requestMessageNotifications();
      updateNotifyPrompt();
    });
  }
  if (dom.notifyDismissBtn) {
    dom.notifyDismissBtn.addEventListener('click', () => {
      storageSet(NOTIFY_DISMISS_KEY, '1');
      updateNotifyPrompt();
    });
  }
  dom.emptyAddBtn.addEventListener('click', openAddContactModal);
  if (dom.newGroupBtn) dom.newGroupBtn.addEventListener('click', openNewGroupModal);
  if (dom.aiBtn) dom.aiBtn.addEventListener('click', openAiToolsModal);
  dom.lockNowBtn.addEventListener('click', lockNow);
  dom.chatSearch.addEventListener('input', () => {
    state.searchQuery = dom.chatSearch.value;
    renderChatList();
  });
  if (dom.chatFilters) {
    dom.chatFilters.addEventListener('click', (event) => {
      const target = event.target instanceof Element ? event.target.closest('[data-chat-filter]') : null;
      if (!target) return;
      state.searchFilter = target.dataset.chatFilter || 'all';
      for (const chip of dom.chatFilters.querySelectorAll('[data-chat-filter]')) {
        chip.classList.toggle('active', chip === target);
      }
      renderChatList();
    });
  }

  // Conversation
  dom.backBtn.addEventListener('click', closeChat);
  dom.chatPeerBtn.addEventListener('click', openContactModal);
  dom.chatInfoBtn.addEventListener('click', openContactModal);
  dom.callBtn.addEventListener('click', startCall);
  if (dom.groupCallBtn) dom.groupCallBtn.addEventListener('click', openGroupCallModal);
  dom.acceptRequestBtn.addEventListener('click', acceptRequest);
  dom.blockRequestBtn.addEventListener('click', () => blockContact(state.activeChatId, false));
  dom.unblockBtn.addEventListener('click', () => unblockContact(state.activeChatId, false));

  // Composer
  dom.composeForm.addEventListener('submit', (event) => {
    event.preventDefault();
    submitComposer();
  });
  dom.sendBtn.addEventListener('click', submitComposer);
  dom.messageInput.addEventListener('input', () => {
    autoGrowInput();
    updateSendButton();
  });
  dom.messageInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      submitComposer();
    }
  });
  dom.emojiBtn.addEventListener('click', () => setEmojiOpen(!state.emojiOpen));
  dom.attachBtn.addEventListener('click', () => {
    const info = getChatInfo(state.activeChatId);
    if (!info || info.blocked || info.request) return;
    dom.fileInput.click();
  });
  if (dom.scanBtn) {
    dom.scanBtn.addEventListener('click', () => {
      const info = getChatInfo(state.activeChatId);
      if (!info || info.blocked || info.request) return;
      dom.fileInput.setAttribute('capture', 'environment');
      dom.fileInput.setAttribute('accept', 'image/*');
      dom.fileInput.click();
    });
  }
  if (dom.replyCancel) {
    dom.replyCancel.addEventListener('click', () => {
      if (state.editing) cancelEdit();
      else {
        state.replyDraft = null;
        updateReplyBar();
      }
      dom.messageInput.focus();
    });
  }
  dom.fileInput.addEventListener('change', () => {
    dom.fileInput.removeAttribute('capture');
    dom.fileInput.removeAttribute('accept');
    const file = dom.fileInput.files?.[0];
    if (file) void handleFileSelection(file);
  });
  if (dom.voiceBtn) {
    dom.voiceBtn.addEventListener('click', () => {
      if (state.recording) stopVoiceRecording();
      else void startVoiceRecording();
    });
  }
  if (dom.recordingStop) dom.recordingStop.addEventListener('click', stopVoiceRecording);
  if (dom.recordingCancel) dom.recordingCancel.addEventListener('click', () => cancelVoiceRecording(false));
  if (dom.viewOnceBtn) {
    dom.viewOnceBtn.addEventListener('click', () => {
      state.viewOnce = !state.viewOnce;
      if (state.composerFile) renderSafeFilePreview();
      updateViewOnceUI();
      if (state.viewOnce) {
        toast(
          canBeViewOnce(state.composerFile)
            ? 'View once is on. This photo or voice note can be opened one time.'
            : 'View once is on. Add a photo or record a voice note.',
          'info',
          2800,
        );
      }
      resetIdle();
    });
  }

  // Global dismissal
  document.addEventListener('click', (event) => {
    if (!state.emojiOpen) return;
    const target = event.target;
    if (target instanceof Node && !dom.emojiPanel.contains(target) && !dom.emojiBtn.contains(target)) {
      setEmojiOpen(false);
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (dom.lightboxRoot.firstChild) {
      closeLightbox();
      return;
    }
    if (dom.modalRoot.firstChild) {
      closeModal();
      return;
    }
    if (state.emojiOpen) setEmojiOpen(false);
  });

  // Notification clicks from the service worker open the matching chat.
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (event) => {
      const data = event.data;
      if (!data || data.type !== 'open-chat') return;
      if (state.screen !== 'app' || !state.vault) return;
      if (getChatInfo(data.chatId)) openChat(data.chatId);
    });
  }

  // Inactivity auto-lock
  const activityEvents = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'scroll'];
  for (const eventName of activityEvents) {
    window.addEventListener(eventName, resetIdle, { capture: true, passive: true });
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (state.screen === 'app') state.idle.hiddenAt = Date.now();
      return;
    }
    if (state.screen !== 'app') {
      state.idle.hiddenAt = null;
      return;
    }
    if (state.idle.hiddenAt && Date.now() - state.idle.hiddenAt >= AUTO_LOCK_MS) {
      state.idle.hiddenAt = null;
      lockNow();
      return;
    }
    state.idle.hiddenAt = null;
    if (state.activeChatId && !isSelfChat(state.activeChatId)) {
      const changed = markChatRead(state.activeChatId);
      if (changed) {
        renderChatList();
        renderChatView(false);
      }
    }
  });
}

function boot() {
  if (!globalThis.isSecureContext) {
    blockInsecureConnection();
    return;
  }
  captureCallLinkFromUrl();
  buildEmojiPanel();
  bindEvents();
  setInterval(lockTick, 200);

  if (!globalThis.crypto?.subtle || typeof indexedDB === 'undefined') {
    showAuth('signup');
    showError(
      dom.signupError,
      'Cipher needs a modern browser with Web Crypto and local storage. Open it over HTTPS or on localhost.',
    );
    return;
  }

  enforceSavedProxyRules();
  const account = readAccount();
  if (account) showLockScreen();
  else showAuth('signup');
}

boot();


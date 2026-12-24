// Cipher app-shell service worker.
// Static files are network-first with an offline cache fallback.
// API requests, WebSocket upgrade requests, and anything cross-origin are never cached.
const CACHE_NAME = 'cipher-shell-v9';
const SHELL = [
  '/',
  '/index.html',
  '/dating.html',
  '/dating.js',
  '/styles.css',
  '/glass.css',
  '/app.js',
  '/crypto.js',
  '/security.js',
  '/proxy-rules.js',
  '/pwa.js',
  '/shield.js',
  '/favicon.svg',
  '/manifest.webmanifest',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-maskable-512.png',
  '/icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return;
  }
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname === '/ws') return;
  if (!SHELL.includes(url.pathname) && request.mode !== 'navigate') return;

  event.respondWith(
    fetch(request)
      .then((response) => {
        if (response.ok && SHELL.includes(url.pathname)) {
          const copy = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(url.pathname, copy)).catch(() => {});
        }
        return response;
      })
      .catch(async () => {
        const cached = await caches.match(url.pathname === '/' ? '/index.html' : url.pathname);
        if (cached) return cached;
        if (request.mode === 'navigate') {
          const shell = await caches.match('/index.html');
          if (shell) return shell;
        }
        return new Response('Cipher is offline. Connect to the internet and try again.', {
          status: 503,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }),
  );
});

// A click on a message notification focuses Cipher and opens that chat.
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const chatId = event.notification.data && event.notification.data.chatId;
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
      for (const client of windows) {
        if (new URL(client.url).origin !== self.location.origin) continue;
        if (chatId) client.postMessage({ type: 'open-chat', chatId });
        if ('focus' in client) {
          try {
            await client.focus();
          } catch {
            /* ignore */
          }
        }
        return;
      }
      await self.clients.openWindow('/');
    })(),
  );
});

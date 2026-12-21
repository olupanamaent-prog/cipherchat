// Register the app-shell service worker so Cipher can open from a phone home screen.
// API calls and WebSocket traffic always go to the network and are never cached.
if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {
      /* The app still works without the offline shell. */
    });
  });
}

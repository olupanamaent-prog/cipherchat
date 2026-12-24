// Partial privacy shield for the web app.
// It hides the page when the browser window loses focus or the tab is hidden.
// This is a limited shield. A web page cannot block screenshots or screen
// recording. The installed Cipher Windows and Android apps can block them.
(() => {
  'use strict';

  function init() {
    if (document.getElementById('privacy-shield')) return;
    const shield = document.createElement('div');
    shield.id = 'privacy-shield';
    shield.className = 'privacy-shield';
    shield.hidden = true;
    shield.setAttribute('role', 'alert');

    const card = document.createElement('div');
    card.className = 'privacy-shield-card';

    const badge = document.createElement('span');
    badge.className = 'privacy-shield-badge';
    badge.textContent = 'Partial screen shield';

    const title = document.createElement('h2');
    title.textContent = 'Screen hidden';

    const text = document.createElement('p');
    text.textContent = 'Cipher hides the screen while this window is not active.';

    const limit = document.createElement('p');
    limit.className = 'privacy-shield-limit';
    limit.textContent =
      'This is a limited shield. It cannot block screenshots or screen recording. For a real block, use the Cipher Windows app or the Cipher Android app.';

    card.append(badge, title, text, limit);
    shield.append(card);
    document.body.append(shield);

    let blurred = false;

    function render() {
      const hide = document.hidden || blurred;
      shield.hidden = !hide;
      document.documentElement.classList.toggle('privacy-shield-on', hide);
    }

    window.addEventListener('blur', () => {
      blurred = true;
      render();
    });
    window.addEventListener('focus', () => {
      blurred = false;
      render();
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) blurred = false;
      render();
    });
    render();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

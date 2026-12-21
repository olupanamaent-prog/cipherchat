const form = document.getElementById('server-form');
const input = document.getElementById('server-url');
const connectBtn = document.getElementById('connect-btn');
const localBtn = document.getElementById('local-btn');
const status = document.getElementById('setup-status');

function setStatus(message, info = false) {
  status.textContent = message || '';
  status.classList.toggle('info', info);
}

function setBusy(busy) {
  input.disabled = busy;
  connectBtn.disabled = busy;
  localBtn.disabled = busy;
  connectBtn.textContent = busy ? 'Checking…' : 'Connect';
}

async function save(url) {
  if (!window.cipherSetup) {
    setStatus('The setup bridge is not available.');
    return;
  }
  setBusy(true);
  setStatus('Checking the server…', true);
  let result;
  try {
    result = await window.cipherSetup.save(url);
  } catch {
    result = { ok: false, error: 'Could not contact the setup service.' };
  }
  if (!result?.ok) {
    setBusy(false);
    setStatus(result?.error || 'Could not save the server address.');
    return;
  }
  setStatus('Saved. Restarting Cipher…', true);
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  setStatus('');
  void save(input.value.trim());
});

localBtn.addEventListener('click', () => {
  setStatus('');
  void save('');
});

(async () => {
  try {
    const info = await window.cipherSetup.getInfo();
    if (info?.origin) input.value = info.origin;
    if (info?.local) {
      setStatus('Cipher is using its built-in local server on this computer.', true);
    }
  } catch {
    /* Leave the field empty. */
  }
  input.focus();
  input.select();
})();

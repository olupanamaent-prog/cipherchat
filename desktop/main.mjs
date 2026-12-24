// Cipher desktop main process.
// Starts the bundled Cipher server on 127.0.0.1 for local use, or connects to a
// shared HTTPS Cipher server chosen in Settings > Change server.
import { app, BrowserWindow, Menu, dialog, ipcMain, session, shell } from 'electron';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_NAME = 'Cipher';
app.setName(APP_NAME);
try {
  app.setPath('userData', path.join(app.getPath('appData'), APP_NAME));
} catch {
  /* Keep the default userData path. */
}

let mainWindow = null;
let setupWindow = null;
let currentOrigin = '';

function serverConfigPath() {
  return path.join(app.getPath('userData'), 'server-url.txt');
}

function getIconPath() {
  const candidate = app.isPackaged ? path.join(process.resourcesPath, 'icon.ico') : path.join(__dirname, 'build', 'icon.ico');
  return fs.existsSync(candidate) ? candidate : undefined;
}

function normalizeServerUrl(raw) {
  if (typeof raw !== 'string') return '';
  let text = raw.trim();
  if (!text) return '';
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `https://${text}`;
  let url;
  try {
    url = new URL(text);
  } catch {
    return '';
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return '';
  if (url.username || url.password) return '';
  const localHosts = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
  if (url.protocol === 'http:' && !localHosts.has(url.hostname.toLowerCase())) return '';
  if (url.pathname && url.pathname !== '/') return '';
  return url.origin;
}

function getSavedRemote() {
  const fromEnv = normalizeServerUrl(process.env.CIPHER_SERVER_URL || '');
  if (fromEnv) return fromEnv;
  try {
    const saved = normalizeServerUrl(fs.readFileSync(serverConfigPath(), 'utf8').trim());
    if (saved) return saved;
  } catch {
    /* No saved server address. */
  }
  return '';
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.unref();
    probe.on('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

async function checkHealth(origin, timeoutMs = 6000) {
  try {
    const response = await fetch(`${origin}/api/health`, {
      cache: 'no-store',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) return false;
    const data = await response.json().catch(() => null);
    return data?.ok === true;
  } catch {
    return false;
  }
}

async function waitForHealth(origin, timeoutMs = 7000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await checkHealth(origin, 1200)) return true;
    await new Promise((resolve) => setTimeout(resolve, 120));
  }
  return false;
}

async function startBundledServer() {
  const serverEntry = app.isPackaged
    ? path.join(process.resourcesPath, 'server', 'index.js')
    : path.join(__dirname, '..', 'server', 'index.js');
  if (!fs.existsSync(serverEntry)) throw new Error(`The server file is missing: ${serverEntry}`);
  const dataDir = path.join(app.getPath('userData'), 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  const port = await getFreePort();
  process.env.HOST = '127.0.0.1';
  process.env.PORT = String(port);
  process.env.DATA_DIR = dataDir;
  await import(pathToFileURL(serverEntry).href);
  return `http://127.0.0.1:${port}`;
}

function isAllowedOrigin(url) {
  try {
    return new URL(url).origin === currentOrigin;
  } catch {
    return false;
  }
}

function configurePermissions() {
  const allowed = new Set(['media', 'fullscreen', 'clipboard-sanitized-write']);
  session.defaultSession.setPermissionRequestHandler((webContents, permission, callback, details) => {
    const requestingUrl = details?.requestingUrl || webContents?.getURL() || '';
    if (!allowed.has(permission) || !isAllowedOrigin(requestingUrl)) {
      callback(false);
      return;
    }
    if (permission === 'media' && Array.isArray(details?.mediaTypes)) {
      const onlyAudioVideo = details.mediaTypes.every((type) => type === 'audio' || type === 'video');
      callback(onlyAudioVideo);
      return;
    }
    callback(true);
  });
  session.defaultSession.setPermissionCheckHandler((_webContents, permission, requestingOrigin) => {
    return allowed.has(permission) && isAllowedOrigin(requestingOrigin);
  });
}

function relaunch() {
  setTimeout(() => {
    app.relaunch();
    app.exit(0);
  }, 350);
}

function openSetupWindow(asMain = false) {
  if (setupWindow && !setupWindow.isDestroyed()) {
    setupWindow.focus();
    return;
  }
  const parent = !asMain && mainWindow && !mainWindow.isDestroyed() ? mainWindow : undefined;
  setupWindow = new BrowserWindow({
    width: 560,
    height: 640,
    resizable: false,
    minimizable: asMain,
    maximizable: false,
    parent,
    modal: !asMain && Boolean(parent),
    show: false,
    backgroundColor: '#0b141a',
    title: 'Cipher — Server connection',
    icon: getIconPath(),
    webPreferences: {
      preload: path.join(__dirname, 'setup-preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  setupWindow.setMenuBarVisibility(false);
  setupWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  setupWindow.once('ready-to-show', () => setupWindow?.show());
  setupWindow.on('closed', () => {
    const wasMain = asMain;
    setupWindow = null;
    if (wasMain && (!mainWindow || mainWindow.isDestroyed())) app.quit();
  });
  setupWindow.loadFile(path.join(__dirname, 'setup.html'));
}

function attachSmokeTest(win, smokeFile) {
  let finished = false;
  let timer = null;
  const finish = (payload, code) => {
    if (finished) return;
    finished = true;
    if (timer) clearTimeout(timer);
    try {
      fs.mkdirSync(path.dirname(smokeFile), { recursive: true });
      fs.writeFileSync(smokeFile, JSON.stringify(payload, null, 2));
    } catch {
      /* Ignore smoke-file write errors. */
    }
    app.exit(code);
  };
  timer = setTimeout(() => finish({ ok: false, error: 'timeout', url: currentOrigin }, 1), 30000);
  win.webContents.once('did-finish-load', async () => {
    try {
      const info = await win.webContents.executeJavaScript(
        `(() => ({
          title: document.title,
          origin: location.origin,
          authVisible: !!document.querySelector('#auth-screen') && !document.querySelector('#auth-screen').classList.contains('hidden'),
          manifest: !!document.querySelector('link[rel="manifest"]'),
          header: document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.content || ''
        }))()`,
      );
      const health = await checkHealth(currentOrigin, 4000);
      const ok = Boolean(info.authVisible && health);
      finish({ ok, health, url: currentOrigin, packaged: app.isPackaged, ...info }, ok ? 0 : 1);
    } catch (error) {
      finish({ ok: false, error: String(error), url: currentOrigin, packaged: app.isPackaged }, 1);
    }
  });
}

function createMainWindow(url) {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
    minWidth: 380,
    minHeight: 560,
    backgroundColor: '#0b141a',
    title: 'Cipher',
    icon: getIconPath(),
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  // Windows 10 2004 and later: the window is left out of screenshots and
  // screen recordings (WDA_EXCLUDEFROMCAPTURE). macOS uses a similar block.
  win.setContentProtection(true);
  mainWindow = win;
  Menu.setApplicationMenu(null);

  const wc = win.webContents;
  wc.setWindowOpenHandler(({ url: target }) => {
    if (/^https?:\/\//i.test(target)) {
      shell.openExternal(target).catch(() => {});
    }
    return { action: 'deny' };
  });
  wc.on('will-navigate', (event, target) => {
    let parsed;
    try {
      parsed = new URL(target);
    } catch {
      event.preventDefault();
      return;
    }
    if (parsed.origin !== currentOrigin) {
      event.preventDefault();
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        shell.openExternal(target).catch(() => {});
      }
    }
  });

  win.once('ready-to-show', () => win.show());
  win.on('closed', () => {
    if (mainWindow === win) mainWindow = null;
  });

  const smokeFile = process.env.CIPHER_SMOKE_FILE;
  if (smokeFile) attachSmokeTest(win, smokeFile);
  win.loadURL(url);
}

function registerIpc() {
  ipcMain.handle('setup:get', () => ({
    origin: currentOrigin,
    local: currentOrigin.startsWith('http://127.0.0.1'),
  }));

  ipcMain.handle('setup:save', async (_event, raw) => {
    const text = typeof raw === 'string' ? raw.trim() : '';
    const configFile = serverConfigPath();
    try {
      fs.mkdirSync(path.dirname(configFile), { recursive: true });
    } catch {
      /* mkdir below will report the real error if needed. */
    }
    if (!text) {
      try {
        fs.rmSync(configFile, { force: true });
      } catch {
        return { ok: false, error: 'Could not remove the saved server address.' };
      }
      relaunch();
      return { ok: true };
    }
    const origin = normalizeServerUrl(text);
    if (!origin) {
      return {
        ok: false,
        error: 'Enter a full HTTPS address like https://cipher.example.com. HTTP is allowed only for localhost.',
      };
    }
    const healthy = await checkHealth(origin, 7000);
    if (!healthy) {
      return { ok: false, error: 'No Cipher server answered at that address. Check the URL and your connection.' };
    }
    try {
      fs.writeFileSync(configFile, `${origin}\n`, { encoding: 'utf8', mode: 0o600 });
    } catch {
      return { ok: false, error: 'Could not save the server address.' };
    }
    relaunch();
    return { ok: true };
  });

  ipcMain.on('desktop:change-server', () => {
    openSetupWindow(false);
  });
}

async function start() {
  registerIpc();
  configurePermissions();

  const savedRemote = getSavedRemote();
  if (savedRemote) {
    currentOrigin = savedRemote;
    if (await checkHealth(savedRemote)) {
      createMainWindow(`${savedRemote}/`);
    } else {
      openSetupWindow(true);
    }
    return;
  }

  try {
    const localOrigin = await startBundledServer();
    if (!(await waitForHealth(localOrigin))) throw new Error('The local server did not answer.');
    currentOrigin = localOrigin;
    createMainWindow(`${localOrigin}/`);
  } catch (error) {
    dialog.showErrorBox(
      'Cipher could not start',
      `The built-in local server did not start.\n\n${error?.message || String(error)}\n\nYou can try to connect to another Cipher server.`,
    );
    currentOrigin = '';
    openSetupWindow(true);
  }
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    const win = setupWindow && !setupWindow.isDestroyed() ? setupWindow : mainWindow && !mainWindow.isDestroyed() ? mainWindow : null;
    if (win) {
      if (win.isMinimized()) win.restore();
      win.show();
      win.focus();
    }
  });

  app.on('window-all-closed', () => {
    app.quit();
  });

  app
    .whenReady()
    .then(start)
    .catch((error) => {
      dialog.showErrorBox('Cipher could not start', String(error?.message || error));
      app.quit();
    });
}

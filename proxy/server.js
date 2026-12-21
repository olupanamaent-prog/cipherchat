// Cipher privacy proxy: forwards /api/* and /ws to one Cipher server.
// It strips client IP headers, so the Cipher server sees the proxy address.
// Messages stay end-to-end encrypted. The proxy can see connection data and
// login requests, so run it on a host that users trust.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import { WebSocketServer, WebSocket } from 'ws';
import { normalizeLocation, countryName } from '../public/proxy-rules.js';

const HOST = process.env.PROXY_HOST || '127.0.0.1';
const PORT = Number(process.env.PROXY_PORT ?? 8787);
const TARGET_RAW = process.env.TARGET_URL || 'http://127.0.0.1:3210';
const ALLOW_ORIGIN = process.env.ALLOW_ORIGIN || '*';
const HTTPS_KEY = process.env.PROXY_HTTPS_KEY || '';
const HTTPS_CERT = process.env.PROXY_HTTPS_CERT || '';
const USE_HTTPS = Boolean(HTTPS_KEY && HTTPS_CERT);
const LOCATION_RAW = (process.env.PROXY_LOCATION || '').trim();
const MAX_WS_PAYLOAD = 8 * 1024 * 1024;

let target;
let location = '';
if (LOCATION_RAW) {
  location = normalizeLocation(LOCATION_RAW) || '';
  if (!location) {
    console.error('[cipher-proxy] PROXY_LOCATION must be a country code like DE or US, or a country name.');
    process.exit(1);
  }
}
try {
  target = new URL(TARGET_RAW);
} catch {
  console.error('[cipher-proxy] TARGET_URL is not a valid URL.');
  process.exit(1);
}
if (target.protocol !== 'http:' && target.protocol !== 'https:') {
  console.error('[cipher-proxy] TARGET_URL must start with http:// or https://.');
  process.exit(1);
}
if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535) {
  console.error('[cipher-proxy] PROXY_PORT must be an integer between 0 and 65535.');
  process.exit(1);
}

const targetOrigin = target.origin;
const targetHost = target.host;
const upstreamTransport = target.protocol === 'https:' ? https : http;
const upstreamWsUrl = `${target.protocol === 'https:' ? 'wss:' : 'ws:'}//${targetHost}/ws`;

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': ALLOW_ORIGIN,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Expose-Headers': 'X-Cipher-Proxy-Location',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
    'Cross-Origin-Resource-Policy': 'cross-origin',
  };
}

function sendProxyError(res, status, message) {
  const payload = Buffer.from(JSON.stringify({ error: message, code: 'proxy_error' }));
  res.writeHead(status, {
    ...corsHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': payload.length,
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

function onRequest(req, res) {
  let reqUrl;
  try {
    reqUrl = new URL(req.url, 'http://proxy.local');
  } catch {
    sendProxyError(res, 400, 'Bad request.');
    return;
  }
  // Account wipe uses a same-origin HttpOnly cookie, so it must not pass
  // through this proxy. Pages and static files are also not served here.
  if (!reqUrl.pathname.startsWith('/api/') || reqUrl.pathname === '/api/wipe-account') {
    sendProxyError(res, 404, 'Not found.');
    return;
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, { ...corsHeaders(), 'Cache-Control': 'no-store' });
    res.end();
    return;
  }
  if (req.method !== 'GET' && req.method !== 'POST') {
    sendProxyError(res, 405, 'Method not allowed.');
    return;
  }

  const forwardHeaders = {
    Host: targetHost,
    Origin: targetOrigin,
    'User-Agent': 'CipherProxy/1.0',
    Accept: req.headers.accept || 'application/json',
  };
  for (const name of ['authorization', 'content-type', 'content-length']) {
    if (req.headers[name] !== undefined) {
      const headerName = name.replace(/(^|-)([a-z])/g, (_, dash, letter) => dash + letter.toUpperCase());
      forwardHeaders[headerName] = req.headers[name];
    }
  }

  const upstreamReq = upstreamTransport.request(
    {
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || undefined,
      method: req.method,
      path: `${reqUrl.pathname}${reqUrl.search}`,
      headers: forwardHeaders,
      timeout: 20_000,
    },
    (upstreamRes) => {
      const outHeaders = { ...corsHeaders(), 'Cache-Control': 'no-store' };
      if (location) outHeaders['X-Cipher-Proxy-Location'] = location;
      for (const name of ['content-type', 'retry-after', 'content-length']) {
        if (upstreamRes.headers[name] !== undefined) {
          const headerName = name.replace(/(^|-)([a-z])/g, (_, dash, letter) => dash + letter.toUpperCase());
          outHeaders[headerName] = upstreamRes.headers[name];
        }
      }
      res.writeHead(upstreamRes.statusCode || 502, outHeaders);
      upstreamRes.pipe(res);
    },
  );
  upstreamReq.on('timeout', () => upstreamReq.destroy(new Error('Upstream timeout')));
  upstreamReq.on('error', () => {
    if (!res.headersSent) sendProxyError(res, 502, 'The Cipher server could not be reached through this proxy.');
    else res.destroy();
  });
  req.pipe(upstreamReq);
}

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_WS_PAYLOAD, perMessageDeflate: false });

let server;
if (USE_HTTPS) {
  server = https.createServer(
    { key: fs.readFileSync(HTTPS_KEY), cert: fs.readFileSync(HTTPS_CERT), minVersion: 'TLSv1.2' },
    onRequest,
  );
} else {
  server = http.createServer(onRequest);
}
server.requestTimeout = 20_000;
server.headersTimeout = 15_000;
server.keepAliveTimeout = 5_000;

server.on('upgrade', (req, socket, head) => {
  let pathname = '';
  try {
    pathname = new URL(req.url, 'http://proxy.local').pathname;
  } catch {
    socket.destroy();
    return;
  }
  if (pathname !== '/ws') {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (clientWs) => {
    const upstream = new WebSocket(upstreamWsUrl, {
      perMessageDeflate: false,
      handshakeTimeout: 8_000,
      headers: { Origin: targetOrigin, 'User-Agent': 'CipherProxy/1.0' },
    });
    const queue = [];

    upstream.on('open', () => {
      for (const item of queue.splice(0)) {
        if (upstream.readyState === WebSocket.OPEN) upstream.send(item.data, { binary: item.binary });
      }
    });
    clientWs.on('message', (data, isBinary) => {
      if (upstream.readyState === WebSocket.OPEN) upstream.send(data, { binary: isBinary });
      else if (upstream.readyState === WebSocket.CONNECTING && queue.length < 32) queue.push({ data, binary: isBinary });
    });
    upstream.on('message', (data, isBinary) => {
      if (clientWs.readyState === WebSocket.OPEN) clientWs.send(data, { binary: isBinary });
    });
    upstream.on('close', (code, reason) => {
      if (clientWs.readyState !== WebSocket.OPEN) return;
      const text = reason?.toString().slice(0, 100) || '';
      try {
        clientWs.close(code === 1006 ? 1011 : code, code === 1006 ? 'Upstream closed' : text);
      } catch {
        clientWs.terminate();
      }
    });
    upstream.on('error', () => {
      try {
        clientWs.close(1011, 'Proxy upstream error');
      } catch {
        clientWs.terminate();
      }
    });
    clientWs.on('close', (code, reason) => {
      const text = reason?.toString().slice(0, 100) || '';
      try {
        if (upstream.readyState === WebSocket.OPEN || upstream.readyState === WebSocket.CONNECTING) {
          upstream.close(code === 1006 || code === 1011 ? 1000 : code, text);
        }
      } catch {
        upstream.terminate();
      }
    });
    clientWs.on('error', () => {
      try {
        upstream.terminate();
      } catch {
        /* ignore */
      }
    });
  });
});

let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const ws of wss.clients) {
    try {
      ws.close(1001, 'Proxy shutting down');
    } catch {
      /* ignore */
    }
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.on('error', (error) => {
  console.error('[cipher-proxy] server error:', error.message);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  const address = server.address();
  const scheme = USE_HTTPS ? 'https' : 'http';
  console.log(`[cipher-proxy] forwarding /api and /ws to ${targetOrigin}`);
  if (location) console.log(`[cipher-proxy] reporting location ${location} (${countryName(location)})`);
  console.log(`[cipher-proxy] listening on ${scheme}://${HOST}:${address.port}`);
});

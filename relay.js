'use strict';
// Instinct browser relay - single file, no dependencies.
// Bridges operator HTTP calls to the Chrome extension over a WebSocket.
// Never logs page content, cookies, URLs or tokens.

const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const OPERATOR_TOKEN = process.env.OPERATOR_TOKEN || '';
const INSTALL_KEY = process.env.INSTALL_KEY || '';
const ACCOUNT = process.env.ACCOUNT_LABEL || 'owner';

if (!OPERATOR_TOKEN || !INSTALL_KEY) {
  console.error('missing OPERATOR_TOKEN or INSTALL_KEY');
  process.exit(1);
}

const S = {
  ws: null,
  socks: [],
  connectedAt: null,
  lastSeen: null,
  device: { version: '', enabled: false, allowlist: [], tabs: 0, account: '' },
  pending: new Map(),
  seq: 0,
  shot: null,
  shotAt: null,
  events: [],
  chunks: new Map(),
};

// ===================== DESKTOP AGENT CHANNEL =====================
// A second, separate channel on the same relay for the Windows desktop program.
// It never touches the browser state above: browser calls keep working exactly as before.
const D = {
  sock: null,
  connectedAt: null,
  lastSeen: null,
  device: {},
  pending: new Map(),
  seq: 0,
  events: [],
  shot: null,
  shotAt: null,
};

function dNote(name) {
  D.events.push({ t: new Date().toISOString(), e: name });
  if (D.events.length > 50) D.events.shift();
}
function dLive() {
  if (!D.sock || !D.sock.ws || D.sock.ws.destroyed) return false;
  // A PC that stops answering (closed lid, killed process, dropped network) must not look connected.
  if (D.lastSeen && Date.now() - Date.parse(D.lastSeen) > 90000) return false;
  return true;
}
function dDrop(sock, why) {
  if (D.sock !== sock) return;
  D.sock = null;
  D.device = {};
  dNote('disconnect:' + why);
  for (const [, p] of D.pending) { try { clearTimeout(p.timer); p.reject(new Error('the PC disconnected')); } catch (e) {} }
  D.pending.clear();
}
function dSend(obj) {
  if (dLive()) wsSendOn(D.sock.ws, JSON.stringify(obj));
}
function dCall(method, params, timeoutMs) {
  return new Promise((resolve, reject) => {
    if (!dLive()) return reject(new Error('desktop program is not connected'));
    const id = 'd' + (++D.seq);
    const timer = setTimeout(() => { D.pending.delete(id); reject(new Error('timeout waiting for the PC')); }, timeoutMs || 30000);
    D.pending.set(id, { resolve, reject, timer });
    try {
      dSend({ type: 'cmd', id, method, params: params || {} });
      dNote(method);
    } catch (e) {
      clearTimeout(timer); D.pending.delete(id); reject(new Error('send failed'));
    }
  });
}

function onDesktopMessage(text) {
  let m;
  try { m = JSON.parse(text); } catch (e) { return; }
  if (m.type === 'hello') {
    if (!eq(m.key, INSTALL_KEY)) { try { D.sock && D.sock.ws.end(); } catch (e) {} D.sock = null; return; }
    D.connectedAt = new Date().toISOString();
    D.lastSeen = D.connectedAt;
    if (m.device) Object.assign(D.device, m.device);
    dSend({ type: 'hello_ok', account: ACCOUNT });
    dNote('connect');
    return;
  }
  if (m.type === 'state') {
    D.lastSeen = new Date().toISOString();
    Object.assign(D.device, m.device || {});
    return;
  }
  if (m.type === 'ping') { dSend({ type: 'pong' }); return; }
  if (m.type === 'result') {
    const p = D.pending.get(m.id);
    if (!p) return;
    clearTimeout(p.timer); D.pending.delete(m.id);
    D.lastSeen = new Date().toISOString();
    if (!m.ok) return p.reject(new Error(m.error || 'desktop program error'));
    return p.resolve(m.data || {});
  }
}

function desktopUpgrade(req, socket) {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  const sock = { ws: socket, at: new Date().toISOString() };
  D.sock = sock;
  let buf = Buffer.alloc(0);
  let frag = null;
  let fragOp = false;

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      let payload = buf.slice(off + maskLen, off + maskLen + len);
      if (masked) {
        const mask = buf.slice(off, off + 4);
        const out = Buffer.alloc(len);
        for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i % 4];
        payload = out;
      }
      buf = buf.slice(off + maskLen + len);
      if (opcode === 0x8) { try { socket.end(); } catch (e) {} return; }
      if (opcode === 0x9) { wsPongOn(socket, payload); continue; }
      if (opcode === 0xa) continue;
      if (opcode === 0x1) { frag = payload; fragOp = true; }
      else if (opcode === 0x0) { frag = Buffer.concat([frag || Buffer.alloc(0), payload]); }
      if (fin) {
        if (fragOp) { onDesktopMessage((frag || payload).toString('utf8')); frag = null; fragOp = false; }
      }
    }
  });
  socket.on('close', () => dDrop(sock, 'close'));
  socket.on('end', () => dDrop(sock, 'end'));
  socket.on('error', () => dDrop(sock, 'error'));
}

function desktopRoute(p, req, res, url) {
  const q = (k, d) => url.searchParams.get(k) ?? d;
  const num = (k) => (url.searchParams.get(k) === null ? undefined : Number(url.searchParams.get(k)));
  const run = async (fn) => {
    try { reply(res, 200, Object.assign({ ok: true }, await fn())); }
    catch (e) { reply(res, 502, { ok: false, error: String((e && e.message) || e) }); }
  };
  if (p === '/v1/d/shot.png') {
    if (!D.shot) return reply(res, 404, { error: 'no screen picture yet' });
    return reply(res, 200, D.shot, 'image/png');
  }
  switch (p) {
    case '/v1/d/status':
      return reply(res, 200, {
        ok: true,
        connected: dLive(),
        connected_at: D.connectedAt,
        last_seen: D.lastSeen,
        account: ACCOUNT,
        device: D.device,
        shot_at: D.shotAt,
        recent_commands: D.events.slice(-15),
      });
    case '/v1/d/shot':
      return run(async () => {
        const r = await dCall('shot', {}, 40000);
        const b64 = String(r.png || '');
        D.shot = Buffer.from(b64, 'base64');
        D.shotAt = new Date().toISOString();
        return { width: r.width, height: r.height, bytes: D.shot.length, at: D.shotAt, png_url: '/v1/d/shot.png' };
      });
    case '/v1/d/mouse':
      return run(async () => await dCall('mouse', {
        action: q('action', 'click'),
        x: num('x'), y: num('y'), dy: num('dy'),
      }, 20000));
    case '/v1/d/key':
      return run(async () => await dCall('key', {
        text: q('text', ''), keys: q('keys', ''), enter: q('enter', '0') === '1',
      }, 25000));
    case '/v1/d/launch':
      return run(async () => await dCall('launch', { path: q('path'), args: q('args', '') }, 20000));
    case '/v1/d/shell':
      return run(async () => await dCall('shell', { cmd: q('cmd'), timeout: num('timeout') }, 70000));
    case '/v1/d/windows':
      return run(async () => await dCall('windows', {}, 20000));
    case '/v1/d/stop':
      return run(async () => await dCall('stop', {}, 10000));
    case '/v1/d/resume':
      return run(async () => await dCall('resume', {}, 10000));
    case '/v1/d/info':
      return run(async () => await dCall('info', {}, 10000));
    default:
      return reply(res, 404, { error: 'unknown endpoint' });
  }
}
// =================== end desktop agent channel ===================


function note(name) {
  S.events.push({ t: new Date().toISOString(), e: name });
  if (S.events.length > 50) S.events.shift();
}
function eq(a, b) {
  const x = Buffer.from(String(a || '')), y = Buffer.from(String(b || ''));
  if (x.length !== y.length) return false;
  return crypto.timingSafeEqual(x, y);
}
function authed(req, url) {
  const h = req.headers['authorization'] || '';
  if (h.startsWith('Bearer ') && eq(h.slice(7).trim(), OPERATOR_TOKEN)) return true;
  const t = url.searchParams.get('t');
  return !!t && eq(t, OPERATOR_TOKEN);
}
function reply(res, code, obj, ctype) {
  res.writeHead(code, { 'content-type': ctype || 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(ctype ? obj : JSON.stringify(obj));
}

// ---------- minimal RFC6455 server ----------
function wsSendOn(ws, text) {
  if (!ws || ws.destroyed) return;
  const payload = Buffer.from(text, 'utf8');
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.from([0x81, len]);
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x81; head[1] = 126; head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x81; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2);
  }
  try { ws.write(Buffer.concat([head, payload])); } catch (e) {}
}
function wsPongOn(ws, payload) {
  if (!ws || ws.destroyed) return;
  const head = Buffer.from([0x8a, payload.length]);
  try { ws.write(Buffer.concat([head, payload])); } catch (e) {}
}
function frame(buf, opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) head = Buffer.from([0x80 | opcode, len]);
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, payload]);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  if (p === '/healthz') return reply(res, 200, { status: 'ok' });
  if (p === '/v1/shot.png') {
    if (!authed(req, url)) return reply(res, 401, { error: 'unauthorized' });
    if (!S.shot) return reply(res, 404, { error: 'no screenshot yet' });
    return reply(res, 200, S.shot, 'image/png');
  }
  if (!p.startsWith('/v1/')) return reply(res, 404, { error: 'not found' });
  if (!authed(req, url)) return reply(res, 401, { error: 'unauthorized' });

  const q = (k, d) => url.searchParams.get(k) ?? d;
  const tab = () => { const v = q('tab'); return v ? Number(v) : undefined; };
  const run = async (fn) => {
    try { reply(res, 200, Object.assign({ ok: true }, await fn())); }
    catch (e) { reply(res, 502, { ok: false, error: String((e && e.message) || e) }); }
  };

  if (p.startsWith('/v1/d/')) return desktopRoute(p, req, res, url);

  switch (p) {
    case '/v1/status':
      return reply(res, 200, {
        ok: true,
        connected: liveSocks().length > 0,
        sockets: liveSocks().length,
        connected_at: S.connectedAt,
        last_seen: S.lastSeen,
        account: ACCOUNT,
        device: S.device,
        recent_commands: S.events.slice(-10),
      });
    case '/v1/tabs': return run(async () => ({ tabs: await callExt('listTabs', {}) }));
    case '/v1/open': return run(async () => await callExt('open', { url: q('url'), active: q('active', '1') === '1' }, 20000));
    case '/v1/nav': return run(async () => await callExt('nav', { tab: tab(), url: q('url') }, 20000));
    case '/v1/text': return run(async () => await callExt('text', { tab: tab() }, 45000));
    case '/v1/click': return run(async () => await callExt('click', { tab: tab(), selector: q('sel'), x: q('x') ? Number(q('x')) : undefined, y: q('y') ? Number(q('y')) : undefined }));
    case '/v1/type': return run(async () => await callExt('type', { tab: tab(), selector: q('sel'), text: q('text', ''), enter: q('enter', '0') === '1' }));
    case '/v1/close': return run(async () => await callExt('closeTab', { tab: tab() }));
    case '/v1/screenshot': return run(async () => {
      const r = await callExt('screenshot', { tab: tab() }, 120000);
      const b64 = String(r.dataUrl || '').replace(/^data:image\/png;base64,/, '');
      S.shot = Buffer.from(b64, 'base64');
      S.shotAt = new Date().toISOString();
      return { bytes: S.shot.length, at: S.shotAt, png_url: '/v1/shot.png', tab: r.tab };
    });
    case '/v1/allow': return run(async () => await callExt('allow', { add: q('add'), remove: q('remove') }));
    case '/v1/switch': return run(async () => await callExt('switch', { on: q('on', '1') === '1' }));
    default: return reply(res, 404, { error: 'unknown endpoint' });
  }
});

function liveSocks() {
  return S.socks.filter((x) => x.ws && !x.ws.destroyed);
}
function sendOn(sock, method, params, timeoutMs) {
  return new Promise((resolve, reject) => {
    const id = 'c' + (++S.seq);
    const timer = setTimeout(() => { S.pending.delete(id); reject(new Error('timeout waiting for browser')); }, timeoutMs || 30000);
    S.pending.set(id, { resolve, reject, timer });
    try {
      wsSendOn(sock.ws, JSON.stringify({ type: 'cmd', id, method, params: params || {} }));
    } catch (e) {
      clearTimeout(timer); S.pending.delete(id); reject(new Error('send failed'));
    }
  });
}
// Several extension copies can share one install key (an old card left behind plus a new one).
// Try the freshest socket first, then fall back to the others before giving up.
async function callExt(method, params, timeoutMs) {
  const socks = liveSocks().slice().sort((a, b) => (b.lastMsg || 0) - (a.lastMsg || 0));
  if (!socks.length) throw new Error('extension not connected');
  if (!S.device.enabled) throw new Error('bridge is switched off in the extension');
  let lastErr = null;
  for (const sock of socks) {
    try {
      const r = await sendOn(sock, method, params, Math.min(timeoutMs || 30000, 20000));
      note(method);
      return r;
    } catch (e) { lastErr = e; }
  }
  note(method + ':failed');
  throw lastErr || new Error('no browser answered');
}

function onMessage(text, sock) {
  let m;
  try { m = JSON.parse(text); } catch (e) { return; }
  if (m.type === 'hello') {
    if (!eq(m.key, INSTALL_KEY)) { try { sock.ws.end(); } catch (e) {} return; }
    sock.lastMsg = Date.now();
    if (!S.socks.includes(sock)) S.socks.push(sock);
    S.ws = sock.ws;
    S.connectedAt = new Date().toISOString();
    if (m.device) Object.assign(S.device, m.device);
    wsSendOn(sock.ws, JSON.stringify({ type: 'hello_ok', account: ACCOUNT }));
    note('connect');
    return;
  }
  if (m.type === 'state') { sock.lastMsg = Date.now(); S.lastSeen = new Date().toISOString(); Object.assign(S.device, m.device || {}); return; }
  if (m.type === 'ping') { sock.lastMsg = Date.now(); wsSendOn(sock.ws, JSON.stringify({ type: 'pong' })); return; }
  if (m.type === 'chunk') {
    sock.lastMsg = Date.now();
    const c = S.chunks.get(m.id) || [];
    c[m.seq] = m.data;
    S.chunks.set(m.id, c);
    return;
  }
  if (m.type === 'result') {
    const p = S.pending.get(m.id);
    if (!p) return;
    clearTimeout(p.timer); S.pending.delete(m.id);
    sock.lastMsg = Date.now();
    S.lastSeen = new Date().toISOString();
    if (!m.ok) return p.reject(new Error(m.error || 'extension error'));
    if (m.chunked) {
      const parts = S.chunks.get(m.id) || [];
      S.chunks.delete(m.id);
      try { return p.resolve(JSON.parse(parts.join(''))); }
      catch (e) { return p.reject(new Error('bad chunked reply')); }
    }
    return p.resolve(m.data || {});
  }
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/desktop') { return desktopUpgrade(req, socket); }
  if (url.pathname !== '/agent') { socket.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  const sock = { ws: socket, lastMsg: Date.now(), at: new Date().toISOString() };
  S.ws = socket;
  S.device.enabled = false;
  let buf = Buffer.alloc(0);
  let frag = null;
  let fragOp = false;

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      let payload = buf.slice(off + maskLen, off + maskLen + len);
      if (masked) {
        const mask = buf.slice(off, off + 4);
        const out = Buffer.alloc(len);
        for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i % 4];
        payload = out;
      }
      buf = buf.slice(off + maskLen + len);
      if (opcode === 0x8) { try { socket.end(); } catch (e) {} return; }
      if (opcode === 0x9) { wsPongOn(socket, payload); continue; }
      if (opcode === 0xa) continue;
      if (opcode === 0x1) { frag = payload; fragOp = true; }
      else if (opcode === 0x0) { frag = Buffer.concat([frag || Buffer.alloc(0), payload]); }
      if (fin) {
        if (fragOp) { onMessage((frag || payload).toString('utf8'), sock); frag = null; fragOp = false; }
      }
    }
  });
  socket.on('close', () => {
    S.socks = S.socks.filter((x) => x !== sock);
    if (S.ws === socket) {
      const live = liveSocks();
      S.ws = live.length ? live[0].ws : null;
      if (!live.length) { S.device.enabled = false; note('disconnect'); }
    }
  });
  socket.on('error', () => {});
});

server.listen(PORT, () => console.log('relay listening on ' + PORT));

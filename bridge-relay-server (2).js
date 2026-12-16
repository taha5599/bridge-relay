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
  connectedAt: null,
  lastSeen: null,
  device: { version: '', enabled: false, allowlist: [], tabs: 0, account: '' },
  pending: new Map(),
  seq: 0,
  shot: null,
  shotAt: null,
  events: [],
};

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
function wsSend(text) {
  const ws = S.ws;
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
function wsPong(payload) {
  const ws = S.ws;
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

  switch (p) {
    case '/v1/status':
      return reply(res, 200, {
        ok: true,
        connected: !!(S.ws && !S.ws.destroyed),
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

function callExt(method, params, timeoutMs) {
  return new Promise((resolve, reject) => {
    if (!S.ws || S.ws.destroyed) return reject(new Error('extension not connected'));
    if (!S.device.enabled) return reject(new Error('bridge is switched off in the extension'));
    const id = 'c' + (++S.seq);
    const timer = setTimeout(() => { S.pending.delete(id); reject(new Error('timeout waiting for browser')); }, timeoutMs || 30000);
    S.pending.set(id, { resolve, reject, timer });
    wsSend(JSON.stringify({ type: 'cmd', id, method, params: params || {} }));
    note(method);
  });
}

function onMessage(text) {
  let m;
  try { m = JSON.parse(text); } catch (e) { return; }
  if (m.type === 'hello') {
    if (!eq(m.key, INSTALL_KEY)) { try { S.ws.end(); } catch (e) {} S.ws = null; return; }
    S.connectedAt = new Date().toISOString();
    if (m.device) Object.assign(S.device, m.device);
    wsSend(JSON.stringify({ type: 'hello_ok', account: ACCOUNT }));
    note('connect');
    return;
  }
  if (m.type === 'state') { S.lastSeen = new Date().toISOString(); Object.assign(S.device, m.device || {}); return; }
  if (m.type === 'ping') { wsSend(JSON.stringify({ type: 'pong' })); return; }
  if (m.type === 'result') {
    const p = S.pending.get(m.id);
    if (!p) return;
    clearTimeout(p.timer); S.pending.delete(m.id);
    S.lastSeen = new Date().toISOString();
    if (m.ok) p.resolve(m.data || {}); else p.reject(new Error(m.error || 'extension error'));
  }
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://x');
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
      if (opcode === 0x9) { wsPong(payload); continue; }
      if (opcode === 0xa) continue;
      if (opcode === 0x1) { frag = payload; fragOp = true; }
      else if (opcode === 0x0) { frag = Buffer.concat([frag || Buffer.alloc(0), payload]); }
      if (fin) {
        if (fragOp) { onMessage((frag || payload).toString('utf8')); frag = null; fragOp = false; }
      }
    }
  });
  socket.on('close', () => {
    if (S.ws === socket) { S.ws = null; S.device.enabled = false; note('disconnect'); }
  });
  socket.on('error', () => {});
});

server.listen(PORT, () => console.log('relay listening on ' + PORT));

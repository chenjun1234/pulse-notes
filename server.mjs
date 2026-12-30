import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const ROUTES = new Set(['us', 'ca', 'kr', 'jp', 'cz', 'by', 'ge', 'tr']);

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

function routeKey(pathname) {
  return (pathname || '').replace(/^\/+|\/+$/g, '').toLowerCase();
}

function parseLanding(value) {
  const landing = (value || '').trim();
  if (!landing) return null;
  const m = landing.match(/^\[?([^\]]+?)\]?:(\d{1,5})$/);
  if (m && landing.split(':').length === 2) {
    const port = Number(m[2]);
    if (port >= 1 && port <= 65535) return { hostname: m[1], port };
  }
  return { hostname: landing, port: 443 };
}

function lookupExit(pathname, env) {
  let key = routeKey(pathname);
  if (key === '') key = 'us';
  if (!ROUTES.has(key)) return null;
  if (key === 'us') {
    const us = (env.PROXYIP_US || env.PROXYIP || '').trim();
    if (us) return us;
  }
  let map = {};
  try { map = JSON.parse(env.EXIT_MAP || '{}') || {}; } catch { map = {}; }
  let v = map[key];
  if (v && typeof v === 'object') v = v.port ? v.host + ':' + v.port : v.host;
  if (!v) v = env['PROXYIP_' + key.toUpperCase()];
  return v ? String(v).trim() : null;
}

function headerLength(data) {
  if (data.length < 18) return null;
  let offset = 18 + data[17];
  if (data.length < offset + 4) return null;
  offset += 4;
  const type = data[offset - 1];
  if (type === 1) return offset + 4;
  if (type === 3) return offset + 16;
  if (type === 2) {
    if (data.length < offset + 1) return null;
    return offset + 1 + data[offset];
  }
  return offset;
}

function parseHeader(buf, expectedUuid) {
  if (buf.length < 24) return null;
  const candidates = String(expectedUuid || '').split(',').map((s) => uuidToBytes(s.trim())).filter(Boolean);
  const incoming = buf.subarray(1, 17);
  if (!candidates.length || !candidates.some((exp) => crypto.timingSafeEqual(incoming, exp))) return null;
  let offset = 17;
  const addonLen = buf[offset++];
  offset += addonLen;
  const command = buf[offset++];
  if (command !== 1) return null;
  const port = buf.readUInt16BE(offset);
  offset += 2;
  const addrType = buf[offset++];
  let host = '';
  if (addrType === 1) {
    if (buf.length < offset + 4) return null;
    host = Array.from(buf.subarray(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    const len = buf[offset++];
    if (buf.length < offset + len) return null;
    host = buf.subarray(offset, offset + len).toString();
    offset += len;
  } else if (addrType === 3) {
    if (buf.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(buf.readUInt16BE(offset).toString(16));
      offset += 2;
    }
    host = parts.join(':');
  } else {
    return null;
  }
  return { port, host, payload: buf.subarray(offset) };
}

function connectTcp(hostname, port) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: hostname, port });
    const onErr = (err) => { socket.destroy(); reject(err); };
    socket.once('error', onErr);
    socket.once('connect', () => {
      socket.off('error', onErr);
      resolve(socket);
    });
  });
}

const CF_NETS = new net.BlockList();
for (const [ip, prefix] of [
  ['173.245.48.0', 20], ['103.21.244.0', 22], ['103.22.200.0', 22],
  ['103.31.4.0', 22], ['141.101.64.0', 18], ['108.162.192.0', 18],
  ['190.93.240.0', 20], ['188.114.96.0', 20], ['197.234.240.0', 22],
  ['198.41.128.0', 17], ['162.158.0.0', 15], ['104.16.0.0', 13],
  ['104.24.0.0', 14], ['172.64.0.0', 13], ['131.0.72.0', 22],
]) {
  CF_NETS.addSubnet(ip, prefix, 'ipv4');
}
for (const [ip, prefix] of [
  ['2400:cb00::', 32], ['2606:4700::', 32], ['2803:f800::', 32],
  ['2405:b500::', 32], ['2405:8100::', 32], ['2a06:98c0::', 29],
  ['2c0f:f248::', 32],
]) {
  CF_NETS.addSubnet(ip, prefix, 'ipv6');
}

function ipInCloudflare(addr) {
  const family = net.isIP(addr);
  if (family === 4) return CF_NETS.check(addr, 'ipv4');
  if (family === 6) return CF_NETS.check(addr, 'ipv6');
  return false;
}

async function isCloudflareTarget(host) {
  if (net.isIP(host)) return ipInCloudflare(host);
  try {
    const records = await dns.lookup(host, { all: true });
    return records.some((r) => ipInCloudflare(r.address));
  } catch {
    return false;
  }
}

const CF_TLS_PORTS = new Set([443, 2053, 2083, 2087, 2096, 8443]);

async function openStream(host, port, landingSpec) {
  const landing = parseLanding(landingSpec);
  if (landing && CF_TLS_PORTS.has(port) && await isCloudflareTarget(host)) {
    try {
      return await connectTcp(landing.hostname, landing.port);
    } catch {}
  }
  try {
    return await connectTcp(host, port);
  } catch (err) {
    if (!landing) throw err;
    return await connectTcp(landing.hostname, landing.port);
  }
}

function encodeFrame(opcode, payload) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const len = data.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, data]);
}

function attachWebSocket(socket, head, onMessage, onClose) {
  let buf = Buffer.from(head || []);
  let fragments = [];
  let fragOpcode = 0;
  let closed = false;

  function close(code = 1000) {
    if (closed) return;
    closed = true;
    const body = Buffer.alloc(2);
    body.writeUInt16BE(code, 0);
    try { socket.write(encodeFrame(0x8, body)); } catch {}
    try { socket.end(); } catch {}
    onClose();
  }

  function send(data) {
    if (closed || socket.destroyed) return;
    socket.write(encodeFrame(0x2, data));
  }

  function consume() {
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        const big = buf.readBigUInt64BE(2);
        if (big > 16n * 1024n * 1024n) { close(1009); return; }
        len = Number(big);
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + len) return;
      let payload = buf.subarray(offset + maskLen, offset + maskLen + len);
      if (masked) {
        const mask = buf.subarray(offset, offset + 4);
        const copy = Buffer.from(payload);
        for (let i = 0; i < copy.length; i++) copy[i] ^= mask[i % 4];
        payload = copy;
      }
      buf = buf.subarray(offset + maskLen + len);

      if (opcode === 0x8) { close(1000); return; }
      if (opcode === 0x9) { socket.write(encodeFrame(0xA, payload)); continue; }
      if (opcode === 0xA) continue;
      if (opcode === 0x1 || opcode === 0x2) {
        fragments = [payload];
        fragOpcode = opcode;
      } else if (opcode === 0x0) {
        fragments.push(payload);
      } else {
        close(1002);
        return;
      }
      if (fin) {
        const message = Buffer.concat(fragments);
        fragments = [];
        onMessage(message);
      }
    }
  }

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    consume();
  });
  socket.on('close', () => { if (!closed) { closed = true; onClose(); } });
  socket.on('error', () => { if (!closed) { closed = true; onClose(); } });
  consume();
  return { send, close };
}

function decodeEarly(header) {
  const encoded = String(header).split(',')[0].trim().replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(encoded, 'base64');
}

export function createRelay(env = process.env) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    if (url.pathname === '/' || url.pathname === '') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('pulse-notes is running.');
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Not found.');
  });

  server.on('upgrade', (req, socket, head) => {
    const uuid = (env.UUID || '').trim();
    if (!uuid) {
      socket.write('HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    if (String(req.headers.upgrade || '').toLowerCase() !== 'websocket') {
      socket.destroy();
      return;
    }
    const url = new URL(req.url || '/', 'http://localhost');
    const landingSpec = lookupExit(url.pathname, env);
    if (!landingSpec) {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    const key = req.headers['sec-websocket-key'];
    if (!key) { socket.destroy(); return; }
    const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
    const earlyHeader = req.headers['sec-websocket-protocol'];
    let response = 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n';
    if (earlyHeader) {
      const proto = String(earlyHeader).split(',')[0].trim();
      response += 'Sec-WebSocket-Protocol: ' + proto + '\r\n';
    }
    response += '\r\n';
    socket.write(response);

    let remote = null;
    let headerReady = false;
    let closed = false;
    let headerBuffer = Buffer.alloc(0);
    let chain = Promise.resolve();
    let ws;

    function shutdown() {
      closed = true;
      if (remote) remote.destroy();
    }

    async function receive(chunk) {
      if (closed) return;
      if (!headerReady) {
        headerBuffer = Buffer.concat([headerBuffer, chunk]);
        const needed = headerLength(headerBuffer);
        if (needed === null || headerBuffer.length < needed) return;
        const parsed = parseHeader(headerBuffer, uuid);
        if (!parsed) { ws.close(1008); return; }
        headerBuffer = Buffer.alloc(0);
        remote = await openStream(parsed.host, parsed.port, landingSpec);
        if (closed) { remote.destroy(); return; }
        headerReady = true;
        ws.send(Buffer.from([0, 0]));
        if (parsed.payload.length) remote.write(parsed.payload);
        remote.on('data', (data) => ws.send(data));
        remote.on('close', () => ws.close());
        remote.on('error', () => ws.close());
      } else if (remote) {
        remote.write(chunk);
      }
    }

    ws = attachWebSocket(socket, head, (message) => {
      chain = chain.then(() => receive(message)).catch(() => ws.close(1011));
    }, shutdown);

    if (earlyHeader) {
      try {
        const chunk = decodeEarly(earlyHeader);
        chain = chain.then(() => receive(chunk)).catch(() => ws.close(1011));
      } catch {
        ws.close(1008);
      }
    }
  });

  return server;
}

const isMain = process.argv[1] && new URL(import.meta.url).pathname === process.argv[1];
if (isMain) {
  const port = Number(process.env.PORT || 10000);
  createRelay(process.env).listen(port, '0.0.0.0', () => {
    console.log('pulse-notes listening');
  });
}

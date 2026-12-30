import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import { createRelay } from './server.mjs';

const uuid = crypto.randomUUID();

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

function targetServer() {
  return net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.includes('\r\n\r\n')) {
        socket.end('HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n');
      }
    });
  });
}

function landingServer(targetPort) {
  return net.createServer((socket) => {
    const upstream = net.connect(targetPort, '127.0.0.1');
    socket.pipe(upstream);
    upstream.pipe(socket);
    socket.on('error', () => upstream.destroy());
    upstream.on('error', () => socket.destroy());
  });
}

function header(host, port) {
  const name = Buffer.from(host);
  return Buffer.concat([
    Buffer.from([0]),
    Buffer.from(uuid.replace(/-/g, ''), 'hex'),
    Buffer.from([0, 1]),
    Buffer.from([(port >> 8) & 255, port & 255]),
    Buffer.from([2, name.length]),
    name,
  ]);
}

function frame(payload) {
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.alloc(2);
    head[1] = 0x80 | len;
  } else {
    head = Buffer.alloc(4);
    head[1] = 0x80 | 126;
    head.writeUInt16BE(len, 2);
  }
  head[0] = 0x82;
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i % 4];
  return Buffer.concat([head, mask, masked]);
}

function connectWs(port, path, early) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    const key = crypto.randomBytes(16).toString('base64');
    let req = 'GET ' + path + ' HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n';
    if (early) req += 'Sec-WebSocket-Protocol: ' + early + '\r\n';
    req += '\r\n';
    socket.write(req);
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx < 0) return;
      socket.off('data', onData);
      const status = Number(buf.subarray(0, idx).toString().split(' ')[1]);
      resolve({ socket, status, rest: buf.subarray(idx + 4) });
    };
    socket.on('data', onData);
    socket.on('error', reject);
  });
}

function readMessages(socket, rest) {
  let buf = Buffer.from(rest);
  const messages = [];
  const waiters = [];
  function parse() {
    while (buf.length >= 2) {
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        offset = 10;
      }
      if (buf.length < offset + len) return;
      const opcode = buf[0] & 0x0f;
      const payload = buf.subarray(offset, offset + len);
      buf = buf.subarray(offset + len);
      if (opcode === 0x8) continue;
      messages.push(payload);
      while (waiters.length) waiters.shift()();
    }
  }
  socket.on('data', (chunk) => { buf = Buffer.concat([buf, chunk]); parse(); });
  parse();
  return {
    async next(timeout = 3000) {
      if (messages.length) return messages.shift();
      return await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timeout')), timeout);
        waiters.push(() => { clearTimeout(timer); resolve(messages.shift()); });
      });
    },
  };
}

async function expect204(reader) {
  const first = await reader.next();
  let body = first;
  if (body.length >= 2 && body[0] === 0 && body[1] === 0) body = body.subarray(2);
  const deadline = Date.now() + 3000;
  while (!body.includes('204') && Date.now() < deadline) {
    body = Buffer.concat([body, await reader.next()]);
  }
  if (!body.toString().includes('HTTP/1.1 204')) throw new Error('no 204: ' + body.toString().slice(0, 80));
}

const target = targetServer();
const targetPort = await listen(target);
const landing = landingServer(targetPort);
const landingPort = await listen(landing);

const exitMap = {};
for (const key of ['ca', 'kr', 'jp', 'cz', 'by', 'ge', 'tr']) exitMap[key] = '127.0.0.1:' + landingPort;
const relay = createRelay({
  UUID: uuid,
  PROXYIP_US: '127.0.0.1:' + landingPort,
  EXIT_MAP: JSON.stringify(exitMap),
});
const relayPort = await listen(relay);

const routes = ['us', 'ca', 'kr', 'jp', 'cz', 'by', 'ge', 'tr'];
const request = Buffer.from('GET /generate_204 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n');
let passed = 0;
const failures = [];

async function run(name, path, mode) {
  const payload = Buffer.concat([header('127.0.0.1', targetPort), request]);
  let early;
  if (mode === 'early') early = payload.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  const ws = await connectWs(relayPort, path, early);
  if (ws.status !== 101) throw new Error(name + ' handshake ' + ws.status);
  const reader = readMessages(ws.socket, ws.rest);
  if (mode === 'combined') {
    ws.socket.write(frame(payload));
  } else if (mode === 'split') {
    const h = header('127.0.0.1', targetPort);
    ws.socket.write(frame(h));
    ws.socket.write(frame(request));
  } else if (mode === 'split-header') {
    const h = header('127.0.0.1', targetPort);
    ws.socket.write(frame(h.subarray(0, 8)));
    ws.socket.write(frame(Buffer.concat([h.subarray(8), request])));
  }
  await expect204(reader);
  ws.socket.destroy();
  passed++;
}

for (const route of routes) {
  for (const mode of ['combined', 'split', 'split-header', 'early']) {
    const name = route + ' ' + mode;
    try { await run(name, '/' + route, mode); }
    catch (err) { failures.push(name + ': ' + err.message); }
  }
}

{
  const ws = await connectWs(relayPort, '/nope');
  if (ws.status === 101) failures.push('unknown path upgraded');
  else passed++;
  ws.socket.destroy();
}

relay.close();
target.close();
landing.close();


const nativeConnect = net.connect;
const nativeLookup = dns.lookup;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const cfAddress = fs.readFileSync(new URL('./server.mjs', import.meta.url), 'utf8')
  .match(/\[\s*'(\d+\.\d+\.\d+\.\d+)'\s*,\s*\d+\s*\]/)[1].replace(/\.\d+$/, '.1');
const cfAddress6 = fs.readFileSync(new URL('./server.mjs', import.meta.url), 'utf8')
  .match(/\[\s*'([0-9a-f]+:[0-9a-f]+)::'\s*,\s*\d+\s*\]/)[1] + ':0:0:0:0:0:1';
const otherAddress = '192.0.2.10';
const secondUuid = crypto.randomUUID();
const unknownUuid = crypto.randomUUID();
const httpRequest = Buffer.from('GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: keep-alive\r\n\r\n');
const response204 = 'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n';

async function until(predicate, timeout = 3000) {
  const end = Date.now() + timeout;
  while (!predicate()) {
    if (Date.now() > end) throw new Error('timed out waiting for test condition');
    await sleep(5);
  }
}

function vless(host, port, { id = uuid, addons = Buffer.alloc(0) } = {}) {
  let address;
  if (net.isIP(host) === 4) address = Buffer.from([1, ...host.split('.').map(Number)]);
  else if (net.isIP(host) === 6) {
    // Test IPv6 addresses are expanded to eight groups.
    const words = host.split(':').map(w => {
      const b = Buffer.alloc(2);
      b.writeUInt16BE(parseInt(w || '0', 16));
      return b;
    });
    address = Buffer.concat([Buffer.from([3]), ...words]);
  } else {
    const name = Buffer.from(host);
    address = Buffer.concat([Buffer.from([2, name.length]), name]);
  }
  const p = Buffer.alloc(2);
  p.writeUInt16BE(port);
  return Buffer.concat([
    Buffer.from([0]), Buffer.from(id.replace(/-/g, ''), 'hex'),
    Buffer.from([addons.length]), addons, Buffer.from([1]), p, address,
  ]);
}

function bytesEqual(actual, expected) {
  assert.ok(Buffer.isBuffer(actual) && actual.equals(expected),
    'byte mismatch: received ' + actual.length + ' bytes, expected ' + expected.length);
}

const tlsRequest = Buffer.from([22, 3, 1, 0, 5, 1, 2, 3, 4, 5]);

async function wire(name, options, fn) {
  const servers = [];
  const sockets = new Set();
  const attempts = [];
  const received = new Map();
  const ports = new Map();
  let release;
  const gate = options.delay ? new Promise(resolve => { release = resolve; }) : null;

  function track(socket) {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
    return socket;
  }
  async function start(server) {
    servers.push(server);
    server.on('connection', track);
    return await listen(server);
  }
  async function endpoint(label) {
    received.set(label, Buffer.alloc(0));
    const port = await start(net.createServer(socket => {
      let responded = false;
      socket.on('data', chunk => {
        const data = Buffer.concat([received.get(label), chunk]);
        received.set(label, data);
        if (options.echo) {
          socket.write(chunk);
        } else if (!responded && data.includes('\r\n\r\n')) {
          responded = true;
          if (label !== 'direct' && data.subarray(0, 4).toString() === 'GET ') {
            if (options.landingMode === 'hang') return;
            socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
          } else {
            socket.write(response204);
          }
        }
      });
    }));
    ports.set(label, port);
  }

  try {
    await endpoint('direct');
    for (const r of routes) await endpoint('landing-' + r);
    const landingMap = {};
    for (const r of routes) {
      const spec = 'landing-' + r + '.example';
      landingMap[r] = r === 'ca'
        ? { host: spec, port: 8443 }
        : spec + ':8443';
    }
    let env = {
      UUID: uuid + ', ' + secondUuid,
      PROXYIP_US: 'landing-us.example:8443',
      EXIT_MAP: JSON.stringify(landingMap),
    };
    if (options.config === 'fallback') {
      env = { UUID: env.UUID, PROXYIP: 'landing-us.example:8443' };
      for (const r of routes.filter(r => r !== 'us')) env['PROXYIP_' + r.toUpperCase()] = 'landing-' + r + '.example:8443';
    }

    dns.lookup = async host => {
      if (host === 'cp.cloudflare.com') return [{ address: cfAddress, family: 4 }];
      if (host === 'other.example') return [{ address: otherAddress, family: 4 }];
      throw new Error('unexpected DNS lookup in offline test');
    };
    net.connect = function(opts, ...args) {
      const host = opts?.host;
      const match = /^landing-([a-z]+)\.example$/.exec(host || '');
      const label = match ? 'landing-' + match[1] : 'direct';
      attempts.push({ host, port: opts?.port, label });
      // All emulated destinations terminate on loopback.
      if (gate) {
        const socket = new net.Socket();
        gate.then(() => {
          if (!socket.destroyed) socket.connect(ports.get(label), '127.0.0.1');
        });
        return track(socket);
      }
      return track(nativeConnect({ host: '127.0.0.1', port: ports.get(label) }));
    };

    const server = createRelay(env);
    server.on('upgrade', (_req, socket) => track(socket));
    const port = await start(server);

    async function open({ path = '/us', early } = {}) {
      const socket = track(nativeConnect(port, '127.0.0.1'));
      let raw = Buffer.alloc(0);
      let handshake = '';
      let upgraded = false;
      let closed = false;
      const frames = [];
      let wsbuf = Buffer.alloc(0);
      const closedCodes = [];
      socket.on('close', () => { closed = true; });
      socket.on('data', chunk => {
        if (!upgraded) {
          raw = Buffer.concat([raw, chunk]);
          const i = raw.indexOf('\r\n\r\n');
          if (i < 0) return;
          handshake = raw.subarray(0, i).toString();
          upgraded = true;
          chunk = raw.subarray(i + 4);
        }
        wsbuf = Buffer.concat([wsbuf, chunk]);
        while (wsbuf.length >= 2) {
          let len = wsbuf[1] & 127;
          let off = 2;
          if (len === 126) {
            if (wsbuf.length < 4) return;
            len = wsbuf.readUInt16BE(2); off = 4;
          } else if (len === 127) {
            if (wsbuf.length < 10) return;
            len = Number(wsbuf.readBigUInt64BE(2)); off = 10;
          }
          if (wsbuf.length < off + len) return;
          const opcode = wsbuf[0] & 15;
          const payload = wsbuf.subarray(off, off + len);
          wsbuf = wsbuf.subarray(off + len);
          if (opcode === 2) frames.push(Buffer.from(payload));
          if (opcode === 8) {
            closedCodes.push(payload.length >= 2 ? payload.readUInt16BE(0) : 0);
            closed = true;
          }
        }
      });
      let req = 'GET ' + path + ' HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' +
        crypto.randomBytes(16).toString('base64') + '\r\nSec-WebSocket-Version: 13\r\n';
      if (early) req += 'Sec-WebSocket-Protocol: ' + early.toString('base64url') + '\r\n';
      socket.write(req + '\r\n');
      await until(() => upgraded);
      assert.equal(Number(handshake.split(' ')[1]), 101);
      const client = {
        socket, handshake, early,
        send(data, opcode = 2, fin = true) {
          const f = frame(data);
          f[0] = (fin ? 0x80 : 0) | opcode;
          socket.write(f);
        },
        async payload(expected) {
          await until(() => {
            const all = Buffer.concat(frames);
            return all.length >= expected + 2 || closed;
          });
          const all = Buffer.concat(frames);
          assert.ok(all.length >= 2, 'missing VLESS response');
          assert.deepEqual(all.subarray(0, 2), Buffer.from([0, 0]));
          return all.subarray(2);
        },
        async ok204() {
          const data = await client.payload(Buffer.byteLength(response204));
          assert.equal(data.toString(), response204, 'expected an exact HTTP/1.1 204 response');
        },
        async rejected() {
          await until(() => closedCodes.length > 0);
          assert.equal(closedCodes[0], 1008);
        },
      };
      return client;
    }

    await fn({
      open, attempts, received,
      async release() {
        if (release) {
          await sleep(options.delay);
          release();
          release = null;
        }
      },
    });
    passed++;
    console.log('ok - ' + name);
  } catch (err) {
    const message = String(err.message).slice(0, 500);
    failures.push(name + ': ' + message);
    console.error('not ok - ' + name + ': ' + message);
  } finally {
    if (release) release();
    net.connect = nativeConnect;
    dns.lookup = nativeLookup;
    for (const socket of sockets) socket.destroy();
    await Promise.all(servers.map(s => new Promise(resolve => s.close(() => resolve()))));
  }
}

for (const path of ['/us', '/tr']) {
  await wire('delayed split frames preserve all bytes ' + path, { delay: 100, echo: path === '/tr' }, async t => {
    const isLanding = path === '/tr';
    const host = isLanding ? cfAddress : otherAddress;
    const port = isLanding ? 443 : 80;
    const label = isLanding ? 'landing-tr' : 'direct';
    const c = await t.open({ path });
    const payload = isLanding ? tlsRequest : httpRequest;
    c.send(vless(host, port));
    await until(() => t.attempts.length === 1);
    c.send(payload);
    await sleep(30);
    assert.equal(t.received.get(label).length, 0, 'upstream received data before connection was released');
    await t.release();
    if (isLanding) assert.deepEqual(await c.payload(payload.length), payload);
    else await c.ok204();
    assert.deepEqual(t.received.get(label), payload);
    assert.equal(t.attempts.length, 1);
    assert.equal(t.attempts[0].label, label);
  });

  await wire('delayed queued binary frames preserve order ' + path, { delay: 80, echo: true }, async t => {
    const landing = path === '/tr';
    const label = landing ? 'landing-tr' : 'direct';
    const c = await t.open({ path });
    const first = Buffer.from([0, 255, 1, 254]);
    const chunks = [first, Buffer.from([251, 255, 2]), Buffer.alloc(30000, 0xab), Buffer.from('last')];
    c.send(Buffer.concat([vless(landing ? cfAddress : otherAddress, 443), first]));
    await until(() => t.attempts.length === 1);
    for (const chunk of chunks.slice(1)) c.send(chunk);
    await sleep(30);
    assert.equal(t.received.get(label).length, 0);
    await t.release();
    const expected = Buffer.concat(chunks);
    bytesEqual(await c.payload(expected.length), expected);
    bytesEqual(t.received.get(label), expected);
  });
}

await wire('fragmented VLESS header and WebSocket continuation', { delay: 50 }, async t => {
  const c = await t.open({ path: '/tr' });
  const h = vless('cp.cloudflare.com', 80);
  c.send(h.subarray(0, 3), 2, false);
  c.send(h.subarray(3, 19), 0, true);
  await sleep(20);
  assert.equal(t.attempts.length, 0);
  c.send(h.subarray(19));
  await until(() => t.attempts.length === 1);
  c.send(httpRequest.subarray(0, 10), 2, false);
  c.send(httpRequest.subarray(10), 0, true);
  await t.release();
  await c.ok204();
  assert.deepEqual(t.received.get('direct'), httpRequest);
});

for (const partial of [false, true]) {
  await wire(partial ? 'base64url partial early data' : 'base64url complete early data', { delay: 50, echo: true }, async t => {
    const h = vless('cp.cloudflare.com', 443, { addons: Buffer.from([251, 255, 239, 190]) });
    const full = Buffer.concat([h, tlsRequest]);
    const early = partial ? h.subarray(0, 23) : full;
    const encoded = early.toString('base64url');
    assert.match(encoded, /[-_]/);
    const c = await t.open({ path: '/tr', early });
    const echoed = c.handshake.split('\r\n').find(l => /^sec-websocket-protocol:/i.test(l));
    assert.equal(echoed?.split(':').slice(1).join(':').trim(), encoded);
    if (partial) {
      c.send(full.subarray(early.length));
    }
    await until(() => t.attempts.length === 1);
    await t.release();
    assert.deepEqual(await c.payload(tlsRequest.length), tlsRequest);
    assert.deepEqual(t.received.get('landing-tr'), tlsRequest);
  });
}

for (const host of [cfAddress, 'cp.cloudflare.com', cfAddress6]) {
  for (const landingMode of ['400', 'hang']) {
    await wire('Cloudflare port 80 goes direct and returns 204 (' +
      (net.isIP(host) ? 'IPv' + net.isIP(host) : 'DNS') + ', landing ' + landingMode + ')',
      { landingMode }, async t => {
        const c = await t.open({ path: '/tr' });
        c.send(vless(host, 80));
        c.send(httpRequest);
        await c.ok204();
        assert.deepEqual(t.attempts, [{ host, port: 80, label: 'direct' }]);
        assert.deepEqual(t.received.get('direct'), httpRequest);
        assert.equal(t.received.get('landing-tr').length, 0);
      });
  }
}

const paths = ['/', ...routes.map(r => '/' + r)];
for (const path of paths) {
  const country = path === '/' ? 'us' : path.slice(1);
  await wire('dual UUIDs and country landing ' + path, { echo: true }, async t => {
    for (const id of [uuid, secondUuid]) {
      t.attempts.length = 0;
      t.received.set('landing-' + country, Buffer.alloc(0));
      const c = await t.open({ path });
      c.send(Buffer.concat([vless(cfAddress, 443, { id }), tlsRequest]));
      assert.deepEqual(await c.payload(tlsRequest.length), tlsRequest);
      assert.deepEqual(t.attempts, [{ host: 'landing-' + country + '.example', port: 8443, label: 'landing-' + country }]);
      c.socket.destroy();
    }
    t.attempts.length = 0;
    const bad = await t.open({ path });
    bad.send(Buffer.concat([vless(cfAddress, 443, { id: unknownUuid }), httpRequest]));
    await bad.rejected();
    assert.equal(t.attempts.length, 0);
  });

  await wire('fallback landing configuration ' + path, { config: 'fallback', echo: true }, async t => {
    const c = await t.open({ path });
    const tls = Buffer.from([22, 3, 1, 0, 5, 1, 2, 3, 4, 5]);
    c.send(Buffer.concat([vless('cp.cloudflare.com', 443, { id: secondUuid }), tls]));
    assert.deepEqual(await c.payload(tls.length), tls);
    assert.deepEqual(t.attempts, [{ host: 'landing-' + country + '.example', port: 8443, label: 'landing-' + country }]);
  });
}

for (const port of [443, 2053, 2083, 2087, 2096, 8443]) {
  await wire('Cloudflare TLS port ' + port + ' uses country landing', { echo: true }, async t => {
    const c = await t.open({ path: '/tr' });
    const tls = Buffer.from([22, 3, 1, 0, 5, 1, 2, 3, 4, 5]);
    c.send(Buffer.concat([vless(cfAddress, port), tls]));
    assert.deepEqual(await c.payload(tls.length), tls);
    assert.deepEqual(t.attempts, [{ host: 'landing-tr.example', port: 8443, label: 'landing-tr' }]);
  });
}

for (const host of [otherAddress, 'other.example', '2001:db8:0:0:0:0:0:1']) {
  for (const port of [80, 443]) {
    await wire('non-Cloudflare ' + (net.isIP(host) ? 'IPv' + net.isIP(host) : 'DNS') + ' port ' + port + ' goes direct',
      { echo: true }, async t => {
        const c = await t.open({ path: '/tr' });
        c.send(Buffer.concat([vless(host, port), httpRequest]));
        assert.deepEqual(await c.payload(httpRequest.length), httpRequest);
        assert.deepEqual(t.attempts, [{ host, port, label: 'direct' }]);
      });
  }
}

for (const port of [8080, 2052]) {
  await wire('Cloudflare non-TLS port ' + port + ' goes direct', {}, async t => {
    const c = await t.open({});
    c.send(Buffer.concat([vless(cfAddress, port), httpRequest]));
    await c.ok204();
    assert.deepEqual(t.attempts, [{ host: cfAddress, port, label: 'direct' }]);
  });
}

console.log(JSON.stringify({ passed, failed: failures.length, failures }));
if (failures.length) {
  process.exitCode = 1;
  process.stdout.write('', () => process.exit(1));
}

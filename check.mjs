import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import path from 'node:path';
import net from 'node:net';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const defaultRoot = path.dirname(fileURLToPath(import.meta.url));
const TLS_PORTS = [443, 2053, 2083, 2087, 2096, 8443];

// Published Cloudflare routing ranges, permitted only in the CF_NETS definition.
const CF_RANGES = new Set([
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
  '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
]);

function blockList(entries, type) {
  const b = new net.BlockList();
  for (const e of entries) {
    const [ip, bits] = e.split('/');
    b.addSubnet(ip, Number(bits), type);
  }
  return b;
}
const safe4 = blockList([
  '0.0.0.0/32', '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16',
  '172.16.0.0/12', '192.168.0.0/16', '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24',
], 'ipv4');
const safe6 = blockList(['::/128', '::1/128', 'fc00::/7', 'fe80::/10', '2001:db8::/32'], 'ipv6');

function stripComments(source) {
  let out = '';
  let quote = '';
  for (let i = 0; i < source.length; i++) {
    const c = source[i], n = source[i + 1];
    if (quote) {
      out += c;
      if (c === '\\' && i + 1 < source.length) out += source[++i];
      else if (c === quote) quote = '';
    } else if (c === '/' && (n === '/' || n === '*')) {
      const end = n === '/' ? source.indexOf('\n', i) : source.indexOf('*/', i + 2);
      const stop = end < 0 ? source.length : end + (n === '*' ? 2 : 0);
      out += source.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop - 1;
    } else {
      if (c === "'" || c === '"' || c === String.fromCharCode(96)) quote = c;
      out += c;
    }
  }
  return out;
}

function unquote(v) {
  const s = String(v ?? '').trim();
  if (s.length >= 2 && (s[0] === "'" || s[0] === '"') && s.at(-1) === s[0]) return s.slice(1, -1);
  return s;
}

function listFiles(root) {
  if (fs.existsSync(path.join(root, '.git'))) {
    const p = spawnSync('git', ['-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], { encoding: 'utf8' });
    if (p.status !== 0) throw new Error('Cannot list git files.');
    return [...new Set(p.stdout.split('\0').filter(Boolean))].sort();
  }
  const out = [];
  function walk(dir) {
    for (const ent of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
      const rel = dir ? dir + '/' + ent.name : ent.name;
      if (ent.name === '.git' || ent.name === 'node_modules') continue;
      if (ent.isDirectory()) walk(rel);
      else out.push(rel);
    }
  }
  walk('');
  return out.sort();
}

function renderEntries(render) {
  const lines = render.split(/\r?\n/);
  const entries = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\s+#.*$/, '');
    const key = line.match(/^(\s*)(-\s*)?key:\s*['"]?([\w]+)['"]?\s*$/);
    if (!key) continue;
    const indent = key[1].length + (key[2] ? key[2].length : 0);
    let start = i;
    while (start > 0 && !/^\s*-\s/.test(lines[start])) start--;
    const entry = { key: key[3], line: i + 1, value: undefined, valueLine: 0 };
    for (let j = start; j < lines.length; j++) {
      const l = lines[j];
      if (j > i && l.trim() && !/^\s*#/.test(l) && l.match(/^\s*/)[0].length < indent) break;
      const v = l.replace(/\s+#.*$/, '').match(/^\s*(?:-\s*)?value:\s*(.*?)\s*$/);
      if (v) { entry.value = unquote(v[1]); entry.valueLine = j + 1; }
    }
    entries.push(entry);
  }
  return entries;
}

function checkPorts(read, error) {
  const docker = read('Dockerfile').replace(/\\\r?\n/g, ' ');
  const server = stripComments(read('server.mjs'));
  const render = read('render.yaml');
  const example = read('env.example');
  const ports = [];
  const add = (label, values) => {
    if (!values.length) {
      error('ports', label + ': missing port declaration; set it to the same port as the other deployment files.');
      return;
    }
    for (const value of values) ports.push({ label, value: unquote(value) });
  };

  const dockerEnv = [];
  const exposed = [];
  for (const line of docker.split(/\r?\n/)) {
    const env = line.match(/^\s*ENV\s+(.*)$/i);
    if (env) {
      const content = env[1].trim();
      const legacy = content.match(/^PORT\s+(.+)$/);
      if (legacy) dockerEnv.push(legacy[1]);
      else for (const p of content.matchAll(/(?:^|\s)PORT=("[^"]*"|'[^']*'|\S+)/g)) dockerEnv.push(p[1]);
    }
    const ex = line.match(/^\s*EXPOSE\s+(.+)$/i);
    if (ex) for (const p of ex[1].trim().split(/\s+/)) exposed.push(p.replace(/\/tcp$/i, ''));
  }
  add('Dockerfile ENV PORT', dockerEnv);
  add('Dockerfile EXPOSE', exposed);
  add('server.mjs default port', [...server.matchAll(/process\.env\.PORT\s*(?:\|\||\?\?)\s*['"]?(\d+)['"]?/g)].map(m => m[1]));
  const rp = renderEntries(render).filter(e => e.key === 'PORT').map(e => e.value ?? '');
  for (const m of render.matchAll(/^\s*PORT:\s*([^#\r\n]*)/gm)) rp.push(m[1].trim());
  add('render.yaml PORT', rp);
  add('env.example PORT', [...example.matchAll(/^\s*(?:export\s+)?PORT\s*=\s*([^#\r\n]*)/gm)].map(m => m[1].trim()));

  for (const p of ports) {
    if (!/^\d+$/.test(p.value) || Number(p.value) < 1 || Number(p.value) > 65535) {
      error('ports', p.label + ': invalid TCP port; use an integer between 1 and 65535.');
    }
  }
  const unique = new Set(ports.map(p => /^\d+$/.test(p.value) ? String(Number(p.value)) : p.value));
  if (unique.size > 1) {
    const details = ports.map(p => p.label + '=' + (/^\d+$/.test(p.value) ? p.value : '(invalid)')).join(', ');
    error('ports', 'Port mismatch: ' + details + '. Set all of these to the same listening port and update the hosting platform Exposed Port to match.');
  }

  if (!/^\s*CMD\s+.*server\.mjs/m.test(docker)) error('deployment', 'Dockerfile CMD must start server.mjs.');
  const copies = [...docker.matchAll(/^\s*(?:COPY|ADD)\s+(.+)$/gm)].map(m => m[1].trim().split(/\s+/));
  if (!copies.some(c => c.length >= 2 && c.slice(0, -1).includes('server.mjs'))) {
    error('deployment', 'Dockerfile must COPY server.mjs into the image.');
  }
  const listen = server.match(/\.listen\(\s*port\s*,\s*['"]([^'"]+)['"]/);
  if (!listen || !['0.0.0.0', '::'].includes(listen[1])) {
    error('deployment', 'server.mjs must listen on 0.0.0.0 or :: so the hosting platform can reach the container.');
  }
  const ignored = read('.dockerignore').split(/\r?\n/).map(s => s.trim());
  for (const pattern of ['.env', '*.env']) {
    if (!ignored.includes(pattern)) error('deployment', '.dockerignore must include ' + pattern + ' to keep local secrets out of the Docker context.');
  }
  if (ignored.some(p => ['server.mjs', '*', '*.mjs'].includes(p)) && !ignored.includes('!server.mjs')) {
    error('deployment', '.dockerignore excludes server.mjs; restore it to the Docker build context.');
  }
}

function functionBody(source, name) {
  const m = new RegExp('(?:async\\s+)?function\\s+' + name + '\\s*\\([^)]*\\)\\s*\\{').exec(source);
  if (!m) return '';
  let depth = 1;
  const start = m.index + m[0].length;
  let i = start;
  for (; i < source.length && depth; i++) {
    if (source[i] === '{') depth++;
    if (source[i] === '}') depth--;
  }
  return source.slice(start, i - 1);
}

function checkRouting(read, error) {
  const s = stripComments(read('server.mjs'));
  const fail = reason => error('routing', 'server.mjs: ' + reason +
    ' Use an explicit CF_TLS_PORTS allowlist containing only Cloudflare TLS ports, and send port 80 HTTP directly.');
  const defs = [...s.matchAll(/\bconst\s+CF_TLS_PORTS\s*=\s*new\s+Set\(\s*\[([\s\S]*?)\]\s*\)\s*;/g)];
  if (defs.length !== 1) return fail('Missing explicit CF_TLS_PORTS Set allowlist.');
  const raw = defs[0][1].trim();
  if (!/^\d+(?:\s*,\s*\d+)*\s*,?$/.test(raw)) return fail('CF_TLS_PORTS must contain only literal port numbers.');
  const ports = raw.replace(/,\s*$/, '').split(',').map(v => Number(v.trim()));
  const forbidden = ports.filter(p => !TLS_PORTS.includes(p));
  if (forbidden.length) fail('Unsupported ports in CF_TLS_PORTS: ' + forbidden.join(', ') + '.');
  const missing = TLS_PORTS.filter(p => !ports.includes(p));
  if (missing.length) fail('Missing TLS ports in CF_TLS_PORTS: ' + missing.join(', ') + '.');
  if (/\bCF_TLS_PORTS\s*\.\s*(?:add|delete|clear)\b/.test(s)) fail('CF_TLS_PORTS must not be mutated.');

  const body = functionBody(s, 'openStream');
  const guarded = /if\s*\(\s*landing\s*&&\s*CF_TLS_PORTS\.has\(\s*port\s*\)\s*&&\s*await\s+isCloudflareTarget\(\s*host\s*\)\s*\)\s*\{\s*try\s*\{\s*return\s+await\s+connectTcp\(\s*landing\.hostname\s*,\s*landing\.port\s*\)\s*;\s*\}\s*catch\s*(?:\([^)]*\))?\s*\{\s*\}\s*\}/;
  if (!guarded.test(body)) fail('Cloudflare landing connection is not guarded by both CF_TLS_PORTS.has(port) and isCloudflareTarget(host).');
  const restBody = body.replace(guarded, '');
  const fallback = /try\s*\{\s*return\s+await\s+connectTcp\(\s*host\s*,\s*port\s*\)\s*;\s*\}\s*catch\s*\(\s*err\s*\)\s*\{\s*if\s*\(\s*!landing\s*\)\s*throw\s+err\s*;\s*return\s+await\s+connectTcp\(\s*landing\.hostname\s*,\s*landing\.port\s*\)\s*;\s*\}/;
  if (!fallback.test(restBody)) fail('Expected direct connection after the Cloudflare TLS routing decision.');
  if (/connectTcp\s*\(/.test(restBody.replace(fallback, ''))) fail('Unexpected additional outbound connection in openStream.');
}

function safeUuid(v) {
  const l = v.toLowerCase();
  if (l === '258eafa5-e914-47da-95ca-c5ab0dc85b11') return true; // RFC 6455
  return new Set(l.replace(/-/g, '')).size === 1 || /^0{8}-0000-4000-8000-0{12}$/.test(l);
}

function exampleHost(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  return h === 'localhost' ||
    ['example.com', 'example.org', 'example.net'].some(d => h === d || h.endsWith('.' + d)) ||
    /\.(?:example|test|invalid)$/.test(h) ||
    (net.isIP(h) === 4 && safe4.check(h, 'ipv4')) ||
    (net.isIP(h) === 6 && safe6.check(h, 'ipv6'));
}

function placeholder(v) {
  const x = unquote(v);
  if (!x || /^(?:true|false|null|undefined)$/i.test(x)) return true;
  if (/^(?:changeme|change-me|placeholder|example|redacted|\[redacted\]|your[-_][\w-]*|<[^>]+>|\$\{[^}]+\})$/i.test(x)) return true;
  return /^[0-9a-f-]{36}$/i.test(x) && safeUuid(x);
}

function checkSecrets(root, files, error) {
  const known = [];
  for (const [name, value] of Object.entries(process.env)) {
    if (/^(?:APP_UUID|UUID|.*TOKEN|.*PASSWORD|.*SECRET|EXIT_MAP|PROXYIP(?:_.*)?)$/i.test(name) && value && value.length >= 8) {
      known.push(value);
      if (/^(?:UUID|EXIT_MAP|PROXYIP)/i.test(name)) {
        for (const part of value.matchAll(/[A-Za-z0-9.-]+\.[A-Za-z]{2,}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}/g)) {
          if (!exampleHost(part[0]) && !placeholder(part[0])) known.push(part[0]);
        }
      }
    }
  }

  for (const file of files) {
    const full = path.join(root, file);
    if (!fs.existsSync(full)) continue;
    const baseName = path.basename(file);
    if (baseName === '.env' || baseName.startsWith('.env.') || baseName.endsWith('.env') || /\.(?:pem|key|p12|pfx)$/i.test(baseName)) {
      error('secrets', file + ':1: private environment or key file must not be committed; remove it from git.');
    }
    const stat = fs.lstatSync(full);
    if (stat.isSymbolicLink()) {
      error('secrets', file + ':1: symbolic links are not allowed; commit a regular file.');
      continue;
    }
    if (!stat.isFile()) continue;
    const content = fs.readFileSync(full, 'utf8');
    let cfDepth = 0;

    if (/\.ya?ml$/i.test(file)) {
      for (const e of renderEntries(content)) {
        if (/^(?:APP_UUID|UUID|.*TOKEN.*|.*PASSWORD|.*SECRET|PROXYIP.*|EXIT_MAP)$/i.test(e.key) &&
            e.value !== undefined && !placeholder(e.value)) {
          error('secrets', file + ':' + e.valueLine + ': hardcoded deployment secret; remove it and use sync: false.');
        }
      }
    }

    content.split(/\r?\n/).forEach((line, idx) => {
      const report = kind => error('secrets', file + ':' + (idx + 1) + ': ' + kind + '; remove it and use a placeholder (keep real values in hosting environment variables).');
      if (file === 'server.mjs' && /^const CF_NETS\s*=/.test(line)) cfDepth = 1;
      if (file === 'check.mjs' && /^const CF_RANGES\s*=/.test(line)) cfDepth = 1;
      if (file === 'check.mjs' && cfDepth && line.trim() === ']);') cfDepth = 0;
      if (file === 'server.mjs' && /^function ipInCloudflare\b/.test(line)) cfDepth = 0;

      if (known.some(value => line.includes(value))) report('configured secret or landing value');
      for (const m of line.matchAll(/(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])/gi)) {
        if (!safeUuid(m[0])) report('non-placeholder UUID');
      }
      if (/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/.test(line)) report('private key');
      if (/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/.test(line)) {
        report('access token');
      }

      const isCode = /\.(?:mjs|cjs|js)$/.test(file);
      for (const m of line.matchAll(/(?:^|[\s,{;"'(])["']?(?:APP_UUID|UUID|[\w-]*TOKEN|PASSWORD|PASSWD|SECRET|API[_-]?KEY)["']?\s*[:=]\s*(.+)/gi)) {
        const rhs = m[1].trim();
        const quoted = rhs.match(/^(['"])(.*?)\1/);
        if (quoted) {
          if (quoted[2].split(',').some(v => !placeholder(v))) report('hardcoded credential');
        } else if (!isCode) {
          const value = rhs.replace(/\s+#.*$/, '').replace(/,$/, '').trim();
          if (value && value.split(',').some(v => !placeholder(v))) report('hardcoded credential');
        }
      }

      // Landing addresses must remain environment-only, even when expressed as hostnames.
      if (!isCode) {
        const landing = line.match(/^\s*(?:export\s+)?(?:PROXYIP(?:_\w+)?|EXIT_MAP)\s*=\s*(.+)$/);
        if (landing) {
          const value = unquote(landing[1]);
          let values = [value];
          if (value.startsWith('{')) {
            try {
              values = Object.values(JSON.parse(value)).map(v => v && typeof v === 'object' ? String(v.host || '') : String(v));
            } catch {
              report('invalid landing configuration');
              values = [];
            }
          }
          for (const v of values) {
            const host = v.startsWith('[') ? v.slice(1, v.indexOf(']')) : v.replace(/:\d+$/, '');
            if (!exampleHost(host)) report('hardcoded landing address');
          }
        }
      }

      for (const m of line.matchAll(/\b(?:https?|wss?|vless|vmess|trojan|ss|sstp):\/\/[^\s"'<>]+/gi)) {
        let url;
        try { url = new URL(m[0]); } catch { continue; }
        const h = url.hostname;
        const proxy = /^(?:vless|vmess|trojan|ss|sstp):$/i.test(url.protocol);
        const sensitiveQuery = [...url.searchParams].some(([k, v]) =>
          /token|secret|password|passwd|key|uuid|auth|sig/i.test(k) && !placeholder(v));
        const subscription = /\/(?:sub|subs|subscription|subscriptions|feed)(?:\/|$)/i.test(url.pathname);
        const longSegment = url.pathname.split('/').some(seg => seg.length >= 20 && /^[A-Za-z0-9_%-]+$/.test(seg));
        if (!exampleHost(h) && (proxy || sensitiveQuery || subscription || longSegment || url.username || url.password)) {
          report('private subscription or proxy URL');
        }
      }

      let scan = line;
      if (cfDepth) {
        scan = line.replace(/\[['"]([^'"]+)['"]\s*,\s*(\d+)\]/g, (whole, ip, bits) =>
          CF_RANGES.has(ip + '/' + bits) ? '' : whole);
      }
      if (file === 'check.mjs' && cfDepth) {
        scan = scan.replace(/'([^']+)'/g, (whole, cidr) => CF_RANGES.has(cidr) ? '' : whole);
      }
      for (const m of scan.matchAll(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g)) {
        if (net.isIP(m[0]) === 4 && !safe4.check(m[0], 'ipv4')) report('non-placeholder public IPv4 address');
      }
      for (const m of scan.matchAll(/(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/gi)) {
        if (net.isIP(m[0]) === 6 && !safe6.check(m[0], 'ipv6')) report('non-placeholder public IPv6 address');
      }

      for (const m of line.matchAll(/['"]([A-Za-z0-9_+/=-]{32,})['"]/g)) {
        const v = m[1];
        if (/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(v)) continue;
        const hex = /^[a-f0-9]{32,}$/i.test(v);
        const mixed = /[a-z]/.test(v) && /[A-Z]/.test(v) && /\d/.test(v);
        if ((hex || mixed) && !placeholder(v)) report('possible opaque token');
      }
    });
  }
}

function checkSyntax(root, files, error) {
  for (const file of files.filter(f => /\.(?:mjs|cjs|js)$/.test(f))) {
    const full = path.join(root, file);
    if (!fs.existsSync(full) || fs.lstatSync(full).isSymbolicLink()) continue;
    const p = spawnSync(process.execPath, ['--check', full], { encoding: 'utf8', timeout: 10000 });
    if (p.status !== 0) {
      // Do not echo source lines, which could contain secrets.
      const location = (p.stderr || '').match(/:(\d+)\r?\n/);
      error('syntax', file + (location ? ':' + location[1] : '') + ': JavaScript syntax error; fix the file and rerun node --check.');
      continue;
    }
    const content = stripComments(fs.readFileSync(full, 'utf8'));
    for (const m of content.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"]+)['"]/g)) {
      const spec = m[1];
      if (!spec.startsWith('node:') && !spec.startsWith('./') && !spec.startsWith('../')) {
        error('dependencies', file + ': external module dependency; use Node.js built-ins instead.');
      }
    }
  }
  const pkgFile = path.join(root, 'package.json');
  if (fs.existsSync(pkgFile)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgFile, 'utf8'));
      for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies']) {
        if (pkg[key] && Object.keys(pkg[key]).length) error('dependencies', 'package.json: ' + key + ' must be empty; use Node.js built-ins.');
      }
    } catch {
      error('dependencies', 'package.json: invalid JSON.');
    }
  }
  const server = path.join(root, 'server.mjs');
  if (!fs.existsSync(server) || fs.lstatSync(server).isSymbolicLink()) return;
  if (spawnSync(process.execPath, ['--check', server], { encoding: 'utf8' }).status === 0) {
    const url = pathToFileURL(server).href;
    const code = ['const m = await imp', 'ort(process.argv[1]); if (typeof m.createRelay !== "function") process.exit(2); process.exit(0);'].join('');
    const p = spawnSync(process.execPath, ['--input-type=module', '-e', code, url], {
      encoding: 'utf8', timeout: 10000, env: { PATH: process.env.PATH || '', NODE_ENV: 'test' }, cwd: root,
    });
    if (p.status !== 0) error('syntax', 'server.mjs: module failed to load or does not export createRelay; ensure importing it completes without starting a listener.');
  }
}

export function runChecks(root = defaultRoot) {
  root = path.resolve(root);
  const errors = [];
  const seen = new Set();
  const error = (check, message) => {
    const key = check + ':' + message;
    if (!seen.has(key)) { seen.add(key); errors.push({ check, message }); }
  };
  const read = file => fs.readFileSync(path.join(root, file), 'utf8');
  let files = [];
  try { files = listFiles(root); } catch { error('files', 'Cannot list repository files.'); }
  for (const f of ['Dockerfile', '.dockerignore', 'server.mjs', 'render.yaml', 'env.example', 'test.mjs']) {
    if (!fs.existsSync(path.join(root, f))) error('files', f + ': required file is missing.');
  }
  const attempt = (name, fn) => {
    try { fn(); } catch {
      error(name, 'Unable to complete ' + name + ' check; verify required repository files are readable.');
    }
  };
  attempt('syntax', () => checkSyntax(root, files, error));
  attempt('ports', () => checkPorts(read, error));
  attempt('routing', () => checkRouting(read, error));
  attempt('secrets', () => checkSecrets(root, files, error));
  return errors;
}

function selfTest(root) {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'pulse-check-'));
  let count = 0;
  try {
    const copy = () => {
      for (const file of listFiles(root)) {
        const src = path.join(root, file);
        if (!fs.statSync(src).isFile()) continue;
        const dest = path.join(temp, file);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.copyFileSync(src, dest);
      }
    };
    const edit = (file, fn) => {
      const p = path.join(temp, file);
      const before = fs.readFileSync(p, 'utf8');
      const after = fn(before);
      if (before === after) throw new Error('Mutation did not change ' + file);
      fs.writeFileSync(p, after);
    };
    const append = text => edit('README.md', s => s + '\n' + text + '\n');
    const cases = [
      ['Dockerfile ENV port mismatch', 'ports', /Port mismatch/, () => edit('Dockerfile', s => s.replace('ENV PORT=10000', 'ENV PORT=3000'))],
      ['Dockerfile EXPOSE port mismatch', 'ports', /Port mismatch/, () => edit('Dockerfile', s => s.replace('EXPOSE 10000', 'EXPOSE 3000'))],
      ['server default port mismatch', 'ports', /Port mismatch/, () => edit('server.mjs', s => s.replace('process.env.PORT || 10000', 'process.env.PORT || 3000'))],
      ['Render port mismatch', 'ports', /Port mismatch/, () => edit('render.yaml', s => s.replace('value: "10000"', 'value: "3000"'))],
      ['example port mismatch', 'ports', /Port mismatch/, () => edit('env.example', s => s.replace('PORT=10000', 'PORT=3000'))],
      ['missing port', 'ports', /missing port declaration/, () => edit('env.example', s => s.replace(/^PORT=.*\n/m, ''))],
      ['invalid port', 'ports', /invalid TCP port/, () => edit('env.example', s => s.replace('PORT=10000', 'PORT=70000'))],
      ['port 80 added to TLS allowlist', 'routing', /Unsupported ports.*80/, () => edit('server.mjs', s => s.replace('CF_TLS_PORTS = new Set([443,', 'CF_TLS_PORTS = new Set([80, 443,'))],
      ['TLS allowlist removed', 'routing', /Missing explicit/, () => edit('server.mjs', s => s.replace('const CF_TLS_PORTS', 'const OTHER_PORTS'))],
      ['TLS guard bypassed', 'routing', /not guarded/, () => edit('server.mjs', s => s.replace('CF_TLS_PORTS.has(port) && ', ''))],
      ['Cloudflare detection bypassed', 'routing', /not guarded/, () => edit('server.mjs', s => s.replace(' && await isCloudflareTarget(host)', ''))],
      ['UUID leak', 'secrets', /README\.md:\d+: non-placeholder UUID/, () => append(crypto.randomUUID())],
      ['compact UUID leak', 'secrets', /possible opaque token/, () => append("'" + crypto.randomUUID().replace(/-/g, '') + "'")],
      ['named token leak', 'secrets', /hardcoded credential/, () => append(['SUB', 'TOKEN'].join('_') + '=' + crypto.randomBytes(8).toString('hex'))],
      ['provider token leak', 'secrets', /access token/, () => append('gh' + 'p_' + crypto.randomBytes(24).toString('hex'))],
      ['private key leak', 'secrets', /private key/, () => append(['-----BEGIN', 'PRIVATE KEY-----'].join(' '))],
      ['subscription URL leak', 'secrets', /private subscription or proxy URL/, () => append('https://' + ['private', 'service', 'dev'].join('.') + '/sub/' + crypto.randomBytes(8).toString('hex'))],
      ['IPv4 leak', 'secrets', /public IPv4/, () => append([8, 8, 8, 8].join('.'))],
      ['IPv6 leak', 'secrets', /public IPv6/, () => append(['2001', '4860', '', '8888'].join(':'))],
      ['landing hostname leak', 'secrets', /hardcoded landing address/, () => edit('env.example', s => s.replace(/^PROXYIP_US=.*$/m, 'PROXYIP_US=' + ['private', 'service', 'dev'].join('.') + ':443'))],
      ['Render secret leak', 'secrets', /hardcoded deployment secret/, () => edit('render.yaml', s => s.replace('sync: false', 'value: ' + crypto.randomBytes(8).toString('hex')))],
      ['environment file leak', 'secrets', /private environment or key file/, () => fs.writeFileSync(path.join(temp, '.env'), '')],
      ['syntax error', 'syntax', /test\.mjs:\d+: JavaScript syntax error/, () => edit('test.mjs', s => s + '\nconst = ;\n')],
      ['module load failure', 'syntax', /module failed to load/, () => edit('server.mjs', s => s + "\nthrow new Error('test load failure');\n")],
      ['external dependency', 'dependencies', /external module dependency/, () => edit('server.mjs', s => ['imp', "ort 'external-package';\n"].join('') + s)],
      ['package dependency', 'dependencies', /dependencies must be empty/, () => edit('package.json', s => {
        const p = JSON.parse(s); p.dependencies = { example: '1.0.0' }; return JSON.stringify(p);
      })],
      ['loopback-only listener', 'deployment', /must listen/, () => edit('server.mjs', s => s.replace(".listen(port, '0.0.0.0'", ".listen(port, '127.0.0.1'"))],
      ['Docker secret exclusion removed', 'deployment', /\.dockerignore must include/, () => edit('.dockerignore', s => s.replace(/^\.env\n/m, ''))],
    ];

    copy();
    const baseline = runChecks(temp);
    if (baseline.length) throw new Error('Self-test baseline failed.');
    for (const [name, check, pattern, mutate] of cases) {
      fs.rmSync(temp, { recursive: true, force: true });
      fs.mkdirSync(temp);
      copy();
      mutate();
      const errors = runChecks(temp);
      if (!errors.some(e => e.check === check && pattern.test(e.message))) {
        throw new Error('Self-test failed to detect: ' + name);
      }
      count++;
    }

    fs.rmSync(temp, { recursive: true, force: true });
    fs.mkdirSync(temp);
    copy();
    append([
      '192.0.2.1', '198.51.100.1', '203.0.113.1', '10.0.0.1', '127.0.0.1',
      '2001:db8::1', '00000000-0000-0000-0000-000000000000', 'https://example.com/sub/placeholder',
    ].join('\n'));
    if (runChecks(temp).length) throw new Error('Self-test rejected safe placeholders.');
    count++;
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
  console.log('Self-tests passed: ' + count + '.');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const root = args.find(a => a !== '--self-test');
  const target = root ? path.resolve(root) : defaultRoot;
  const errors = runChecks(target);
  if (errors.length) {
    for (const e of errors) console.error('[' + e.check + '] ' + e.message);
    process.exitCode = 1;
  } else {
    console.log('Checks passed: syntax, dependencies, ports, TLS routing, secrets.');
    if (args.includes('--self-test') || (!root && target === defaultRoot)) {
      try { selfTest(target); }
      catch (e) { console.error('[self-test] ' + e.message); process.exitCode = 1; }
    }
  }
}

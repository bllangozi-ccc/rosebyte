/* RBA2 reader for the browser (and Node 20+), written from RBA2-format-spec.md rev 2.3.
   Everything runs locally: nothing is uploaded. Uses only built-ins: DecompressionStream,
   WebCrypto (SHA-256, HMAC, AES-GCM, PBKDF2) and a small scrypt (not in WebCrypto). */
'use strict';
(function (root) {
  const td = new TextDecoder('utf-8', { fatal: true });
  const crypto = root.crypto;

  async function inflateRaw(u8) {
    const s = new Blob([u8]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    return new Uint8Array(await new Response(s).arrayBuffer());
  }
  async function sha256hex(u8) {
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', u8));
    let s = ''; for (const b of h) s += b.toString(16).padStart(2, '0'); return s;
  }
  function hex(u8) { let s = ''; for (const b of u8) s += b.toString(16).padStart(2, '0'); return s; }
  function unhex(h) { const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; }
  function concat(parts) { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; }
  function fail(msg) { throw new Error(msg); }

  function safePath(p) {
    if (typeof p !== 'string' || !p || /[\\:\0]/.test(p) || p.startsWith('/')) return false;
    return !p.split('/').some((x) => x === '' || x === '.' || x === '..');
  }

  // ---------------------------------------------------------------- scrypt (RFC 7914)
  async function pbkdf2(pw, salt, len) {
    const k = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 1 }, k, len * 8));
  }
  const R = (a, b) => (a << b) | (a >>> (32 - b));
  function salsa8(B, o) {
    let x0 = B[o], x1 = B[o + 1], x2 = B[o + 2], x3 = B[o + 3], x4 = B[o + 4], x5 = B[o + 5], x6 = B[o + 6], x7 = B[o + 7],
      x8 = B[o + 8], x9 = B[o + 9], x10 = B[o + 10], x11 = B[o + 11], x12 = B[o + 12], x13 = B[o + 13], x14 = B[o + 14], x15 = B[o + 15];
    for (let i = 0; i < 8; i += 2) {
      x4 ^= R(x0 + x12 | 0, 7); x8 ^= R(x4 + x0 | 0, 9); x12 ^= R(x8 + x4 | 0, 13); x0 ^= R(x12 + x8 | 0, 18);
      x9 ^= R(x5 + x1 | 0, 7); x13 ^= R(x9 + x5 | 0, 9); x1 ^= R(x13 + x9 | 0, 13); x5 ^= R(x1 + x13 | 0, 18);
      x14 ^= R(x10 + x6 | 0, 7); x2 ^= R(x14 + x10 | 0, 9); x6 ^= R(x2 + x14 | 0, 13); x10 ^= R(x6 + x2 | 0, 18);
      x3 ^= R(x15 + x11 | 0, 7); x7 ^= R(x3 + x15 | 0, 9); x11 ^= R(x7 + x3 | 0, 13); x15 ^= R(x11 + x7 | 0, 18);
      x1 ^= R(x0 + x3 | 0, 7); x2 ^= R(x1 + x0 | 0, 9); x3 ^= R(x2 + x1 | 0, 13); x0 ^= R(x3 + x2 | 0, 18);
      x6 ^= R(x5 + x4 | 0, 7); x7 ^= R(x6 + x5 | 0, 9); x4 ^= R(x7 + x6 | 0, 13); x5 ^= R(x4 + x7 | 0, 18);
      x11 ^= R(x10 + x9 | 0, 7); x8 ^= R(x11 + x10 | 0, 9); x9 ^= R(x8 + x11 | 0, 13); x10 ^= R(x9 + x8 | 0, 18);
      x12 ^= R(x15 + x14 | 0, 7); x13 ^= R(x12 + x15 | 0, 9); x14 ^= R(x13 + x12 | 0, 13); x15 ^= R(x14 + x13 | 0, 18);
    }
    B[o] += x0; B[o + 1] += x1; B[o + 2] += x2; B[o + 3] += x3; B[o + 4] += x4; B[o + 5] += x5; B[o + 6] += x6; B[o + 7] += x7;
    B[o + 8] += x8; B[o + 9] += x9; B[o + 10] += x10; B[o + 11] += x11; B[o + 12] += x12; B[o + 13] += x13; B[o + 14] += x14; B[o + 15] += x15;
  }
  function blockMix(B, Y, X, r) {
    X.set(B.subarray((2 * r - 1) * 16, 2 * r * 16));
    for (let i = 0; i < 2 * r; i++) {
      for (let j = 0; j < 16; j++) X[j] ^= B[i * 16 + j];
      salsa8(X, 0);
      Y.set(X, i * 16);
    }
    for (let i = 0; i < r; i++) B.set(Y.subarray(2 * i * 16, (2 * i + 1) * 16), i * 16);
    for (let i = 0; i < r; i++) B.set(Y.subarray((2 * i + 1) * 16, (2 * i + 2) * 16), (i + r) * 16);
  }
  async function scrypt(pw, salt, N, r, p, dkLen) {
    if (N < 2 || (N & (N - 1)) || N > (1 << 20) || r > 32 || p > 16) fail('unsupported scrypt parameters');
    const n32 = 32 * r, bytes = await pbkdf2(pw, salt, p * 128 * r);
    const B = new Uint32Array(p * n32);
    for (let i = 0; i < B.length; i++) B[i] = bytes[4 * i] | bytes[4 * i + 1] << 8 | bytes[4 * i + 2] << 16 | bytes[4 * i + 3] << 24;
    const V = new Uint32Array(n32 * N), Y = new Uint32Array(n32), X = new Uint32Array(16);
    for (let k = 0; k < p; k++) {
      const blk = B.subarray(k * n32, (k + 1) * n32);
      for (let i = 0; i < N; i++) { V.set(blk, i * n32); blockMix(blk, Y, X, r); }
      for (let i = 0; i < N; i++) {
        const j = blk[(2 * r - 1) * 16] & (N - 1);
        for (let t = 0; t < n32; t++) blk[t] ^= V[j * n32 + t];
        blockMix(blk, Y, X, r);
      }
    }
    for (let i = 0; i < B.length; i++) { const v = B[i]; bytes[4 * i] = v; bytes[4 * i + 1] = v >>> 8; bytes[4 * i + 2] = v >>> 16; bytes[4 * i + 3] = v >>> 24; }
    return pbkdf2(pw, bytes, dkLen);
  }

  // ---------------------------------------------------------------- ChloHen keys (spec §8b, §8c)
  const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
  (() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); x &= 0xff; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
  const gmul = (a, b) => (a && b) ? EXP[LOG[a] + LOG[b]] : 0;
  const gdiv = (a, b) => { if (!b) fail('bad section numbers'); return a ? EXP[(LOG[a] - LOG[b] + 255) % 255] : 0; };
  function combine(points) {
    const n = points[0][1].length, out = new Uint8Array(n);
    points.forEach(([xi, yi], i) => {
      let li = 1; points.forEach(([xj], j) => { if (i !== j) li = gmul(li, gdiv(xj, xj ^ xi)); });
      for (let b = 0; b < n; b++) out[b] ^= gmul(yi[b], li);
    });
    return out;
  }
  const b64u = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  async function x25519(priv, pubY, peer) {
    const k = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'X25519', d: b64u(priv), x: b64u(pubY), ext: false }, { name: 'X25519' }, false, ['deriveBits']);
    const p = await crypto.subtle.importKey('raw', peer, { name: 'X25519' }, false, []);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: p }, k, 256));
  }
  async function unlockSection(sec, answer) {
    if (sec.format !== 'chlohen-section-1') fail('Not a ChloHen key section.');
    if (!sec.locked) return unhex(sec.y);
    if (!answer) fail('Section ' + sec.x + ' is locked: its answer is needed.');
    const key = await scrypt(new TextEncoder().encode(answer), unhex(sec.salt), 32768, 8, 1, 32);
    const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
    const aad = new TextEncoder().encode(`chlohen-section-1|${sec.key}|${sec.x}|${sec.need}|${sec.total}`);
    try { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unhex(sec.nonce), additionalData: aad }, aes, unhex(sec.ct))); }
    catch { fail('Wrong answer for section ' + sec.x + ' (or the section was altered).'); }
  }
  // Rebuild the key from `need` sections; pieces only fit when genuine (derived public key must equal Y).
  async function rebuildKey(sections, answers = {}) {
    if (!sections.length) fail('No key sections given.');
    const f = sections[0];
    for (const s of sections) {
      if (s.format !== 'chlohen-section-1') fail('Not a ChloHen key section.');
      if (s.key !== f.key || s.public !== f.public || s.need !== f.need || s.total !== f.total) fail('These sections belong to different keys.');
    }
    const uniq = [...new Map(sections.map((s) => [s.x, s])).values()].sort((a, b) => a.x - b.x);
    if (uniq.length < f.need) fail(`This key needs ${f.need} different sections; ${uniq.length} given.`);
    const pts = []; for (const s of uniq.slice(0, f.need)) pts.push([s.x, await unlockSection(s, answers[s.x])]);
    const k = combine(pts), Y = unhex(f.public);
    const base = new Uint8Array(32); base[0] = 9;                          // the curve's base point: k*base = public key
    let derived; try { derived = await x25519(k, Y, base); } catch { fail('The sections do not fit: at least one is forged or altered.'); }
    if (hex(derived) !== f.public) fail('The sections do not fit: at least one is forged or altered.');
    return { k, Y, key: f.key };
  }
  async function unlockWithKey(a, key) {
    const s = a.header.seal;
    if (s.kdf === 'xwing-hkdf-sha256') {                            // spec 2.4: ChloHen-PQ key {seed, pk}
      const PQ = root.ChloHenPQ || fail('Load chlohenpq.js to open a quantum-safe archive.');
      if (!key.seed || await PQ.fingerprint(PQ.publicOf(key.seed)) !== s.key) fail('This archive is sealed to a different key (' + s.key + ').');
      const ct = unhex(s.kem_ct), ss = PQ.decaps(ct, key.seed);
      const km = await PQ.archiveKeys(ss, unhex(s.salt), ct, s.key); ss.fill(0);
      const macKey = await crypto.subtle.importKey('raw', km.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
      if (!await crypto.subtle.verify('HMAC', macKey, a.tag, a.u8.subarray(0, 12 + a.hlen))) fail('The archive index has been altered.');
      a.keys = { aes: await crypto.subtle.importKey('raw', km.subarray(0, 32), 'AES-GCM', false, ['decrypt']), nonce8: unhex(s.nonce8) };
      km.fill(0); return;
    }
    if (s.kdf !== 'x25519-hkdf-sha256') fail('This archive is sealed with a passphrase, not a key.');
    if (s.public !== hex(key.Y)) fail('This archive is sealed to a different key (' + s.key + ').');
    const eph = unhex(s.eph), shared = await x25519(key.k, key.Y, eph);
    const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
    const info = new Uint8Array([...new TextEncoder().encode('RBA2 seal x25519 v1|'), ...eph, ...key.Y]);
    const km = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: unhex(s.salt), info }, ikm, 512));
    const macKey = await crypto.subtle.importKey('raw', km.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    if (!await crypto.subtle.verify('HMAC', macKey, a.tag, a.u8.subarray(0, 12 + a.hlen))) fail('The archive index has been altered.');
    a.keys = { aes: await crypto.subtle.importKey('raw', km.subarray(0, 32), 'AES-GCM', false, ['decrypt']), nonce8: unhex(s.nonce8) };
  }

  // ---------------------------------------------------------------- shorthand expansion (spec §7)
  function buildTables(dj) {
    const pair = (e, a, b) => Array.isArray(e) ? [e[0], e[1]] : [e[a], e[b]];
    const snip = new Map(), codes = new Map();
    for (const e of dj.snippets || []) { const [t, c] = pair(e, 's', 'c'); snip.set(c, t); }
    for (const e of dj.words || []) { const [t, c] = pair(e, 'w', 'c'); codes.set(c, t); }
    for (const e of dj.phrases || []) { const [t, c] = pair(e, 'p', 'c'); codes.set(c, t); }
    return { snip, codes };
  }
  const isDigit = (c) => c >= '0' && c <= '9';
  const isAlnum = (c) => isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  function expand(s, T) {
    const out = []; let i = 0; const n = s.length;
    const get = (m, k) => { if (!m.has(k)) fail('unknown shorthand code ~' + k); return m.get(k); };
    while (i < n) {
      if (s[i] !== '~') { let j = s.indexOf('~', i); if (j < 0) j = n; out.push(s.slice(i, j)); i = j; }
      else if (i + 1 < n && s[i + 1] === '~') { out.push('~'); i += 2; }
      else if (i + 2 < n && isDigit(s[i + 1]) && isAlnum(s[i + 2])) { out.push(get(T.snip, s.slice(i + 1, i + 3))); i += 3; }
      else if (i + 1 < n && s[i + 1] === '_') {
        const c = s.slice(i + 1, i + 4); if (c.length !== 3 || !isAlnum(c[1]) || !isAlnum(c[2])) fail('bad ~_ code');
        out.push(get(T.snip, c)); i += 4;
      } else { let j = i + 1; while (j < n && isAlnum(s[j])) j++; out.push(get(T.codes, s.slice(i + 1, j))); i = j; }
    }
    return out.join('');
  }

  // ---------------------------------------------------------------- archive
  async function open(buffer) {
    const u8 = new Uint8Array(buffer);
    if (u8.length < 16 || String.fromCharCode(...u8.subarray(0, 4)) !== 'RBA2') fail('Not an RBA2 archive.');
    if (u8[4] !== 2) fail('Unsupported RBA version ' + u8[4] + '.');
    const flags = u8[5];
    if ((flags & ~1) || u8[6] || u8[7]) fail('Unknown flag or reserved bits set.');
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const hlen = dv.getUint32(8, true);
    if (12 + hlen > u8.length) fail('Truncated header.');
    const header = JSON.parse(td.decode(u8.subarray(12, 12 + hlen)));
    const sealed = !!(flags & 1);
    if (header.format !== 'RBA2' || sealed !== (header.seal != null)) fail('Header does not match the prelude.');
    let off = 12 + hlen, tag = null;
    if (sealed) { tag = u8.subarray(off, off + 32); off += 32; }
    const dlen = dv.getUint32(off, true); off += 4;
    const dictBlob = u8.subarray(off, off + dlen), bodyOff = off + dlen;
    for (const e of header.entries) if (!safePath(e.path)) fail('Unsafe path in archive: ' + e.path);
    const dh = header.dict;
    const keySealed = sealed && (header.seal.kdf === 'x25519-hkdf-sha256' || header.seal.kdf === 'xwing-hkdf-sha256');
    if (sealed && !keySealed && header.seal.kdf !== 'scrypt') fail('Unknown seal type.');
    return { u8, header, sealed, tag, hlen, dictBlob, bodyOff, tables: null, keys: null,
             dictMode: dh ? dh.method : 'none', needsPassphrase: sealed && !keySealed, needsKey: keySealed,
             sealKey: keySealed ? header.seal.key : null, needsDictFile: !!(dh && dh.method === 'external') };
  }

  async function unlock(a, passphrase) {
    const s = a.header.seal;
    if (s.kdf !== 'scrypt') fail('This archive is sealed to a ChloHen key: open it with its key sections.');
    const km = await scrypt(new TextEncoder().encode(passphrase), unhex(s.salt), s.N, s.r, s.p, 64);
    const macKey = await crypto.subtle.importKey('raw', km.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('HMAC', macKey, a.tag, a.u8.subarray(0, 12 + a.hlen));
    if (!ok) fail('Wrong passphrase, or the archive index has been altered.');
    a.keys = { aes: await crypto.subtle.importKey('raw', km.subarray(0, 32), 'AES-GCM', false, ['decrypt']), nonce8: unhex(s.nonce8) };
  }

  async function loadDict(a, dictBytes) {
    const dh = a.header.dict; if (!dh) return;
    let raw;
    if (dh.method === 'external') { if (!dictBytes) fail('This archive needs its dictionary file.'); raw = new Uint8Array(dictBytes); }
    else if (dh.method === 'deflate-raw') raw = await inflateRaw(a.dictBlob);
    else fail('Unknown dictionary method.');
    if (await sha256hex(raw) !== dh.sha256) fail(dh.method === 'external' ? 'Wrong dictionary file for this archive.' : 'Embedded dictionary failed its checksum.');
    a.tables = buildTables(JSON.parse(td.decode(raw)));
  }

  async function readChunk(a, c) {
    let b = a.u8.subarray(a.bodyOff + c.off, a.bodyOff + c.off + c.len);
    if (b.length !== c.len) fail('Truncated archive.');
    if (a.sealed) {
      if (!a.keys) fail(a.needsKey ? 'Key sections needed.' : 'Passphrase needed.');
      const nonce = new Uint8Array(12); nonce.set(a.keys.nonce8); new DataView(nonce.buffer).setUint32(8, c.n, false);
      try { b = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: unhex(c.sha256) }, a.keys.aes, b)); }
      catch { fail('A chunk failed authentication.'); }
    }
    let data;
    if (c.m === 'store') data = b;
    else if (c.m === 'd') data = await inflateRaw(b);
    else if (c.m === 'sd') {
      if (!a.tables) { if (a.needsDictFile) fail('This archive needs its dictionary file.'); await loadDict(a); }
      data = new TextEncoder().encode(expand(td.decode(await inflateRaw(b)), a.tables));
    } else fail('Unknown chunk method ' + c.m);
    if (data.length !== c.usize || await sha256hex(data) !== c.sha256) fail('Chunk checksum mismatch.');
    return data;
  }

  async function readFile(a, entry) {
    const parts = []; for (const c of entry.chunks) parts.push(await readChunk(a, c));
    const data = concat(parts);
    if (data.length !== entry.size || await sha256hex(data) !== entry.sha256) fail('File checksum mismatch: ' + entry.path);
    return data;
  }

  root.RBA2 = { open, unlock, unlockWithKey, rebuildKey, loadDict, readFile, scrypt, expand, sha256hex, hex };
})(typeof window !== 'undefined' ? window : globalThis);

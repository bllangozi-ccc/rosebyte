/* ChloHen-PQ for the browser (and Node 20+): quantum-safe split keys and sealing, written from
   CHLOHEN-PQ.md. Needs vendor/xwing.noble.js (X-Wing = ML-KEM-768 + X25519) loaded first.
   Interoperates byte for byte with chlohen_key.py. Everything runs locally. SPDX-License-Identifier: Apache-2.0 */
'use strict';
(function (root) {
  const crypto = root.crypto, te = new TextEncoder(), td = new TextDecoder();
  const fail = (m) => { throw new Error(m); };
  const XW = () => root.XWing || fail('X-Wing library (vendor/xwing.noble.js) is not loaded.');
  const hex = (u8) => { let s = ''; for (const b of u8) s += b.toString(16).padStart(2, '0'); return s; };
  const unhex = (h) => { if (typeof h !== 'string' || h.length % 2 || /[^0-9a-f]/i.test(h)) fail('bad hex'); const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; };
  const concat = (parts) => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
  const sha = async (u8) => new Uint8Array(await crypto.subtle.digest('SHA-256', u8));
  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const eq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
  const PUB = 'chlohen-pq-public-1', SEC = 'chlohen-pq-section-1', SEALED = 'chlohen-pq-sealed-1';
  const ALG = 'X-Wing (ML-KEM-768 + X25519, SHA3-256 combiner), draft-connolly-cfrg-xwing-kem-11';

  // GF(256), polynomial 0x11b (same curve as ChloHen v1)
  const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
  (() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); x &= 0xff; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
  const gmul = (a, b) => (a && b) ? EXP[LOG[a] + LOG[b]] : 0;
  const gdiv = (a, b) => b ? (a ? EXP[(LOG[a] - LOG[b] + 255) % 255] : 0) : fail('divide by zero');
  function split(secret, total, need) {
    const coeffs = [...secret].map((s) => { const c = rand(need); c[0] = s; return c; });
    const out = [];
    for (let x = 1; x <= total; x++) {
      const y = new Uint8Array(secret.length);
      coeffs.forEach((c, b) => { let acc = 0; for (let i = c.length - 1; i >= 0; i--) acc = gmul(acc, x) ^ c[i]; y[b] = acc; });
      out.push([x, y]);
    }
    coeffs.forEach((c) => c.fill(0));
    return out;
  }
  function combine(points) {
    const out = new Uint8Array(points[0][1].length);
    points.forEach(([xi, yi], i) => {
      let li = 1;
      points.forEach(([xj], j) => { if (i !== j) li = gmul(li, gdiv(xj, xj ^ xi)); });
      for (let b = 0; b < out.length; b++) out[b] ^= gmul(yi[b], li);
    });
    return out;
  }

  const publicOf = (seed) => XW().keygen(seed).publicKey;
  async function fingerprint(pk) { return hex(await sha(concat([te.encode('chlohen-pq-key-1|'), pk]))).slice(0, 32); }
  async function commitment(fp, x, y) { return hex(await sha(concat([te.encode('chlohen-pq-share-1|' + fp + '|'), new Uint8Array([x]), te.encode('|'), y]))); }

  async function newKey(total, need, holders = {}) {
    if (!(need >= 2 && need <= total && total <= 255)) fail('Choose 2 ≤ needed ≤ sections ≤ 255.');
    const seed = rand(32), pk = publicOf(seed), fp = await fingerprint(pk);
    const shares = split(seed, total, need); seed.fill(0);
    const commitments = {};
    for (const [x, y] of shares) commitments[x] = await commitment(fp, x, y);
    const pub = { format: PUB, alg: ALG, key: fp, public: hex(pk), need, total, commitments, created: Math.floor(Date.now() / 1000) };
    const sections = shares.map(([x, y]) => {
      const s = { format: SEC, key: fp, x, need, total };
      if (holders[x]) s.holder = holders[x];
      s.locked = false; s.y = hex(y); return s;
    });
    return { pub, sections };
  }

  async function checkPublic(pub) {
    if (!pub || pub.format !== PUB) fail('Not a ChloHen-PQ public key file.');
    const pk = unhex(pub.public);
    if (pk.length !== 1216 || await fingerprint(pk) !== pub.key) fail('The public key file is damaged.');
    return pk;
  }

  async function rebuild(pub, sections) {
    const pk = await checkPublic(pub), good = new Map();
    for (const s of sections) {
      if (!s || s.format !== SEC) fail('Not a ChloHen-PQ key section.');
      if (s.key !== pub.key || s.need !== pub.need || s.total !== pub.total) fail('Section ' + s.x + ' belongs to a different key.');
      if (s.locked) fail('Section ' + s.x + ' is locked with an answer: open it with the Python tool.');
      const y = unhex(s.y), want = pub.commitments[String(s.x)];
      if (!want || !eq(await commitment(pub.key, s.x, y), want)) fail('Section ' + s.x + ' is forged or altered: it does not match its public commitment.');
      good.set(s.x, y);
    }
    if (good.size < pub.need) fail('This key needs ' + pub.need + ' different sections; ' + good.size + ' given.');
    const use = [...good.entries()].sort((a, b) => a[0] - b[0]).slice(0, pub.need);
    const seed = combine(use);
    if (hex(publicOf(seed)) !== pub.public) fail('The sections do not fit the public key.');
    return { seed, pk };
  }

  async function hkdf(ikm, salt, info, bits) {
    const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, bits));
  }
  const sealedAad = (env) => te.encode(SEALED + '|' + env.to + '|' + (env.label || ''));

  async function seal(pk, bytes, label) {
    const { cipherText: ct, sharedSecret: ss } = XW().encapsulate(pk);
    const env = { format: SEALED, alg: 'X-Wing + HKDF-SHA256 + AES-256-GCM', to: await fingerprint(pk), kem_ct: hex(ct), nonce: hex(rand(12)) };
    if (label) env.label = label;
    const key = await hkdf(ss, await sha(ct), te.encode('ChloHen-PQ seal v1|' + env.to), 256); ss.fill(0);
    const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']); key.fill(0);
    env.body = hex(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: unhex(env.nonce), additionalData: sealedAad(env) }, aes, bytes)));
    return env;
  }
  async function open(seed, env) {
    if (!env || env.format !== SEALED) fail('Not a ChloHen-PQ sealed file.');
    const { secretKey, publicKey } = XW().keygen(seed);
    if (await fingerprint(publicKey) !== env.to) fail('This was sealed to a different key (' + env.to + ').');
    const ct = unhex(env.kem_ct);
    if (ct.length !== 1120) fail('Damaged sealed file.');
    const ss = XW().decapsulate(ct, secretKey);
    const key = await hkdf(ss, await sha(ct), te.encode('ChloHen-PQ seal v1|' + env.to), 256); ss.fill(0);
    const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']); key.fill(0);
    try { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unhex(env.nonce), additionalData: sealedAad(env) }, aes, unhex(env.body))); }
    catch { fail('Cannot open: wrong key, or the sealed file was altered.'); }
  }
  // Python's json.dumps(sec, sort_keys=True): keys sorted, ", " and ": " separators
  const pyJson = (o) => '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ': ' + JSON.stringify(o[k])).join(', ') + '}';
  const sealSection = (sec, holderPk) => seal(holderPk, te.encode(pyJson(sec)), 'section ' + sec.x + ' of ' + sec.key);
  async function openSection(holderSeed, env) {
    const sec = JSON.parse(td.decode(await open(holderSeed, env)));
    if (sec.format !== SEC) fail('The sealed file does not hold a ChloHen-PQ section.');
    return sec;
  }
  function newHolderKey() { const seed = rand(32); return { seed, pk: publicOf(seed) }; }

  // RBA2 spec 2.4 seal: X-Wing -> HKDF-SHA256 -> (AES-256-GCM key, HMAC-SHA256 key)
  async function archiveKeys(ss, salt, ct, fp) {
    return hkdf(ss, salt, concat([te.encode('RBA2 seal xwing v1|'), await sha(ct), te.encode(fp)]), 512);
  }

  root.ChloHenPQ = { newKey, rebuild, checkPublic, seal, open, sealSection, openSection, newHolderKey, publicOf, fingerprint,
                     commitment, archiveKeys, encaps: (pk) => XW().encapsulate(pk), decaps: (ct, seed) => XW().decapsulate(ct, XW().keygen(seed).secretKey), hex, unhex };
})(typeof window !== 'undefined' ? window : globalThis);

/* RBA2 writer + ChloHen keys for the browser (and Node 20+), written from RBA2-format-spec.md rev 2.3.
   Seal & Send: make a split key, pack files, seal them to the key. Everything runs locally: nothing is uploaded.
   Needs rba2core.js (for scrypt, used only by answer-locked sections). SPDX-License-Identifier: Apache-2.0 */
'use strict';
(function (root) {
  const crypto = root.crypto, te = new TextEncoder();
  const CHUNK = 4 * 1024 * 1024;
  const SKIP = /\.(jpe?g|png|gif|webp|bmp|tiff?|heic|mp3|aac|ogg|flac|m4a|wav|mp4|m4v|mov|mkv|webm|avi|zip|gz|bz2|xz|7z|rar|zst|br|lz4|pdf|docx|xlsx|pptx|odt|ods|odp|jar|apk|wasm|woff2?|ico|dmg|pkg|deb|rba2)$/i;
  const fail = (m) => { throw new Error(m); };

  const hex = (u8) => { let s = ''; for (const b of u8) s += b.toString(16).padStart(2, '0'); return s; };
  const unhex = (h) => { const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; };
  const concat = (parts) => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
  const b64u = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  const unb64u = (s) => { const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)); return Uint8Array.from(b, (c) => c.charCodeAt(0)); };
  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const sha = async (u8) => new Uint8Array(await crypto.subtle.digest('SHA-256', u8));

  async function deflateRaw(u8) {
    const s = new Blob([u8]).stream().pipeThrough(new CompressionStream('deflate-raw'));
    return new Uint8Array(await new Response(s).arrayBuffer());
  }

  // ---------------------------------------------------------------- ChloHen keys (spec §8b, §8c)
  const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
  (() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); x &= 0xff; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
  const gmul = (a, b) => (a && b) ? EXP[LOG[a] + LOG[b]] : 0;
  function split(secret, total, need) {
    if (!(need >= 1 && need <= total && total <= 255)) fail('Choose 1 ≤ needed ≤ sections ≤ 255.');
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
  async function fingerprint(Y) { return hex(await sha(concat([te.encode('chlohen-key-1|'), Y]))).slice(0, 16); }

  async function newKey(total, need, answers = {}, hints = {}) {
    const kp = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
    const k = unb64u(jwk.d), Y = unb64u(jwk.x);
    const fp = await fingerprint(Y);
    const pub = { format: 'chlohen-public-1', key: fp, public: hex(Y), need, total, created: Math.floor(Date.now() / 1000) };
    const sections = [];
    for (const [x, y] of split(k, total, need)) {
      const sec = { format: 'chlohen-section-1', key: fp, public: hex(Y), x, need, total };
      if (answers[x]) {
        if (!root.RBA2 || !root.RBA2.scrypt) fail('Locking a section needs rba2core.js.');
        const salt = rand(16), nonce = rand(12);
        const lk = await root.RBA2.scrypt(te.encode(answers[x]), salt, 32768, 8, 1, 32);
        const aes = await crypto.subtle.importKey('raw', lk, 'AES-GCM', false, ['encrypt']);
        const aad = te.encode(`chlohen-section-1|${fp}|${x}|${need}|${total}`);
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, aes, y));
        Object.assign(sec, { locked: true, salt: hex(salt), nonce: hex(nonce), ct: hex(ct) });
        if (hints[x]) sec.hint = String(hints[x]).slice(0, 120);
        lk.fill(0);
      } else Object.assign(sec, { locked: false, y: hex(y) });
      y.fill(0);
      sections.push(sec);
    }
    k.fill(0);
    return { pub, sections };
  }

  // Short text codes, so a section or public key fits in a text message.
  //   section, open:   "CH1." b64u(1, x, need, total, public32, y32)
  //   section, locked: "CH1." b64u(2, x, need, total, public32, salt16, nonce12, ct48, hint-utf8)
  //   public key:      "CHP1." b64u(need, total, public32)
  function sectionToCode(s) {
    const head = [s.locked ? 2 : 1, s.x, s.need, s.total];
    const body = s.locked ? [unhex(s.salt), unhex(s.nonce), unhex(s.ct), te.encode(s.hint || '')] : [unhex(s.y)];
    return 'CH1.' + b64u(concat([new Uint8Array(head), unhex(s.public), ...body]));
  }
  async function sectionFromCode(code) {
    const m = /^CH1\.([A-Za-z0-9_-]+)$/.exec(String(code).trim()); if (!m) fail('That is not a ChloHen section code.');
    const b = unb64u(m[1]); if (b.length < 68) fail('That section code is cut short.');
    const [v, x, need, total] = b, Y = b.subarray(4, 36);
    const sec = { format: 'chlohen-section-1', key: await fingerprint(Y), public: hex(Y), x, need, total };
    if (v === 1 && b.length === 68) Object.assign(sec, { locked: false, y: hex(b.subarray(36, 68)) });
    else if (v === 2 && b.length >= 112) {
      Object.assign(sec, { locked: true, salt: hex(b.subarray(36, 52)), nonce: hex(b.subarray(52, 64)), ct: hex(b.subarray(64, 112)) });
      if (b.length > 112) sec.hint = new TextDecoder().decode(b.subarray(112));
    } else fail('That section code is damaged.');
    return sec;
  }
  const publicToCode = (p) => 'CHP1.' + b64u(concat([new Uint8Array([p.need, p.total]), unhex(p.public)]));
  async function publicFromCode(code) {
    const m = /^CHP1\.([A-Za-z0-9_-]+)$/.exec(String(code).trim()); if (!m) fail('That is not a ChloHen public key code.');
    const b = unb64u(m[1]); if (b.length !== 34) fail('That public key code is damaged.');
    const Y = b.subarray(2);
    return { format: 'chlohen-public-1', key: await fingerprint(Y), public: hex(Y), need: b[0], total: b[1] };
  }
  async function parsePublic(text) {
    const t = String(text).trim();
    if (t.startsWith('CHP1.')) return publicFromCode(t);
    let p; try { p = JSON.parse(t); } catch { fail('That is not a ChloHen public key.'); }
    if (p.format !== 'chlohen-public-1' || !/^[0-9a-f]{64}$/.test(p.public || '')) fail('That is not a ChloHen public key.');
    if (await fingerprint(unhex(p.public)) !== p.key) fail('That public key does not match its fingerprint.');
    return p;
  }
  async function parseSection(text) {
    const t = String(text).trim();
    if (t.startsWith('CH1.')) return sectionFromCode(t);
    let s; try { s = JSON.parse(t); } catch { fail('That is not a ChloHen key section.'); }
    if (s.format !== 'chlohen-section-1') fail('That is not a ChloHen key section.');
    return s;
  }

  // ---------------------------------------------------------------- pack + seal (spec §3-§8b)
  function safeName(p) {
    p = String(p).replace(/\\/g, '/').replace(/[:\0]/g, '_').split('/').filter((x) => x && x !== '.' && x !== '..').join('/');
    return p || 'file';
  }
  // files: [{path, bytes: Uint8Array}] · opts: {sealTo: public object or null, compress: true}
  async function pack(files, opts = {}) {
    const sealTo = opts.sealTo || null;
    let gcm = null, macKey = null, nonce8 = null, seal = null;
    if (sealTo && sealTo.format === 'chlohen-pq-public-1') {          // spec 2.4: quantum-safe (X-Wing)
      const PQ = root.ChloHenPQ || fail('Load chlohenpq.js to seal to a ChloHen-PQ key.');
      const pk = await PQ.checkPublic(sealTo);
      const { cipherText: ct, sharedSecret: ss } = PQ.encaps(pk);
      const salt = rand(16); nonce8 = rand(8);
      const km = await PQ.archiveKeys(ss, salt, ct, sealTo.key); ss.fill(0);
      gcm = await crypto.subtle.importKey('raw', km.subarray(0, 32), 'AES-GCM', false, ['encrypt']);
      macKey = await crypto.subtle.importKey('raw', km.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      km.fill(0);
      seal = { alg: 'AES-256-GCM', kdf: 'xwing-hkdf-sha256', mac: 'HMAC-SHA256', key: sealTo.key, kem: 'X-Wing',
               kem_ct: hex(ct), salt: hex(salt), nonce8: hex(nonce8) };
    } else if (sealTo) {
      const Y = unhex(sealTo.public);
      const eph = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
      const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
      const peer = await crypto.subtle.importKey('raw', Y, { name: 'X25519' }, false, []);
      const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, eph.privateKey, 256));
      const salt = rand(16); nonce8 = rand(8);
      const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
      const info = concat([te.encode('RBA2 seal x25519 v1|'), ephPub, Y]);
      const km = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, ikm, 512));
      gcm = await crypto.subtle.importKey('raw', km.subarray(0, 32), 'AES-GCM', false, ['encrypt']);
      macKey = await crypto.subtle.importKey('raw', km.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      km.fill(0); shared.fill(0);
      seal = { alg: 'AES-256-GCM', kdf: 'x25519-hkdf-sha256', mac: 'HMAC-SHA256', key: await fingerprint(Y), public: hex(Y),
               eph: hex(ephPub), salt: hex(salt), nonce8: hex(nonce8) };
    }
    const seen = new Map(), body = [], entries = [], used = new Set();
    let off = 0, n = 0, orig = 0, dup = 0;
    async function emit(piece, compress) {
      const csha = await sha(piece), ch = hex(csha);
      if (seen.has(ch)) { dup += piece.length; return { ...seen.get(ch) }; }
      let m = 'store', blob = piece;
      if (compress && piece.length) { const d = await deflateRaw(piece); if (d.length < piece.length) { m = 'd'; blob = d; } }
      const rec = { m, off, usize: piece.length, sha256: ch };
      if (gcm) {
        const iv = new Uint8Array(12); iv.set(nonce8); new DataView(iv.buffer).setUint32(8, n, false);
        blob = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: csha }, gcm, blob));
        rec.n = n++;
      }
      rec.len = blob.length; body.push(blob); off += blob.length; seen.set(ch, rec);
      return { ...rec };
    }
    const sorted = files.map((f) => ({ path: safeName(f.path), bytes: f.bytes }));
    for (const f of sorted) { let p = f.path, i = 2; while (used.has(p)) p = f.path.replace(/(\.[^./]*)?$/, ` (${i++})$1`); used.add(p); f.path = p; }
    sorted.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    for (const f of sorted) {
      const compress = opts.compress !== false && !SKIP.test(f.path), chunks = [];
      for (let i = 0; i < f.bytes.length; i += CHUNK) chunks.push(await emit(f.bytes.subarray(i, i + CHUNK), compress));
      if (!chunks.length) chunks.push(await emit(new Uint8Array(0), false));
      entries.push({ path: f.path, size: f.bytes.length, sha256: hex(await sha(f.bytes)), chunks });
      orig += f.bytes.length;
      if (opts.progress) opts.progress(entries.length, sorted.length);
    }
    const header = { format: 'RBA2', spec: seal && seal.kdf === 'xwing-hkdf-sha256' ? '2.4' : (sealTo ? '2.3' : '2.2'), chunk_size: CHUNK, dict: null, seal,
                     created: Math.floor(Date.now() / 1000), entries };
    const hjson = te.encode(JSON.stringify(header));
    const prelude = new Uint8Array(12); prelude.set(te.encode('RBA2')); prelude[4] = 2; prelude[5] = gcm ? 1 : 0;
    new DataView(prelude.buffer).setUint32(8, hjson.length, true);
    const parts = [prelude, hjson];
    if (gcm) parts.push(new Uint8Array(await crypto.subtle.sign('HMAC', macKey, concat([prelude, hjson]))));
    parts.push(new Uint8Array(4));                                  // no dictionary: length 0
    const out = concat([...parts, ...body]);
    return { bytes: out, files: entries.length, original_bytes: orig, archive_bytes: out.length, dedup_saved_bytes: dup, sealed: !!gcm };
  }

  root.RBA2W = { newKey, pack, sectionToCode, sectionFromCode, publicToCode, publicFromCode, parsePublic, parseSection, fingerprint, b64u, unb64u };
})(typeof window !== 'undefined' ? window : globalThis);

/* ChloHen-PQ Sign for the browser (and Node 20+): quantum-safe signatures (ML-DSA-65, FIPS 204), split-key
   backup of signing keys and K-of-N approval, written from CHLOHEN-PQ-SIGN.md. Needs vendor/mldsa65.noble.js
   and chlohenpq.js loaded first. Interoperates byte for byte with chlohen_sign.py. Everything runs locally.
   SPDX-License-Identifier: Apache-2.0 */
'use strict';
(function (root) {
  const crypto = root.crypto, te = new TextEncoder();
  class SignError extends Error { constructor(msg, code = 'invalid') { super(msg); this.code = code; } }
  const fail = (m, code) => { throw new SignError(m, code); };
  const DSA = () => root.MLDSA65 || fail('ML-DSA library (vendor/mldsa65.noble.js) is not loaded.');
  const PQ = () => root.ChloHenPQ || fail('chlohenpq.js is not loaded.');
  const hex = (u8) => { let s = ''; for (const b of u8) s += b.toString(16).padStart(2, '0'); return s; };
  const unhex = (h) => PQ().unhex(h);
  const concat = (parts) => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
  const sha = async (u8) => new Uint8Array(await crypto.subtle.digest('SHA-256', u8));
  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const eq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
  const SUITES = ['ml-dsa-65'], DOMAIN = 'CHLOHEN-PQ-SIG-v1\n', DOMAIN2 = 'CHLOHEN-PQ-SIG-v2\n';
  const PUB = 'chlohen-pq-signkey-public-1', SIG = 'chlohen-pq-signature-1', POLICY = 'chlohen-pq-policy-1', BUNDLE = 'chlohen-pq-bundle-1', SEC = 'chlohen-pq-section-1';
  const PK_LEN = 1952, SIG_LEN = 3309;

  // Canonical JSON, identical to Python json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True):
  // every character from U+007F upwards as \uXXXX (DEL included), keys sorted by code point, integers only
  // (a BigInt from the strict parser prints its digits).
  function canonStr(v) {
    if (typeof v === 'bigint') return v.toString();
    if (v === null || typeof v !== 'object') {
      if (typeof v === 'number' && !Number.isInteger(v)) fail('canonical JSON allows whole numbers only');
      return JSON.stringify(v).replace(/[\u007f-\uffff]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
    }
    if (Array.isArray(v)) return '[' + v.map(canonStr).join(',') + ']';
    return '{' + Object.keys(v).sort(cmpKeys).map((k) => canonStr(k) + ':' + canonStr(v[k])).join(',') + '}';
  }
  // Python sorts str keys by code point; compare code points, not UTF-16 units.
  function cmpKeys(a, b) {
    const x = [...a], y = [...b];
    for (let i = 0; i < Math.min(x.length, y.length); i++) {
      const d = x[i].codePointAt(0) - y[i].codePointAt(0);
      if (d) return d;
    }
    return x.length - y.length;
  }
  const canon = (v) => te.encode(canonStr(v));

  // ---------------------------------------------------------------- strict parsing (CHLOHEN-PQ-SIGN-V2.md section 2)
  // Validity first (bad-json), then what could make two parsers read different values (non-canonical).
  const MAX_DEPTH = 64;
  function parseStrict(input) {
    let text = input;
    if (input instanceof Uint8Array) {
      if (input[0] === 0xef && input[1] === 0xbb && input[2] === 0xbf) fail('not JSON: a byte-order mark is not allowed', 'bad-json');
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(input); } catch { fail('not JSON: the file is not UTF-8', 'bad-json'); }
    }
    if (typeof text !== 'string') fail('not JSON', 'bad-json');
    if (text.charCodeAt(0) === 0xfeff) fail('not JSON: a byte-order mark is not allowed', 'bad-json');
    let i = 0, nonCanon = null;
    const flag = (why) => { if (!nonCanon) nonCanon = why; };
    const bad = (why) => fail('not JSON: ' + why, 'bad-json');
    const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
    function str() {
      i++; let out = '';
      for (;;) {
        if (i >= text.length) bad('unterminated string');
        const c = text[i++];
        if (c === '"') break;
        if (c < ' ') bad('control character in a string');
        if (c !== '\\') { out += c; continue; }
        const e = text[i++];
        if (e === 'u') {
          const h = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) bad('bad \\u escape');
          out += String.fromCharCode(parseInt(h, 16)); i += 4;
        } else if (Object.prototype.hasOwnProperty.call(ESC, e)) out += ESC[e];
        else bad('bad escape');
      }
      for (let k = 0; k < out.length; k++) {                    // lone surrogates
        const u = out.charCodeAt(k);
        if (u >= 0xd800 && u <= 0xdbff) {
          const n = out.charCodeAt(k + 1);
          if (n >= 0xdc00 && n <= 0xdfff) { k++; continue; }
          flag('a lone surrogate');
        } else if (u >= 0xdc00 && u <= 0xdfff) flag('a lone surrogate');
      }
      return out;
    }
    function num() {
      const m = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(i));
      if (!m) bad('bad number');
      const lex = m[0]; i += lex.length;
      if (!/^(?:0|[1-9][0-9]*)$/.test(lex)) { flag('number ' + lex + ' is not a plain integer'); return Number(lex); }
      const n = Number(lex);
      return Number.isSafeInteger(n) ? n : BigInt(lex);
    }
    function value(depth) {
      ws();
      const c = text[i];
      if ((c === '{' || c === '[') && depth > MAX_DEPTH) bad('nested more than ' + MAX_DEPTH + ' levels deep');
      if (c === '{') {
        i++; const o = Object.create(null), seen = new Set(); ws();
        if (text[i] === '}') { i++; return o; }
        for (;;) {
          ws(); if (text[i] !== '"') bad('expected a key');
          const k = str(); ws();
          if (text[i++] !== ':') bad('expected :');
          const v = value(depth + 1);
          if (seen.has(k)) flag('duplicate key ' + JSON.stringify(k));
          seen.add(k); o[k] = v; ws();
          if (text[i] === ',') { i++; continue; }
          if (text[i] === '}') { i++; return o; }
          bad('expected , or }');
        }
      }
      if (c === '[') {
        i++; const a = []; ws();
        if (text[i] === ']') { i++; return a; }
        for (;;) {
          a.push(value(depth + 1)); ws();
          if (text[i] === ',') { i++; continue; }
          if (text[i] === ']') { i++; return a; }
          bad('expected , or ]');
        }
      }
      if (c === '"') return str();
      if (c === '-' || (c >= '0' && c <= '9')) return num();
      for (const [w, v] of [['true', true], ['false', false], ['null', null]]) if (text.startsWith(w, i)) { i += w.length; return v; }
      bad('unexpected token');
    }
    const v = value(1); ws();
    if (i !== text.length) bad('extra data after the value');
    if (!v || typeof v !== 'object' || Array.isArray(v)) bad('not a JSON object');
    if (nonCanon) fail('non-canonical JSON: ' + nonCanon, 'non-canonical');
    return v;
  }
  const ESC = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
  const load = (x) => (typeof x === 'string' || x instanceof Uint8Array ? parseStrict(x) : x);

  const checkSuite = (s) => SUITES.includes(s) || fail('Unknown or unsupported signature suite "' + s + '" (supported: ' + SUITES.join(', ') + ').');
  const keypair = (seed) => { if (seed.length !== 32) fail('A signing seed is 32 bytes.'); return DSA().keygen(seed); };
  async function fingerprint(pk, suite = 'ml-dsa-65') { return hex(await sha(concat([te.encode('chlohen-pq-signkey-1|' + suite + '|'), pk]))).slice(0, 32); }

  function split(seed, total, need) {           // same GF(256) curve as ChloHen-PQ; need may be 1 here
    const out = [];
    const coeffs = [...seed].map((s) => { const c = rand(need); c[0] = s; return c; });
    const EXPmul = (a, b) => { let p = 0; while (b) { if (b & 1) p ^= a; a = (a << 1) ^ (a & 0x80 ? 0x11b : 0); a &= 0xff; b >>= 1; } return p; };
    for (let x = 1; x <= total; x++) {
      const y = new Uint8Array(seed.length);
      coeffs.forEach((c, b) => { let acc = 0; for (let i = c.length - 1; i >= 0; i--) acc = EXPmul(acc, x) ^ c[i]; y[b] = acc; });
      out.push([x, y]);
    }
    coeffs.forEach((c) => c.fill(0));
    return out;
  }
  function combine(points) {
    const mul = (a, b) => { let p = 0; while (b) { if (b & 1) p ^= a; a = (a << 1) ^ (a & 0x80 ? 0x11b : 0); a &= 0xff; b >>= 1; } return p; };
    const inv = (a) => { let r = 1; for (let i = 0; i < 254; i++) r = mul(r, a); return r; };     // a^254 = a^-1
    const out = new Uint8Array(points[0][1].length);
    points.forEach(([xi, yi], i) => {
      let li = 1;
      points.forEach(([xj], j) => { if (i !== j) li = mul(li, mul(xj, inv(xj ^ xi))); });
      for (let b = 0; b < out.length; b++) out[b] ^= mul(yi[b], li);
    });
    return out;
  }

  async function newSignKey(total = 3, need = 2, holders = {}, suite = 'ml-dsa-65') {
    checkSuite(suite);
    if (!(need >= 1 && need <= total && total <= 255)) fail('Choose 1 ≤ needed ≤ sections ≤ 255.');
    const seed = rand(32), pk = keypair(seed).publicKey, fp = await fingerprint(pk, suite);
    const shares = split(seed, total, need); seed.fill(0);
    const commitments = {};
    for (const [x, y] of shares) commitments[x] = await PQ().commitment(fp, x, y);
    const pub = { format: PUB, suite, key: fp, public: hex(pk), need, total, commitments, created: Math.floor(Date.now() / 1000) };
    const sections = shares.map(([x, y]) => Object.assign({ format: SEC, key: fp, x, need, total }, holders[x] ? { holder: holders[x] } : {}, { locked: false, y: hex(y) }));
    return { pub, sections };
  }
  async function checkPublic(pub) {
    if (!pub || pub.format !== PUB) fail('This is not a ChloHen-PQ signing key file.');
    checkSuite(pub.suite);
    const pk = unhex(pub.public);
    if (pk.length !== PK_LEN || await fingerprint(pk, pub.suite) !== pub.key) fail('The signing key file is damaged: its fingerprint does not match.');
    return pk;
  }
  async function rebuildSeed(pub, sections) {
    const pk = await checkPublic(pub), good = new Map();
    for (const s of sections) {
      if (!s || s.format !== SEC || s.key !== pub.key || s.need !== pub.need || s.total !== pub.total) fail('Section ' + (s && s.x) + ' does not belong to this signing key.');
      if (s.locked) fail('Section ' + s.x + ' is locked; unlock it with the rba2 tool first.');
      const y = unhex(s.y), want = pub.commitments[String(s.x)];
      if (!want || !eq(await PQ().commitment(pub.key, s.x, y), want)) fail('Section ' + s.x + ' is forged or altered: it does not match its public commitment.');
      good.set(s.x, y);
    }
    if (good.size < pub.need) fail('This key needs ' + pub.need + ' different sections; ' + good.size + ' given.');
    const pts = [...good.entries()].sort((a, b) => a[0] - b[0]).slice(0, pub.need);
    const seed = pub.need > 1 ? combine(pts) : pts[0][1];
    if (hex(keypair(seed).publicKey) !== hex(pk)) fail('The sections do not fit the signing key.');
    return seed;
  }

  // ---------------------------------------------------------------- field rules (CHLOHEN-PQ-SIGN-V2.md sections 2 to 5)
  const MAX_INT = Number.MAX_SAFE_INTEGER, SKEW = 300, MAX_LIFETIME = 30 * 86400, MAX_ENTRIES = 256;
  const CTX2 = te.encode('chlohen-pq-sign/v2'), BUNDLE2 = 'chlohen-pq-bundle-2';
  const isHex = (s, n) => typeof s === 'string' && s.length === n && /^[0-9a-f]*$/.test(s);
  const isInt = (x) => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0 && x <= MAX_INT;
  const cps = (s) => [...s].length;                                   // code points, not UTF-16 units
  const isText = (x, lo, hi) => typeof x === 'string' && cps(x) >= lo && cps(x) <= hi;
  const isObj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
  const sameKeys = (o, keys) => { const k = Object.keys(o).sort(); return k.length === keys.length && k.every((x, n) => x === keys[n]); };
  const V1_KEYS = ['label', 'purpose', 'sha256', 'time', 'v'];
  const V2_KEYS = ['anchor', 'label', 'network', 'nonce', 'not_after', 'policy', 'purpose', 'sha256', 'time', 'v'];
  const SIG_KEYS = ['format', 'public', 'sig', 'signer', 'statement', 'suite'];
  const POLICY_KEYS = ['format', 'id', 'name', 'need', 'signers'];
  const BUNDLE_KEYS = ['format', 'policy', 'signatures', 'statement'];
  function networkOk(n) {
    if (n === 'none') return true;
    return typeof n === 'string' && /^[a-z][a-z0-9-]{0,15}:[0-9a-f]{32}$/.test(n);
  }
  function parseDuration(v) {
    if (isInt(v)) return v;
    const m = /^([0-9.]+)([smhd]?)$/.exec(String(v).trim().toLowerCase()) || fail('Bad duration: ' + v, 'bad-statement');
    return Math.floor(parseFloat(m[1]) * ({ s: 1, m: 60, h: 3600, d: 86400 }[m[2]] || 1));
  }
  async function policyHash(p) { const { id, ...body } = p; void id; return hex(await sha(canon(body))); }

  function checkStatement(st, version) {
    const bad = (why) => fail('bad statement: ' + why, 'bad-statement');
    if (!isObj(st) || !isInt(st.v) || (st.v !== 1 && st.v !== 2)) bad('unknown version');
    if (version != null && st.v !== version) bad('this must be a v' + version + ' statement');
    if (!sameKeys(st, st.v === 1 ? V1_KEYS : V2_KEYS)) bad('missing or extra fields');
    if (!isHex(st.sha256, 64)) bad('sha256 must be 64 lower-case hex');
    if (!isText(st.label, 0, 300)) bad('label must be text of up to 300 characters');
    if (!isText(st.purpose, 1, 40)) bad('purpose must be text of 1 to 40 characters');
    if (!isInt(st.time)) bad('time must be an integer number of seconds');
    if (st.v === 2) {
      if (!isHex(st.nonce, 32)) bad('nonce must be 32 lower-case hex');
      if (!(st.policy === '' || isHex(st.policy, 64))) bad('policy must be a 64-hex policy hash or empty');
      if (!networkOk(st.network)) bad('network must be a network id or none');
      if (!isInt(st.not_after)) bad('not_after must be an integer');
      if (st.not_after && st.not_after < st.time) bad('not_after is before time');
      const a = st.anchor;
      if (a !== null) {
        if (!isObj(a) || !sameKeys(a, ['hash', 'height', 'window']) || !isInt(a.height) || !isHex(a.hash, 64)
            || !isInt(a.window) || a.window < 1 || a.window > 100000) bad('anchor must be {height, hash, window 1..100000}');
      }
    }
    return st;
  }
  async function statement({ content, sha256, label = '', purpose = 'sign', time, v = 2, policy = '', network = 'none', notAfter = 0, validFor, anchor = null, nonce } = {}) {
    if (sha256 == null) { if (content == null) fail('Give content or sha256.', 'bad-statement'); sha256 = hex(await sha(content)); }
    if (time == null) time = Math.floor(Date.now() / 1000);
    if (v === 1) return checkStatement({ v: 1, sha256, label, purpose, time });
    if (policy && typeof policy === 'object') policy = await policyHash(await checkPolicy(policy));
    if (validFor != null) notAfter = time + parseDuration(validFor);
    if (anchor) anchor = { height: anchor.height, hash: anchor.hash, window: anchor.window };
    return checkStatement({ v: 2, sha256, label, purpose, time, nonce: nonce ?? hex(rand(16)), policy, network, not_after: notAfter, anchor });
  }
  const msg = (st, suite, signer) => concat([te.encode(st.v === 1 ? DOMAIN : DOMAIN2), canon({ statement: st, suite, signer })]);
  const ctxOf = (st) => (st.v === 1 ? undefined : CTX2);

  async function sign(seed, st, suite = 'ml-dsa-65') {
    checkSuite(suite); checkStatement(st);
    const kp = keypair(seed), fp = await fingerprint(kp.publicKey, suite);
    const s = { format: SIG, suite, signer: fp, public: hex(kp.publicKey), statement: st, sig: hex(DSA().sign(msg(st, suite, fp), kp.secretKey, ctxOf(st))) };
    kp.secretKey.fill(0);
    return s;
  }

  // ---------------------------------------------------------------- the verifier's chain view
  // Any object with tipHeight() and hashAt(height) (sync or async); hashAt returns null for a height it does not hold.
  function fixtureChain(doc, tip) {
    return { networkId: doc.network_id, tipHeight: () => tip, hashAt: (h) => (h <= tip && doc.blocks[String(h)] ? doc.blocks[String(h)].hash : null) };
  }

  // ---------------------------------------------------------------- shared checks
  async function timeAndAnchor(st, now, chain) {                                     // steps 11 to 13
    now = now != null ? now : Math.floor(Date.now() / 1000);
    if (st.time > now + SKEW) fail('This statement is dated in the future.', 'not-yet-valid');
    if (st.not_after && now > st.not_after) fail('This statement expired.', 'expired');
    const a = st.anchor;
    if (a) {
      if (!chain) fail('This statement is anchored to block ' + a.height + ': give your chain view to check it.', 'anchor-unchecked');
      const tip = await chain.tipHeight();
      if (a.height > tip) fail('The anchored block is above your chain tip.', 'anchor-in-future');
      if (tip - a.height > a.window) fail('The anchored block is more than ' + a.window + ' blocks behind your tip.', 'anchor-too-old');
      const h = await chain.hashAt(a.height);
      if (h == null) fail('Your chain view has no block at height ' + a.height + '.', 'anchor-unknown-height');
      if (h !== a.hash) fail('Wrong hash at the anchored height: another chain, or a fork.', 'anchor-mismatch');
    }
  }
  async function context(st, network, now, chain) {
    if (st.network !== (network || 'none')) fail('This statement is for network "' + st.network + '", not "' + (network || 'none') + '".', 'wrong-network');
    await timeAndAnchor(st, now, chain);
  }
  function sigShape(sig) {
    if (!isObj(sig) || !sameKeys(sig, SIG_KEYS) || sig.format !== SIG || !['suite', 'signer', 'public', 'sig'].every((k) => typeof sig[k] === 'string'))
      fail('This is not a ChloHen-PQ signature.', 'not-a-signature');
    if (!SUITES.includes(sig.suite)) fail('Unsupported signature suite "' + sig.suite + '".', 'unsupported-suite');
    if (!isHex(sig.public, 2 * PK_LEN) || !isHex(sig.sig, 2 * SIG_LEN)) fail('Damaged signature (hex or lengths).', 'damaged');
    return { pk: unhex(sig.public), raw: unhex(sig.sig) };
  }
  function mldsaOk(st, suite, signer, pk, raw) {
    let good = false;
    try { good = DSA().verify(raw, msg(st, suite, signer), pk, ctxOf(st)); } catch { good = false; }
    if (!good) fail('INVALID signature: the statement was changed or the signature is forged.', 'bad-signature');
  }
  const expected = async (content, sha256) => (content != null ? hex(await sha(content)) : sha256);

  // ---------------------------------------------------------------- a lone signature (section 7.F)
  async function verify(sig, { trusted, content, sha256, network = 'none', now, chain } = {}) {
    sig = load(sig);                                                                  // 1
    const { pk, raw } = sigShape(sig);                                                // 2
    if (await fingerprint(pk, sig.suite) !== sig.signer) fail('The signer fingerprint does not match the public key.', 'signer-mismatch');
    if (trusted != null) {                                                            // 3
      let want;
      if (typeof trusted === 'string') want = [trusted];
      else if (Array.isArray(trusted)) want = trusted;
      else { await checkPublic(trusted); want = [trusted.key]; }
      if (!want.includes(sig.signer)) fail('Signed by key ' + sig.signer + ', which is not the key you trust.', 'untrusted-key');
    }
    const st = checkStatement(sig.statement);                                         // 4
    mldsaOk(st, sig.suite, sig.signer, pk, raw);                                      // 5
    const expect = await expected(content, sha256);                                   // 6
    if (expect != null && expect !== st.sha256) fail('The signature is genuine but it is for DIFFERENT content.', 'wrong-content');
    if (st.v === 2) await context(st, network, now, chain);                           // 7
    return st;
  }
  const madeFor = (st) => (st && st.v === 2 && st.policy ? 'made for the approval policy ' + st.policy + ' on network ' + st.network + ', not a standalone approval' : null);

  // ---------------------------------------------------------------- K-of-N approval
  async function newPolicy(name, need, signers) {
    if (!(need >= 1 && need <= signers.length && signers.length <= 64)) fail('Choose 1 ≤ needed ≤ signers ≤ 64.', 'bad-policy');
    const out = [];
    for (const s of signers) {
      const pk = s.format === PUB ? await checkPublic(s) : unhex(s.public);
      checkSuite(s.suite);
      const fp = await fingerprint(pk, s.suite);
      if (out.some((o) => o.key === fp)) fail('The same key is listed twice.', 'bad-policy');
      out.push(Object.assign({ key: fp, suite: s.suite, public: hex(pk) }, s.holder ? { holder: s.holder } : {}));
    }
    out.sort((a, b) => (a.key < b.key ? -1 : 1));
    const body = { format: POLICY, name: String(name).slice(0, 120), need, signers: out };
    return Object.assign(body, { id: (await policyHash(body)).slice(0, 32) });
  }
  async function checkPolicy(p) {                                                     // step 1, in its four parts
    const bad = (why) => fail('bad policy: ' + why, 'bad-policy');
    if (!isObj(p) || !sameKeys(p, POLICY_KEYS) || p.format !== POLICY) bad('not a ChloHen-PQ policy');
    if (!isText(p.name, 0, 120) || !isInt(p.need) || !Array.isArray(p.signers) || !isHex(p.id, 32)) bad('wrong field types');
    for (const s of p.signers) {
      const k = isObj(s) ? Object.keys(s).sort().join(',') : '';
      if (!isObj(s) || (k !== 'key,public,suite' && k !== 'holder,key,public,suite') || !isHex(s.key, 32) || !SUITES.includes(s.suite)
          || !isHex(s.public, 2 * PK_LEN) || ('holder' in s && !isText(s.holder, 0, 120))) bad('a signer entry is malformed');
    }
    if ((await policyHash(p)).slice(0, 32) !== p.id) fail('The policy was altered (its id does not match).', 'policy-altered');
    for (const s of p.signers) if (await fingerprint(unhex(s.public), s.suite) !== s.key) fail('The policy lists a key whose fingerprint does not match.', 'policy-altered');
    for (let n = 1; n < p.signers.length; n++) if (!(p.signers[n - 1].key < p.signers[n].key)) bad('signers must be sorted by key, without duplicates');
    if (!(p.need >= 1 && p.need <= p.signers.length && p.signers.length <= 64)) bad('the threshold is impossible');
    return p;
  }
  async function bundle(policy, sigs, v1 = false) {
    await checkPolicy(policy);
    const allowed = new Set(policy.signers.map((s) => s.key));
    const first = sigs.find((s) => isObj(s) && allowed.has(s.signer)) || sigs[0];
    const st = isObj(first) ? first.statement : null;
    if (v1) return { format: BUNDLE, policy: policy.id, statement: st, signatures: [...sigs] };
    return { format: BUNDLE2, policy: await policyHash(policy), statement: st, signatures: [...sigs] };
  }
  // Atomic check-and-insert (section 8). In the browser one verification runs at a time on one thread, so a Map is atomic.
  class Ledger {
    constructor() { this.seen = new Map(); }
    has(k) { return this.seen.has(k); }
    claim(k, keepUntil) { if (this.seen.has(k)) return false; this.seen.set(k, keepUntil); return true; }
  }

  async function checkEntries(entries, st, policy) {                                  // steps 14 to 16
    const allowed = new Map(policy.signers.map((s) => [s.key, s])), want = canonStr(st), ok = [];
    for (const e of entries) {
      if (!isObj(e) || typeof e.signer !== 'string' || !allowed.has(e.signer)) continue;   // 14: outsiders are skipped
      const { pk, raw } = sigShape(e);                                                     // 15
      if (e.public !== allowed.get(e.signer).public) fail("A policy signer's key with a different public key.", 'key-substitution');
      if (canonStr(e.statement) !== want) fail('A policy signer signed a different statement.', 'mixed-statements');
      mldsaOk(st, e.suite, e.signer, pk, raw);
      if (!ok.includes(e.signer)) ok.push(e.signer);                                       // 16
    }
    return ok;
  }

  // Steps 0 to 18, in exactly this order.
  async function verifyBundle(b, policy, { content, sha256, network = 'none', now, chain, ledger, allowV1 = false, maxLifetime = MAX_LIFETIME } = {}) {
    policy = load(policy); b = load(b);                                                                         // 0
    await checkPolicy(policy);                                                                                  // 1
    if (content == null && sha256 == null) fail('Say what is being approved: give the content or its SHA-256.', 'needs-content'); // 2
    const expect = await expected(content, sha256);
    if (!isObj(b)) fail('Bad bundle.', 'bad-bundle');
    if (b.format === BUNDLE) {                                                                                  // 3
      if (!allowV1) fail('Legacy v1 approval: binds no policy, network or expiry.', 'legacy-v1');
      return verifyBundleV1(b, policy, expect);
    }
    if (!sameKeys(b, BUNDLE_KEYS) || b.format !== BUNDLE2 || !isHex(b.policy, 64) || !Array.isArray(b.signatures) || b.signatures.length > MAX_ENTRIES)
      fail('Bad bundle.', 'bad-bundle');
    const ph = await policyHash(policy);
    if (b.policy !== ph) fail('This bundle is for a different policy.', 'wrong-policy');
    const st = checkStatement(b.statement, 2);                                                                  // 4
    if (st.policy !== ph) fail('The approvals were signed for a different policy.', 'wrong-policy');           // 5
    if (!st.not_after) fail('An approval must expire (not_after is 0).', 'no-expiry');                          // 6
    if (st.not_after - st.time > maxLifetime) fail('This approval is valid for longer than you accept.', 'lifetime-too-long'); // 7
    if (expect !== st.sha256) fail('The approvals are for DIFFERENT content.', 'wrong-content');               // 8
    if (st.network !== (network || 'none')) fail('This statement is for network "' + st.network + '", not "' + (network || 'none') + '".', 'wrong-network'); // 9
    if (st.network !== 'none' && st.anchor === null) fail('An approval for a network must be anchored to a block.', 'anchor-required'); // 10
    await timeAndAnchor(st, now, chain);                                                                        // 11-13
    const ok = await checkEntries(b.signatures, st, policy);                                                    // 14-16
    if (ok.length < policy.need) fail('Only ' + ok.length + ' of the ' + policy.need + ' required signers approved.', 'below-threshold'); // 17
    if (ledger && !ledger.claim(ph + ':' + st.nonce, st.not_after + SKEW)) fail('This approval was already accepted (replay).', 'replay'); // 18
    return { statement: st, signed_by: ok, need: policy.need };
  }
  async function verifyBundleV1(b, policy, expect) {                                                            // section 7.E
    if (!sameKeys(b, BUNDLE_KEYS) || !isHex(b.policy, 32) || !Array.isArray(b.signatures) || b.signatures.length > MAX_ENTRIES) fail('Bad bundle.', 'bad-bundle');
    if (b.policy !== policy.id) fail('This bundle is for a different policy.', 'wrong-policy');
    const st = checkStatement(b.statement, 1);
    if (expect !== st.sha256) fail('The approvals are for DIFFERENT content.', 'wrong-content');
    const ok = await checkEntries(b.signatures, st, policy);
    if (ok.length < policy.need) fail('Only ' + ok.length + ' of the ' + policy.need + ' required signers approved.', 'below-threshold');
    return { statement: st, signed_by: ok, need: policy.need };
  }

  root.ChloHenSign = { SUITES, SignError, newSignKey, checkPublic, rebuildSeed, statement, checkStatement, sign, verify, madeFor, newPolicy,
    checkPolicy, policyHash, bundle, verifyBundle, fingerprint, canon: canonStr, parseStrict, fixtureChain, Ledger };
})(typeof window !== 'undefined' ? window : globalThis);

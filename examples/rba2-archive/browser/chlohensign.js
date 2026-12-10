/* ChloHen-PQ Sign for the browser (and Node 20+): quantum-safe signatures (ML-DSA-65, FIPS 204), split-key
   backup of signing keys and K-of-N approval, written from CHLOHEN-PQ-SIGN.md. Needs vendor/mldsa65.noble.js
   and chlohenpq.js loaded first. Interoperates byte for byte with chlohen_sign.py. Everything runs locally.
   SPDX-License-Identifier: Apache-2.0 */
'use strict';
(function (root) {
  const crypto = root.crypto, te = new TextEncoder();
  const fail = (m) => { throw new Error(m); };
  const DSA = () => root.MLDSA65 || fail('ML-DSA library (vendor/mldsa65.noble.js) is not loaded.');
  const PQ = () => root.ChloHenPQ || fail('chlohenpq.js is not loaded.');
  const hex = (u8) => { let s = ''; for (const b of u8) s += b.toString(16).padStart(2, '0'); return s; };
  const unhex = (h) => PQ().unhex(h);
  const concat = (parts) => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
  const sha = async (u8) => new Uint8Array(await crypto.subtle.digest('SHA-256', u8));
  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const eq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
  const SUITES = ['ml-dsa-65'], DOMAIN = 'CHLOHEN-PQ-SIG-v1\n';
  const PUB = 'chlohen-pq-signkey-public-1', SIG = 'chlohen-pq-signature-1', POLICY = 'chlohen-pq-policy-1', BUNDLE = 'chlohen-pq-bundle-1', SEC = 'chlohen-pq-section-1';
  const PK_LEN = 1952, SIG_LEN = 3309;

  // Canonical JSON, identical to Python json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)
  function canonStr(v) {
    if (v === null || typeof v !== 'object') {
      if (typeof v === 'number' && !Number.isInteger(v)) fail('canonical JSON allows whole numbers only');
      return JSON.stringify(v).replace(/[\u007f-￿]/g, (c) => c === '\u007f' ? c : '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
    }
    if (Array.isArray(v)) return '[' + v.map(canonStr).join(',') + ']';
    return '{' + Object.keys(v).sort(cmpKeys).map((k) => canonStr(k) + ':' + canonStr(v[k])).join(',') + '}';
  }
  // Python sorts str keys by code point; JS default sort compares UTF-16 units. Same for the BMP keys we use.
  const cmpKeys = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const canon = (v) => te.encode(canonStr(v));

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

  async function statement({ content, sha256, label = '', purpose = 'sign', time } = {}) {
    if (sha256 == null) { if (content == null) fail('Give content or sha256.'); sha256 = hex(await sha(content)); }
    if (!/^[0-9a-f]{64}$/.test(sha256)) fail('sha256 must be 64 lower-case hex characters.');
    if (typeof label !== 'string' || label.length > 300 || typeof purpose !== 'string' || purpose.length < 1 || purpose.length > 40) fail('Label up to 300 characters, purpose 1 to 40.');
    if (time == null) time = Math.floor(Date.now() / 1000);
    if (!Number.isInteger(time)) fail('time must be whole seconds');
    return { v: 1, sha256, label, purpose, time };
  }
  const msg = (st, suite, signer) => concat([te.encode(DOMAIN), canon({ statement: st, suite, signer })]);

  async function sign(seed, st, suite = 'ml-dsa-65') {
    checkSuite(suite);
    const kp = keypair(seed), fp = await fingerprint(kp.publicKey, suite);
    const s = { format: SIG, suite, signer: fp, public: hex(kp.publicKey), statement: st, sig: hex(DSA().sign(msg(st, suite, fp), kp.secretKey)) };
    kp.secretKey.fill(0);
    return s;
  }

  // trusted: a signing-key public file, a fingerprint, or an array of fingerprints. content: optional bytes.
  async function verify(sig, { trusted, content } = {}) {
    if (!sig || sig.format !== SIG) fail('This is not a ChloHen-PQ signature.');
    checkSuite(sig.suite);
    let pk, raw;
    try { pk = unhex(sig.public); raw = unhex(sig.sig); } catch { fail('Damaged signature file.'); }
    if (pk.length !== PK_LEN || raw.length !== SIG_LEN) fail('Damaged signature file (wrong lengths).');
    const fp = await fingerprint(pk, sig.suite);
    if (fp !== sig.signer) fail('The signer fingerprint does not match the public key in the signature.');
    if (trusted != null) {
      let want;
      if (typeof trusted === 'string') want = [trusted];
      else if (Array.isArray(trusted)) want = trusted;
      else { await checkPublic(trusted); want = [trusted.key]; }
      if (!want.includes(fp)) fail('Signed by key ' + fp + ', which is not the trusted key.');
    }
    const st = sig.statement;
    if (!st || typeof st !== 'object' || st.v !== 1) fail('Damaged statement.');
    await statement({ sha256: st.sha256, label: st.label ?? '', purpose: st.purpose ?? '', time: st.time });
    let good = false;
    try { good = DSA().verify(raw, msg(st, sig.suite, fp), pk); } catch { good = false; }
    if (!good) fail('INVALID signature: the content or the statement was changed, or the signature is forged.');
    if (content != null && hex(await sha(content)) !== st.sha256) fail('The signature is genuine but it is for DIFFERENT content (SHA-256 does not match).');
    return st;
  }

  async function policyId(body) { return hex(await sha(canon(body))).slice(0, 32); }
  async function newPolicy(name, need, signers) {
    if (!(need >= 1 && need <= signers.length && signers.length <= 64)) fail('Choose 1 ≤ needed ≤ signers ≤ 64.');
    const out = [];
    for (const s of signers) {
      const pk = s.format === PUB ? await checkPublic(s) : unhex(s.public);
      checkSuite(s.suite);
      const fp = await fingerprint(pk, s.suite);
      if (out.some((o) => o.key === fp)) fail('The same key is listed twice.');
      out.push(Object.assign({ key: fp, suite: s.suite, public: hex(pk) }, s.holder ? { holder: s.holder } : {}));
    }
    out.sort((a, b) => (a.key < b.key ? -1 : 1));
    const body = { format: POLICY, name: String(name).slice(0, 120), need, signers: out };
    return Object.assign(body, { id: await policyId(body) });
  }
  async function checkPolicy(p) {
    if (!p || p.format !== POLICY) fail('This is not a ChloHen-PQ policy.');
    const { id, ...body } = p;
    if (await policyId(body) !== id) fail('The policy was altered (its id does not match).');
    for (const s of p.signers) if (await fingerprint(unhex(s.public), s.suite) !== s.key) fail('The policy lists a key whose fingerprint does not match.');
    if (!(p.need >= 1 && p.need <= p.signers.length)) fail("The policy's threshold is impossible.");
    return p;
  }
  async function bundle(policy, sigs) { await checkPolicy(policy); return { format: BUNDLE, policy: policy.id, statement: sigs.length ? sigs[0].statement : null, signatures: [...sigs] }; }
  async function verifyBundle(b, policy, { content } = {}) {
    await checkPolicy(policy);
    if (!b || b.format !== BUNDLE || b.policy !== policy.id) fail('This bundle is for a different policy.');
    const allowed = new Map(policy.signers.map((s) => [s.key, s])), st = canonStr(b.statement), ok = [];
    for (const s of b.signatures || []) {
      if (canonStr(s.statement) !== st) fail('The signatures in this bundle do not all sign the same statement.');
      if (!allowed.has(s.signer)) continue;
      if (s.public !== allowed.get(s.signer).public) fail('A signature claims a policy key but carries a different public key.');
      await verify(s, { trusted: s.signer, content });
      if (!ok.includes(s.signer)) ok.push(s.signer);
    }
    if (ok.length < policy.need) fail('Only ' + ok.length + ' of the ' + policy.need + ' required signers approved.');
    return { statement: b.statement, signed_by: ok, need: policy.need };
  }

  root.ChloHenSign = { SUITES, newSignKey, checkPublic, rebuildSeed, statement, sign, verify, newPolicy, checkPolicy, bundle, verifyBundle, fingerprint, canon: canonStr };
})(typeof window !== 'undefined' ? window : globalThis);

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the RoseByte authors. See NOTICE.
//! ChloHen TNWG core: derive Zcash keys and addresses from a BIP 39 seed.
//!
//! The derivation is generic over the network, and is checked against the official
//! zcash-test-vectors (which are Mainnet). Testnet is the default everywhere; Mainnet keys are
//! made only when asked for by name (`Net::Main`) and, in the tools, only with an explicit
//! acknowledgement that TNWG is not independently audited.

use bip0039::{English, Mnemonic};
use serde_json::{json, Value};
use zcash_keys::encoding::{encode_payment_address_p, encode_transparent_address_p};
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
use zcash_protocol::consensus::{NetworkConstants, Parameters};
use zeroize::Zeroizing;
use zip32::{fingerprint::SeedFingerprint, AccountId, DiversifierIndex};

pub const ENTROPY_LEN: usize = 32; // 24-word phrase

#[derive(Debug)]
pub struct Error(pub &'static str, pub String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "error [{}]: {}", self.0, self.1)
    }
}
fn err(code: &'static str, msg: impl Into<String>) -> Error {
    Error(code, msg.into())
}

/// Which Zcash network keys are made for. Testnet unless Mainnet is asked for by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    Test,
    Main,
}
impl Net {
    /// "testnet" or "mainnet" (exactly); anything else is refused.
    pub fn parse(s: &str) -> Result<Net, Error> {
        match s {
            "testnet" => Ok(Net::Test),
            "mainnet" if cfg!(feature = "mainnet") => Ok(Net::Main),
            "mainnet" => Err(err("testnet-only", "this build makes Testnet keys only")),
            _ => Err(err("bad-network", "the network is \"testnet\" or \"mainnet\"")),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Net::Test => "testnet",
            Net::Main => "mainnet",
        }
    }
}

/// `derive` for a named network.
pub fn derive_on(net: Net, seed: &[u8], account: u32, count: u32) -> Result<Value, Error> {
    let mut v = match net {
        Net::Test => derive(&zcash_protocol::consensus::TEST_NETWORK, seed, account, count)?,
        Net::Main => derive(&zcash_protocol::consensus::MAIN_NETWORK, seed, account, count)?,
    };
    v["network"] = json!(net.name());
    Ok(v)
}

/// The seed material, kept as entropy so ChloHen can split exactly 32 bytes.
pub struct Seed {
    entropy: Zeroizing<Vec<u8>>,
}

impl Seed {
    pub fn from_entropy(e: &[u8]) -> Result<Self, Error> {
        if e.len() != ENTROPY_LEN {
            return Err(err(
                "bad-entropy",
                format!("need {} bytes, got {}", ENTROPY_LEN, e.len()),
            ));
        }
        Ok(Seed {
            entropy: Zeroizing::new(e.to_vec()),
        })
    }
    pub fn generate() -> Result<Self, Error> {
        let mut e = Zeroizing::new(vec![0u8; ENTROPY_LEN]);
        getrandom::getrandom(&mut e).map_err(|x| err("no-randomness", x.to_string()))?;
        Ok(Seed { entropy: e })
    }
    pub fn from_phrase(p: &str) -> Result<Self, Error> {
        // BIP 39 words are lowercase; read capitals (autocorrect, block letters) as the same words
        let words = p.split_whitespace().map(|w| w.to_lowercase()).collect::<Vec<_>>().join(" ");
        let m = Mnemonic::<English>::from_phrase(words)
            .map_err(|x| err("bad-phrase", x.to_string()))?;
        Self::from_entropy(m.entropy())
    }
    /// Read either `entropy:<64 hex>` or a 24-word phrase.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let t = input.trim();
        if let Some(h) = t.strip_prefix("entropy:") {
            let b =
                Zeroizing::new(hex::decode(h.trim()).map_err(|_| err("bad-entropy", "not hex"))?);
            Self::from_entropy(&b)
        } else {
            Self::from_phrase(t)
        }
    }
    pub fn entropy_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&*self.entropy))
    }
    pub fn phrase(&self) -> Zeroizing<String> {
        let m = Mnemonic::<English>::from_entropy(self.entropy.to_vec()).expect("32 bytes");
        Zeroizing::new(m.phrase().to_string())
    }
    /// BIP 39 seed with an empty passphrase, as Zcash wallets use when importing a phrase.
    pub fn zip32_seed(&self) -> Zeroizing<[u8; 64]> {
        let m = Mnemonic::<English>::from_entropy(self.entropy.to_vec()).expect("32 bytes");
        Zeroizing::new(m.to_seed(""))
    }
}

/// The dice record that goes into the mix: `d<sides>:v1,v2,...` (each value 1..=sides, 1 to 1000 throws).
/// Anything that is not a digit separates throws, so "3 6 1 4", "3,6,1,4" and "3-6-1-4" are the same.
pub fn dice_record(input: &str, sides: u32) -> Result<String, Error> {
    if !(2..=100).contains(&sides) {
        return Err(err("bad-dice", "dice must have 2 to 100 sides"));
    }
    let mut vals = Vec::new();
    for part in input
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
    {
        let v: u32 = part
            .parse()
            .map_err(|_| err("bad-dice", "not a dice value"))?;
        if v == 0 || v > sides {
            return Err(err(
                "bad-dice",
                format!("{} is not a value on a {}-sided die", v, sides),
            ));
        }
        vals.push(v.to_string());
    }
    if vals.is_empty() || vals.len() > 1000 {
        return Err(err("bad-dice", "give 1 to 1000 dice values"));
    }
    Ok(format!("d{}:{}", sides, vals.join(",")))
}

/// Mix the system's randomness with a dice record: SHA-256 of each, each under its own label, XORed.
/// The result is uniformly random if either input is, so the dice can only add randomness, never remove it.
pub fn mix_entropy(system: &[u8; ENTROPY_LEN], dice_record: &str) -> Zeroizing<[u8; ENTROPY_LEN]> {
    let (a, b) = mix_parts(system, dice_record);
    let mut out = Zeroizing::new([0u8; ENTROPY_LEN]);
    for i in 0..ENTROPY_LEN {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// The two halves of the mix, so anyone can check it by hand:
/// `SHA-256("chlohen-tnwg-mix-1|system|" ‖ system)` and `SHA-256("chlohen-tnwg-mix-1|dice|" ‖ record)`.
/// The seed entropy is their XOR. Both halves are secret while the other one is known.
pub fn mix_parts(
    system: &[u8; ENTROPY_LEN],
    dice_record: &str,
) -> (Zeroizing<[u8; ENTROPY_LEN]>, [u8; ENTROPY_LEN]) {
    use sha2::{Digest, Sha256};
    let a: [u8; ENTROPY_LEN] = Sha256::new()
        .chain_update(b"chlohen-tnwg-mix-1|system|")
        .chain_update(system)
        .finalize()
        .into();
    let b: [u8; ENTROPY_LEN] = Sha256::new()
        .chain_update(b"chlohen-tnwg-mix-1|dice|")
        .chain_update(dice_record.as_bytes())
        .finalize()
        .into();
    (Zeroizing::new(a), b)
}

/// Group ceremony (chlohen-tnwg-ceremony-1): several people each add randomness from their own device and throws.
/// Each makes a secret contribution c = SHA-256(label|part| ‖ device bytes ‖ "|" ‖ throws record) and first sends only
/// its commitment h = SHA-256(label|commit| ‖ c). When every commitment is in, each sends c. The seed is
/// SHA-256(label|seed| ‖ count ‖ every c, sorted by its h): unpredictable if any one person is honest, and nobody can
/// steer it after seeing the others, because every c was fixed by its h before any c was shown.
pub const CEREMONY: &str = "chlohen-tnwg-ceremony-1";

pub fn ceremony_part(system: &[u8; ENTROPY_LEN], record: &str) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    use sha2::{Digest, Sha256};
    let c: [u8; 32] = Sha256::new()
        .chain_update(format!("{}|part|", CEREMONY).as_bytes())
        .chain_update(system)
        .chain_update(b"|")
        .chain_update(record.as_bytes())
        .finalize()
        .into();
    (Zeroizing::new(c), ceremony_commit(&c))
}

pub fn ceremony_commit(c: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new().chain_update(format!("{}|commit|", CEREMONY).as_bytes()).chain_update(c).finalize().into()
}

/// The seed from every (commitment, contribution) pair. Refuses a contribution that does not match its
/// commitment, a repeated commitment, and fewer than 2 or more than 20 people.
pub fn ceremony_seed(parts: &[([u8; 32], [u8; 32])]) -> Result<Zeroizing<[u8; ENTROPY_LEN]>, Error> {
    use sha2::{Digest, Sha256};
    if parts.len() < 2 || parts.len() > 20 {
        return Err(err("bad-ceremony", "a ceremony needs 2 to 20 people"));
    }
    let mut v: Vec<&([u8; 32], [u8; 32])> = parts.iter().collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    for w in v.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(err("bad-ceremony", "the same commit code appears twice"));
        }
    }
    let mut h = Sha256::new().chain_update(format!("{}|seed|", CEREMONY).as_bytes()).chain_update([v.len() as u8]);
    for (k, c) in &v {
        if ceremony_commit(c) != *k {
            return Err(err("bad-ceremony", "a reveal code does not match its commit code"));
        }
        h.update(c);
    }
    Ok(Zeroizing::new(h.finalize().into()))
}

/// A check for throws that a person may have made up. It runs a few standard tests and only ever warns: it cannot
/// prove randomness, and it never changes the seed. Each test warns at about 1 in 10,000 for real dice, so a fair
/// sequence is flagged well under 1 time in 500. Returns (number of tests run, warnings).
pub fn throws_report(values: &[u32], sides: u32) -> (usize, Vec<String>) {
    let n = values.len();
    let s = sides as f64;
    let mut warn = Vec::new();
    if n < 20 || sides < 2 {
        return (0, warn);
    }
    let z_crit = 3.89; // two-sided p ≈ 0.0001
    let mut tests = 0;
    // 1) evenness: chi-square (Wilson–Hilferty), or a z-score for coins
    let mut counts = vec![0usize; sides as usize];
    for &v in values {
        if (1..=sides).contains(&v) {
            counts[(v - 1) as usize] += 1;
        }
    }
    let e = n as f64 / s;
    tests += 1;
    let uneven = if sides == 2 {
        ((counts[0] as f64 - e) / (n as f64 / 4.0).sqrt()).abs() > z_crit
    } else {
        let chi2: f64 = counts.iter().map(|&o| (o as f64 - e).powi(2) / e).sum();
        let df = s - 1.0;
        let z = ((chi2 / df).cbrt() - (1.0 - 2.0 / (9.0 * df))) / (2.0 / (9.0 * df)).sqrt();
        z > 3.72 // one-sided p ≈ 0.0001
    };
    if uneven {
        let (hi, _) = counts.iter().enumerate().max_by_key(|x| x.1).unwrap();
        let (lo, _) = counts.iter().enumerate().min_by_key(|x| x.1).unwrap();
        warn.push(format!("uneven: {} comes up far more often than {}", label(hi as u32 + 1, sides), label(lo as u32 + 1, sides)));
    }
    // 2) repeats next to each other: people avoid them
    let m = (n - 1) as f64;
    let rep = values.windows(2).filter(|w| w[0] == w[1]).count() as f64;
    let (er, sr) = (m / s, (m * (1.0 / s) * (1.0 - 1.0 / s)).sqrt());
    tests += 1;
    let zr = (rep - er) / sr;
    if zr < -z_crit {
        warn.push(format!("too few repeats: {} same-as-before out of {}, about {} expected (people typing 'random' numbers avoid repeating)", rep, n - 1, er.round()));
    } else if zr > z_crit {
        warn.push(format!("too many repeats: {} same-as-before out of {}, about {} expected", rep, n - 1, er.round()));
    }
    // 3) the longest run of one value
    let mut best = 1;
    let mut cur = 1;
    for w in values.windows(2) {
        cur = if w[0] == w[1] { cur + 1 } else { 1 };
        best = best.max(cur);
    }
    tests += 1;
    if n as f64 * (1.0 - 1.0 / s) * (1.0 / s).powi(best as i32 - 1) < 0.0001 {
        warn.push(format!("a run of {} identical throws in a row", best));
    }
    // 4) counting up or down by one (1 2 3 4 …): dice only
    if sides > 2 {
        let p1 = (s - 1.0) / (s * s);
        tests += 1;
        for (dir, name) in [(1i64, "counting up (1 2 3 …)"), (-1, "counting down (… 3 2 1)")] {
            let k = values.windows(2).filter(|w| w[1] as i64 - w[0] as i64 == dir).count() as f64;
            if (k - m * p1) / (m * p1 * (1.0 - p1)).sqrt() > z_crit {
                warn.push(format!("too much {}: {} steps of {} where about {} are expected", name, k, n - 1, (m * p1).round()));
            }
        }
    }
    (tests, warn)
}

fn label(v: u32, sides: u32) -> String {
    if sides == 2 { if v == 1 { "heads".into() } else { "tails".into() } } else { v.to_string() }
}

/// Coin flips as a two-sided die: heads is 1, tails is 2, so `"H T H"` gives the record `d2:1,2,1`.
/// Also accepts bits (1 = heads, 0 = tails); anything else separates flips.
pub fn coin_record(input: &str) -> Result<String, Error> {
    let mut vals = Vec::new();
    for ch in input.chars() {
        match ch.to_ascii_uppercase() {
            'H' | '1' => vals.push("1"),
            'T' | '0' => vals.push("2"),
            c if c.is_ascii_alphanumeric() => {
                return Err(err("bad-coins", format!("'{}' is not a coin flip: use H or T (or 1 and 0)", ch)))
            }
            _ => {}
        }
    }
    if vals.is_empty() || vals.len() > 1000 {
        return Err(err("bad-coins", "give 1 to 1000 coin flips"));
    }
    Ok(format!("d2:{}", vals.join(",")))
}

/// Check each word of a phrase against the BIP 39 English list: (word, known?) in order.
pub fn phrase_words(p: &str) -> Vec<(String, bool)> {
    use bip0039::Language;
    p.split_whitespace()
        .map(|w| {
            let w = w.to_lowercase();
            let ok = English::index_of(&w).is_some();
            (w, ok)
        })
        .collect()
}

/// Whether a phrase is valid BIP 39 English of any standard length (checksum included).
pub fn bip39_valid(p: &str) -> bool {
    Mnemonic::<English>::from_phrase(p.to_string()).is_ok()
}

/// The BIP 39 English word list, for autocomplete.
pub fn word_list() -> &'static [&'static str] {
    use bip0039::Language;
    English::WORD_LIST
}

/// ChloHen sections: Shamir secret sharing over GF(2^8) (polynomial 0x11b, generator 3), byte for byte the
/// same as `chlohen_key.py`, so sections made here and by the Python tool are interchangeable.
pub mod sections {
    fn tables() -> ([u8; 512], [u8; 256]) {
        let (mut exp, mut log) = ([0u8; 512], [0u8; 256]);
        let mut x: u16 = 1;
        for (i, e) in exp.iter_mut().take(255).enumerate() {
            *e = x as u8;
            log[x as usize] = i as u8;
            x ^= (x << 1) ^ if x & 0x80 != 0 { 0x11b } else { 0 };
            x &= 0xff;
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        (exp, log)
    }
    fn gmul(t: &([u8; 512], [u8; 256]), a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            t.0[t.1[a as usize] as usize + t.1[b as usize] as usize]
        }
    }
    fn gdiv(t: &([u8; 512], [u8; 256]), a: u8, b: u8) -> u8 {
        if a == 0 {
            0
        } else {
            t.0[(t.1[a as usize] as usize + 255 - t.1[b as usize] as usize) % 255]
        }
    }
    /// Split `secret` into sections 1..=total, any `need` of which rebuild it. `coef` supplies the random
    /// coefficients: (need - 1) bytes per secret byte, from a cryptographic random source.
    pub fn split(secret: &[u8], total: u8, need: u8, coef: &[u8]) -> Vec<(u8, Vec<u8>)> {
        assert!(1 <= need && need <= total);
        let k = need as usize - 1;
        assert_eq!(
            coef.len(),
            secret.len() * k,
            "need (need-1) random bytes per secret byte"
        );
        let t = tables();
        (1..=total)
            .map(|x| {
                let y = secret
                    .iter()
                    .enumerate()
                    .map(|(b, s)| {
                        let c = &coef[b * k..(b + 1) * k];
                        let mut acc = 0u8;
                        for a in c.iter().rev() {
                            acc = gmul(&t, acc, x) ^ a;
                        }
                        gmul(&t, acc, x) ^ s
                    })
                    .collect();
                (x, y)
            })
            .collect()
    }
    /// Rebuild the secret from `need` distinct sections.
    pub fn combine(points: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let t = tables();
        let n = points[0].1.len();
        let mut out = vec![0u8; n];
        for (i, (xi, yi)) in points.iter().enumerate() {
            let mut li = 1u8;
            for (j, (xj, _)) in points.iter().enumerate() {
                if i != j {
                    li = gmul(&t, li, gdiv(&t, *xj, xj ^ xi));
                }
            }
            for b in 0..n {
                out[b] ^= gmul(&t, yi[b], li);
            }
        }
        out
    }
    /// The check stored for each section in the public file (as `tnwg.py`).
    pub fn commitment(fp: &str, x: u8, y: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(
            Sha256::new()
                .chain_update(b"chlohen-tnwg-share-1|")
                .chain_update(fp.as_bytes())
                .chain_update(b"|")
                .chain_update([x])
                .chain_update(b"|")
                .chain_update(y)
                .finalize(),
        )
    }
}

/// Seed fingerprint (ZIP 32), safe to show: identifies the seed without revealing it.
pub fn seed_fingerprint(seed: &[u8]) -> String {
    hex::encode(
        SeedFingerprint::from_seed(seed)
            .expect("seed length")
            .to_bytes(),
    )
}

/// Derive viewing keys and `count` addresses for one account. Never returns spending keys.
pub fn derive<P: Parameters>(
    params: &P,
    seed: &[u8],
    account: u32,
    count: u32,
) -> Result<Value, Error> {
    let acct =
        AccountId::try_from(account).map_err(|_| err("bad-account", "account must be < 2^31"))?;
    let usk = UnifiedSpendingKey::from_seed(params, seed, acct)
        .map_err(|e| err("derivation", format!("{:?}", e)))?;
    let ufvk = usk.to_unified_full_viewing_key();
    let uivk = ufvk.to_unified_incoming_viewing_key();
    let mut addrs = Vec::new();
    let mut j = DiversifierIndex::new();
    for _ in 0..count {
        let (ua, idx) = ufvk
            .find_address(j, UnifiedAddressRequest::AllAvailableKeys)
            .map_err(|e| err("address", format!("{:?}", e)))?;
        let i = u32::try_from(idx).map_err(|_| err("address", "index out of range"))?;
        addrs.push(json!({
            "index": i,
            "unified": ua.encode(params),
            "transparent": ua.transparent().map(|t| encode_transparent_address_p(params, t)),
            "sapling": ua.sapling().map(|s| encode_payment_address_p(params, s)),
            "has_orchard": ua.has_orchard(),
        }));
        j = DiversifierIndex::from(i + 1);
    }
    // The transparent address at index 0. Some wallets show this one first; the unified
    // address above starts at the first index that has a Sapling receiver (often not 0).
    let t0 = ufvk
        .p2pkh()
        .map(|k| {
            k.derive_external_ivk()
                .and_then(|ivk| {
                    use zcash_transparent::keys::IncomingViewingKey;
                    ivk.derive_address(zcash_transparent::keys::NonHardenedChildIndex::ZERO)
                })
                .map(|a| encode_transparent_address_p(params, &a))
                .map_err(|e| err("address", format!("{:?}", e)))
        })
        .transpose()?;
    Ok(json!({
        "account": account,
        "coin_type": params.network_type().coin_type(),
        "transparent_index0": t0,
        "seed_fingerprint": seed_fingerprint(seed),
        "ufvk": ufvk.encode(params).map_err(|e| err("encode", format!("{:?}", e)))?,
        "uivk": uivk.encode(params).map_err(|e| err("encode", format!("{:?}", e)))?,
        "addresses": addrs,
    }))
}

/// What one diversifier index derives to, for the vector tests.
#[doc(hidden)]
pub struct RawReceivers {
    /// P2PKH receiver (hash160), if present.
    pub p2pkh: Option<Vec<u8>>,
    /// Raw Sapling payment address (43 bytes), if present.
    pub sapling: Option<Vec<u8>>,
    /// Raw Orchard address (43 bytes), if present.
    pub orchard: Option<Vec<u8>>,
    /// Encoded unified full viewing key of the account.
    pub ufvk: String,
    /// Encoded unified incoming viewing key of the account.
    pub uivk: String,
    /// Encoded unified address at this index.
    pub unified: String,
}

/// Derive the receivers at diversifier index `j` (any receiver the index allows).
#[doc(hidden)]
pub fn raw_receivers<P: Parameters>(
    params: &P,
    seed: &[u8],
    account: u32,
    j: u128,
) -> Result<RawReceivers, Error> {
    use zcash_keys::keys::ReceiverRequirement::Allow;
    use zcash_transparent::address::TransparentAddress;
    let acct =
        AccountId::try_from(account).map_err(|_| err("bad-account", "account must be < 2^31"))?;
    let usk = UnifiedSpendingKey::from_seed(params, seed, acct)
        .map_err(|e| err("derivation", format!("{:?}", e)))?;
    let ufvk = usk.to_unified_full_viewing_key();
    let di = DiversifierIndex::try_from(j).map_err(|_| err("address", "index out of range"))?;
    let ua = ufvk
        .address(
            di,
            UnifiedAddressRequest::unsafe_custom(Allow, Allow, Allow),
        )
        .map_err(|e| err("address", format!("{:?}", e)))?;
    let enc = |e| err("encode", format!("{:?}", e));
    Ok(RawReceivers {
        // A unified address derived from a full viewing key never carries P2SH.
        p2pkh: match ua.transparent() {
            Some(TransparentAddress::PublicKeyHash(h)) => Some(h.to_vec()),
            _ => None,
        },
        sapling: ua.sapling().map(|s| s.to_bytes().to_vec()),
        orchard: ua.orchard().map(|o| o.to_raw_address_bytes().to_vec()),
        ufvk: ufvk.encode(params).map_err(enc)?,
        uivk: ufvk
            .to_unified_incoming_viewing_key()
            .encode(params)
            .map_err(enc)?,
        unified: ua.encode(params),
    })
}

/// Full viewing key component bytes of one account, for the vector tests.
#[doc(hidden)]
pub struct FvkParts {
    /// Transparent account public key (chain code + compressed key, 65 bytes).
    pub transparent: Vec<u8>,
    /// Sapling diversifiable full viewing key (128 bytes).
    pub sapling: Vec<u8>,
    /// Orchard full viewing key (96 bytes).
    pub orchard: Vec<u8>,
}

/// Derive the full viewing key components of one account.
#[doc(hidden)]
pub fn fvk_parts<P: Parameters>(params: &P, seed: &[u8], account: u32) -> Result<FvkParts, Error> {
    let acct =
        AccountId::try_from(account).map_err(|_| err("bad-account", "account must be < 2^31"))?;
    let usk = UnifiedSpendingKey::from_seed(params, seed, acct)
        .map_err(|e| err("derivation", format!("{:?}", e)))?;
    let f = usk.to_unified_full_viewing_key();
    let missing = |what: &str| err("derivation", format!("no {} key", what));
    Ok(FvkParts {
        transparent: f.p2pkh().ok_or_else(|| missing("transparent"))?.serialize(),
        sapling: f
            .sapling()
            .ok_or_else(|| missing("sapling"))?
            .to_bytes()
            .to_vec(),
        orchard: f
            .orchard()
            .ok_or_else(|| missing("orchard"))?
            .to_bytes()
            .to_vec(),
    })
}

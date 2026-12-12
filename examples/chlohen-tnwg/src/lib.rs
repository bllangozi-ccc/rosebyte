// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the RoseByte authors. See NOTICE.
//! ChloHen TNWG core: derive Zcash keys and addresses from a BIP 39 seed.
//!
//! The derivation is generic over the network so the test suite can check it against the
//! official zcash-test-vectors (which are Mainnet). The command-line tool only ever passes
//! Testnet parameters; there is no way to ask it for Mainnet.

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

/// The seed material, kept as entropy so ChloHen can split exactly 32 bytes.
pub struct Seed {
    entropy: Zeroizing<Vec<u8>>,
}

impl Seed {
    pub fn from_entropy(e: &[u8]) -> Result<Self, Error> {
        if e.len() != ENTROPY_LEN {
            return Err(err("bad-entropy", format!("need {} bytes, got {}", ENTROPY_LEN, e.len())));
        }
        Ok(Seed { entropy: Zeroizing::new(e.to_vec()) })
    }
    pub fn generate() -> Result<Self, Error> {
        let mut e = Zeroizing::new(vec![0u8; ENTROPY_LEN]);
        getrandom::getrandom(&mut e).map_err(|x| err("no-randomness", x.to_string()))?;
        Ok(Seed { entropy: e })
    }
    pub fn from_phrase(p: &str) -> Result<Self, Error> {
        let words = p.split_whitespace().collect::<Vec<_>>().join(" ");
        let m = Mnemonic::<English>::from_phrase(words).map_err(|x| err("bad-phrase", x.to_string()))?;
        Self::from_entropy(m.entropy())
    }
    /// Read either `entropy:<64 hex>` or a 24-word phrase.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let t = input.trim();
        if let Some(h) = t.strip_prefix("entropy:") {
            let b = Zeroizing::new(hex::decode(h.trim()).map_err(|_| err("bad-entropy", "not hex"))?);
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

/// Seed fingerprint (ZIP 32), safe to show: identifies the seed without revealing it.
pub fn seed_fingerprint(seed: &[u8]) -> String {
    hex::encode(SeedFingerprint::from_seed(seed).expect("seed length").to_bytes())
}

/// Derive viewing keys and `count` addresses for one account. Never returns spending keys.
pub fn derive<P: Parameters>(params: &P, seed: &[u8], account: u32, count: u32) -> Result<Value, Error> {
    let acct = AccountId::try_from(account).map_err(|_| err("bad-account", "account must be < 2^31"))?;
    let usk = UnifiedSpendingKey::from_seed(params, seed, acct).map_err(|e| err("derivation", format!("{:?}", e)))?;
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
    Ok(json!({
        "account": account,
        "coin_type": params.network_type().coin_type(),
        "seed_fingerprint": seed_fingerprint(seed),
        "ufvk": ufvk.encode(params).map_err(|e| err("encode", format!("{:?}", e)))?,
        "uivk": uivk.encode(params).map_err(|e| err("encode", format!("{:?}", e)))?,
        "addresses": addrs,
    }))
}

/// Raw receiver bytes for the vector tests: (p2pkh hash160, sapling raw, orchard raw).
#[doc(hidden)]
pub fn raw_receivers<P: Parameters>(params: &P, seed: &[u8], account: u32, j: u128)
    -> Result<(Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>, String, String, String), Error> {
    use zcash_transparent::address::TransparentAddress;
    let usk = UnifiedSpendingKey::from_seed(params, seed, AccountId::try_from(account).unwrap())
        .map_err(|e| err("derivation", format!("{:?}", e)))?;
    let ufvk = usk.to_unified_full_viewing_key();
    let di = DiversifierIndex::try_from(j).map_err(|_| err("address", "index"))?;
    use zcash_keys::keys::ReceiverRequirement::Allow;
    let ua = ufvk.address(di, UnifiedAddressRequest::unsafe_custom(Allow, Allow, Allow))
        .map_err(|e| err("address", format!("{:?}", e)))?;
    let t = ua.transparent().map(|t| match t {
        TransparentAddress::PublicKeyHash(h) => h.to_vec(),
        TransparentAddress::ScriptHash(h) => h.to_vec(),
    });
    Ok((t, ua.sapling().map(|s| s.to_bytes().to_vec()), ua.orchard().map(|o| o.to_raw_address_bytes().to_vec()), ufvk.encode(params).map_err(|e| err("encode", format!("{:?}", e)))?,
        ufvk.to_unified_incoming_viewing_key().encode(params).map_err(|e| err("encode", format!("{:?}", e)))?,
        ua.encode(params)))
}

/// Full viewing key component bytes for the vector tests: (transparent, sapling, orchard).
#[doc(hidden)]
pub fn fvk_parts<P: Parameters>(params: &P, seed: &[u8], account: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let usk = UnifiedSpendingKey::from_seed(params, seed, AccountId::try_from(account).unwrap()).unwrap();
    let f = usk.to_unified_full_viewing_key();
    (f.transparent().unwrap().serialize(), f.sapling().unwrap().to_bytes().to_vec(), f.orchard().unwrap().to_bytes().to_vec())
}

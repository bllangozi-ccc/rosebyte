// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the RoseByte authors. See NOTICE.
//! ChloHen TNWG for the browser. Everything runs inside the page; nothing is sent anywhere.
//! One entry point: `tnwg_call(ptr, len)` takes a JSON request and returns a pointer to
//! [4-byte little-endian length][JSON reply]. The page supplies all randomness
//! (crypto.getRandomValues); this module never asks the system for any.
//!
//! Requests:
//!   {"op":"new","system":HEX32,"coef":HEX,"dice":"3 6 1 4","sides":6,"need":2,"total":3,
//!    "holders":{"1":"Alice"},"count":3,"created":UNIX}
//!     -> {"public":{...tnwg.public.json...},"sections":[{...tnwg.section-x.json...}],"dice_record":"d6:3,6,1,4"}
//!   {"op":"rebuild","public":{...},"sections":[{...},...],"phrase":false,"count":3}
//!     -> {"ok":true,"addresses":[...],"phrase":"..."(only if asked)}
//!   {"op":"mix","system":HEX32,"dice":"...","sides":6}  -> {"dice_record":...,"seed_fingerprint":...}
//!     add "reveal":true to also get "system_hash", "dice_hash" and "entropy" (their XOR = the seed), to check by hand
//!   Instead of "dice", "coins":"H T H" (or bits "1 0 1") mixes coin flips, recorded as a two-sided die (d2).
//!   "new" also takes "phrase":"24 words" instead of system+dice: an existing seed is split as it is.
//!   {"op":"phrase_check","phrase":"...","count":2} -> {"words":[{"w","ok"}],"valid":bool,"message",
//!     "seed_fingerprint","addresses"}   (no seed or entropy; the words come back only to mark unknown ones)
//!   {"op":"wordlist"} -> {"words":[2048 BIP 39 English words]}
//!   Group ceremony (chlohen-tnwg-ceremony-1):
//!   {"op":"ceremony_part","system":HEX32,"dice"|"coins":...} -> {"record","contribution","commit"}  (contribution is secret)
//!   {"op":"ceremony_check","commits":[HEX32...],"reveals":[HEX32...]} -> {"ok","people","missing","message",...}
//!   "new" also takes "ceremony":{"commits":[...],"reveals":[...]}; the public file records the commits only.
//!   {"op":"throws_report","values":[1,6,...],"sides":6} -> {"tests","warnings"}  (warns about made-up throws)
use chlohen_tnwg::{
    ceremony_commit, ceremony_part, ceremony_seed, coin_record, derive_on, dice_record, mix_entropy, mix_parts,
    phrase_words, sections, throws_report, word_list, Error, Net, Seed, CEREMONY, ENTROPY_LEN,
};
use serde_json::{json, Value};

const PUBLIC_FMT: &str = "chlohen-tnwg-public-1";
const SECTION_FMT: &str = "chlohen-tnwg-section-1";

fn no_system_rng(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(no_system_rng);

fn fail(code: &str, msg: impl Into<String>) -> Value {
    json!({"error": code, "message": msg.into()})
}

fn hex_field(v: &Value, k: &str) -> Result<Vec<u8>, Value> {
    v[k].as_str()
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| fail("bad-request", format!("{} must be hex", k)))
}

/// The throws record: coin flips if "coins" is given, otherwise dice.
fn throws_record(r: &Value) -> Result<String, Value> {
    if let Some(c) = r["coins"].as_str() {
        return coin_record(c).map_err(|e| fail(e.0, e.1));
    }
    let sides = r["sides"].as_u64().unwrap_or(6) as u32;
    dice_record(r["dice"].as_str().unwrap_or(""), sides).map_err(|e| fail(e.0, e.1))
}

fn system_bytes(r: &Value) -> Result<[u8; ENTROPY_LEN], Value> {
    hex_field(r, "system")?
        .try_into()
        .map_err(|_| fail("bad-request", "system must be 32 bytes"))
}

fn hex32_list(v: &Value, k: &str) -> Result<Vec<[u8; 32]>, Value> {
    v[k].as_array()
        .ok_or_else(|| fail("bad-request", format!("{} must be a list", k)))?
        .iter()
        .map(|x| {
            x.as_str()
                .and_then(|h| hex::decode(h.trim()).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| fail("bad-code", format!("a {} code is not 64 hex characters", &k[..k.len() - 1])))
        })
        .collect()
}

/// Match every reveal to its commit (any order). Returns the pairs, the commits still waiting and stray reveals.
fn ceremony_pairs(r: &Value) -> Result<(Vec<([u8; 32], [u8; 32])>, Vec<String>, usize), Value> {
    let commits = hex32_list(r, "commits")?;
    let reveals = hex32_list(r, "reveals")?;
    let mut pairs = Vec::new();
    let mut stray = 0;
    for c in &reveals {
        let h = ceremony_commit(c);
        if commits.contains(&h) {
            if !pairs.iter().any(|(k, _)| *k == h) { pairs.push((h, *c)); }
        } else {
            stray += 1;
        }
    }
    let missing = commits.iter().filter(|h| !pairs.iter().any(|(k, _)| k == *h)).map(hex::encode).collect();
    Ok((pairs, missing, stray))
}

fn op_ceremony_check(r: &Value) -> Result<Value, Value> {
    let commits = hex32_list(r, "commits")?;
    let mut sorted = commits.clone();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != commits.len() {
        return Ok(json!({"ok": false, "people": commits.len(), "message": "the same commit code appears twice: each person must make their own"}));
    }
    let (pairs, missing, stray) = ceremony_pairs(r)?;
    let mut out = json!({"ok": false, "people": commits.len(), "revealed": pairs.len(), "missing": missing, "stray": stray});
    out["message"] = json!(if commits.len() < 2 {
        "a ceremony needs at least 2 people".to_string()
    } else if stray > 0 {
        format!("{} reveal code{} match{} no commit code: a reveal was changed, or its commit is missing", stray, if stray == 1 { "" } else { "s" }, if stray == 1 { "es" } else { "" })
    } else if !out["missing"].as_array().unwrap().is_empty() {
        format!("{} of {} reveal codes in", pairs.len(), commits.len())
    } else {
        match ceremony_seed(&pairs) {
            Err(e) => e.1,
            Ok(ent) => {
                let seed = Seed::from_entropy(&ent[..]).map_err(|e| fail(e.0, e.1))?;
                out["ok"] = json!(true);
                out["seed_fingerprint"] = json!(chlohen_tnwg::seed_fingerprint(&*seed.zip32_seed()));
                format!("all {} people's codes check out", commits.len())
            }
        }
    });
    Ok(out)
}

/// The network a request asks for: "testnet" (also when left out) or "mainnet".
fn req_net(r: &Value) -> Result<Net, Value> {
    match r.get("network") {
        None | Some(Value::Null) => Ok(Net::Test),
        Some(v) => Net::parse(v.as_str().unwrap_or("")).map_err(|e| fail(e.0, e.1)),
    }
}

fn op_new(r: &Value) -> Result<Value, Value> {
    let net = req_net(r)?;
    if net == Net::Main && r["accept_unaudited"].as_bool() != Some(true) {
        return Err(fail("mainnet-needs-ack", "Mainnet keys need accept_unaudited: true (TNWG is not independently audited)"));
    }
    let from_phrase = r["phrase"].as_str();
    let sources = [r.get("phrase").is_some(), r.get("ceremony").is_some(), r.get("dice").is_some() || r.get("coins").is_some()];
    if sources.iter().filter(|x| **x).count() > 1 {
        return Err(fail("bad-request", "use one source: a phrase, a ceremony, or dice/coins"));
    }
    if r.get("ceremony").is_some() {
        let (pairs, missing, stray) = ceremony_pairs(&r["ceremony"])?;
        if !missing.is_empty() || stray > 0 {
            return Err(fail("bad-ceremony", "every commit code needs its matching reveal code, and no other"));
        }
        let ent = ceremony_seed(&pairs).map_err(|e| fail(e.0, e.1))?;
        let mut commits: Vec<String> = pairs.iter().map(|(h, _)| hex::encode(h)).collect();
        commits.sort();
        return finish_new(r, ent, String::new(), json!({"source": "ceremony", "ceremony": CEREMONY, "commits": commits}));
    }
    let (ent, rec) = match from_phrase {
        Some(p) => {
            let seed = Seed::from_phrase(p).map_err(|e| fail(e.0, e.1))?;
            let e: [u8; ENTROPY_LEN] = hex::decode(seed.entropy_hex().as_str())
                .expect("hex")
                .try_into()
                .expect("32 bytes");
            (zeroize::Zeroizing::new(e), String::new())
        }
        None => {
            let sys = system_bytes(r)?;
            let rec = throws_record(r)?;
            (mix_entropy(&sys, &rec), rec)
        }
    };
    let rnd = if rec.is_empty() { json!({"source": "existing-phrase"}) }
        else { json!({"mix": "chlohen-tnwg-mix-1", "dice": rec.split(':').next().unwrap_or("")}) };
    finish_new(r, ent, rec, rnd)
}

fn finish_new(r: &Value, ent: zeroize::Zeroizing<[u8; ENTROPY_LEN]>, rec: String, rnd: Value) -> Result<Value, Value> {
    let need = r["need"].as_u64().unwrap_or(2);
    let total = r["total"].as_u64().unwrap_or(3);
    // 2 <= need <= total <= 255, or 1 of 1 = no split (allowed, not recommended). 1 of N (N > 1) would make N full copies: refused.
    if !((2 <= need && need <= total && total <= 255) || (need == 1 && total == 1)) {
        return Err(fail("bad-arg", "need 2 <= need <= sections <= 255, or 1 of 1 for no split"));
    }
    let coef = hex_field(r, "coef")?;
    if coef.len() != ENTROPY_LEN * (need as usize - 1) {
        return Err(fail("bad-request", "coef must be 32*(need-1) random bytes"));
    }
    let seed = Seed::from_entropy(&ent[..]).map_err(|e| fail(e.0, e.1))?;
    let count = r["count"].as_u64().unwrap_or(1).clamp(1, 20) as u32;
    let net = req_net(r)?;
    let info = derive_on(net, &*seed.zip32_seed(), 0, count).map_err(|e| fail(e.0, e.1))?;
    let fp = info["seed_fingerprint"].as_str().unwrap().to_string();
    let shares = sections::split(&ent[..], total as u8, need as u8, &coef);
    let holders = r["holders"].as_object().cloned().unwrap_or_default();
    let mut checks = serde_json::Map::new();
    let mut secs = Vec::new();
    for (x, y) in &shares {
        checks.insert(x.to_string(), json!(sections::commitment(&fp, *x, y)));
        secs.push(json!({"format": SECTION_FMT, "network": net.name(), "seed_fingerprint": fp, "x": x,
            "need": need, "total": total, "holder": holders.get(&x.to_string()).and_then(|h| h.as_str()).unwrap_or(""),
            "y": hex::encode(y)}));
    }
    let public = json!({"format": PUBLIC_FMT, "network": net.name(), "coin_type": info["coin_type"],
        "seed_fingerprint": fp, "need": need, "total": total, "sections": checks,
        "holders": holders, "account": 0, "ufvk": info["ufvk"], "uivk": info["uivk"],
        "addresses": info["addresses"], "transparent_index0": info["transparent_index0"], "created": r["created"].as_u64().unwrap_or(0),
        "tool": "chlohen-tnwg-web 0.4.1 (zcash_keys 0.17.0, offline browser)",
        "randomness": rnd});
    Ok(json!({"public": public, "sections": secs, "dice_record": rec}))
}

fn op_rebuild(r: &Value) -> Result<Value, Value> {
    let p = &r["public"];
    if p["format"] != PUBLIC_FMT {
        return Err(fail("bad-public", "not a TNWG public file"));
    }
    let net = Net::parse(p["network"].as_str().unwrap_or("")).map_err(|_| fail("bad-public", "the public file names no network"))?;
    if req_net(r)? != net {
        return Err(fail("wrong-network", format!("this is a {} wallet: switch to {} to check it",
            if net == Net::Main { "Mainnet" } else { "Testnet" }, if net == Net::Main { "Mainnet" } else { "Testnet" })));
    }
    let fp = p["seed_fingerprint"].as_str().unwrap_or("");
    let need = p["need"].as_u64().unwrap_or(0) as usize;
    let mut pts: Vec<(u8, Vec<u8>)> = Vec::new();
    for s in r["sections"].as_array().cloned().unwrap_or_default() {
        if s["format"] != SECTION_FMT {
            return Err(fail("bad-section", "not a TNWG section"));
        }
        if s["network"].as_str() != Some(net.name()) {
            return Err(fail("wrong-network", "a section is from the other network"));
        }
        if s["seed_fingerprint"].as_str() != Some(fp) {
            return Err(fail("wrong-seed", "a section belongs to a different seed"));
        }
        let x = s["x"]
            .as_u64()
            .filter(|x| (1..=255).contains(x))
            .ok_or_else(|| fail("bad-section", "bad section number"))? as u8;
        let y = hex_field(&s, "y")?;
        if p["sections"][x.to_string()].as_str() != Some(sections::commitment(fp, x, &y).as_str()) {
            return Err(fail(
                "damaged",
                format!("section {} does not match its check in the public file", x),
            ));
        }
        if !pts.iter().any(|(px, _)| *px == x) {
            pts.push((x, y));
        }
    }
    if need < 1 || pts.len() < need {
        return Err(fail(
            "not-enough",
            format!("need {} different sections, got {}", need, pts.len()),
        ));
    }
    pts.sort();
    pts.truncate(need);
    let ent = zeroize::Zeroizing::new(sections::combine(&pts));
    let seed = Seed::from_entropy(&ent).map_err(|e| fail(e.0, e.1))?;
    let count = r["count"].as_u64().unwrap_or(1).clamp(1, 20) as u32;
    let got = derive_on(net, &*seed.zip32_seed(), 0, count).map_err(|e| fail(e.0, e.1))?;
    if got["seed_fingerprint"].as_str() != Some(fp) || got["ufvk"] != p["ufvk"] {
        return Err(fail(
            "mismatch",
            "the rebuilt seed does not give this public file's keys",
        ));
    }
    let mut out = json!({"ok": true, "network": net.name(), "addresses": got["addresses"], "transparent_index0": got["transparent_index0"], "seed_fingerprint": fp});
    if r["phrase"].as_bool() == Some(true) {
        out["phrase"] = json!(seed.phrase().as_str());
    }
    Ok(out)
}

/// Is this a valid BIP 39 phrase of any length (12..24 words)? Only used to explain why a shorter one is refused.
fn bip39_ok(p: &str) -> bool {
    let words = p.split_whitespace().map(|w| w.to_lowercase()).collect::<Vec<_>>().join(" ");
    chlohen_tnwg::bip39_valid(&words)
}

fn op_phrase_check(r: &Value) -> Value {
    let p = r["phrase"].as_str().unwrap_or("");
    let words: Vec<Value> = phrase_words(p).into_iter().map(|(w, ok)| json!({"w": w, "ok": ok})).collect();
    let n = words.len();
    let unknown = words.iter().filter(|w| w["ok"] == false).count();
    let mut out = json!({"words": words, "count": n, "valid": false});
    out["message"] = json!(if n == 0 {
        "type or paste your 24 words".to_string()
    } else if unknown > 0 {
        format!("{} word{} not on the BIP 39 list", unknown, if unknown == 1 { " is" } else { "s are" })
    } else if n != 24 && [12, 15, 18, 21].contains(&n) && Seed::from_phrase(p).is_err() && bip39_ok(p) {
        format!("a valid {}-word phrase, but TNWG only splits 24-word phrases (32 bytes)", n)
    } else if n != 24 {
        format!("{} of 24 words", n)
    } else {
        match Seed::from_phrase(p) {
            Err(_) => "all 24 words are on the list, but the checksum does not match: a word is wrong or out of order".to_string(),
            Ok(seed) => {
                let count = r["count"].as_u64().unwrap_or(1).clamp(1, 20) as u32;
                match req_net(r).map_err(|e| Error("bad-network", e["message"].as_str().unwrap_or("").to_string()))
                    .and_then(|net| derive_on(net, &*seed.zip32_seed(), 0, count)) {
                    Ok(info) => {
                        out["valid"] = json!(true);
                        out["seed_fingerprint"] = info["seed_fingerprint"].clone();
                        out["addresses"] = info["addresses"].clone();
                        "a valid 24-word phrase".to_string()
                    }
                    Err(e) => e.1,
                }
            }
        }
    });
    out
}

/// Handle one JSON request (also used by the tests).
pub fn handle(req: &str) -> String {
    let r: Value = match serde_json::from_str(req) {
        Ok(v) => v,
        Err(_) => return fail("bad-request", "not JSON").to_string(),
    };
    let out = match r["op"].as_str() {
        Some("new") => op_new(&r),
        Some("rebuild") => op_rebuild(&r),
        Some("mix") => (|| {
            let sys = system_bytes(&r)?;
            let rec = throws_record(&r)?;
            let ent = mix_entropy(&sys, &rec);
            let seed = Seed::from_entropy(&ent[..]).map_err(|e| fail(e.0, e.1))?;
            let mut out = json!({"dice_record": rec,
                "seed_fingerprint": chlohen_tnwg::seed_fingerprint(&*seed.zip32_seed())});
            if r["reveal"].as_bool() == Some(true) {
                let (a, b) = mix_parts(&sys, &rec);
                out["system_hash"] = json!(hex::encode(&a[..]));
                out["dice_hash"] = json!(hex::encode(b));
                out["entropy"] = json!(hex::encode(&ent[..]));
            }
            Ok(out)
        })(),
        Some("phrase_check") => Ok(op_phrase_check(&r)),
        Some("wordlist") => Ok(json!({"words": word_list()})),
        Some("ceremony_part") => (|| {
            let sys = system_bytes(&r)?;
            let rec = throws_record(&r)?;
            let (c, h) = ceremony_part(&sys, &rec);
            Ok(json!({"record": rec, "contribution": hex::encode(&c[..]), "commit": hex::encode(h)}))
        })(),
        Some("ceremony_check") => op_ceremony_check(&r),
        Some("throws_report") => (|| {
            let sides = r["sides"].as_u64().unwrap_or(6) as u32;
            let vals: Vec<u32> = r["values"].as_array().cloned().unwrap_or_default().iter()
                .filter_map(|v| v.as_u64()).map(|v| v as u32).collect();
            let (tests, warnings) = throws_report(&vals, sides);
            Ok(json!({"tests": tests, "warnings": warnings, "count": vals.len()}))
        })(),
        _ => Err(fail("bad-request", "unknown op")),
    };
    match out {
        Ok(v) | Err(v) => v.to_string(),
    }
}

#[no_mangle]
pub extern "C" fn tnwg_alloc(n: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(n.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Frees a buffer from tnwg_alloc or tnwg_call, wiping it first (it may hold sections).
///
/// # Safety
/// `p` and `n` must be exactly a pointer and size returned by `tnwg_alloc`, or by `tnwg_call` (4 + length).
#[no_mangle]
pub unsafe extern "C" fn tnwg_free(p: *mut u8, n: usize) {
    if p.is_null() {
        return;
    }
    let mut v = Vec::from_raw_parts(p, n, n.max(1));
    zeroize::Zeroize::zeroize(&mut v[..]);
}

/// Handles one JSON request; returns [4-byte length][JSON reply], to be freed with `tnwg_free`.
///
/// # Safety
/// `p`..`p+n` must be a readable buffer, e.g. from `tnwg_alloc`.
#[no_mangle]
pub unsafe extern "C" fn tnwg_call(p: *const u8, n: usize) -> *mut u8 {
    let req = std::str::from_utf8(std::slice::from_raw_parts(p, n)).unwrap_or("");
    let out = handle(req).into_bytes();
    let mut buf = Vec::with_capacity(4 + out.len());
    buf.extend_from_slice(&(out.len() as u32).to_le_bytes());
    buf.extend_from_slice(&out);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

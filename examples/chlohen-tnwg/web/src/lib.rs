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
use chlohen_tnwg::{derive, dice_record, mix_entropy, sections, Seed, ENTROPY_LEN};
use serde_json::{json, Value};
use zcash_protocol::consensus::TEST_NETWORK;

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

fn op_new(r: &Value) -> Result<Value, Value> {
    let sys = hex_field(r, "system")?;
    let sys: [u8; ENTROPY_LEN] = sys
        .try_into()
        .map_err(|_| fail("bad-request", "system must be 32 bytes"))?;
    let sides = r["sides"].as_u64().unwrap_or(6) as u32;
    let rec = dice_record(r["dice"].as_str().unwrap_or(""), sides).map_err(|e| fail(e.0, e.1))?;
    let need = r["need"].as_u64().unwrap_or(2);
    let total = r["total"].as_u64().unwrap_or(3);
    if !(2 <= need && need <= total && total <= 255) {
        return Err(fail("bad-arg", "need 2 <= need <= sections <= 255"));
    }
    let coef = hex_field(r, "coef")?;
    if coef.len() != ENTROPY_LEN * (need as usize - 1) {
        return Err(fail("bad-request", "coef must be 32*(need-1) random bytes"));
    }
    let ent = mix_entropy(&sys, &rec);
    let seed = Seed::from_entropy(&ent[..]).map_err(|e| fail(e.0, e.1))?;
    let count = r["count"].as_u64().unwrap_or(1).clamp(1, 20) as u32;
    let info = derive(&TEST_NETWORK, &*seed.zip32_seed(), 0, count).map_err(|e| fail(e.0, e.1))?;
    let fp = info["seed_fingerprint"].as_str().unwrap().to_string();
    let shares = sections::split(&ent[..], total as u8, need as u8, &coef);
    let holders = r["holders"].as_object().cloned().unwrap_or_default();
    let mut checks = serde_json::Map::new();
    let mut secs = Vec::new();
    for (x, y) in &shares {
        checks.insert(x.to_string(), json!(sections::commitment(&fp, *x, y)));
        secs.push(json!({"format": SECTION_FMT, "network": "testnet", "seed_fingerprint": fp, "x": x,
            "need": need, "total": total, "holder": holders.get(&x.to_string()).and_then(|h| h.as_str()).unwrap_or(""),
            "y": hex::encode(y)}));
    }
    let public = json!({"format": PUBLIC_FMT, "network": "testnet", "coin_type": info["coin_type"],
        "seed_fingerprint": fp, "need": need, "total": total, "sections": checks,
        "holders": holders, "account": 0, "ufvk": info["ufvk"], "uivk": info["uivk"],
        "addresses": info["addresses"], "created": r["created"].as_u64().unwrap_or(0),
        "tool": "chlohen-tnwg-web 0.2.0 (zcash_keys 0.17.0, offline browser)",
        "randomness": {"mix": "chlohen-tnwg-mix-1", "dice": rec.split(':').next().unwrap_or("")}});
    Ok(json!({"public": public, "sections": secs, "dice_record": rec}))
}

fn op_rebuild(r: &Value) -> Result<Value, Value> {
    let p = &r["public"];
    if p["format"] != PUBLIC_FMT || p["network"] != "testnet" {
        return Err(fail("bad-public", "not a TNWG Testnet public file"));
    }
    let fp = p["seed_fingerprint"].as_str().unwrap_or("");
    let need = p["need"].as_u64().unwrap_or(0) as usize;
    let mut pts: Vec<(u8, Vec<u8>)> = Vec::new();
    for s in r["sections"].as_array().cloned().unwrap_or_default() {
        if s["format"] != SECTION_FMT {
            return Err(fail("bad-section", "not a TNWG section"));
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
    if need < 2 || pts.len() < need {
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
    let got = derive(&TEST_NETWORK, &*seed.zip32_seed(), 0, count).map_err(|e| fail(e.0, e.1))?;
    if got["seed_fingerprint"].as_str() != Some(fp) || got["ufvk"] != p["ufvk"] {
        return Err(fail(
            "mismatch",
            "the rebuilt seed does not give this public file's keys",
        ));
    }
    let mut out = json!({"ok": true, "addresses": got["addresses"], "seed_fingerprint": fp});
    if r["phrase"].as_bool() == Some(true) {
        out["phrase"] = json!(seed.phrase().as_str());
    }
    Ok(out)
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
            let sys = hex_field(&r, "system")?;
            let sys: [u8; ENTROPY_LEN] = sys
                .try_into()
                .map_err(|_| fail("bad-request", "system must be 32 bytes"))?;
            let rec = dice_record(
                r["dice"].as_str().unwrap_or(""),
                r["sides"].as_u64().unwrap_or(6) as u32,
            )
            .map_err(|e| fail(e.0, e.1))?;
            let ent = mix_entropy(&sys, &rec);
            let seed = Seed::from_entropy(&ent[..]).map_err(|e| fail(e.0, e.1))?;
            Ok(
                json!({"dice_record": rec, "seed_fingerprint": chlohen_tnwg::seed_fingerprint(&*seed.zip32_seed())}),
            )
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

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the RoseByte authors. See NOTICE.
//! Check the derivation against the official zcash-test-vectors (see tests/vectors/SOURCE.txt).
use chlohen_tnwg::raw_receivers;
use serde_json::Value;
use zcash_protocol::consensus::MAIN_NETWORK;

fn rows(f: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    let d: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(format!("tests/vectors/{}", f)).unwrap())
            .unwrap();
    let hdr: Vec<String> = d[1][0]
        .as_str()
        .unwrap()
        .split(", ")
        .map(String::from)
        .collect();
    let r = d[2..]
        .iter()
        .map(|r| r.as_array().unwrap().clone())
        .collect();
    (hdr, r)
}
fn col<'a>(h: &[String], r: &'a [Value], name: &str) -> &'a Value {
    &r[h.iter().position(|x| x == name).unwrap()]
}
fn hx(v: &Value) -> Option<Vec<u8>> {
    v.as_str().map(|s| hex::decode(s).unwrap())
}

#[test]
fn unified_address_receivers_match() {
    let (h, rs) = rows("unified_address.json");
    let (mut checked, mut full) = (0, 0);
    for r in &rs {
        let seed = hx(col(&h, r, "root_seed")).unwrap();
        let account = col(&h, r, "account").as_u64().unwrap() as u32;
        let j = col(&h, r, "diversifier_index").as_u64().unwrap() as u128;
        let got = raw_receivers(&MAIN_NETWORK, &seed, account, j).unwrap();
        let (t, s, o, ua) = (got.p2pkh, got.sapling, got.orchard, got.unified);
        let (et, es, eo) = (
            hx(col(&h, r, "p2pkh_bytes")),
            hx(col(&h, r, "sapling_raw_addr")),
            hx(col(&h, r, "orchard_raw_addr")),
        );
        if et.is_some() {
            assert_eq!(t, et, "p2pkh row {}", checked);
        }
        if es.is_some() {
            assert_eq!(s, es, "sapling row {}", checked);
        }
        if eo.is_some() {
            assert_eq!(o, eo, "orchard row {}", checked);
        }
        let unknown =
            !col(&h, r, "unknown_typecode").is_null() || !col(&h, r, "p2sh_bytes").is_null();
        if et.is_some() && es.is_some() && eo.is_some() && !unknown {
            assert_eq!(ua, col(&h, r, "unified_addr").as_str().unwrap());
            full += 1;
        }
        checked += 1;
    }
    eprintln!(
        "unified_address: {} rows checked, {} full address strings equal",
        checked, full
    );
    assert!(checked >= 50 && full >= 1);
}

#[test]
fn full_viewing_key_parts_match() {
    let (h, rs) = rows("unified_full_viewing_keys.json");
    let mut n = 0;
    for r in &rs {
        let seed = hx(col(&h, r, "root_seed")).unwrap();
        let account = col(&h, r, "account").as_u64().unwrap() as u32;
        let parts = chlohen_tnwg::fvk_parts(&MAIN_NETWORK, &seed, account).unwrap();
        let (t, s, o) = (parts.transparent, parts.sapling, parts.orchard);
        if let Some(e) = hx(col(&h, r, "t_key_bytes")) {
            assert_eq!(t, e, "transparent");
            n += 1;
        }
        if let Some(e) = hx(col(&h, r, "sapling_fvk_bytes")) {
            assert_eq!(s, e, "sapling");
            n += 1;
        }
        if let Some(e) = hx(col(&h, r, "orchard_fvk_bytes")) {
            assert_eq!(o, e, "orchard");
            n += 1;
        }
    }
    eprintln!(
        "unified_full_viewing_keys: {} key parts equal across {} rows",
        n,
        rs.len()
    );
    assert!(n >= 20);
}

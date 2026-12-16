// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the RoseByte authors. See NOTICE.
//! ChloHen TNWG command line. Testnet unless `--network mainnet --accept-unaudited` is given.
use chlohen_tnwg::{coin_record, derive_on, dice_record, mix_entropy, Error, Net, Seed};
use serde_json::json;
use std::io::Read;

const USAGE: &str = "chlohen-tnwg — Zcash TESTNET wallet key and address generator

  chlohen-tnwg new --out FILE [--dice '3 6 1 4' [--sides 6] | --coins 'H T H']
                                         make a new seed; entropy goes to FILE (mode 600), never the screen.
                                         With --dice or --coins, your own throws are mixed into the system randomness.
  chlohen-tnwg new --out FILE --from-stdin   use an existing seed instead (stdin: 24 words or entropy:HEX)
  chlohen-tnwg derive [--account N] [--count K]   seed on stdin (entropy:HEX or 24 words) → viewing keys + addresses
  chlohen-tnwg phrase                    seed on stdin → the 24 words, to import into a wallet

  new and derive take --network testnet (the default); a build with the mainnet feature also takes
  --network mainnet --accept-unaudited.
Testnet is the default. TNWG is not independently audited: think hard before putting real ZEC behind Mainnet keys.";

fn read_stdin_seed() -> Result<Seed, Error> {
    let mut s = zeroize::Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut s)
        .map_err(|e| Error("no-input", e.to_string()))?;
    Seed::parse(&s)
}

fn arg(args: &[String], name: &str, default: u32) -> Result<u32, Error> {
    match args.iter().position(|a| a == name) {
        None => Ok(default),
        Some(i) => args
            .get(i + 1)
            .and_then(|v| v.parse().ok())
            .ok_or(Error("bad-arg", format!("{} needs a number", name))),
    }
}

fn run(args: Vec<String>) -> Result<(), Error> {
    let net = match args.iter().position(|a| a == "--network") {
        None => Net::Test,
        Some(i) => Net::parse(args.get(i + 1).map(String::as_str).unwrap_or(""))?,
    };
    if net == Net::Main && !args.iter().any(|a| a == "--accept-unaudited") {
        return Err(Error(
            "mainnet-needs-ack",
            "Mainnet keys need --accept-unaudited too: TNWG is not independently audited".into(),
        ));
    }
    match args.first().map(String::as_str) {
        Some("new") => {
            let out = args
                .iter()
                .position(|a| a == "--out")
                .and_then(|i| args.get(i + 1))
                .ok_or(Error("bad-arg", "new needs --out FILE".into()))?;
            let from_stdin = args.iter().any(|a| a == "--from-stdin");
            let mut seed = if from_stdin { read_stdin_seed()? } else { Seed::generate()? };
            let mut rec = None;
            let throws = if let Some(i) = args.iter().position(|a| a == "--dice") {
                let dice = args.get(i + 1).ok_or(Error(
                    "bad-arg",
                    "--dice needs the throws, e.g. \"3 6 1 4\"".into(),
                ))?;
                Some(dice_record(dice, arg(&args, "--sides", 6)?)?)
            } else if let Some(i) = args.iter().position(|a| a == "--coins") {
                let c = args
                    .get(i + 1)
                    .ok_or(Error("bad-arg", "--coins needs the flips, e.g. \"H T H\"".into()))?;
                Some(coin_record(c)?)
            } else {
                None
            };
            if from_stdin && throws.is_some() {
                return Err(Error("bad-arg", "--from-stdin keeps your seed as it is: leave out --dice and --coins".into()));
            }
            if let Some(r) = throws {
                let sys: [u8; chlohen_tnwg::ENTROPY_LEN] = hex::decode(seed.entropy_hex().as_str())
                    .expect("hex")
                    .try_into()
                    .expect("32 bytes");
                seed = Seed::from_entropy(&mix_entropy(&sys, &r)[..])?;
                rec = Some(r);
            }
            write_secret(out, &format!("entropy:{}\n", seed.entropy_hex().as_str()))?;
            let z = seed.zip32_seed();
            let mut v = derive_on(net, &*z, 0, 1)?;
            v["seed_file"] = json!(out);
            if let Some(r) = rec {
                v["dice"] = json!(r.split(':').next().unwrap_or(""));
            }
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("derive") => {
            let account = arg(&args, "--account", 0)?;
            let count = arg(&args, "--count", 1)?;
            if count == 0 || count > 1000 {
                return Err(Error("bad-arg", "--count must be 1..1000".into()));
            }
            let seed = read_stdin_seed()?;
            let z = seed.zip32_seed();
            let v = derive_on(net, &*z, account, count)?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("phrase") => {
            let seed = read_stdin_seed()?;
            println!("{}", seed.phrase().as_str());
        }
        _ => {
            println!("{}", USAGE);
        }
    }
    Ok(())
}

fn write_secret(path: &str, data: &str) -> Result<(), Error> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o
        .open(path)
        .map_err(|e| Error("cannot-write", format!("{}: {}", path, e)))?;
    f.write_all(data.as_bytes())
        .map_err(|e| Error("cannot-write", e.to_string()))
}

fn main() {
    if let Err(e) = run(std::env::args().skip(1).collect()) {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}

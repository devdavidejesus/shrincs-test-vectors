//! Driver for a Rust implementation of SHRINCS verification with the interface of
//! the `shrincs` crate (yuvadm/shrincs):
//!   `pub fn verify(message: &[u8], signature: &[u8], context: &[u8], public_key: &[u8]) -> bool`
//! Reads the lines written by ximpl/flatten_verify.py from stdin
//! ("id<TAB>pubkey<TAB>msg<TAB>ctx<TAB>sig<TAB>expected", hex fields, possibly empty)
//! and prints one line per case: "OK|MISMATCH<TAB>id<TAB>expected<TAB>got", or
//! "MALFORMED<TAB>id". The exit status is 0 only if at least one case was verified
//! and every case matches.
//!
//! A valid case that verifies must also pass the derived checks of
//! ximpl/cxx/verify_tsv.cpp that this interface allows: its size range, and the
//! rejection of changed signatures, keys, messages and contexts, and of a shortened
//! key. SignatureSize(indicator) is left out: the crate has no such function.
//! A failure is reported as "MISMATCH<TAB>id<TAB>1<TAB>1<TAB>check".
//! ci/check.sh builds this file with a Cargo.toml that points to the crate.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use shrincs::{
    verify, MAX_CONTEXT_SIZE, PUBLIC_KEY_SIZE, STATEFUL_SIGNATURE_MAX_SIZE,
    STATEFUL_SIGNATURE_MIN_SIZE, STATELESS_SIGNATURE_SIZE,
};

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() & 1 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// The derived checks for a valid case; the name of the first that fails, if any.
fn derived_checks(msg: &[u8], sig: &[u8], ctx: &[u8], pk: &[u8]) -> Option<String> {
    if !(sig.len() == STATELESS_SIGNATURE_SIZE
        || (STATEFUL_SIGNATURE_MIN_SIZE..=STATEFUL_SIGNATURE_MAX_SIZE).contains(&sig.len()))
    {
        return Some("signature size out of range".into());
    }
    let step = if sig.len() == STATELESS_SIGNATURE_SIZE {
        97
    } else {
        7
    };
    let mut pos = 0;
    while pos < sig.len() {
        let mut bad = sig.to_vec();
        bad[pos] ^= 1 << (pos % 8);
        if verify(msg, &bad, ctx, pk) {
            return Some(format!("signature byte {pos} flipped"));
        }
        pos += if pos < 32 { 1 } else { step };
    }
    for pos in 0..pk.len() {
        let mut bad = pk.to_vec();
        bad[pos] ^= 0x80;
        if verify(msg, sig, ctx, &bad) {
            return Some(format!("pubkey byte {pos} flipped"));
        }
    }
    for cut in [1, 16, sig.len() - 1, sig.len()] {
        if verify(msg, &sig[..sig.len() - cut], ctx, pk) {
            return Some(format!("signature shortened by {cut}"));
        }
    }
    for extra in [1, 16] {
        let mut longer = sig.to_vec();
        longer.resize(sig.len() + extra, 0);
        if verify(msg, &longer, ctx, pk) {
            return Some(format!("signature extended by {extra}"));
        }
    }
    let mut other_msg = msg.to_vec();
    other_msg.push(0);
    if verify(&other_msg, sig, ctx, pk) {
        return Some("message extended".into());
    }
    let mut other_ctx = ctx.to_vec();
    if other_ctx.len() < MAX_CONTEXT_SIZE {
        other_ctx.push(0);
    } else if let Some(last) = other_ctx.last_mut() {
        *last ^= 1;
    }
    if verify(msg, sig, &other_ctx, pk) {
        return Some("context changed".into());
    }
    if pk.len() == PUBLIC_KEY_SIZE && verify(msg, sig, ctx, &pk[..PUBLIC_KEY_SIZE - 1]) {
        return Some("pubkey shortened".into());
    }
    None
}

fn main() -> ExitCode {
    let (mut total, mut mismatches, mut malformed, mut derived) = (0u64, 0u64, 0u64, 0u64);
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else {
            eprintln!("error: the input could not be read to the end");
            return ExitCode::FAILURE;
        };
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let parsed = (f.len() == 6 && (f[5] == "0" || f[5] == "1"))
            .then(|| {
                Some((
                    from_hex(f[1])?,
                    from_hex(f[2])?,
                    from_hex(f[3])?,
                    from_hex(f[4])?,
                ))
            })
            .flatten();
        let Some((pk, msg, ctx, sig)) = parsed else {
            malformed += 1;
            writeln!(out, "MALFORMED\t{}", f[0]).expect("write");
            continue;
        };
        let expected = f[5] == "1";
        let got = verify(&msg, &sig, &ctx, &pk);
        total += 1;
        if got != expected {
            mismatches += 1;
            writeln!(
                out,
                "MISMATCH\t{}\t{}\t{}",
                f[0],
                u8::from(expected),
                u8::from(got)
            )
            .expect("write");
            continue;
        }
        if expected {
            derived += 1;
            if let Some(failed) = derived_checks(&msg, &sig, &ctx, &pk) {
                mismatches += 1;
                writeln!(out, "MISMATCH\t{}\t1\t1\t{failed}", f[0]).expect("write");
                continue;
            }
        }
        writeln!(
            out,
            "OK\t{}\t{}\t{}",
            f[0],
            u8::from(expected),
            u8::from(got)
        )
        .expect("write");
    }
    out.flush().expect("flush");
    eprintln!("{total} cases ({derived} valid with derived checks), {mismatches} mismatches, {malformed} malformed");
    if mismatches == 0 && malformed == 0 && total > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

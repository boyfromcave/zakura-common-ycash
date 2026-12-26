//! `OP_CHECKPQMULTISIG` against the two vector files ycash6 tests with (`src/test/data/`,
//! byte-identical copies in `testdata/yellowback/`, checked against `PIN` first), and the counts
//! of verifications ycash6's `pq_multisig_tests.cpp` proves with a counting checker.
//!
//! The interpreter does not verify signatures: its checker does. So the spend rows run against a
//! checker that answers as a verifier would on the row's own signed message. The message is the
//! ZIP-243 hash of the row's unsigned transaction, input, amount, branch ID and scriptCode (the
//! script being evaluated), with `SIGHASH_ALL`; the checker accepts a key and signature exactly
//! where a row that ycash6 accepts carries that pair as pushes, with the same transaction, input,
//! amount and branch ID, and a scriptCode that row evaluates. A pair is read from those rows'
//! scriptSigs by size, never from what this interpreter passes, so a slip in reassembling chunks
//! shows. Real Falcon verification and the real hash are kogany's: its
//! `spend_rows_interpreter_replay` runs every row through its own script verifier.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::cell::RefCell;

use sha2::{Digest, Sha256};

use super::{CHUNK_SIZES, MAX_PQ_MULTISIG_KEYS, Policy, SIGOP_COST, parse_policy, policy_hash};
use crate::{
    interpreter::{Error, Flags, SignatureChecker},
    opcode::{self, PossiblyBad},
    script, signature,
    vault::pq,
};

const STATIC: &str = include_str!("../../testdata/yellowback/pq_multisig_static.json");
const SPENDS: &str = include_str!("../../testdata/yellowback/pq_multisig_spends.json");
const PIN: &str = include_str!("../../testdata/yellowback/PIN");

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).expect("the vector file is JSON")
}

fn rows<'a>(doc: &'a serde_json::Value, key: &str) -> &'a Vec<serde_json::Value> {
    doc[key].as_array().expect("an array")
}

fn text<'a>(row: &'a serde_json::Value, key: &str) -> &'a str {
    row[key].as_str().expect("a string")
}

fn hx(row: &serde_json::Value, key: &str) -> Vec<u8> {
    hex::decode(text(row, key)).expect("hex")
}

fn number(row: &serde_json::Value, key: &str) -> u64 {
    row[key].as_u64().expect("a number")
}

#[test]
fn vectors_are_pinned() {
    for (name, body, format) in [
        (
            "pq_multisig_static.json",
            STATIC,
            "ycash-pq-multisig-static-1",
        ),
        (
            "pq_multisig_spends.json",
            SPENDS,
            "ycash-pq-multisig-spends-1",
        ),
    ] {
        let want = PIN
            .lines()
            .filter(|l| !l.starts_with('#'))
            .find_map(|l| {
                let mut f = l.split_whitespace();
                let (h, p) = (f.next()?, f.next()?);
                (p == name).then(|| String::from(h))
            })
            .expect("pinned");
        assert_eq!(
            hex::encode(Sha256::digest(body.as_bytes())),
            want,
            "{name} differs from its pin"
        );
        assert_eq!(json(body)["format"].as_str(), Some(format));
    }
}

// ---- the static file ------------------------------------------------------------------------

#[test]
fn static_constants() {
    let c = &json(STATIC)["constants"];
    assert_eq!(number(c, "opcode"), 0xc3);
    assert_eq!(text(c, "policytag").as_bytes(), super::POLICY_TAG);
    assert_eq!(number(c, "scheme"), u64::from(pq::SCHEME_FN_DSA_512));
    assert_eq!(number(c, "maxkeys"), MAX_PQ_MULTISIG_KEYS as u64);
    assert_eq!(number(c, "hashtype"), 1);
    assert_eq!(SIGOP_COST, pq::SIGOP_COST * 16);
    assert_eq!(CHUNK_SIZES[0] + CHUNK_SIZES[1], pq::sig_size(2) + 1);
    assert_eq!(CHUNK_SIZES[2] + CHUNK_SIZES[3], pq::pub_key_size(2));
}

/// `keys[]`: each key hash is `SHA256(0x02 || pk)`, the hash a policy lists.
#[test]
fn static_keys() {
    let doc = json(STATIC);
    let keys = rows(&doc, "keys");
    assert_eq!(keys.len(), 16);
    for key in keys {
        let pk = hx(key, "pk");
        assert_eq!(pk.len(), pq::pub_key_size(pq::SCHEME_FN_DSA_512));
        assert_eq!(
            pq::key_hash(pq::SCHEME_FN_DSA_512, &pk).to_vec(),
            hx(key, "hash")
        );
    }
}

/// `policies[]`: the policy parses to its `k` and its sorted key hashes, hashes to `policyhash`,
/// and the output is `20 <policyHash> 52 c3`.
#[test]
fn static_policies() {
    let doc = json(STATIC);
    let policies = rows(&doc, "policies");
    assert_eq!(policies.len(), 13);
    for row in policies {
        let name = text(row, "name");
        let bytes = hx(row, "policy");
        let mut want: Vec<[u8; 32]> = row["keyhashes"]
            .as_array()
            .expect("keyhashes")
            .iter()
            .map(|h| <[u8; 32]>::try_from(hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
            .collect();
        want.sort();
        let k = usize::try_from(number(row, "k")).unwrap();
        assert_eq!(usize::try_from(number(row, "n")).unwrap(), want.len());
        assert_eq!(
            parse_policy(&bytes),
            Some(Policy {
                k,
                key_hashes: want
            }),
            "{name}"
        );
        let hash = policy_hash(&bytes);
        assert_eq!(hash.to_vec(), hx(row, "policyhash"), "{name}");
        let script = [&[0x20][..], &hash, &[0x52, 0xc3]].concat();
        assert_eq!(script, hx(row, "script"), "{name}");
    }
}

/// `invalid_policies[]`: none parses, so the opcode fails with `PqMultisigPolicy`.
#[test]
fn static_invalid_policies() {
    let doc = json(STATIC);
    let invalid = rows(&doc, "invalid_policies");
    assert_eq!(invalid.len(), 16);
    for row in invalid {
        assert_eq!(text(row, "error"), "PQ_MULTISIG_POLICY");
        assert_eq!(
            parse_policy(&hx(row, "policy")),
            None,
            "{}",
            text(row, "reason")
        );
    }
}

// ---- the spend file -------------------------------------------------------------------------

fn flag(name: &str) -> Flags {
    match name {
        "P2SH" => Flags::P2SH,
        "STRICTENC" => Flags::StrictEnc,
        "LOW_S" => Flags::LowS,
        "NULLDUMMY" => Flags::NullDummy,
        "MINIMALDATA" => Flags::MinimalData,
        "DISCOURAGE_UPGRADABLE_NOPS" => Flags::DiscourageUpgradableNOPs,
        "CLEANSTACK" => Flags::CleanStack,
        "CHECKLOCKTIMEVERIFY" => Flags::CHECKLOCKTIMEVERIFY,
        "PQ" => Flags::Pq,
        "PQ_FALCON" => Flags::PqFalcon,
        other => panic!("flag {other}"),
    }
}

/// ycash6's `ScriptErrorString` names of `VerifyScript`'s result, as the vector file writes them.
fn result_name(result: Result<bool, script::Error>) -> String {
    let name = match result {
        Ok(true) => "OK",
        Ok(false) => "EVAL_FALSE",
        Err(script::Error::CleanStack) => "CLEANSTACK",
        Err(script::Error::Opcode(opcode::Error::PushSize(_))) => "PUSH_SIZE",
        Err(script::Error::Interpreter(_, e)) => match e.normalize() {
            Error::BadOpcode => "BAD_OPCODE",
            Error::InvalidStackOperation(_) => "INVALID_STACK_OPERATION",
            Error::PqScheme => "PQ_SCHEME",
            Error::PqSize => "PQ_SIZE",
            Error::PqChunk => "PQ_CHUNK",
            Error::PqCount => "PQ_COUNT",
            Error::PqMultisigPolicy => "PQ_MULTISIG_POLICY",
            Error::PqMultisigHash => "PQ_MULTISIG_HASH",
            Error::PqMultisigKey => "PQ_MULTISIG_KEY",
            Error::PqMultisigSig => "PQ_MULTISIG_SIG",
            Error::SignatureEncoding(signature::Error::SigHashType(None)) => "SIG_HASHTYPE",
            other => return alloc::format!("{other:?}"),
        },
        Err(other) => return alloc::format!("{other:?}"),
    };
    name.to_string()
}

/// The pushes of a push-only script, or `None`.
fn pushes(s: &[u8]) -> Option<Vec<Vec<u8>>> {
    script::Code(s.to_vec())
        .parse()
        .map(|op| match op {
            Ok(PossiblyBad::Good(crate::Opcode::PushValue(pv))) => Some(pv.value()),
            _ => None,
        })
        .collect()
}

/// The inputs of a row's signed message, scriptCode apart.
#[derive(Clone, PartialEq, Eq)]
struct Message {
    tx: Vec<u8>,
    n_in: u64,
    amount: u64,
    branch_id: String,
}

/// A Falcon key and signature (without the hash type) a row ycash6 accepts carries, the message
/// inputs of that row and the scriptCodes it evaluates.
struct Signed {
    message: Message,
    codes: Vec<Vec<u8>>,
    pk: Vec<u8>,
    sig: Vec<u8>,
}

/// The refused rows whose signatures are honest ones over the row's whole script: ycash6's
/// writer signs them with `signAll` over the script that runs (`src/test/pq_multisig_tests.cpp`,
/// "Other scripts. Every signature covers the whole script that runs"), and the file leaves out
/// their `keys` and `sighash` only because the script is not the plain output.
const SIGNED_OVER_THEIR_SCRIPT: [&str; 5] = [
    "0xc3 twice",
    "0xc3 and then 0xc2",
    "0xc2 and then 0xc3",
    "0xc3 again, on an empty stack",
    "the pushed value is not 02",
];

/// Every Falcon pair in the scriptSigs of the accepted rows and of [`SIGNED_OVER_THEIR_SCRIPT`]:
/// a multisig signer's four chunks (520, 147, 520, 377) and an `OP_CHECKPQSIG` spend's
/// `<520> <147> <2> <520> <377> <2>`.
fn accepted_pairs(spends: &[serde_json::Value]) -> Vec<Signed> {
    let mut out = Vec::new();
    for row in spends.iter().filter(|r| {
        text(r, "result") == "OK" || SIGNED_OVER_THEIR_SCRIPT.contains(&text(r, "name"))
    }) {
        let script_sig = hx(row, "scriptSig");
        let Some(items) = pushes(&script_sig) else {
            continue;
        };
        let lens: Vec<usize> = items.iter().map(Vec::len).collect();
        let message = message_of(row);
        // the scriptCodes of the row: the output, a P2SH redeem script, the scriptSig itself
        let mut codes = alloc::vec![hx(row, "scriptPubKey"), script_sig.clone()];
        codes.extend(items.last().cloned());
        let mut i = 0;
        while i + 4 <= items.len() {
            let pair = if lens[i..i + 4] == CHUNK_SIZES {
                Some((i + 2, i + 3, 4))
            } else if i + 6 <= items.len()
                && lens[i..i + 6] == [520, 147, 1, 520, 377, 1]
                && items[i + 2] == [2]
                && items[i + 5] == [2]
            {
                Some((i + 3, i + 4, 6))
            } else {
                None
            };
            match pair {
                Some((pa, pb, step)) => {
                    let sig = [items[i].as_slice(), items[i + 1].as_slice()].concat();
                    assert_eq!(sig.last(), Some(&1), "{}", text(row, "name"));
                    out.push(Signed {
                        message: message.clone(),
                        codes: codes.clone(),
                        pk: [items[pa].as_slice(), items[pb].as_slice()].concat(),
                        sig: sig[..sig.len() - 1].to_vec(),
                    });
                    i += step;
                }
                None => i += 1,
            }
        }
    }
    out
}

fn message_of(row: &serde_json::Value) -> Message {
    Message {
        tx: hx(row, "tx"),
        n_in: number(row, "nIn"),
        amount: number(row, "amount"),
        branch_id: text(row, "branchId").to_string(),
    }
}

/// A verifier on one row's message: it accepts what the accepted rows signed for it.
struct RowChecker<'a> {
    message: Message,
    signed: &'a [Signed],
    calls: RefCell<u32>,
}

impl SignatureChecker for RowChecker<'_> {
    fn check_sig(&self, _: &signature::Decoded, _: &[u8], _: &script::Code) -> bool {
        false
    }
    fn check_lock_time(&self, _: i64) -> bool {
        false
    }
    fn check_pq_sig(
        &self,
        scheme: u8,
        sig: &[u8],
        hash_type: &signature::HashType,
        pub_key: &[u8],
        script_code: &script::Code,
    ) -> bool {
        *self.calls.borrow_mut() += 1;
        scheme == pq::SCHEME_FN_DSA_512
            && hash_type.raw_bits() == 1
            && self.signed.iter().any(|s| {
                s.message == self.message
                    && s.pk == pub_key
                    && s.sig == sig
                    && s.codes.contains(&script_code.0)
            })
    }
}

/// Every row of `pq_multisig_spends.json` gives ycash6's result and error.
#[test]
fn spend_vectors() {
    let doc = json(SPENDS);
    let spends = rows(&doc, "spends");
    assert_eq!(spends.len(), 104);
    let signed = accepted_pairs(spends);
    assert_eq!(signed.len(), 50, "the Falcon pairs of the accepted rows");
    let mut failures = Vec::new();
    for row in spends {
        let name = text(row, "name");
        let flags = row["flags"]
            .as_array()
            .expect("flags")
            .iter()
            .fold(Flags::empty(), |f, n| f | flag(n.as_str().unwrap()));
        let checker = RowChecker {
            message: message_of(row),
            signed: &signed,
            calls: RefCell::new(0),
        };
        let got = result_name(
            script::Raw::from_raw_parts(hx(row, "scriptSig"), hx(row, "scriptPubKey"))
                .eval(flags, &checker)
                .map_err(|(_, e)| e),
        );
        if got != text(row, "result") {
            failures.push(alloc::format!(
                "{name}: got {got}, want {}",
                text(row, "result")
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- the counts of verifications ------------------------------------------------------------

/// A checker that counts its calls and answers `ok` to each.
struct Counting {
    ok: bool,
    calls: RefCell<u32>,
}

impl SignatureChecker for Counting {
    fn check_sig(&self, _: &signature::Decoded, _: &[u8], _: &script::Code) -> bool {
        false
    }
    fn check_lock_time(&self, _: i64) -> bool {
        false
    }
    fn check_pq_sig(
        &self,
        _: u8,
        _: &[u8],
        _: &signature::HashType,
        _: &[u8],
        _: &script::Code,
    ) -> bool {
        *self.calls.borrow_mut() += 1;
        self.ok
    }
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut out = match data.len() {
        len @ 0..=0x4b => alloc::vec![u8::try_from(len).unwrap()],
        len @ 0x4c..=0xff => alloc::vec![0x4c, u8::try_from(len).unwrap()],
        len => [&[0x4d][..], &u16::try_from(len).unwrap().to_le_bytes()].concat(),
    };
    out.extend_from_slice(data);
    out
}

/// A 2-of-3 of three made-up keys: the policy, the output, and the scriptSig of signers 1 and
/// 3, whose signatures carry `SIGHASH_ALL`.
fn two_of_three() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let keys: Vec<Vec<u8>> = (1..=3u8).map(|b| alloc::vec![b; 897]).collect();
    let mut hashes: Vec<([u8; 32], usize)> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (pq::key_hash(2, k), i))
        .collect();
    hashes.sort();
    let mut policy = alloc::vec![2u8, 3];
    for (h, _) in &hashes {
        policy.extend_from_slice(h);
    }
    let output = [&[0x20][..], &policy_hash(&policy), &[0x52, 0xc3]].concat();
    let mut script_sig = Vec::new();
    for (_, i) in [hashes[0], hashes[2]] {
        let mut sig = alloc::vec![0x5a; 666];
        sig.push(1);
        script_sig.extend(push(&sig[..520]));
        script_sig.extend(push(&sig[520..]));
        script_sig.extend(push(&keys[i][..520]));
        script_sig.extend(push(&keys[i][520..]));
    }
    script_sig.extend(push(&policy));
    (policy, output, script_sig)
}

/// A bad first signature costs one verification, a good spend `k`, and a policy or hash error
/// none (ycash6 `pq_multisig_tests.cpp`, the counting checker).
#[test]
fn verifications_are_counted() {
    let flags = Flags::P2SH | Flags::Pq | Flags::PqFalcon;
    let (policy, output, script_sig) = two_of_three();
    let run = |sig: &[u8], spk: &[u8], ok: bool| {
        let checker = Counting {
            ok,
            calls: RefCell::new(0),
        };
        let r = script::Raw::from_raw_parts(sig.to_vec(), spk.to_vec())
            .eval(flags, &checker)
            .map_err(|(_, e)| e);
        (result_name(r), *checker.calls.borrow())
    };
    assert_eq!(run(&script_sig, &output, true), ("OK".into(), 2));
    assert_eq!(
        run(&script_sig, &output, false),
        ("PQ_MULTISIG_SIG".into(), 1)
    );
    // another output: the hash does not match
    let mut other = output.clone();
    other[5] ^= 1;
    assert_eq!(
        run(&script_sig, &other, true),
        ("PQ_MULTISIG_HASH".into(), 0)
    );
    // k = 4 > n: the policy is malformed, also where its hash matches
    let mut bad = policy.clone();
    bad[0] = 4;
    let bad_output = [&[0x20][..], &policy_hash(&bad), &[0x52, 0xc3]].concat();
    let mut bad_sig = script_sig[..script_sig.len() - push(&policy).len()].to_vec();
    bad_sig.extend(push(&bad));
    assert_eq!(
        run(&bad_sig, &bad_output, true),
        ("PQ_MULTISIG_POLICY".into(), 0)
    );
}

/// After a good spend the stack is the one item `0x01`: the `3 + 4k` items are gone.
#[test]
fn a_good_spend_leaves_true() {
    let (_, output, script_sig) = two_of_three();
    let checker = Counting {
        ok: true,
        calls: RefCell::new(0),
    };
    let flags = Flags::P2SH | Flags::Pq | Flags::PqFalcon | Flags::CleanStack;
    assert_eq!(
        script::Raw::from_raw_parts(script_sig, output)
            .eval(flags, &checker)
            .map_err(|(_, e)| e),
        Ok(true)
    );
}

/// The policy edges: the shortest one, the largest `n`, `k = n`, and one hash pair out of order.
#[test]
fn policy_edges() {
    let policy = |k: u8, hashes: &[u8]| {
        let mut p = alloc::vec![k, u8::try_from(hashes.len()).unwrap()];
        for b in hashes {
            p.extend_from_slice(&[*b; 32]);
        }
        p
    };
    assert!(parse_policy(&policy(1, &[1])).is_some());
    let sixteen: Vec<u8> = (1..=16).collect();
    assert!(parse_policy(&policy(16, &sixteen)).is_some());
    assert!(parse_policy(&policy(17, &sixteen)).is_none());
    // descending, and one hash twice
    assert!(parse_policy(&policy(1, &[2, 1])).is_none());
    assert!(parse_policy(&policy(1, &[1, 1])).is_none());
    // hashes that differ only in their last byte are ascending
    let mut q = policy(1, &[1, 1]);
    q[2 + 63] = 2;
    assert!(parse_policy(&q).is_some());
}

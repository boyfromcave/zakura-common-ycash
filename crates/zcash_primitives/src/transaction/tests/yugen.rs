//! Ycash Yugen transactions against ycash6's shared vectors (kogany Yugen M5 plan, Y1 and YV):
//! the Yugen-group v4 encoding round trip, the txid without proofs, `hashYugen`, and the ZIP-243
//! signature hash extended by `hashYugen` for every hash type of every transparent input.

use alloc::{string::String, vec::Vec};

use serde_json::Value;
use sha2::{Digest, Sha256};

const TRANSACTIONS: &str = include_str!("../../../testdata/yugen/transactions.json");
const PIN: &str = include_str!("../../../testdata/yugen/PIN");

/// The vector file is the pinned ycash6 file, byte for byte.
#[test]
fn yugen_vectors_match_pin() {
    let want = PIN
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let sha = fields.next()?;
            (fields.next()? == "transactions.json").then_some(sha)
        })
        .expect("the PIN names transactions.json");
    assert_eq!(hex::encode(Sha256::digest(TRANSACTIONS.as_bytes())), want);
}

fn vectors() -> Value {
    serde_json::from_str(TRANSACTIONS).expect("valid JSON")
}

fn transactions(vectors: &Value) -> &[Value] {
    let transactions = vectors["transactions"].as_array().expect("transactions");
    assert!(!transactions.is_empty());
    transactions
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn name(t: &Value) -> String {
    t["name"].as_str().expect("name").into()
}

/// Without `ycash` the fork is upstream's: the Yugen version group is an unknown format.
#[cfg(not(feature = "ycash"))]
#[test]
fn yugen_group_is_unknown_without_ycash() {
    use zcash_protocol::consensus::BranchId;

    use crate::transaction::{Transaction, TransactionData};

    let vectors = vectors();
    for t in transactions(&vectors) {
        let encoding = bytes(&t["encoding"]);
        assert!(
            Transaction::read(&encoding[..], BranchId::Yugen).is_err(),
            "{}",
            name(t)
        );
        assert!(TransactionData::read(&encoding[..], BranchId::Yugen).is_err());
    }
}

#[cfg(feature = "ycash")]
mod ycash {
    use alloc::vec::Vec;
    use core::ops::Deref;

    use ::transparent::{address::Script, sighash::SighashType};
    use zcash_protocol::{consensus::BranchId, constants::YUGEN_VERSION_GROUP_ID, value::Zatoshis};
    use zcash_script::script;

    use super::{bytes, name, transactions, vectors};
    use crate::transaction::{
        Transaction, TransactionData, TxVersion, sighash::SignableInput,
        sighash_v4::v4_signature_hash,
    };

    fn read(encoding: &[u8]) -> Transaction {
        Transaction::read(encoding, BranchId::Yugen).expect("a Yugen transaction parses")
    }

    /// Display-order hex (ycashd `uint256::GetHex`) of internal-order bytes.
    fn display_hex(internal: &[u8; 32]) -> alloc::string::String {
        let mut reversed = *internal;
        reversed.reverse();
        hex::encode(reversed)
    }

    /// Encoding, field, txid and `hashYugen` of every vector transaction.
    #[test]
    fn yugen_transactions_round_trip() {
        let vectors = vectors();
        assert_eq!(
            vectors["transactions"][0]["branch_id"].as_u64(),
            Some(u64::from(u32::from(BranchId::Yugen)))
        );
        for t in transactions(&vectors) {
            let encoding = bytes(&t["encoding"]);
            assert_eq!(&encoding[4..8], &YUGEN_VERSION_GROUP_ID.to_le_bytes());
            let tx = read(&encoding);
            assert_eq!(tx.version(), TxVersion::V4, "{}", name(t));
            let field = tx.yugen().expect("the Yugen field");
            assert_eq!(
                field.proof_a.len() as u64,
                t["proof_a_len"].as_u64().unwrap()
            );
            assert_eq!(
                field.proof_b.len() as u64,
                t["proof_b_len"].as_u64().unwrap()
            );
            assert_eq!(hex::encode(field.hash_yugen().as_bytes()), t["hash_yugen"]);
            assert_eq!(display_hex(tx.txid().as_ref()), t["txid"], "{}", name(t));

            let mut written = Vec::new();
            tx.write(&mut written).unwrap();
            assert_eq!(written, encoding, "{}", name(t));

            // freeze() of the same data gives the same txid.
            let refrozen = tx.into_data().freeze().unwrap();
            assert_eq!(display_hex(refrozen.txid().as_ref()), t["txid"]);
        }
    }

    /// [`TransactionData::read`] reads a Yugen transaction exactly as [`Transaction::read`]
    /// does, only without the txid: the same field, bytes, txid and signature hash, and the same
    /// refusal of an encoding cut short anywhere.
    #[test]
    fn yugen_data_without_the_txid_parses_the_same_transaction() {
        let vectors = vectors();
        for t in transactions(&vectors) {
            let encoding = bytes(&t["encoding"]);
            let full = read(&encoding);
            let mut reader = &encoding[..];
            let data = TransactionData::read(&mut reader, BranchId::Yugen).unwrap();
            assert!(reader.is_empty(), "{}", name(t));
            assert_eq!(data.yugen(), full.yugen(), "{}", name(t));
            assert_eq!(
                v4_signature_hash(&data, &SignableInput::Shielded),
                v4_signature_hash(full.deref(), &SignableInput::Shielded)
            );

            let frozen = data.freeze().unwrap();
            assert_eq!(display_hex(frozen.txid().as_ref()), t["txid"]);
            let mut written = Vec::new();
            frozen.write(&mut written).unwrap();
            assert_eq!(written, encoding, "{}", name(t));

            let step = encoding.len() / 64 + 1;
            for end in (0..encoding.len())
                .step_by(step)
                .chain([encoding.len() - 1])
            {
                let cut = &encoding[..end];
                assert!(TransactionData::read(cut, BranchId::Yugen).is_err());
                assert!(Transaction::read(cut, BranchId::Yugen).is_err());
            }
        }
    }

    /// The txid and the signature hash never cover the proofs (ycashd decision N-D7); the
    /// transfer is committed.
    #[test]
    fn yugen_txid_and_sighash_exclude_proofs() {
        let vectors = vectors();
        for t in transactions(&vectors) {
            let tx = read(&bytes(&t["encoding"]));
            let txid = tx.txid();
            let sighash = v4_signature_hash(tx.deref(), &SignableInput::Shielded);
            let mut field = tx.yugen().unwrap().clone();

            let mut other = field.clone();
            other.proof_a = vec![0x5a; other.proof_a.len() + 7];
            other.proof_b.clear();
            let reproved = tx.into_data().with_yugen(Some(other)).freeze().unwrap();
            assert_eq!(reproved.txid(), txid, "{}", name(t));
            assert_eq!(
                v4_signature_hash(reproved.deref(), &SignableInput::Shielded),
                sighash
            );

            field.transfer.push(0);
            let changed = reproved
                .into_data()
                .with_yugen(Some(field))
                .freeze()
                .unwrap();
            assert_ne!(changed.txid(), txid);
            assert_ne!(
                v4_signature_hash(changed.deref(), &SignableInput::Shielded),
                sighash
            );
        }
    }

    /// ZIP-243 + `hashYugen` under branch 0x59474e30: the not-an-input digest and every hash type
    /// of every transparent input, as ycashd `SignatureHash` computes them.
    #[test]
    fn yugen_sighash_vectors() {
        let vectors = vectors();
        let mut transparent_checked = 0;
        for t in transactions(&vectors) {
            assert_eq!(
                t["branch_id"].as_u64(),
                Some(u64::from(u32::from(BranchId::Yugen)))
            );
            let tx = read(&bytes(&t["encoding"]));
            let spent = t["spent_outputs"].as_array().unwrap();
            let scripts: Vec<Script> = spent
                .iter()
                .map(|output| Script(script::Code(bytes(&output["script"]))))
                .collect();
            for case in t["sighashes"].as_array().unwrap() {
                let hash_type = u8::try_from(case["hash_type"].as_u64().unwrap()).unwrap();
                let input = if case["input"] == "not_an_input" {
                    assert_eq!(hash_type, 1);
                    SignableInput::Shielded
                } else {
                    let index = usize::try_from(case["input"].as_u64().unwrap()).unwrap();
                    let script = &scripts[index];
                    let amount =
                        Zatoshis::from_nonnegative_i64(spent[index]["amount"].as_i64().unwrap())
                            .unwrap();
                    transparent_checked += 1;
                    SignableInput::Transparent(
                        ::transparent::sighash::SignableInput::from_parts(
                            tx.transparent_bundle().unwrap(),
                            SighashType::parse(hash_type).unwrap(),
                            index,
                            script,
                            script,
                            amount,
                        )
                        .unwrap(),
                    )
                };
                let want = bytes(&case["sighash"]);
                assert_eq!(
                    v4_signature_hash(tx.deref(), &input).as_bytes(),
                    &want[..],
                    "{} {} {}",
                    name(t),
                    case["input"],
                    hash_type
                );
            }
        }
        assert!(
            transparent_checked > 0,
            "the vectors sign transparent inputs"
        );
    }

    /// The Yugen group needs `nVersion` 4, as ycashd's `isYugenV4`; a Yugen field serializes only
    /// in a v4 transaction.
    #[test]
    fn yugen_group_needs_version_4() {
        let vectors = vectors();
        let t = &transactions(&vectors)[0];
        let mut encoding = bytes(&t["encoding"]);
        encoding[0] = 5;
        assert!(Transaction::read(&encoding[..], BranchId::Yugen).is_err());

        let v3 = crate::transaction::TransactionData::<crate::transaction::Authorized>::from_parts(
            TxVersion::V3,
            BranchId::Overwinter,
            0,
            0u32.into(),
            None,
            None,
            None,
            None,
        )
        .with_yugen(Some(crate::transaction::yugen::YugenField::default()));
        assert!(v3.freeze().is_err());
    }
}

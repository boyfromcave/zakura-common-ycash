//! Ycash Yugen transactions (`ycash` feature): the v4 layout under the Yugen version group,
//! followed by the Yugen field.
//!
//! The reference is ycashd's (ycash6 `upgrade/yugen`): `YugenField` and the `isYugenV4`
//! serialization in `src/primitives/transaction.h`, the txid in `CTransaction::UpdateHash`
//! (`src/primitives/transaction.cpp`), and `hashYugen` in `SignatureHash`
//! (`src/script/interpreter.cpp`). A Yugen transaction is `nVersion` 4 with `fOverwintered`
//! under [`YUGEN_VERSION_GROUP_ID`]; everything up to the Sapling binding signature is a v4
//! transaction's, and the Yugen field serializes last. Whether the transaction is valid at a
//! height (only under [`BranchId::Yugen`], with no Sprout or Sapling parts) is the node's rule,
//! not the parser's, exactly as in ycashd.
//!
//! [`BranchId::Yugen`]: zcash_protocol::consensus::BranchId::Yugen

use alloc::vec::Vec;
use blake2b_simd::{Hash as Blake2bHash, Params as Blake2bParams};
use corez::io::{self, Read, Write};

use ::transparent::util::sha256d::HashWriter;
use zcash_protocol::{
    TxId,
    constants::{V4_TX_VERSION, YUGEN_VERSION_GROUP_ID},
    encoding::{CompactSize, Vector},
};

use super::{Authorized, Transaction, TxVersion};
use crate::encoding::{ReadBytesExt, WriteBytesExt};

/// `hashYugen`'s BLAKE2b personalization (ycashd `YUGEN_TX_HASH_PERSONALIZATION`).
const YUGEN_TX_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashYugenTxHash";

/// The Yugen field of a Yugen transaction (ycashd `YugenField`): the transfer encoding (a leaf
/// transfer, or a bundle's encoding, yugen-spec §7.1 and §15.1) and the two inline wallet
/// proofs, each a CompactSize-prefixed byte string. A bundle carries both proof fields empty.
///
/// The txid and the signature hash cover `transfer` and never the proofs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YugenField {
    /// The transfer bytes (ycashd `yugen.transfer`).
    pub transfer: Vec<u8>,
    /// The System A proof (ycashd `yugen.proofA`).
    pub proof_a: Vec<u8>,
    /// The System B proof (ycashd `yugen.proofB`).
    pub proof_b: Vec<u8>,
}

impl YugenField {
    /// Reads the field as ycashd serializes it: three CompactSize-prefixed byte vectors.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(YugenField {
            transfer: Vector::read_bytes(&mut reader)?,
            proof_a: Vector::read_bytes(&mut reader)?,
            proof_b: Vector::read_bytes(&mut reader)?,
        })
    }

    /// Writes the field as ycashd serializes it.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        for bytes in [&self.transfer, &self.proof_a, &self.proof_b] {
            CompactSize::write(&mut writer, bytes.len())?;
            writer.write_all(bytes)?;
        }
        Ok(())
    }

    /// `hashYugen`: BLAKE2b-256 of the transfer bytes (no length prefix) under
    /// `"ZcashYugenTxHash"`, which the Yugen signature hash inserts after the Sapling value
    /// balance and before the hash type.
    pub fn hash_yugen(&self) -> Blake2bHash {
        Blake2bParams::new()
            .hash_length(32)
            .personal(YUGEN_TX_HASH_PERSONALIZATION)
            .hash(&self.transfer)
    }

    /// The serialized size of the two proof fields (their CompactSize prefixes included).
    fn proofs_size(&self) -> usize {
        [&self.proof_a, &self.proof_b]
            .iter()
            .map(|proof| compact_size_len(proof.len()) + proof.len())
            .sum()
    }
}

/// The length of a CompactSize encoding of `n`.
fn compact_size_len(n: usize) -> usize {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Reads the transaction header and, if overwintered, the version group, recognising the Yugen
/// group: `(TxVersion::V4, true)` for `nVersion` 4 under [`YUGEN_VERSION_GROUP_ID`], otherwise
/// what [`TxVersion::read`] reads from the same bytes, and `false`. Any other `nVersion` under
/// the Yugen group is an unknown format, as in ycashd.
pub(super) fn read_version<R: Read>(mut reader: R) -> io::Result<(TxVersion, bool)> {
    let header = reader.read_u32_le()?;
    let overwintered = (header >> 31) == 1;
    if !overwintered {
        return Ok((TxVersion::read(&header.to_le_bytes()[..])?, false));
    }
    let group = reader.read_u32_le()?;
    if (header & 0x7FFF_FFFF) == V4_TX_VERSION && group == YUGEN_VERSION_GROUP_ID {
        return Ok((TxVersion::V4, true));
    }
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&header.to_le_bytes());
    bytes[4..].copy_from_slice(&group.to_le_bytes());
    Ok((TxVersion::read(&bytes[..])?, false))
}

/// Writes the header and version group: the Yugen group for a transaction carrying the Yugen
/// field (which must be a v4 transaction), otherwise the version's own.
pub(super) fn write_version<W: Write>(
    version: TxVersion,
    field: Option<&YugenField>,
    mut writer: W,
) -> io::Result<()> {
    match (field, version) {
        (None, _) => version.write(writer),
        (Some(_), TxVersion::V4) => {
            writer.write_u32_le(version.header())?;
            writer.write_u32_le(YUGEN_VERSION_GROUP_ID)
        }
        (Some(_), _) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a Yugen field can only be serialized in a v4 transaction",
        )),
    }
}

/// The version group the v4 signature hash commits to.
pub(super) fn version_group_id(version: TxVersion, field: Option<&YugenField>) -> u32 {
    match field {
        Some(_) => YUGEN_VERSION_GROUP_ID,
        None => version.version_group_id(),
    }
}

/// The txid of a Yugen transaction (ycashd `CTransaction::UpdateHash`, decision N-D7): SHA-256d
/// of its serialization with both proof fields empty, so a re-encoded or re-randomised proof
/// never changes it.
pub(super) fn txid(tx: &Transaction, field: &YugenField) -> io::Result<TxId> {
    let mut bytes = Vec::new();
    tx.write_v4(&mut bytes)?;
    let end = bytes
        .len()
        .checked_sub(field.proofs_size())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Yugen field longer than its transaction",
            )
        })?;
    let mut writer = HashWriter::default();
    writer.write_all(&bytes[..end])?;
    writer.write_all(&[0, 0])?;
    Ok(TxId::from_bytes(writer.into_hash().into()))
}

/// Finishes reading a Yugen transaction after its header: the v4 fields, then the Yugen field;
/// the txid is [`txid`]'s.
pub(super) fn read<R: Read>(
    mut reader: R,
    consensus_branch_id: zcash_protocol::consensus::BranchId,
) -> io::Result<Transaction> {
    let v4 = Transaction::read_v4(
        ::transparent::util::sha256d::HashReader::new(&mut reader),
        TxVersion::V4,
        consensus_branch_id,
    )?;
    let field = YugenField::read(&mut reader)?;
    let mut data: super::TransactionData<Authorized> = v4.into_data();
    data.yugen = Some(field);
    Transaction::from_data_v4(data)
}

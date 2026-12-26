//! `OP_CHECKPQMULTISIG` (0xc3), the Falcon k-of-n multisig opcode of the PQREADY upgrade.
//!
//! The rules are section 3 of `docs/plans/yellowback-pq-multisig-spec.md` in the workspace
//! repository; this is ycash6 `src/script/pqmultisig.cpp` (`ParsePQMultisigPolicy`,
//! `PQMultisigPolicyHash`, `EvalPQMultisig`) and the opcode's case in its `EvalScript`. The
//! output is `20 <policyHash:32> 52 c3`; the scriptSig holds, for each of the `k` signers in
//! ascending key order, `<sig a:520> <sig b:147> <pk a:520> <pk b:377>`, then the policy.
//!
//! Without [`Flags::Pq`] the opcode is a bad opcode, as upstream (the dispatch in
//! [`crate::vault`]).

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{
    interpreter::{Error, Flags, SignatureChecker, State},
    script, signature,
    vault::pq,
};

/// The most keys a policy holds: `(520 - 2) / 32` (ycash6 `MAX_PQ_MULTISIG_KEYS`).
pub const MAX_PQ_MULTISIG_KEYS: usize = 16;

/// The policy sigops of one `OP_CHECKPQMULTISIG` in a script, `20 x 16`: as many verifications
/// as a policy has keys at most (ycash6 `PQMultisigOpcodeSigOps`). Policy, never consensus.
// MAX_PQ_MULTISIG_KEYS is 16: the cast cannot truncate.
pub const SIGOP_COST: u32 = pq::SIGOP_COST * MAX_PQ_MULTISIG_KEYS as u32;

/// The domain tag of the policy hash; the scheme byte 0x02 follows it.
pub const POLICY_TAG: &[u8; 16] = b"YcashPQMultisig1";

/// A signer's stack items, deepest first: the signature with its hash type (667 bytes) and the
/// key (897), each cut at 520.
pub const CHUNK_SIZES: [usize; 4] = [520, 147, 520, 377];

/// The one hash type a multisig signature may carry.
const SIGHASH_ALL: u8 = 0x01;

/// A well-formed policy, `k || n || keyHash_1 .. keyHash_n`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The number of signers a spend needs, `1 <= k <= n`.
    pub k: usize,
    /// The `n` key hashes, strictly ascending as unsigned bytes, each [`pq::key_hash`] of a
    /// Falcon key.
    pub key_hashes: Vec<[u8; pq::KEYHASH_SIZE]>,
}

/// The policy in `policy`, or `None` if it is not well formed: at least 34 bytes,
/// `1 <= n <= 16`, `1 <= k <= n`, exactly `2 + 32n` bytes, hashes strictly ascending.
pub fn parse_policy(policy: &[u8]) -> Option<Policy> {
    const HASH: usize = pq::KEYHASH_SIZE;
    if policy.len() < 2 + HASH {
        return None;
    }
    let (k, n) = (usize::from(policy[0]), usize::from(policy[1]));
    if !(1..=MAX_PQ_MULTISIG_KEYS).contains(&n) || !(1..=n).contains(&k) {
        return None;
    }
    if policy.len() != 2 + HASH * n {
        return None;
    }
    let mut key_hashes: Vec<[u8; HASH]> = Vec::with_capacity(n);
    for hash in policy[2..].as_chunks::<HASH>().0 {
        // Byte arrays compare as unsigned bytes in order, as ycash6's uint256 operator<.
        if key_hashes.last().is_some_and(|last| last >= hash) {
            return None;
        }
        key_hashes.push(*hash);
    }
    Some(Policy { k, key_hashes })
}

/// `SHA256("YcashPQMultisig1" || 0x02 || policy)`, the hash in the output. Does not test the
/// policy.
pub fn policy_hash(policy: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(POLICY_TAG);
    h.update([pq::SCHEME_FN_DSA_512]);
    h.update(policy);
    h.finalize().into()
}

/// Evaluates an executed `OP_CHECKPQMULTISIG`, which the caller decoded under [`Flags::Pq`]
/// (step 0). `script` is the script being evaluated, the scriptCode of every signature. Every
/// failure is an error: the opcode never pushes false.
///
/// The order of the steps is consensus: it decides which error a spend with two faults has.
/// The numbers are the specification's (section 3.3).
pub(crate) fn eval(
    flags: Flags,
    script: &script::Code,
    checker: &dyn SignatureChecker,
    state: &mut State,
) -> Result<(), Error> {
    // 1. The counter OP_CHECKPQSIG raises: at most one of the two per script evaluation.
    state.pq_sig_count = state.pq_sig_count.saturating_add(1);
    if state.pq_sig_count > 1 {
        return Err(Error::PqCount);
    }
    let stack = &mut state.stack;

    // 2. (chunks of k signers) policy policyHash scheme
    stack.check_len(3)?;

    // 3. Falcon only.
    if stack.rget(0)?.as_slice() != [pq::SCHEME_FN_DSA_512] || !flags.contains(Flags::PqFalcon) {
        return Err(Error::PqScheme);
    }

    // 4.
    let hash = <[u8; 32]>::try_from(stack.rget(1)?.as_slice()).map_err(|_| Error::PqSize)?;

    // 5, 6.
    let policy_item = stack.rget(2)?;
    let policy = parse_policy(policy_item).ok_or(Error::PqMultisigPolicy)?;
    if policy_hash(policy_item) != hash {
        return Err(Error::PqMultisigHash);
    }

    // 7. `chunk(i)` is the i-th chunk from the deepest, i < n_chunks.
    let n_chunks = CHUNK_SIZES.len() * policy.k;
    stack.check_len(3 + n_chunks)?;
    let chunk = |i: usize| stack.rget(3 + n_chunks - 1 - i);

    // 8. All signers' chunks before any hash type.
    for i in 0..n_chunks {
        if chunk(i)?.len() != CHUNK_SIZES[i % CHUNK_SIZES.len()] {
            return Err(Error::PqChunk);
        }
    }

    // 9. SIGHASH_ALL only, whatever the flags say.
    for j in 0..policy.k {
        if chunk(CHUNK_SIZES.len() * j + 1)?.last() != Some(&SIGHASH_ALL) {
            return Err(Error::SignatureEncoding(signature::Error::SigHashType(
                None,
            )));
        }
    }
    let hash_type = signature::HashType::from_bits(i32::from(SIGHASH_ALL), true)
        .map_err(|e| Error::SignatureEncoding(signature::Error::from(e)))?;

    // 10. One signer at a time, the first failure ends it. `next` is the first policy position a
    //     signer may still have: it keeps the signers in ascending order, so no key counts twice.
    let mut next = 0;
    for j in 0..policy.k {
        let base = CHUNK_SIZES.len() * j;
        let pub_key = [chunk(base + 2)?.as_slice(), chunk(base + 3)?.as_slice()].concat();
        let key_hash = pq::key_hash(pq::SCHEME_FN_DSA_512, &pub_key);
        next = next
            + policy.key_hashes[next..]
                .iter()
                .position(|h| *h == key_hash)
                .ok_or(Error::PqMultisigKey)?
            + 1;
        let sig = [chunk(base)?.as_slice(), chunk(base + 1)?.as_slice()].concat();
        let (_, bare_sig) = sig.split_last().ok_or(Error::PqChunk)?;
        if !checker.check_pq_sig(
            pq::SCHEME_FN_DSA_512,
            bare_sig,
            &hash_type,
            &pub_key,
            script,
        ) {
            return Err(Error::PqMultisigSig);
        }
    }

    // 11.
    for _ in 0..3 + n_chunks {
        stack.pop()?;
    }
    stack.push(alloc::vec![1]);
    Ok(())
}

#[cfg(test)]
mod tests;

//! No two script flags share a bit, and bits 10 to 14 belong to Ycash. An upstream name on one of
//! them would turn an upstream rule on, or a Ycash rule off, wherever the other flag is set.

use alloc::vec::Vec;

use bitflags::Flags as _;

use crate::interpreter::Flags;

/// The only names that may use bits 10 to 14. Bit 14 is reserved (ycash6
/// `SCRIPT_VERIFY_PQ_BONSAI`) and has no name yet.
const YCASH_BITS: [(u32, Option<&str>); 5] = [
    (10, Some("CHECKSEQUENCEVERIFY")),
    (11, Some("Vault")),
    (12, Some("PqFalcon")),
    (13, Some("Pq")),
    (14, None),
];

/// Every name in `Flags` with its value, a second name of one bit included (`iter_names` would
/// leave it out).
fn names() -> Vec<(&'static str, u32)> {
    Flags::FLAGS
        .iter()
        .map(|flag| (flag.name(), flag.value().bits()))
        .collect()
}

#[test]
fn sync_guard_no_two_flags_share_a_bit() {
    let names = names();
    assert!(names.len() >= 13);
    let mut used = 0;
    for (name, bits) in &names {
        assert_eq!(bits.count_ones(), 1, "{name} is one bit");
        assert_eq!(used & bits, 0, "{name} shares its bit: {names:?}");
        used |= bits;
    }
}

#[test]
fn sync_guard_bits_10_to_14_are_ycash_flags() {
    let names = names();
    for (bit, expected) in YCASH_BITS {
        let found: Vec<_> = names
            .iter()
            .filter(|(_, bits)| bits & (1 << bit) != 0)
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(found, Vec::from_iter(expected), "bit {bit}");
    }
}

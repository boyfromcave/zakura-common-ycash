//! `OP_CHECKPQMULTISIG` (0xc3), the Falcon multisig opcode of the PQREADY upgrade.
//!
//! Not implemented yet: executed, it is a bad opcode, as without [`Flags::Pq`].

use crate::{
    interpreter::{Error, Flags, SignatureChecker, State},
    script,
};

/// The policy sigops of one `OP_CHECKPQMULTISIG`. 0 while the opcode is not implemented.
pub(crate) const SIGOP_COST: u32 = 0;

/// Evaluates an executed `OP_CHECKPQMULTISIG`.
pub(crate) fn eval(
    _flags: Flags,
    _script: &script::Code,
    _checker: &dyn SignatureChecker,
    _state: &mut State,
) -> Result<(), Error> {
    Err(Error::BadOpcode)
}

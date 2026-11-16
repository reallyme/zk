// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::brillig::{HeapVector, MemoryAddress, Opcode};
use acvm::FieldElement;

use crate::error::{WitnessError, WitnessErrorReason};

use super::budget::bounded_sum;

// The pinned witness fixtures use 42 slots at peak. Reserve room for
// other witness-dependent paths while bounding each copy and memory write.
pub(super) const MAX_BRILLIG_SLOTS: usize = 512;
// This stack contains return addresses, separate from Brillig field memory.
pub(super) const MAX_BRILLIG_CALL_DEPTH: usize = 64;
// In addition to the VM stack, a failed step can hold three traces with the
// current instruction appended: the VM status, its clone, and ACVM locations.
// CalldataCopy materializes one slice alongside calldata and VM memory.
pub(super) const BRILLIG_STORAGE_UNITS: usize =
    3 * MAX_BRILLIG_SLOTS + MAX_BRILLIG_CALL_DEPTH + 3 * (MAX_BRILLIG_CALL_DEPTH + 1);
const STACK_POINTER: MemoryAddress = MemoryAddress::Direct(0);

#[derive(Default)]
pub(super) struct BrilligMemory {
    stack_pointer: u32,
    call_depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StackPointerWrite {
    Unchanged,
    Direct,
}

#[derive(Clone, Copy)]
enum CallStackChange {
    Push,
    Pop,
}

impl BrilligMemory {
    pub(super) fn preflight(
        &mut self,
        opcode: &Opcode<FieldElement>,
        initialized_slots: usize,
        read_u32: impl Fn(usize) -> Option<u32>,
    ) -> Result<StackPointerWrite, WitnessError> {
        let destination = match opcode {
            Opcode::BinaryFieldOp {
                lhs,
                rhs,
                destination,
                ..
            }
            | Opcode::BinaryIntOp {
                lhs,
                rhs,
                destination,
                ..
            } => {
                self.slots(&[*lhs, *rhs])?;
                *destination
            }
            Opcode::Cast {
                source,
                destination,
                ..
            }
            | Opcode::Mov {
                source,
                destination,
            }
            | Opcode::Not {
                source,
                destination,
                ..
            } => {
                self.slots(&[*source])?;
                *destination
            }
            Opcode::ConditionalMov {
                source_a,
                source_b,
                condition,
                destination,
            } => {
                self.slots(&[*source_a, *source_b, *condition])?;
                *destination
            }
            Opcode::Const { destination, .. } => *destination,
            Opcode::IndirectConst {
                destination_pointer,
                ..
            } => self.pointer(*destination_pointer, &read_u32)?,
            Opcode::Store {
                destination_pointer,
                source,
            } => {
                self.slots(&[*source])?;
                self.pointer(*destination_pointer, &read_u32)?
            }
            Opcode::Load {
                destination,
                source_pointer,
            } => {
                let source = self.pointer(*source_pointer, &read_u32)?;
                self.slots(&[source])?;
                *destination
            }
            Opcode::CalldataCopy {
                destination_address,
                size_address,
                offset_address,
            } => {
                let count = self.size(*size_address, &read_u32)?;
                let offset = self.size(*offset_address, &read_u32)?;
                bounded_sum(offset, count, MAX_BRILLIG_SLOTS)?;
                // Even an empty copy can extend memory to the destination.
                self.span(*destination_address, count)?;
                return Ok(StackPointerWrite::Unchanged);
            }
            Opcode::Stop { return_data }
            | Opcode::Trap {
                revert_data: return_data,
            } => {
                self.read_payload(*return_data, initialized_slots, &read_u32)?;
                return Ok(StackPointerWrite::Unchanged);
            }
            Opcode::JumpIf { condition, .. } => {
                self.slots(&[*condition])?;
                return Ok(StackPointerWrite::Unchanged);
            }
            Opcode::Jump { .. } => return Ok(StackPointerWrite::Unchanged),
            Opcode::Call { .. } => return self.change_call_depth(CallStackChange::Push),
            Opcode::Return => return self.change_call_depth(CallStackChange::Pop),
            Opcode::ForeignCall { .. } => {
                // The VM copies the input arrays before reporting a pending
                // call. Decline the operation before that work can occur.
                return Err(WitnessError::new(
                    WitnessErrorReason::ForeignCallResolutionFailed,
                ));
            }
            Opcode::BlackBox(_) => {
                return Err(WitnessError::new(
                    WitnessErrorReason::UnsupportedBrilligOpcode,
                ));
            }
        };
        self.slots(&[destination])?;
        Ok(if destination == STACK_POINTER {
            StackPointerWrite::Direct
        } else {
            StackPointerWrite::Unchanged
        })
    }

    fn change_call_depth(
        &mut self,
        change: CallStackChange,
    ) -> Result<StackPointerWrite, WitnessError> {
        self.call_depth = match change {
            CallStackChange::Push => bounded_sum(self.call_depth, 1, MAX_BRILLIG_CALL_DEPTH)?,
            CallStackChange::Pop => self.call_depth.checked_sub(1).ok_or(WitnessError::new(
                WitnessErrorReason::CircuitExecutionFailed,
            ))?,
        };
        Ok(StackPointerWrite::Unchanged)
    }

    pub(super) const fn call_depth(&self) -> usize {
        self.call_depth
    }

    pub(super) fn observe_write(
        &mut self,
        write: StackPointerWrite,
        read_slot_zero: impl FnOnce() -> Option<u32>,
    ) {
        // The pinned VM updates its cached pointer only for a U32 write
        // to the direct address. Relative writes can alias slot zero
        // without changing the cache. Calldata copies contain only fields.
        if write != StackPointerWrite::Direct {
            return;
        }
        if let Some(pointer) = read_slot_zero() {
            self.stack_pointer = pointer;
        }
    }

    fn span(&self, address: MemoryAddress, count: usize) -> Result<usize, WitnessError> {
        let start = resolve(address, self.stack_pointer)?;
        bounded_sum(start, count, MAX_BRILLIG_SLOTS)
    }

    fn slots(&self, addresses: &[MemoryAddress]) -> Result<(), WitnessError> {
        for &address in addresses {
            self.span(address, 1)?;
        }
        Ok(())
    }

    fn read_u32(
        &self,
        address: MemoryAddress,
        read_u32: &impl Fn(usize) -> Option<u32>,
    ) -> Result<u32, WitnessError> {
        let index = resolve(address, self.stack_pointer)?;
        bounded_sum(index, 1, MAX_BRILLIG_SLOTS)?;
        read_u32(index).ok_or(WitnessError::new(
            WitnessErrorReason::CircuitExecutionFailed,
        ))
    }

    fn size(
        &self,
        address: MemoryAddress,
        read_u32: &impl Fn(usize) -> Option<u32>,
    ) -> Result<usize, WitnessError> {
        usize::try_from(self.read_u32(address, read_u32)?)
            .map_err(|_| WitnessError::new(WitnessErrorReason::ExecutionMemoryLimitExceeded))
    }

    fn pointer(
        &self,
        address: MemoryAddress,
        read_u32: &impl Fn(usize) -> Option<u32>,
    ) -> Result<MemoryAddress, WitnessError> {
        Ok(MemoryAddress::Direct(self.read_u32(address, read_u32)?))
    }

    fn read_payload(
        &self,
        payload: HeapVector,
        initialized_slots: usize,
        read_u32: &impl Fn(usize) -> Option<u32>,
    ) -> Result<(), WitnessError> {
        let count = self.size(payload.size, read_u32)?;
        if count != 0 {
            let address = self.pointer(payload.pointer, read_u32)?;
            let end = self.span(address, count)?;
            if end > initialized_slots {
                return Err(WitnessError::new(
                    WitnessErrorReason::CircuitExecutionFailed,
                ));
            }
        }
        Ok(())
    }
}

fn resolve(address: MemoryAddress, stack_pointer: u32) -> Result<usize, WitnessError> {
    let limit = WitnessError::new(WitnessErrorReason::ExecutionMemoryLimitExceeded);
    let address = match address {
        MemoryAddress::Direct(address) => address,
        MemoryAddress::Relative(offset) => stack_pointer.checked_add(offset).ok_or(limit)?,
    };
    usize::try_from(address).map_err(|_| limit)
}

#[cfg(kani)]
#[path = "brillig_memory/tests/proofs.rs"]
mod proofs;

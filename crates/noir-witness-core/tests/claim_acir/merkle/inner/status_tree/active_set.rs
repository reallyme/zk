// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{opcodes::BlackBoxFuncCall, Opcode},
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use crate::merkle::{
    equations::DIVISION_BOUND_BITS,
    prepared_status::{unsigned_comparison, Operand},
};

use super::{
    digest_range, invalid_trace, path_hashes, ClaimAcirError, ClaimAcirErrorReason, Equations,
    Index, PathFormat, PathInputs, TreePath, Values,
};

const ACTIVE_SET_LEAF_TAG: &[u8] = b"RMSTL2";
const ACTIVE_SET_NODE_TAG: &[u8] = b"RMSTN1";
pub(crate) const ACTIVE_SET_DEPTH: u32 = 20;

#[derive(Clone, Copy)]
pub(crate) struct ActiveSetInputs {
    pub(crate) root_start: u32,
    pub(crate) attestation_id: u32,
    pub(crate) status_index: Witness,
    pub(crate) path_length: Witness,
    pub(crate) path_start: u32,
}

fn active_set_depth(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    path_length: Witness,
) -> Result<usize, ClaimAcirError> {
    unsigned_comparison(
        opcodes,
        equations,
        u32::BITS,
        Operand::Witness(path_length),
        Operand::Literal(u64::from(ACTIVE_SET_DEPTH)),
        false,
    )
    .ok_or(ClaimAcirError(
        ClaimAcirErrorReason::MissingActiveSetDepthBound,
    ))
}

fn prove_active_set(opcodes: &[Opcode<F>], inputs: ActiveSetInputs) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let leaf_count = 1_u64.checked_shl(ACTIVE_SET_DEPTH).ok_or(invalid_trace())?;
    if !equations.fits(inputs.status_index, ACTIVE_SET_DEPTH)
        && unsigned_comparison(
            opcodes,
            &equations,
            u32::BITS,
            Operand::Witness(inputs.status_index),
            Operand::Literal(leaf_count),
            true,
        )
        .is_none()
    {
        return Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingActiveSetIndexBound,
        ));
    }
    active_set_depth(opcodes, &equations, inputs.path_length)?;
    let path = TreePath::new(
        opcodes,
        &equations,
        PathInputs {
            leaf_start: inputs.attestation_id,
            path_start: inputs.path_start,
            path_length: inputs.path_length,
            index: Index::Direct(inputs.status_index),
        },
        PathFormat {
            depth: ACTIVE_SET_DEPTH,
            leaf_tag: ACTIVE_SET_LEAF_TAG,
            node_tag: ACTIVE_SET_NODE_TAG,
        },
    )?;
    let public = digest_range(inputs.root_start)?;
    let no_bytes = Values::new();
    for depth in 0..=ACTIVE_SET_DEPTH {
        let (values, current) = path.prove_depth(&equations, depth, &no_bytes)?;
        if !public
            .iter()
            .zip(&current)
            .all(|(byte, expected)| values.get(byte) == Some(expected))
        {
            return Err(ClaimAcirError(
                ClaimAcirErrorReason::InvalidStatusTreeRoot { depth },
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_active_set(
    opcodes: &[Opcode<F>],
    inputs: ActiveSetInputs,
) -> Result<(), ClaimAcirError> {
    prove_active_set(opcodes, inputs)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let hashes = path_hashes(opcodes, ACTIVE_SET_DEPTH)?;
    let &[first, _] = hashes.nodes.first().ok_or(invalid)?;
    let mut changed = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
        inputs: block, ..
    })) = changed.get_mut(first)
    else {
        return Err(invalid);
    };
    block.swap(1, 2);
    assert_eq!(
        prove_active_set(&changed, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidStatusTreeNode { depth: 1, level: 0 }
        ))
    );

    let mut changed = opcodes.to_vec();
    let depth_rule = active_set_depth(opcodes, &Equations::new(opcodes), inputs.path_length)?;
    *changed.get_mut(depth_rule).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove_active_set(&changed, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingActiveSetDepthBound
        ))
    );

    let mut changed = opcodes.to_vec();
    let first_sibling = Witness(inputs.path_start);
    let padding = changed
        .get_mut(..hashes.leaf)
        .ok_or(invalid)?
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr)
                if expr.q_c.is_zero() && expr.linear_combinations.is_empty()
                    && matches!(expr.mul_terms.as_slice(), [(a, l, r)]
                        if !a.is_zero() && (*l == first_sibling || *r == first_sibling)))
        })
        .ok_or(invalid)?;
    *padding = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove_active_set(&changed, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidStatusTreePadding { depth: 0, level: 0 }
        ))
    );

    let mut changed = opcodes.to_vec();
    let [_, last] = *hashes.nodes.last().ok_or(invalid)?;
    let start = last.checked_add(1).ok_or(invalid)?;
    let first_root_byte = Witness(inputs.root_start);
    let equality = changed
        .get_mut(start..)
        .ok_or(invalid)?
        .iter_mut()
        .find(|opcode| {
            // The compiler can fuse the equality with the final digest
            // selection. Match the public target after all node hashes.
            matches!(opcode, Opcode::AssertZero(expr)
                if expr.linear_combinations.iter().any(|(coefficient, witness)|
                    *witness == first_root_byte && !coefficient.is_zero()))
        })
        .ok_or(invalid)?;
    *equality = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove_active_set(&changed, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidStatusTreeRoot { depth: 0 }
        ))
    );
    Ok(())
}

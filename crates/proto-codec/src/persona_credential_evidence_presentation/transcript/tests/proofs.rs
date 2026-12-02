// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::encoding::encode_varint;

use super::{
    credential_bytes, credential_segments, pb, take_frame, Fields, Frame, Package, Reason, Stages,
};
use pb::ZkPersonaCredentialEvidenceStageProof as StageWire;

#[kani::proof]
#[kani::unwind(13)]
fn length_delimited_frame_borrows_the_original_prefix_payload_and_suffix() {
    let payload_and_suffix: [u8; 8] = kani::any();
    let (declared, available): (u64, u8) = kani::any();
    let available = usize::from(available);
    kani::assume(available <= payload_and_suffix.len());
    let mut input = Vec::with_capacity(10 + payload_and_suffix.len());
    encode_varint(declared, &mut input);
    let prefix = input.len();
    input.extend_from_slice(&payload_and_suffix[..available]);
    let mut remaining = input.as_slice();

    let result = take_frame(&mut remaining);
    if declared <= u64::try_from(available).expect("bounded fixture size") {
        let payload_end = prefix + usize::try_from(declared).expect("payload fits");
        let frame = result.expect("declared payload is present");
        assert!(core::ptr::eq(
            frame.length_and_payload,
            &input[..payload_end]
        ));
        assert!(core::ptr::eq(frame.payload, &input[prefix..payload_end]));
        assert!(core::ptr::eq(remaining, &input[payload_end..]));
    } else {
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(Reason::InvalidEncoding)
        );
        assert!(core::ptr::eq(remaining, input.as_slice()));
    }
    kani::cover!(declared == 0 && available > 0);
    kani::cover!(declared == 7 && available == 8);
    kani::cover!(declared == u64::MAX);
}

#[kani::proof]
#[kani::unwind(12)]
fn observed_envelopes_keep_their_original_length_and_bytes_in_the_signed_roles() {
    // Independent outer tags. The suffix includes the signature field,
    // which must not become part of the holder authentication envelope.
    let mut bytes = [
        0x08, 2, 0x10, 1, 0x18, 4, 0x22, 2, 0, 0, 0x2a, 1, 0, 0x32, 0, 0x3a, 3, 0, 0, 0, 0x42, 2,
        0, 0, 0x4a, 1, 0, 0x52, 1, 0, 0x5a, 1, 0,
    ];
    for position in [8, 9, 12, 17, 18, 19, 22, 23, 26, 29, 32] {
        bytes[position] = kani::any();
    }
    let fields = Fields::locate(&bytes).expect("complete outer framing");
    let [issuer, root, validity, claim, status] = fields.proofs.map(|frame| frame.expect("frame"));
    let segments = credential_segments([issuer, root, validity, claim]);
    for (slot, expected) in [&[0x0a][..], &[0x12], &[0x1a], &[0x22]]
        .into_iter()
        .enumerate()
    {
        assert_eq!(segments[2 * slot], expected);
    }
    assert!(core::ptr::eq(segments[1], &bytes[7..10]));
    assert!(core::ptr::eq(segments[3], &bytes[11..13]));
    assert!(core::ptr::eq(segments[5], &bytes[14..15]));
    assert!(core::ptr::eq(segments[7], &bytes[16..20]));
    assert!(core::ptr::eq(status.payload, &bytes[22..24]));
    assert!(core::ptr::eq(
        fields.request.expect("request"),
        &bytes[26..27]
    ));
    assert!(core::ptr::eq(
        fields.auth.expect("authentication"),
        &bytes[29..30]
    ));
    assert!(core::ptr::eq(
        fields.signature.expect("signature"),
        &bytes[32..33]
    ));
    kani::cover!(bytes[8] != bytes[17]);
}

#[kani::proof]
#[kani::unwind(8)]
fn pairing_keeps_every_original_envelope_with_its_decoded_role() {
    let decoded: [u64; 5] = kani::any();
    let (frames_present, decoded_present): ([bool; 5], [bool; 5]) = kani::any();
    let bytes: [u8; 5] = kani::any();
    let framed = bytes.map(|value| [1, value]);
    let fields = Fields {
        proofs: core::array::from_fn(|slot| {
            frames_present[slot].then_some(Frame {
                length_and_payload: &framed[slot],
                payload: &framed[slot][1..],
            })
        }),
        request: None,
        auth: None,
        signature: None,
    };
    let stage = |slot: usize| decoded_present[slot].then_some(decoded[slot]);
    let packages = fields.pair(Stages {
        issuer_envelope: stage(0),
        claim_root: stage(1),
        signed_validity: stage(2),
        selected_claim: stage(3),
        current_state: stage(4),
    });
    if frames_present != decoded_present {
        assert_eq!(
            packages.err().map(|error| error.reason()),
            Some(Reason::InvalidEncoding),
        );
        return;
    }
    let packages = packages.expect("matching owners and frames are paired");
    let roles = [
        packages.issuer_envelope,
        packages.claim_root,
        packages.signed_validity,
        packages.selected_claim,
        packages.current_state,
    ];
    let slot = usize::from(kani::any::<u8>());
    kani::assume(slot < framed.len());
    assert_eq!(roles[slot].is_some(), decoded_present[slot]);
    if let Some(package) = &roles[slot] {
        assert_eq!(package.wire, decoded[slot]);
        assert!(core::ptr::eq(
            package.frame.length_and_payload,
            framed[slot].as_slice()
        ));
        assert!(core::ptr::eq(package.payload(), &framed[slot][1..]));
    }
    kani::cover!(
        slot == 4 && decoded_present.iter().all(|present| *present) && decoded[0] != decoded[4]
    );
    kani::cover!(slot == 2 && !decoded_present[slot]);
}

#[kani::proof]
#[kani::unwind(14)]
#[kani::stub(<StageWire as core::ops::Drop>::drop, ignore_stage_erasure)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn credential_transcript_writer_emits_every_original_segment() {
    let bytes: [u8; 4] = kani::any();
    let framed = bytes.map(|value| [1, value]);
    let [issuer, root, validity, claim] = framed.each_ref().map(|input| Package {
        wire: StageWire::default(),
        frame: Frame {
            length_and_payload: input,
            payload: &input[1..],
        },
    });
    let credential = credential_bytes(&issuer, &root, &validity, &claim)
        .expect("the small credential transcript can be allocated");
    assert_eq!(
        &*credential,
        &[0x0a, 1, bytes[0], 0x12, 1, bytes[1], 0x1a, 1, bytes[2], 0x22, 1, bytes[3]]
    );
    kani::cover!(bytes[0] != bytes[3]);
}

#[allow(
    dead_code,
    reason = "Erasure after pairing and the assertions is outside this proof"
)]
fn ignore_stage_erasure(_: &mut StageWire) {}

#[path = "../../../tests/zeroize_model.rs"]
mod zeroize_model;

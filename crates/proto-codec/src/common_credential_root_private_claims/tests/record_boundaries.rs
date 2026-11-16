// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::types::put_shared_bytes_field;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use zeroize::{Zeroize, Zeroizing};

use super::{
    assert_exact_openings, build_common_credential_root_poseidon2_claims_commitment,
    build_common_credential_root_sha256_claims_commitment, decode_prepared_claims_for_lane,
    decode_wallet_stored_credential, decode_wallet_stored_credential_for_lane,
    derive_common_credential_root_v1_lineage, encode_prepared_claims,
    encode_wallet_stored_credential, issuer_key, prepared, prepared_poseidon2, private_lineage,
    subject_key, DecodeOptions, Message, ZkCommonCredentialRootClaim,
    ZkCommonCredentialRootClaimsReason, ZkCommonCredentialRootPreparedClaims,
    ZkCommonCredentialRootPrivateLineageMaterial, ZkWalletStoredCredential,
    ZkWalletStoredCredentialReason,
};

#[test]
fn wallet_requires_the_last_opening_and_reserved_lineage_in_both_lanes() {
    const APPLICATION_CLAIMS: usize = 63;
    let issuer = issuer_key();
    let subject = subject_key();
    let root = [1; 32];
    let nonce = [6; 32];
    let salt = [7; 16];
    let binding = [9; 32];
    let credential = b"authenticated envelope at the full claim count";
    let lineage = derive_common_credential_root_v1_lineage(
        &root,
        issuer,
        "did:me:issuer-relationship",
        subject,
        &nonce,
    )
    .expect("bounded relationship derives");
    let names: [String; APPLICATION_CLAIMS] =
        core::array::from_fn(|position| format!("claim-{position}"));
    let inputs = names.each_ref().map(|name| ZkCommonCredentialRootClaim {
        name,
        value: b"issued",
        salt: &salt,
    });
    for tree in [
        build_common_credential_root_sha256_claims_commitment(&lineage, &salt, &inputs),
        build_common_credential_root_poseidon2_claims_commitment(&lineage, &salt, &inputs),
    ] {
        let tree = tree.expect("exact capacity builds");
        let stored = encode_wallet_stored_credential(
            credential,
            &tree,
            &private_lineage(&tree),
            issuer,
            subject,
            tree.root(),
            binding,
        )
        .expect("full tree encodes");
        let restore = |bytes: &[u8]| {
            decode_wallet_stored_credential_for_lane(
                bytes,
                credential,
                issuer,
                subject,
                tree.credential_hash_algorithm(),
                tree.root(),
                binding,
            )
        };
        let restored = restore(&stored).expect("every path and lineage verifies");
        assert_exact_openings(&tree, restored.prepared_claims());

        let mut wire = DecodeOptions::new()
            .decode_from_slice::<ZkWalletStoredCredential>(&stored)
            .expect("record decodes for mutation");
        let original = Zeroizing::new(core::mem::take(&mut wire.prepared_claims_pb));
        let mut openings = DecodeOptions::new()
            .decode_from_slice::<ZkCommonCredentialRootPreparedClaims>(&original)
            .expect("inner record decodes");
        let tail = openings
            .openings
            .last_mut()
            .expect("full tree has a last leaf");
        tail.siblings[0].value[0] ^= 1;
        wire.prepared_claims_pb = openings.encode_to_vec();
        let check = |wire: &ZkWalletStoredCredential, reason| {
            let bytes = Zeroizing::new(wire.encode_to_vec());
            let error = restore(&bytes)
                .err()
                .expect("invalid private material fails");
            assert_eq!(error.reason(), reason);
        };
        check(&wire, ZkWalletStoredCredentialReason::PrivateClaimMismatch);

        let did = &mut wire
            .private_lineage
            .as_option_mut()
            .expect("lineage is present")
            .relationship_did;
        did.zeroize();
        did.push_str("did:me:another-relationship");
        check(&wire, ZkWalletStoredCredentialReason::PrivateClaimMismatch);

        wire.prepared_claims_pb.zeroize();
        wire.prepared_claims_pb.extend_from_slice(&original);
        check(
            &wire,
            ZkWalletStoredCredentialReason::PrivateLineageMismatch,
        );
    }
}

#[test]
fn wallet_record_checks_full_size_envelope_and_utf8_lineage() {
    const MAX_ENVELOPE_BYTES: usize = 1_048_576;
    const MAX_DID_BYTES: usize = 2_048;
    const DID_PREFIX: &str = "did:me:-";
    let mut credential = Zeroizing::new(vec![0xa6; MAX_ENVELOPE_BYTES]);
    let did = format!("{DID_PREFIX}{}", "é".repeat(1_020));
    assert_eq!(did.len(), MAX_DID_BYTES);
    let root = [1; 32];
    let nonce = [6; 32];
    let binding = [9; 32];
    let issuer = issuer_key();
    let subject = subject_key();
    let derived = derive_common_credential_root_v1_lineage(&root, issuer, &did, subject, &nonce)
        .expect("full byte length derives");
    let salt = [7; 16];
    let claims = build_common_credential_root_sha256_claims_commitment(
        &derived,
        &salt,
        &[ZkCommonCredentialRootClaim {
            name: "degree",
            value: b"verified",
            salt: &salt,
        }],
    )
    .expect("lineage and claim commit");
    let lineage = ZkCommonCredentialRootPrivateLineageMaterial::new(
        root, did, nonce, issuer, subject, &claims,
    )
    .expect("committed lineage validates");
    let encoded = encode_wallet_stored_credential(
        &credential,
        &claims,
        &lineage,
        issuer,
        subject,
        claims.root(),
        binding,
    )
    .expect("bounded envelope and lineage encode");
    let restored = decode_wallet_stored_credential(
        &encoded,
        &credential,
        issuer,
        subject,
        claims.root(),
        binding,
    )
    .expect("exact issuer bytes and multibyte DID restore");
    assert_eq!(restored.credential_envelope_pb(), credential.as_slice());
    assert_exact_openings(&claims, restored.prepared_claims());
    assert_eq!(restored.private_lineage().root(), &root);
    assert_eq!(restored.private_lineage().nonce(), &nonce);
    assert_eq!(
        restored.private_lineage().relationship_did(),
        lineage.relationship_did()
    );

    credential[MAX_ENVELOPE_BYTES - 1] ^= 1;
    let error = decode_wallet_stored_credential(
        &encoded,
        &credential,
        issuer,
        subject,
        claims.root(),
        binding,
    )
    .err()
    .expect("the last byte of the authenticated envelope must match");
    assert_eq!(
        error.reason(),
        ZkWalletStoredCredentialReason::InvalidEncoding
    );

    let mut wire = DecodeOptions::new()
        .decode_from_slice::<ZkWalletStoredCredential>(&encoded)
        .expect("record decodes for boundary mutation");
    wire.private_lineage
        .as_option_mut()
        .expect("record contains lineage")
        .relationship_did
        .push('a');
    let overlong = Zeroizing::new(wire.encode_to_vec());
    let error = decode_wallet_stored_credential(
        &overlong,
        restored.credential_envelope_pb(),
        issuer,
        subject,
        claims.root(),
        binding,
    )
    .err()
    .expect("overlong lineage is rejected by byte length");
    assert_eq!(
        error.reason(),
        ZkWalletStoredCredentialReason::InvalidEncoding
    );
}

#[test]
fn wallet_record_checks_outer_and_inner_canonicality() {
    let claims = prepared();
    let binding = [9; 32];
    let credential = b"issuer credential envelope";
    let encoded = encode_wallet_stored_credential(
        credential,
        &claims,
        &private_lineage(&claims),
        issuer_key(),
        subject_key(),
        claims.root(),
        binding,
    )
    .expect("validated material encodes");
    let duplicate_outer_version = {
        let mut bytes = Zeroizing::new(encoded.to_vec());
        bytes.extend_from_slice(&[0x08, 0x02]);
        bytes
    };
    let mut wire = DecodeOptions::new()
        .decode_from_slice::<ZkWalletStoredCredential>(&encoded)
        .expect("record decodes for mutation");
    let prepared_len = wire.prepared_claims_pb.len();
    wire.prepared_claims_pb.extend_from_slice(&[0x08, 0x01]);
    let duplicate_inner_version = Zeroizing::new(wire.encode_to_vec());
    wire.prepared_claims_pb.truncate(prepared_len);
    let mut lineage = wire
        .private_lineage
        .take()
        .expect("record contains lineage");
    let mut root_only = pb::ZkCommonCredentialRootPrivateLineageMaterial::default();
    root_only.root = core::mem::take(&mut lineage.root);
    const PRIVATE_LINEAGE_TAG: u32 = 4;
    let mut split_lineage = Zeroizing::new(wire.encode_to_vec());
    for child in [root_only, lineage] {
        let encoded_child = Zeroizing::new(child.encode_to_vec());
        put_shared_bytes_field(PRIVATE_LINEAGE_TAG, &*encoded_child, &mut *split_lineage);
    }
    let normalized = DecodeOptions::new()
        .decode_from_slice::<ZkWalletStoredCredential>(&split_lineage)
        .expect("protobuf merges the two parts of the singular lineage child");
    assert_eq!(
        Zeroizing::new(normalized.encode_to_vec()).as_slice(),
        encoded.as_slice()
    );
    for (bytes, expected) in [
        (
            duplicate_outer_version,
            ZkWalletStoredCredentialReason::InvalidEncoding,
        ),
        (
            duplicate_inner_version,
            ZkWalletStoredCredentialReason::PrivateClaimMismatch,
        ),
        (
            split_lineage,
            ZkWalletStoredCredentialReason::InvalidEncoding,
        ),
    ] {
        let error = decode_wallet_stored_credential(
            &bytes,
            credential,
            issuer_key(),
            subject_key(),
            claims.root(),
            binding,
        )
        .err()
        .expect("noncanonical version alias is rejected at its own boundary");
        assert_eq!(error.reason(), expected);
    }
}

#[test]
fn prepared_claims_require_exact_field_widths_in_both_lanes() {
    for claims in [prepared(), prepared_poseidon2()] {
        let binding = [9; 32];
        let encoded = encode_prepared_claims(&claims, binding).expect("prepared claims encode");
        let mut wire = DecodeOptions::new()
            .decode_from_slice::<ZkCommonCredentialRootPreparedClaims>(&encoded)
            .expect("prepared claims decode for mutation");
        wire.openings[1].claim_name_hash.push(0);
        assert_wrong_width(&wire, &claims, binding);
        wire.openings[1].claim_name_hash.pop();
        wire.openings[1].claim_salt.push(0);
        assert_wrong_width(&wire, &claims, binding);
        wire.openings[1].claim_salt.pop();
        for position in 0..wire.openings[1].siblings.len() {
            wire.openings[1].siblings[position].value.push(0);
            assert_wrong_width(&wire, &claims, binding);
            wire.openings[1].siblings[position].value.pop();
        }
    }
}

fn assert_wrong_width(
    wire: &ZkCommonCredentialRootPreparedClaims,
    claims: &reallyme_zk_api::common_root::ZkCommonCredentialRootClaimsCommitment,
    binding: [u8; 32],
) {
    let tampered = Zeroizing::new(wire.encode_to_vec());
    let error = decode_prepared_claims_for_lane(
        &tampered,
        claims.credential_hash_algorithm(),
        claims.root(),
        binding,
    )
    .err()
    .expect("every private field requires its original width");
    assert_eq!(
        error.reason(),
        ZkCommonCredentialRootClaimsReason::InvalidEncoding
    );
}

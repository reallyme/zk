// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, EnumValue, Message, MessageField};

#[path = "demo_fixture_witness/active_set_snapshots.rs"]
mod active_set_snapshots;
mod demo_fixture_types;
#[path = "demo_fixture_witness/expiry_proofs.rs"]
mod expiry_proofs;
#[path = "demo_fixture_witness/forged_envelope.rs"]
mod forged_envelope;
#[path = "demo_fixture_witness/issuer_status_snapshots.rs"]
mod issuer_status_snapshots;
#[path = "demo_fixture_witness/status_snapshot_proofs.rs"]
mod status_snapshot_proofs;

use forged_envelope::{assert_stage_verification_policy, exercise_forged_envelope};

// This support module is split into audit-sized include files while keeping
// the sibling demo_fixture_types module declaration at its original path.
include!("demo_fixture_witness/part_01.rs");
include!("demo_fixture_witness/part_02.rs");
include!("demo_fixture_witness/part_03.rs");

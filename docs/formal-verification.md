# Formal verification

## Scope

The production proof path uses Noir 1.0.0 and linked Barretenberg. A circuit
obligation relates the constraints of an exact compiled circuit to a statement
specification. A Rust obligation relates the inputs and results of a production
API or verifier function to the relevant policy. A complete presentation needs
both guarantees and an authenticated verification key.

## Priorities

| Priority | Target | Method and proof obligation |
| --- | --- | --- |
| P0 | Compact public-input binding | Use [Kani](https://model-checking.github.io/kani/) on production Rust to check exact ABI decoding and active nonce, audience, and transaction binding. Extend from the first compact claim ABI to the remaining compact and raw ABIs. |
| P0 | Circuit statement, claim commitments, and Merkle membership | The compiled credential-subject claim v1 checks cover the issuer-subject, session, and credential bindings, the variable-length claim digest, and Merkle reconstruction in both hash lanes. Consider [NAVe](https://arxiv.org/abs/2601.09372) for finite-field SMT after establishing compatibility with the pinned ACIR format and coverage of the translated opcodes. |
| P0 | Verification-key authorization and verifier acceptance | The compact and raw Rust verifiers check configured key pins, proof identity, original inputs, and every required proof result. Platform release admission checks the configured index, current metadata, and exact circuit pins. |
| P1 | Proof joins and replay policy | Model-check the equality and role of commitments across baseline claim, common-credential-root, and persona-evidence stages. Use a protocol state model for token consumption and replay if the implementation spans multiple calls. |
| P1 | Canonical encodings and domain separation | Model-check field-element admission and compact-to-backend encoding. Prove distinct preimages for different domains and versions, and use existing cross-lane vectors to check agreement with SDKs and witness builders. |

## Remaining verification obligations

| Area | Outstanding property |
| --- | --- |
| Compiled constraints | Extend claim membership and digest checks to private-persona, multi-claim, and common-root circuits. Verify status path depth and Merkle reconstruction from the compiled constraints in both lanes. |
| Verifier composition | Verify the baseline claim bundle's decoded cross-stage joins. Verify that prepared presentation acceptance requires canonical signed packages, the authenticated request, the correct live holder key, and a successful replay-state update. |
| Encodings and domain separation | Extend the exact layout checks to the remaining common-root raw statements. Check the domain-tagged request, credential, status, and artifact transcripts, including their unambiguous length and version encodings. |
| Witness builders and platform adapters | Compare witness generation to independent statement fixtures. Check that the supported Swift, Kotlin, TypeScript, and WASM boundaries preserve original public inputs and typed verification results. |

The current circuit registry contains no nullifier or recursive proof stage.
The verifier composes independently verified proofs in Rust. The obligations
for those features apply if such a circuit enters the production registry.

## Initial circuit statement

For `credential_subject_claim_v1:claim:v1` in either hash lane, a satisfying
assignment must establish all of the following.

- The issuer key verifies a subject binding that includes the private subject
  key and the credential envelope hash.
- The public session binding commits to the same subject key, challenge,
  audience, transaction digest, and expiry. The public credential binding
  commits to the issuer key, envelope hash, private Merkle root, and those
  same request fields.
- The disclosed value has a length from 1 to 64 bytes, with zero padding
  after the declared length. The claim digest commits to the declared length,
  value prefix, and nonzero salt. The leaf commits to the public claim-name
  hash and the claim digest under a distinct domain.
- A six-level path reconstructs the private Merkle root from that leaf.
  The index is below 64 and its bits select the left/right order from leaf
  to root, least significant bit first.

The baseline presentation verifier joins this stage to the subject session,
credential envelope, and credential root stages. An issuer-authenticated
root and a trusted issuer are complete-bundle obligations. Justifying
binding across different hash preimages requires collision-resistance
assumptions. Proof-system soundness and signature unforgeability are
cryptographic assumptions.

## Compiled claim constraints

The production circuit CI job recompiles the SHA-256 and Poseidon2
credential-subject claim v1 circuits using the Nargo executable pinned by the
[toolchain lock](../circuits/toolchain-lock.json). The checker reads the
serialized ACIR witness indexes and cross-checks them against the claim ABI,
including argument types and visibility. It establishes that every satisfying
assignment meets all of these conditions.

- The public claim length is in `1..=64`, and each of the 64 public value
  elements fits in a byte.
- Each value element at or beyond the declared length is zero.
- The 16-byte private salt contains at least one nonzero byte. The claim
  digest hashes `CLM1 || u32_be(length) || value[0..length] || salt`.
- The leaf hashes `LEAF1 || name_hash || claim_digest`.
- The private path length equals six, and the private leaf index is in
  `0..64`.
- Each path step uses the corresponding index bit, least significant bit
  first. A zero bit places the current digest on the left, and a one bit
  places the sibling on the left. The ordered children follow the
  `NODE1` domain tag and feed the lane's hash before the next step.
- The reconstructed digest after six steps equals all 32 bytes of the
  private root.

The binding checks verify the lane's hash of these ordered preimages.
Here `request` is `challenge || audience_hash || transaction_data_hash ||
u64_be(expiry_unix)`, and each key is serialized as its 32-byte X coordinate
followed by its 32-byte Y coordinate.

| Binding | Preimage | Required constraint |
| --- | --- | --- |
| Issuer-subject | `BINDSUB1 \|\| envelope_hash \|\| subject_key` | The enabled P-256 ECDSA opcode uses the public issuer key, private signature, and exact digest. Its output equals one. |
| Session | `SESSB1 \|\| subject_key \|\| request` | All 32 digest bytes equal the public session binding. |
| Credential | `CREDB1 \|\| issuer_key \|\| envelope_hash \|\| merkle_root \|\| request` | All 32 digest bytes equal the public credential binding. |

The proof derives bounds and equalities from emitted `AssertZero` and
`RANGE` opcodes.
For the comparisons, the selected range checks keep the two sides of each
linear equation close enough that equality in the circuit field implies
equality over the integers. The zero-padding checks combine these comparisons
with the emitted product constraints. The checker uses Brillig calls to
locate candidate witnesses and derives their properties from constraints.
Bounded quotient and remainder equations determine the direction bits.
For each direction case, the checker derives the hash inputs from ACIR
equations on symbolic bytes.
The SHA-256 check verifies the padded block words, chaining state, and
big-endian digest extraction. The Poseidon2 check verifies the sponge
state and the canonical big-endian encoding of each field digest. Mutations
reverse the first selector, cut the final hash's state input, and remove a
root equality to check that each lane rejects those changes. A fourth
mutation removes part of the Poseidon2 digest comparison with the field
modulus while preserving byte ranges and field recomposition.

For the claim digest, the checker considers all 64 lengths. It tracks
symbolic value and salt bytes through the emitted memory operations and
hash inputs. It verifies SHA-256 padding and compression chaining across
the one-block and two-block cases, and Poseidon2's length-derived initial
state and rate-three absorption. It traces the resulting big-endian digest
to the exact bytes consumed by the leaf. Mutations reverse the length
encoding, reorder prefix bytes, replace a salt byte, and remove the
equation that excludes the all-zero salt.

The binding mutations substitute issuer verification inputs, disable the
signature opcode, remove its success assertion, remove a byte equality
from each public binding, reverse the high and low expiry bytes, and
substitute the envelope and Merkle root in the hash preimages. The check
assumes faithful ABI metadata and backend enforcement of ACIR
semantics, including memory operations, SHA-256 compression, the
Poseidon2 permutation, and P-256 signature verification. Issuer trust and
matching the public request fields to the active session remain verifier
obligations.

Run locally with the pinned Nargo executable and a populated Cargo cache.

```sh
cargo fetch --locked
scripts/check-claim-acir.sh /absolute/path/to/nargo
```

## Implemented Rust checks

| Harness | Checked inputs and property |
| --- | --- |
| `claim_v1_rejects_invalid_request_digests` | Every expected session binding for the Poseidon2 claim stage. A zero nonce or audience digest, and an explicitly supplied zero digest or absence sentinel, fail with a binding error. |
| `decoded_session_binding_requires_matching_request_digests` | Every pair of expected and decoded bindings and both transaction-capability settings at the production comparison. A transaction-bound circuit must carry the supplied digest or the reserved absence sentinel. |
| `claim_v1_descriptor_enforces_layout_length_and_revision` | The v1 claim descriptor fixes the nonce, audience, and transaction ranges and accepts exactly 332 bytes. Every other revision fails as unsupported. |
| `compact_public_input_transport_length_is_bounded` | Every `usize` length at the transport gate, including zero and values above the maximum, with the exact typed result. |
| `bundle_expiry_enforces_a_strict_bounded_lifetime` | Every pair of `u64` timestamps at the API's bundle lifetime helper, compared with a widened signed subtraction. A successful result requires expiry strictly after the verifier clock and within the configured maximum. |

## Canonical field decoding

Kani checks that the Barretenberg decoder takes exactly one complete 32-byte
field at each cursor advance and rejects truncated or overflowing ranges.
For byte, `u32`, and `u64` elements, the returned slice is the unchanged
low-order payload and every high-order byte must be zero. Native tests
exercise all 20 compact circuit references and inject a nonzero padding byte
after valid preceding fields.

The raw field check accepts precisely the unsigned big-endian values below
the BN254 scalar modulus. The specification compares two independent
128-bit limbs. Kani covers the modulus and its immediate predecessor and
checks malformed widths from zero through 33 bytes around the exact field
width. The raw framing harness preserves each canonical field's byte order.

An independent v1 layout specification pins every named field, byte range,
field order, and full compact length for the session, envelope, root, claim,
and four-claim bundle descriptors. Kani quantifies over both compact
families, both hash lanes, and every field position. Native regression tests
decode each of those 20 circuit references against the same specification,
including optional commitments, issuer coordinates, and scalar byte order.

## Rust claim bundle verifier

The production Rust provider requires the session, credential-envelope,
credential-root, and claim stages in that order. Kani checks that the
production stage loop requires all four successful results and returns the
first error. The model varies each stage label and outcome, with counts
from zero through five to exercise both sides of the exact count check.

Other Kani harnesses check the configured profile, hash lane, and proof suite
gate, exact selected manifest coordinates and typed identity, and the
verification-key digest and kind checks. They also check compact input
slicing, byte and scalar field encoding, and the field types and counts used
by all four stages. The response harness varies the verification result tag,
truncation, and a trailing byte within the pinned MessagePack framing.

Provider tests replace the pinned key or reject verification at each stage
in both profiles and hash lanes. They check the first error, call count, and
the original proof and public-input owner received by the backend. The native
command test checks the serialized key, public fields, and proof bytes for
all 16 profile, lane, and stage combinations.

The manifest-backed resolver takes a caller-authenticated manifest as its
trust root. The harnesses model SHA-256 on the short key fixtures, use a
fixed capability record during fixture construction, and model stage
verification as an external outcome. The deployment relies on collision
resistance, authentic release admission, and the linked library's proof
verification. The canonical decoding and descriptor checks above cover the
compact public-input boundary.

## Platform release-index admission

Both platform context constructors require a canonical index whose bytes
hash to the caller's configured 32-byte digest. Admission then requires the
reviewed Nargo and Barretenberg versions and the digest of the capability
registry generated from the running API. The platform retains the admitted
index and selects stage-manifest pins by family, stage, hash lane, and circuit
revision. A manifest must hash to the selected pin, decode to the same exact
circuit and manifest identity, and carry the index's toolchain, proof suite,
and registry digest.

Kani checks the digest width, that a mismatched hash prevents decoding, and
that a matching hash forwards the original bytes and propagates a decoder
error. It checks both version tokens over the supported lengths, the full
registry digest comparison, exact pin selection with neighboring entries,
and the manifest identity and compatibility comparisons. The hash is modeled
over a two-byte fixture domain and decoder outcomes and registry generation
are modeled at the policy boundaries. Native regression tests exercise real
SHA-256 and canonical protobuf, all 16 compact stage pins, and rejection of
manifests with a stale registry, different toolchain, or different circuit
despite matching the configured bytes.

The caller must obtain the index digest from a trusted distribution channel.
The proof assumes the canonical protobuf codec and SHA-256. The raw
common-credential-root resolver also uses this admitted index.

## Nine-slot common-credential-root verification

The provider requires all nine slots in order. The two lineage proofs, two
selected claims, and two issuer-status proofs share a circuit within each pair
and still require two successful verifications. The private persona session
takes its key pin from its compact stage manifest. Every other slot takes its
verification-key digest from the exact raw circuit entry in the admitted
release index.

Kani checks the route for each slot in both persona modes and hash lanes.
It checks exact pin selection across the raw release matrix, key digest and
kind admission, typed artifact identity equality, and the nine-slot loop's
first-error behavior. A dispatch harness checks that every slot forwards the
same proof, input, and admitted key owners and returns the backend outcome.
It models already validated input layout and circuit capabilities during
fixture construction. The raw framing harness checks two symbolic canonical
fields. Key admission models SHA-256 over two-byte keys.

Native regressions use real SHA-256, an encoded release index and source
lock, and substitute an on-disk key at every slot. The provider tests check
that the original proof and public-input owners reach the backend, including
the second slot of each shared-circuit pair. The raw command regression
checks every serialized field and key across all 36 mode, lane, and slot
combinations. The opt-in linked regression uses real proofs and accepts all
four presentations. It requires `InvalidProof` after independently changing
a proof byte or one canonical public-input byte in each slot, for 72
negative cases.

## Common-credential-root cross-slot joins

The Rust verifier checks joins after all nine proofs verify against the
selected SHA-256 or Poseidon2 circuits. Both lanes use the same join checker.
The Kani harnesses exercise the production checker with modeled decoded
fields for both persona ABIs. The modeled readers check the expected slot
and field offsets. All model claims have the same disclosed value.
Regression tests exercise the real raw-field decoders and claim-value
validation.

- The request harness varies all 512 slot subsets and selects a foreign
  nonce, audience, or transaction-data hash. Only the empty substitution
  passes the active request.
- The role harness independently chooses the credential for each of the
  six lineage, selected-claim, and issuer-status streams. It uses the same
  subject, issuer, and status policy for both credentials. Success requires one
  coherent triple per role, distinct credential bindings, and the requested
  claim order when the two policies distinguish the roles.
- The snapshot harness varies the global status root and either issuer's
  status root, list length, list identity, URL hash, or purpose. The
  verifier-owned values must match. A separate harness proves the issuer
  status time window and maximum age for arbitrary `u64` timestamps.

The linked regression swaps intact proof and public-input pairs between
credential roles, replays the proofs against a different active challenge,
and supplies different verifier-owned status roots. It checks join rejection
in both hash lanes and persona modes.

These claims concern the authenticated values the proofs expose. A complete
role exchange is equivalent when the role policies are identical. Snapshots
with identical authenticated status values are equivalent at the join
boundary. Request uniqueness and the selection of current signed snapshots
depend on verifier-owned nonce and freshness policy.

## Prepared credential token joins

The pairwise join checker requires the selected claim and another stage to
share the hash lane, masked proof suite, issuer and holder coordinates,
token nonce, credential binding, and both proof interval endpoints. Kani
checks every combination of substitutions in those ten components in both
hash lanes. Separate checks cover unmasked suites and the reserved zero nonce,
credential binding, and holder key on either side. The interval checks use
arbitrary ordered `u64` endpoints. The verifier clock must be in the prepared
interval, including its start and excluding its end, and the prepared interval
must be contained within the issuer's signed interval.

The private token authorization uses SHA-256 in both lanes. Kani checks all
88 bytes of the `PKAUTH1` preimage, including the parity tag and x coordinate
of the compressed holder key, the nonce, and both big-endian endpoints.
The separate `PRECB2` transcript uses the selected credential hash lane.
Kani checks all 310 bytes, including the issuer coordinates, hidden envelope
and claim root, hidden subject key, public holder key, nonce, and both
big-endian endpoints. These are preimage checks. Binding distinct inputs to
distinct digest values relies on collision resistance. Native tests check
the credential-binding digest vectors in both hash lanes.

The compiled check covers all six prepared source stages in each hash lane.
It matches the named public arguments and private credential-binding operands
to their ACIR witness positions, checks the original flattened fields through
the Rust decoder, and rejects a nonzero padding byte at every field position.
For each stage, it proves the exact `PRECB2` preimage and all 32 equalities
with the public credential binding. It checks SHA-256 block chaining and
Poseidon2 sponge absorption and canonical output encoding. Removing the
last public binding equality invalidates the check in every stage.

Public byte bounds come from Rust admission. Private operands are bounded by
the emitted range constraints or by the byte-operand semantics of an enabled
P-256 check whose success is constrained. The proof uses bounded quotient
and remainder equations to obtain the two unsigned big-endian timestamps.

For both compiled private claim circuits, the checker also traces the
`PKAUTH1` SHA-256 digest through both compression blocks to the enabled
P-256 signature check under the hidden persona key. Bounded equations
determine the holder's y-coordinate parity. The checker verifies both
parities, the exact holder x coordinate, the nonce, and both endpoints.
Disabling signature verification or removing its success assertion fails
the check.

The signed-validity and current-state circuits in both lanes require an
issuer P-256 signature over the SHA-256 digest of `BINDVLD1`. The checker
traces the hidden envelope and claim root, both issuer-validity endpoints,
status URL digest, list ID, hidden index, and purpose into the signed
digest in that order. It rejects substituting the holder key for the issuer
key or exchanging the list ID and URL digest.
The same circuits constrain both intervals to have strictly ordered endpoints
and require the prepared interval to fit inside the issuer interval.
The checker derives each comparison from bounded integer differences in
ACIR. Their magnitude is below the field modulus, so field wraparound cannot
satisfy a failed comparison. Removing the prepared start containment
equation invalidates the check.
The signed-validity stage bounds the hidden index below one million.
The current-state stage bounds the public list length to one through one
million and requires the hidden index to be below that length. Both lanes
reject removal of the corresponding index bound.

The current-state checker follows the authenticated index to the selected
bit. The remainder modulo 256 identifies the position within the status
chunk. Bounded division by eight determines the read address in the fixed
32-byte ACIR memory table and the bit shift. For each of the eight shifts,
the checker derives the constrained quotient after shifting the selected
byte and proves it must be even. Both lanes reject removal of that parity
equation. The check relies on the backend enforcing the ACIR memory address
and read semantics.

```sh
scripts/check-claim-acir.sh /absolute/path/to/nargo prepared
```

For prepared credential evidence, release-index admission selects the pin for
the requested revision, hash lane, and source stage under the configured
production suite. Kani places a matching pin at any of the 12 index positions
and checks that independent stage and hash-lane entries cannot stand in for it.
The same harness checks that the selected pin admits only the key whose
modeled hash matches that entry and preserves the verified key bytes. The
platform checks the source lock, source closure, and program digest before
giving the linked verifier those artifacts.

The prepared Barretenberg command builder admits only the production suite,
the proof's exact circuit, and the artifact identity selected by the
resolver. Kani checks each source stage in both hash lanes with modeled
command serialization. The admitted key bytes, original proof bytes, and
original public inputs reach that serializer unchanged. The raw framing and
linked verifier response checks apply to the resulting command.

Kani exercises the production stage dispatch with both persona modes and
hash lanes. It tests every subset of rejecting backend proofs. Stage
verification succeeds exactly when all five calls succeed. Each call
receives the corresponding original proof, and failure stops dispatch.
The public-input decoder is modeled in this harness and checked separately
against the compiled layouts.

A separate status harness checks the production join with modeled decoded
fields. Lookup requires the same signed list ID, URL hash, and purpose in
both stages. The authority receives the verified issuer, that list pointer,
and the original verifier time. Its authenticated feed must match all five
current-state fields. An authority error or a mismatch prevents acceptance.

## Signed root-status admission and rollback protection

The snapshot API harnesses call `verify_root_status_snapshot` with a modeled
P-256 signature decision. They quantify over valid snapshot intervals,
nonzero snapshot sequences, and arbitrary verifier clocks, age bounds, and
sequence floors. They check that admitting a snapshot requires the pinned
authority, a nonzero age bound, a sequence at or above the supplied floor, a
valid signature, and current time inside the signed interval and age bound.
Expiry is exclusive and the maximum age is inclusive. A verified snapshot
enforces the same time limits again when used. Native tests use actual P-256
signatures, change each signed field independently, and cover both exact
age-bound acceptance and rejection one second later.

A second API harness admits two authentic, fresh snapshots in sequence and
reloads the newer verified sequence as the deployment's floor. The older
snapshot then returns `SequenceRollback`, even though its signature and
validity interval are still acceptable. The verifier deployment owns writing
and reloading this floor. The model supplies the persisted value to the API.

The authority publisher uses a separate durable anchor. Its harness invokes
the production anchor check with a modeled per-feed read and proves that a
successful read must match the exact sequence and signing digest of the
candidate. Older publications, same-sequence digest conflicts, missing
records, and anchor failures fail closed when checking a publication. The
publisher also requires a matching anchor for crash-recovery intents. The
publisher's filesystem tests exercise restart, stale publication restoration,
and recovery on disk. The external anchor provides durability and atomic
compare-and-advance under its deployment contract.

## Durable prepared-presentation nonce consumption

The prepared-presentation verifier submits the authenticated nonce, audience,
and request expiry to `ZkPersonaCredentialEvidenceReplayStore` after checking
the presentation proofs, current status, and live holder signature. It returns
accepted evidence only after the store acknowledges consumption.

Identity's encrypted OpenID4VP verifier store holds one mutex across replay
lookup, durable replacement, and publication of the updated in-memory state.
Its Kani harnesses exercise both possible lock orders for two attempts with
the same authenticated challenge. A successful write permits at most one
acknowledgment. Reloading the committed snapshot rejects the retry. Separate
harnesses cover pruning under a durable clock floor and a write that reports
failure before or after replacing the durable state. The Kani model assumes
the mutex serializes transactions. It projects the nonce table onto the two
keys in each scenario and models filesystem writes and reloads.

Native store tests exercise the encrypted file and mutex directly. The linked
OpenID4VP proof matrix races two validations of the same presentation and
checks replay rejection after reopening the verifier store, in both hash lanes
and persona modes. Run the store harnesses from the Identity checkout.

```sh
CARGO_NET_OFFLINE=true cargo kani -p reallyme-identity-openid4vp-product-store \
  --lib --harness prepared_nonce::proofs --jobs 2 --output-format terse
```

## OpenID4VP session commit and crash recovery

Identity's verifier store commits a response under the same lock that
protects the retained session, reservation identifier, and response
decryption key. The commit requires the exact live lease and an unexpired
session. One durable snapshot records the verified response and clears
the session, reservation, and decryption key. A stale or expired lease
fails before a response is added to the candidate snapshot.

On reopening, the store obtains the exclusive process lock, authenticates
the previous snapshot, and durably retires reservations left by the
previous process. The prepared nonce ledger is retained. Kani checks three
pre-commit crash points after nonce consumption. An encrypted response can
already have a reservation. A plain response can have reached this point
either before or after reserving. All three cases recover without a
verified result and reject the same authenticated nonce. A recovered
reservation cannot be reused, even with its exact previous identifier.

A separate harness models interruption just before or after atomic snapshot
replacement. Recovery reads either the prior state or the complete committed
response together with the spent lease. The in-memory state only advances
after a confirmed write. Kani uses a projected store, distinct generated
lease identifiers, and a modeled persistence adapter. Native tests exercise
the real encrypted store, including subprocess exit after nonce consumption
and before response commit.

```sh
CARGO_NET_OFFLINE=true cargo kani -p reallyme-identity-openid4vp-product-store \
  --lib --harness session_lease::proofs --jobs 2 --output-format terse
```

## Authenticated response-code recovery

An Identity verifier host can persist the launch with
`store_authorization_request_launch_with_recovery` and deliver the issued
secret to the authenticated launch owner over a separate channel. The
encrypted store retains a digest scoped to that launch key. The durable
response transaction moves the digest into the response record with the
original code, consumes the reservation, and clears its response key.

`recover_response_code` checks the session scope and secret against the
committed receipt before returning the original, unexpired code. The lookup
does not accept a presentation or release a pending follow-back result.
Launches enrolled before recovery credentials were supported cannot acquire
recovery rights retroactively. The v8 store format reserves receipts for new
enrollments and preserves the replay ledger when reading v7 snapshots.

Kani models the outcomes of atomic replacement and checks that an authorized
lookup after restart returns exactly the original code. An absent commit,
missing or different digest, or expired response yields no code. The nonce
and session remain spent. The proof assumes collision resistance for the
recovery digest. A subprocess test exits after the real encrypted commit
and before replying, then checks exact recovery and follow-back isolation.

Run the same harnesses as CI with Kani 0.68.0 and locked dependencies.

```sh
cargo install --locked kani-verifier@0.68.0
cargo kani setup
cargo fetch --locked
CARGO_NET_OFFLINE=true cargo kani -Z stubbing -p reallyme-zk-api --lib --features native --output-format terse
CARGO_NET_OFFLINE=true cargo kani -p reallyme-zk-root-status-authority --lib --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z stubbing -p reallyme-zk-backend-bb --lib --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z stubbing -p reallyme-zk-platform-ffi --lib --output-format terse
git diff --exit-code -- Cargo.lock
```

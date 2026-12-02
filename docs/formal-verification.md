# Formal verification

## Scope

Formal methods are a CI code-quality check for the existing implementation.
They check the properties and bounded domains described below, together with
the stated assumptions about dependencies and modeled boundaries. They do
not establish correctness of every execution or require a different
production proving architecture.

The production proof path uses Noir 1.0.0 and linked Barretenberg. A circuit
obligation relates the constraints of an exact compiled circuit to a statement
specification. A Rust obligation relates the inputs and results of a production
API or verifier function to the relevant policy. A complete presentation needs
both guarantees and an authenticated verification key.

## Merge criteria

The merge gate is the standard `Required CI` check. Its required policy,
code, protobuf, and fuzz lanes validate the candidate revision, including
changes incorporated from the target branch. Rust CI retains compiled-circuit
checks, independent witness cases, linked proof regressions, source and
dependency policies, and applicable SDK tests.

The full Formal Verification workflow runs separately through manual GitHub
Actions dispatch. Select the intended branch or tag; the event captures the
candidate SHA, and every proof job checks out and verifies that exact commit.
Run the suite before releases and significant changes to verified logic.
Routine CI and release preflight do not run or require the suite, and their
success does not imply that formal verification ran.

A successful formal dispatch must provide all of the following evidence:

- Every library Kani harness passes under the pinned toolchain and locked
  dependencies. Codec partitions cover the compiled inventory exactly once.
- The independent SMT lemmas, composition and observation checks, and
  counterexample regressions pass. A failed, cancelled, timed-out, or skipped
  proof job is not evidence that its properties hold.
- Hosted proof logs retain harness outcomes and elapsed times. Compare the
  observed harness and suite durations with the configured limits; an
  incomplete run leaves its missing results unverified.

The formal workflow produces no reusable `verified_sha` receipt and does not
participate in the automatic change plan or release qualification. Required
lanes retain their exact-candidate receipts and fail closed on unexpected
failures, cancellations, or skipped jobs.

Repository protection must require `Required CI`; workflow source alone does
not configure that protection. Release qualification and release attestation
remain separate publication checks.

## Additional verification obligations

The following properties remain outside the current evidence. Their
priorities describe possible extensions to that evidence. They are not
additional runtime features required by the CI code-quality scope, and
passing the merge checks must not be presented as proving these properties.

| Priority | Boundary | Outstanding property and method |
| --- | --- | --- |
| P0 | Release evidence | Qualify a reviewed release in the hosted workflow. Require constraint evidence, regenerated verification keys, cross-verified linked proofs, and replay of every shipped verification case for the same index. Compare phase timings, harness durations, and suite wall times from cold hosted runs with the configured limits. |
| P1 | Encodings and domain separation | Extend the parser and metadata proofs to the remaining exported protobuf codecs. Requalify the [checked wire routes](#canonical-exact-protobuf-admission) when the generator or primitive contracts change. For new transcript versions, check distinct frames and identify intentional reuse against each consumer's compiled constraints. |
| P1 | Privacy boundaries | Extend the [baseline](#baseline-presentation-observations), [status-qualified](#status-qualified-presentation-observations), [prepared](#prepared-presentation-observations), and [common-root](#common-root-presentation-observations) comparisons across the remaining managed SDK exports. Compare typed error outcomes and diagnostics for every supported disclosure mode. Check one-time key freshness, role separation, and shared-status policy. Model repeated presentations with explicit issuer, verifier, and status observations and state which observers may share records. Relate the symbolic observations to actual exports before making an unlinkability claim. |
| P1 | Verification resource bounds and deadlines | Establish an allocator-byte bound for the pinned upstream witness and artifact implementations. Extend the Brillig cost measurements to additional witness-dependent paths. Isolate linked prover calls for [hard deadlines](#release-process-and-linked-prover-deadlines). Measure queueing, asset access, decoding, linked verification, and commit with cold assets and deployment concurrency. Exercise cancellation at each boundary and check capacity recovery, commit uniqueness, and authenticated receipt lookup under the configured expiry and retry policy. |
| P2 | FFI and SDK contracts | Extend the [native handoff and ownership checks](#native-response-buffer-ownership) to remaining SDK result and partial-failure paths. Extend [WebAssembly vector checks](#javascript-and-webassembly-release-vectors) to remaining SDK exports. Check erasure at destruction for buffers whose allocator and lifetime are under the repository's control. |

When closing a statement obligation, record the exact verifier decision
that relies on it, the compiled circuit and public fields, and the witness
cases admitted by the intended policy. Prove sufficiency of the compiled
constraints for each case. Check independent witness construction for the
supported cases and include reachable boundary values. Keep separate evidence
for what the verifier accepts, what each observer learns, and what can
complete within deployment limits.

### Evidence by method

| Method | Repository boundary | Scope of the result |
| --- | --- | --- |
| Compiled ACIR constraint analysis and independent SMT | Every registered source circuit and shared arithmetic and memory lemmas | The reviewed equations and bounds establish specific statement implications. Independent typed witness checks exercise satisfiability, and paired fixtures relate the compiled public statements for all three presentation families across hash lanes. |
| Bounded Kani model checking | Rust verifier and transport admission, release pins, proof joins, and verifier-store transitions | Harnesses quantify over their stated domains and model linked proof verification, signature primitives, and durable storage where appropriate. Reachability and mutation checks exercise the assertions. |
| Transition-system and temporal modeling | Reservation, commit, replay, and recovery across supported writers | Modeled transitions check replay safety and result publication. A liveness argument for distributed recovery requires defined scheduling, cancellation, and storage assumptions. |
| Relational checks and symbolic protocol analysis | Disclosures and unlinkability | Paired executions check exported values under the disclosure policy. A protocol model captures an observer's view across sessions when making an unlinkability claim. |
| Native failure injection and cross-implementation conformance | Encrypted verifier store, linked proof backend, and SDK boundaries | Exact compiled bytes, real verification results, persistence, and ownership behavior can be checked outside the solver model. |
| Fuzzing and mutation checks | Input parsing, proof contracts, and rejection paths | Executable regressions exercise malformed inputs and identify whether particular checks are sensitive to semantic drift. |

### Circuit family coverage

The production registry contains 46 source circuits, with 23 in each hash
lane. The exact verifier dispatch proofs, compiled constraint checks, and
linked regressions provide evidence at different boundaries.
CI policy checks that the compiled-constraint workflow selects every Noir
package under both family trees. The four-claim stages are source circuits
with compiled checks. The baseline provider's four-stage acceptance path
uses its single-claim stage.

| Circuit family | Source circuits | Verified constraints and remaining scope |
| --- | ---: | --- |
| Credential-subject claim v1 | 10 | The checker covers required nonzero inputs, session, envelope, and root authorization, and single-claim issuer-subject, session, and credential bindings, value digest, and Merkle membership. The four-claim checker covers authorization, count, slot constraints, ordering, each active claim's digest and membership, and the exact bundle transcript and digest. |
| Private-persona claim v1 | 10 | The checker covers required nonzero inputs, session, envelope, and root authorization and the single claim's issuer-subject signature, subject-to-persona link, subject separation, request bindings, value digest, and Merkle path. The four-claim checker covers the same authorization, count, slot constraints, ordering, each active claim's digest and membership, and the exact bundle transcript and digest. |
| Persona credential evidence v1 | 12 | All stages have compiled public-input layout, credential-binding, nonzero-input, and prepared-interval checks. The checker covers issuer, subject link, and hidden persona authorization signatures. Both claim variants have compiled key-role separation and claim membership checks. Signed validity and current state have exact status transcript, time and index checks. Current state verifies the selected bit, canonical path depth, and public status root. |
| Common credential root v1 | 14 | Rust verifies exact pins for the nine-slot composition and checks request, role, and snapshot joins. The compiled checker covers the raw ABIs, required nonzero inputs, claim and session authorizations, claim membership, subject and root joins, root attestation and active-set membership, issuer credential status, and the credential binding shared by claim, lineage, and status. It also covers lineage derivation and reserved-leaf membership in the issuer-signed root. |

### Production decisions

For both hash lanes, each proof must verify under the manifest or raw
artifact pin for its exact circuit and with its original serialized public
inputs. The selected circuits include the profile and disclosure mode.
The acceptance conditions below are in addition to exact proof verification.

| Entry point and result | Required statement | Compiled scopes and acceptance evidence |
| --- | --- | --- |
| `verify_presentation_bound_claim_bundle_with` returns `ZkPresentationBoundClaimBundleVerification` | The issuer-authorized claim value opens to the credential's claims root. The session, credential envelope, credential root, and claim stages agree on the cryptographic bindings for the requested presentation. The result carries the verified claim and presentation bindings. | `claim`, `private-claim`, `split-authorization`, `common-root` for the private session, and `baseline-paired`. Rust checks exact four-stage dispatch, nonce, audience, transaction data, issuer, and presentation expiry. [Claim bundle verifier](#rust-claim-bundle-verifier) |
| `verify_status_qualified_claim_proof_bundle_with` returns a `ZkVerifiedClaimStatement` through its verification result | The four-stage statement and the issuer credential status proof identify the same credential and issuer. Its signed validity and status pointer agree with the verification clock, required purpose, and authenticated current feed. | Baseline scopes, `common-root` for issuer credential status, and `status-qualified-paired` for all five stages together. Rust checks the five-proof handoff, the shared credential binding, and the feed match. The authority owns signature and rollback-floor admission. OpenID4VP owns nonce consumption and commits the result for the active session. [Paired status-qualified claim presentations](#paired-status-qualified-claim-presentations) · [Authenticated response-code recovery](#authenticated-response-code-recovery) |
| `verify_common_credential_root_with` returns `ZkCommonCredentialRootVerification` | The root, two credential roles, persona and session agree with the active request and the verifier's authenticated status values. Each role has a coherent lineage, claim, and issuer status proof. The result certifies the joined evidence for the selected mode and suite. | `common-root` checks the seven raw circuits per lane and the compact private session. Rust checks all nine slots, accounting for the repeated role circuits, and joins their authenticated public values. [Nine-slot verification](#nine-slot-common-credential-root-verification) · [Cross-slot joins](#common-credential-root-cross-slot-joins) |
| `verify_persona_credential_evidence_presentation_with` verifies a prepared presentation | The issuer envelope, claim root, signed validity, selected claim, and current-state proofs bind the same credential and token interval. Holder authentication covers the verifier's request and the original proof envelopes. The request's replay key is consumed before the verifier returns success. | `prepared` covers six circuits per lane, including both selected-claim modes. Rust checks five-stage dispatch, credential and status joins, original envelope ownership, holder authentication, and replay handoff. [Token joins](#prepared-credential-token-joins) · [Presentation admission](#prepared-presentation-admission) |

The four-claim diagnostics have compiled statement checks in `bundle` and
`bundle-hash`. Sealed qualification records them as outside the release
index. Individual stage verification provides a proof result for that
stage. Each complete acceptance path establishes its own joins and policy.

The paired checks compare every field of the successful verifier results
against the independently constructed presentation and its selected policy:

- Baseline claim bundles return the bundle kind, four verified stages, and
  proof suite. The statement carries the issuer, absent persona, credential
  binding, claim name hash and unpadded value, expiry, and session link
  commitment.
- Status-qualified claim bundles return the same statement fields, the bundle
  kind and suite, and the purpose of the issuer feed checked against the
  signed status pointer.
- Common credential root verification returns the selected persona mode, an
  exact count of nine verified proofs, and the production suite.
- Prepared presentation acceptance returns the holder key that authenticated
  the request, the prepared proof window, mode, hash algorithm, and suite.

The paired reference cases pass the exact public inputs from solved ACIR
witnesses through the Rust result boundary. The release's linked
qualification verifies native proofs for the pinned circuit artifacts.

The compiled implications cover field encoding, signatures, membership,
commitment transcripts, and the applicable branch predicates. Independent
witnesses exercise the supported result fields, claim length and padding
boundaries, Merkle directions and depths, active and inactive bundle slots,
zero and one-bit salts and token nonces, interval endpoints, both status
purposes, and the public and private key paths. The cryptographic primitives
retain the assumptions in [Applicability](#applicability). Changes to circuit
semantics, emitted opcodes, or compiler versions require the corresponding
[verification checks](#proof-obligations-for-changes-to-supported-boundaries).

### Applicability

Use Kani's bounded Rust model checking for acceptance and failure
propagation, and constraint-level checks for statement soundness and field
arithmetic. Pair these with known satisfiable witness fixtures and negative
constraint mutations. Track the exact circuit or production entry point,
both supported hash lanes, the property proved, and any modeled primitive.
Linked proof tests, conformance matrices, and the existing fuzz targets
check behavior at boundaries the models abstract.

For each circuit, state the intended relation over public inputs and private
witnesses. The compiled checker establishes the implication from constraints
to the checked part of that relation. Reference witnesses exercise the other
direction at the supported boundaries. A coverage claim should identify
which direction was checked and which inputs the evidence quantifies over.

For each acceptance property, identify the supported entry point, which
input sizes and modes the harness covers, and the assumption at each modeled
boundary. A composition claim requires evidence for both sides of a modeled
boundary. Verify reachability of successful acceptance and of the modeled
rejections, and use isolated mutations of checks already under proof to
confirm the assertions detect drift. Treat fuzzing, differential tests, and
sanitizers as additional executable evidence. They sample the behavior of
actual components across the boundaries used by the proofs.

Finite-field SMT is appropriate for independently checking difficult circuit
relations when the translator supports the pinned artifact and its opcodes.
For example, NAVe formalizes a subset of ACIR in SMT-LIB. Qualify its
translation on the exact compiler output before relying on a result for any
constraint absent from the existing checker. [NAVe paper](https://arxiv.org/abs/2601.09372)

Run `python3 scripts/check-acir-radix-lemma.py` with Z3 on `PATH` to check
the arithmetic independently. The integer model expresses BN254 field
equality as congruence. It covers power-of-two
radices through 2^64, byte packing across all 32 widths, comparison with
the field modulus, bounded 32- and 64-bit comparisons, status path depth
and bit selection, and separation of absolute from cursor-relative memory
addresses. An array model proves that each guarded write preserves the
relation between the concrete array and the checker's sparse edit maps
for every observed address. Disabled writes store the old value. The
model admits elision of an edit when the new value equals the original.
It requires absolute and cursor-relative edits to be disjoint. Removing
any of the alias or elision premises permits a divergent read. The
checks require satisfiable premises and an unsatisfiable counterexample
query for each lemma, with additional reachable boundaries for byte
encoding, comparisons, and status lookup. The compiled checker separately
matches the equations, bounds, and memory operations in the actual
opcodes. The Formal Verification workflow runs the SMT checks in their
own job. [Z3 arithmetic guide](https://microsoft.github.io/z3guide/docs/theories/Arithmetic/)

A proof assistant becomes useful if a shared arithmetic lemma or a
checker inference rule needs a reusable, independently checkable proof.
Use it for those obligations when direct reasoning or an independent SMT
derivation would leave too much of the result in the trusted checker.
Prioritize the compiled checker's high-impact inference rules, such as
propagating bounds and aliasing memory updates. Keep the coverage claim
tied to the actual opcodes and hash primitives of the pinned toolchain.

Use a two-execution comparison for disclosure properties. Hold the permitted
public values and commitments fixed, vary hidden witnesses, and compare the
exported fields before randomized proving. Unlinkability additionally needs
a protocol observer model covering repeated disclosures and issuer, verifier,
and status metadata. Include timing or memory access in the model only for
claims made about those observations. Test native constant-time and memory
handling separately at the relevant primitive and adapter boundaries.

The durable verifier proofs model the supported store and crash boundaries.
A separate temporal model is useful if a deployment introduces independent
store writers, replication, or recovery obligations across services.
Specify replay safety, when a committed result becomes recoverable, and
the failure and scheduling assumptions needed for eventual progress.
Model competing sessions and resource release explicitly if the deployment
requires liveness under a shared worker limit. Each fairness assumption
should correspond to a scheduler, retry, or storage guarantee supplied by
that deployment.

Check caller and verifier deadlines separately. A caller's deadline can pass
while the verifier still owns the reservation and can commit. A verifier
that stops before commit must leave no published result. If the verifier
commits, authenticated recovery must preserve the original response code
through restart, including when the caller's deadline passed first. A retry
during outstanding work must never acquire a second valid lease. Any
eventual-recovery claim depends on delivery, store availability, a retrying
caller, and receipt expiry.

The current circuit registry contains no nullifier or recursive proof stage.
The verifier composes independently verified proofs in Rust. The obligations
for those features apply if such a circuit enters the production registry.
An implementation-level proof of hash or signature primitives, or of the
UltraHonk backend, belongs with the implementation that owns the primitive.
A repository obligation arises when a production adapter selects a primitive,
encodes its input, or relies on its behavior. A change to that dependency
requires reevaluating the assumption and rerunning the linked evidence.

Future changes to acceptance paths should include an assurance argument that
connects the checked statement to the exact circuit, pinned key, serialized
public inputs, and relying application's decision. At the SDK boundary,
exercise the ownership and rejection contracts with the native library
and the same conformance vectors on each exposed platform. At the release
boundary, require evidence against the reviewed index for the precise
program bytes, verification key, and linked-library proof results. Release
provenance establishes which artifacts the review covered.

Cryptographic soundness of the linked proof system, signature
unforgeability, hash collision resistance, and faithful backend enforcement
of the ACIR black-box and memory operations remain explicit assumptions.
Application-level proofs enforce the exact use of these primitives. The
deployment also supplies trusted release-index and issuer roots, a verifier
clock, and the durability guarantees of the supported store. The local
proofs can establish that configured inputs are honored and that failures
are propagated.

### Proof obligations for changes to supported boundaries

| Change | Additional evidence |
| --- | --- |
| Circuit opcode or compiler upgrade | Requalify the constraint checker's translation and arithmetic premises on the pinned compiler output. Review any newly used opcode and check for satisfiable examples and rejected violations of the independent statement. |
| Hash suite or transcript version | Define the same policy statement in each supported lane and specify every field's encoding, order, domain and version. Check verifier dispatch and the intentional compatibility rules for old artifacts. |
| Store backend or deployment topology | Establish a concrete durability and concurrency model for the supported writers and failures. Use a temporal model when coordination spans processes or services, with explicit assumptions for eventual recovery. |
| New native or managed runtime | Exercise length and ownership contracts against the linked code and measure supported verification limits. Use dynamic instrumentation for memory or timing observations when they are part of the runtime's security contract. |
| New nullifier or recursive proof stage | Check which identity, scope, and context the nullifier binds. For recursion, require the outer statement to bind the inner circuit identity, key, and complete public statement. |

### Baseline single-claim reference witnesses

The `claim` and `private-claim` scopes each execute six independently
constructed inputs per hash lane. They cover lengths 1 and 64 at leaf
indices 0 and 63, and mixed directions at indices 21 and 42 with preimages
on both sides of the first SHA-256 padding transition. The reference packs
the claim length in big-endian order, hashes the value prefix and salt, and
constructs the complete tree by hashing adjacent pairs in tree order. It
derives the credential binding from the resulting root and reuses the
synthetic issuer-subject and subject-persona authorization fixtures.

The tests solve against the exact staged artifact and compare the decoded
public inputs with the independently constructed values. They also require a
circuit rejection for changed prefixes, dirty padding, a changed salt, a
changed direction, shortened paths, lengths 0 and 65, index 64, and a
mismatched credential binding. The reference uses SHA-256 and the pinned
Poseidon2 permutation. The fixture path exercises the generic witness
executor. Production typed witness builders have their own parity checks.

Both single-claim profiles, both prepared claim modes, both common-root
claim modes, and common-root lineage accept a claim salt with only the final
bit set. For the all-zero case the reference rebuilds the leaf, path, root,
and public credential binding. The lineage case signs the changed root with
the fixture issuer. Each compiled circuit rejects the consistent zero-salt
witness. The four-claim diagnostics repeat this check with the final active
slot at each position, covering counts one through four in both profiles.

The baseline private claim, both prepared modes, and both common-root
claim modes reject a subject-to-persona link when the persona point has
the subject's x coordinate and the opposite y coordinate. The reference
constructs the point from the negated subject scalar and signs the exact
link to its compressed encoding. Private prepared verification also
rejects the opposite point of the hidden persona as the one-time holder,
with the authorization signature and binding rebuilt for that holder.
The valid private witnesses cover all four combinations of persona and
holder compressed key prefixes.

### Paired baseline claim presentations

The `baseline-paired` scope independently derives and signs both lanes'
session, envelope, credential-root, and claim transcripts for the same
synthetic request and keys. The subject and private-persona profiles each
open a one-byte claim at leaf zero and a 64-byte claim at the last leaf of
a different issuer-signed root. The expiry with distinct bytes exercises
the unsigned 64-bit encoding. Each profile and lane also independently
constructs the four stages for the same short claim with expiry 0, the
earliest admissible expiry of 2, and `u64::MAX`. The production typed builders
preserve the complete public and private ABI inputs in all 80 solved stage
witnesses.

Corresponding public inputs agree after accounting for the separately
derived session, envelope, and credential bindings. The original field
streams round-trip byte for byte through the production compact codec to
the injected verification boundary. The boundary checks the exact request
and four circuit references in order. With the proof verdict modeled, the
production verification entry point returns the expected bundle kind,
suite, stage count, issuer, disclosed name and value, expiry, session link,
and credential binding. Both profiles omit the persona key. A proof failure
returns the typed rejection without minting a verified statement.
Kani separately checks the production result constructors across all claim
lengths, both bundle kinds, every represented suite, and arbitrary statement
fields, including a present or absent public persona key. The join proofs
establish the shape supplied to these constructors.

The verifier checks the clock against the expiry decoded from these solved
stages. It accepts a clock of 1 with expiry 2, the last second before
expiry, and a remaining lifetime equal to the configured maximum. It
returns `PresentationExpired` for clock zero, exact expiry, or one second
after expiry when representable. One second beyond the lifetime limit
returns `PresentationExpiryTooFar`. The circuit witnesses at expiry zero
still solve, and verifier admission rejects their use. The Kani expiry
arithmetic proof covers arbitrary unsigned 64-bit expiry and clock pairs.

In each lane and profile, the bundle constructor rejects each foreign-lane
stage, a root or claim from the other signed root, and a changed request
nonce. It also rejects every individual stage substitution from the same
credential and request hashes at a different expiry. Each replacement
comes from its own solved stage with signatures and commitments for that
expiry. A separate Kani harness checks the selected manifest in both
lanes, both profiles, and all four stages. It rejects an otherwise exact
reference with only the lane changed, even when the manifest digest and
suite agree. Linked verification has its own release evidence.

The reference derives the absence digest by hashing the literal
`ReallyMe ZK absent transaction data v1` with SHA-256. It uses that
value to sign and solve all four stages for a request that omits
transaction data in both lanes and profiles. The paired request with
transaction data holds the challenge, audience, credential, claim,
and expiry fixed. Only the transaction field and the expected transcript
commitments change. Exact verifier admission rejects crossing either
request or any individual stage. It also rejects presenting the
absence digest or the all-zero digest as supplied transaction data.
Each valid request retains the independently expected claim fields
and its own commitments through the canonical provider report.

Sealed qualification requires paired evidence for all 16 baseline circuits.
Each record must match the independent constraint record's source closure,
dependency digest, program bytes, and pinned key for the same reviewed index.

The linked qualification switches lanes at each of the four stages in both
profiles and directions. It requires the destination manifest to reject the
foreign key, and the native verifier to reject the foreign circuit reference
and the foreign manifest identity separately. After selecting the destination
reference and identity, it keeps the foreign proof and canonical public
fields byte for byte. The native regression recorded six linked proof
rejections and ten exact proof-length rejections across the 16 cases. The
qualification publishes the linked records only after these checks pass.

### Baseline presentation observations

The sealed paired test independently solves all four proof stages for the
same issuer, credential, subject, and selected claim at a fresh
challenge. In both profiles and hash lanes, the challenge changes the
session, envelope, and credential commitments. All other public fields
agree. Each stage from the fresh challenge is rejected when substituted
in the original bundle. In the private-persona profile the test also
holds the request and credential fixed and gives a different authorized
persona its own valid session. Only the session commitment changes.

The test passes the exact solved public inputs through the Rust verifier
with a modeled proof verdict, then encodes the result with the shared
provider protobuf codec. The canonical SDK exchange preserves the
issuer, disclosed claim name and active value, expiry, credential
binding, session-link commitment, profile, proof count, and suite. Both
profiles omit the persona key. Report diagnostics agree across the
paired presentations and redact the statement and session commitment.
Each response is bound to its canonical request digest.

The exchange validator and the verification-vector decoder also require
the reported session-link commitment to match the bundle's original
public inputs. A response can have the right request digest, issuer,
claim and credential binding while failing that comparison. The
regression changes just the session-link field and checks the typed
rejections in both validators.

The disclosed value and issuer remain available for correlation across
fresh challenges. An observer with the envelope hash can recompute
`ENVB1` for the request visible in the raw proof package. The issuer's
claims root also permits recomputing `CREDB1`. The coordinates of the
hidden subject or persona key permit testing `SESSB1` or `PSESB2` for the
corresponding profile. These observations depend on access to the
candidate records and request context. The four-stage result covers
presentation binding. Status-qualified evidence additionally has an
issuer-status stage and authority lookup.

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

### Split credential authorization

In both lanes, the credential-subject session requires a P-256 signature
under the hidden subject key over the lane hash of `SESS1 || request`.
Its public `SESSB1` binding uses that key and the same request. Both
credential families have an envelope stage that verifies the issuer's
signature over the original private envelope digest. Their root stages
verify a signature under the public issuer key over the lane hash of
`BINDMRK1 || envelope_hash || merkle_root`.

The envelope and root stages both constrain the public `ENVB1` binding to
the lane hash of the issuer key, envelope digest, and request. The root
stage constrains `CREDB1` to those fields with the signed root inserted
immediately after the envelope. The checker verifies each ABI witness's
order, type, and visibility. Changes to the signed digest, signature
success assertion, or a public binding equality are rejected by the
checker.

The private-persona single-claim circuit verifies `BINDSUB1` under the
issuer key and `LINK1` under that same credential subject key to authorize
the compressed persona key. Both transcripts use the lane hash. The
checker requires the subject and persona x-coordinates to differ. Its
`PSESB2` binding uses the authorized hidden persona and the request, and
`CREDB1` binds the signed envelope and the same root reconstructed from
the claim path. The single-claim length, value prefix, salt, and path
checks apply to its exact ABI.

```sh
scripts/check-claim-acir.sh /absolute/path/to/nargo split-authorization
scripts/check-claim-acir.sh /absolute/path/to/nargo private-claim
```

### Baseline circuit input guards

In both hash lanes, the session, envelope, root, single-claim, and
four-claim circuits require each of the challenge, audience hash, and
transaction-data hash to be nonzero. The compiled checker establishes
the request and credential witness positions from each circuit's ABI.

| Circuit stage | Additional nonzero inputs checked |
| --- | --- |
| Session | Hidden subject key in the credential-subject family or hidden persona key in the private-persona family |
| Credential envelope | Issuer key and private envelope digest |
| Credential root | Issuer key, private envelope digest, and private claims root |
| Single claim and four-claim bundle | Issuer and subject keys, private envelope digest, and private claims root. Private-persona circuits also require the hidden persona key. |

For each field or key, setting just the selected witness bytes to zero
contradicts an emitted assertion. Removing that assertion must defeat
the corresponding check. For keys the substitution covers both
coordinates. The shared session checker covers the same private
session when the common-root verifier uses it. The four-claim checks
also enforce the count-dependent slot rules below. All four bundle
programs are qualified as diagnostics outside the release index.

### Four-claim authorization, slot constraints, and membership

The compiled checker verifies the exact public and private ABIs of both
four-claim families in SHA-256 and Poseidon2. It checks the issuer-subject
signature, session binding, and request-bound credential binding, including
the hidden-persona authorization and subject separation in private mode.

The count is a nonzero 32-bit integer at most four. For each of its four
possible values, bounded radix equations fix the compiled slot selectors.
Every active slot then requires a length in `1..=64`, zero padding after
the declared value, a nonzero name hash and salt, path depth six, and an
index below 64. For every inactive slot, the checker derives that its
lengths, index, and every name, value, salt and path byte equal zero. This
uses both the guarded field equations and the bounded bitwise gates in
the compiled zero tests.

For each adjacent active pair, bounded radix-256 equations determine the
comparison of corresponding name bytes. Equality of both full names and
every case where the first difference puts the left byte above the right
contradict the emitted constraints. The later bytes remain arbitrary.
Deleting the count upper bound, an inactive path-byte assertion, or a
guarded ordering assertion makes the checker reject the artifact.

For each slot, the Merkle checker specializes only equations whose facts
hold for every count that activates that slot. It verifies the exact
`CLM1` length encoding, value prefix, and salt for all 64 admissible lengths.
It verifies the `LEAF1` hash of the name and claim digest, both directions
at each of the six `NODE1` hashes, and equality of all 32 reconstructed
root bytes to the root used in `CREDB1`. Guarded digest encodings are
derived from bounded radix equations and the active branch. Changing an
active claim's commitment tag or removing its guarded root equality makes
the checker reject the trace.

### Four-claim transcript and public digest

The checker derives the initial buffer from the emitted memory initializer.
For every permitted count and first-claim length, it establishes the exact
`BUNDLE1 || challenge || audience_hash || transaction_data_hash ||
u64_be(expiry_unix) || u32_be(count)` header followed by the first claim.
Each subsequent active slot appends `name_hash || u32_be(length) ||
value[0..length]` and advances the cursor by exactly that entry's size.
Each inactive slot preserves the buffer and the cursor. The checker proves
these transitions for all lengths using a symbolic cursor with bounds
from the preceding slots. It checks effective writes and proves that
scratch initializers copy the preceding buffer.
The memory checker validates that each read or write applies to the
expected block at an in-bounds address. Its edit maps only combine
absolute and cursor-relative writes when the two address classes are
disjoint. The checker test exercises this rule in both directions
and checks that restoring an original value removes the corresponding
edit. The SMT check establishes refinement for these rules under the
ACIR memory semantics.

The hash trace starts at that same memory and length. For every total
length from 152 through 515, symbolic bytes determine the SHA-256
padding, compression chaining, and serialized output, or the Poseidon2
length input, absorption, and canonical output. All 32 digest bytes must
equal the public bundle digest. The checker rejects a swapped request
byte, an altered active name write, and a removed public digest equality.

### Four-claim reference witnesses

The `bundle` scope also executes five independently generated bundles for
each family and lane. The fixtures cover counts one through four, the
shortest and longest bundle transcripts (152 and 515 bytes), and claim
leaves at indices 0, 21, 42, and 63. Consecutive name hashes differ only
in the final byte. The reference builds the full tree, opens each active
leaf against the same root, and independently derives the public bundle
digest and credential binding. Both production typed builders must
generate a satisfiable witness and preserve every decoded ABI input,
including the private paths and inactive zero slots.

The generic executor checks malformed witnesses directly against the
compiled constraints. Counts zero and five, reversed and duplicate
names, and nonzero data in each inactive field must be rejected. The
count and ordering cases carry the digest of the malformed transcript. The
tests also reject invalid value lengths, salt and path substitutions,
index 64, shortened paths, and an incorrect bundle digest. These cases
exercise the exact compiled artifacts alongside the general constraint
checks. The four diagnostic circuits use the typed diagnostic admission marker in
sealed qualification evidence.

```sh
scripts/check-claim-acir.sh /absolute/path/to/nargo bundle
scripts/check-claim-acir.sh /absolute/path/to/nargo bundle-hash
```

## Constraint results and sealed release artifacts

The production circuit job enables `REALLYME_ZK_ACIR_EVIDENCE=1`. The
runner checks the locked source closure in the isolated compiler tree and
normalizes the freshly compiled program using the release process's format.
Normalization checks that the ABI and ACIR are unchanged. The constraint
checker then reads those normalized bytes. A scope emits results after the
expected named tests pass with no failures.

Each `ConstraintQualification` contains the check scope, canonical circuit
reference, source-lock closure digest, transitive dependency digest, checked
program digest, and verification-key admission. Its report fragment binds the
Nargo executable and reviewed index SHA-256 identities. Scope names correspond
to the checks described above. The four-claim scopes cover diagnostic circuits
and select the `diagnostic` oneof instead of a verification-key digest.
The private `qualification.proto` schema defines these records.

Run all nine scopes against a complete sealed candidate using its
independently reviewed index digest.

```sh
scripts/check-sealed-release-acir.sh /absolute/path/to/nargo \
  /absolute/path/to/sealed-release RELEASE_VERSION REVIEWED_INDEX_SHA256 \
  /absolute/path/to/private-scope-output
```

This runner re-admits the dedicated release tree, verifies the index,
registry, and toolchain, and matches the checked program and source
identity to each exact release pin. For compact circuits the source check
uses the manifest's transitive dependency digest. For raw circuits it uses
the pinned lock and its circuit entry. A missing selected circuit,
mismatched digest, or failed scope yields no complete release report. The
report is evidence from this run and is produced directly by the checker.

Run the complete qualification using the pinned toolchain installation.

```sh
cargo fetch --locked
bash scripts/check-sealed-release-qualification.sh /absolute/path/to/toolchain \
  /absolute/path/to/sealed-release RELEASE_VERSION REVIEWED_INDEX_SHA256
```

The qualification first runs the nine constraint scopes. It then executes
all 18 shipped verification cases for each of the four compact bundle sets.
The linked production verifier must reproduce the full declared success
report or the exact typed rejection for each case. Each `VerificationVectorQualification` identifies its hash lane, bundle, pinned
vector-set digest, and verified case count. The parent report binds the index.

The qualification regenerates each
of the 42 release-pinned verification keys from the exact admitted program
with the pinned Barretenberg CLI and CRS. Each program executes a reviewed
synthetic Noir fixture in ACVM. The corresponding linked Barretenberg
entry point proves and verifies the result with the regenerated key. The
pinned CLI then verifies the same proof and public-input field stream. Both
entry points use Barretenberg.

A `LinkedProofQualification` contains the canonical circuit reference and
manifest or exact artifact identity, program, key, public-input field stream,
proof, and fixture digests. Its report fragment binds the reviewed index and
Barretenberg executable digest. The qualification emits
the report only after each of the 42 records joins the compiled checks on
the index, circuit, program, and key. The generated Rust reconciler requires every
exact circuit and check scope in the API registry selection, including all 16 paired baseline records, 18 paired
status-qualified records, and eight diagnostic records, as well as all
four linked vector sets.
The report contains digests of the synthetic proofs and public inputs.
The witness remains in memory.

An earlier local qualification of the retained `0.3.2` candidate used index SHA-256
`fe284c6e0b1095bb50bf3113a99e8035136c906ad9ceb3f544b16cf853ab422b`.
The report reconciled 66 compiled records across eight scopes, 42 linked
circuit records, and four vector sets with 72 cases. With the pinned tools
already installed, compiled checking took 14 minutes 39 seconds and the
overlapping linked run took 4 minutes 15 seconds on macOS arm64. These
measurements cover local execution with warm build artifacts.

The expanded local reconciliation for the same index included 84 compiled
records across nine scopes and retained the 42 linked circuit records.
The paired status-qualified, baseline, common-root, and prepared scopes
ran again against the reviewed artifacts. The linked verifier also
replayed all 72 shipped cases from the same index.

The uncredentialed attestation job runs qualification against the same-run
sealed candidate. The protected job rechecks the index and report digests and
attests both. See [sealed release attestation](sealed-release-attestation.md).

The local report gate rejects every incomplete byte prefix of each evidence
stream in a complete synthetic qualification, even when the other stream is
complete. A local regression runs the actual qualification and workflow
output commands with synthetic evidence producers. Terminating either
producer after a partial write leaves the report and workflow outputs empty.
A retry requires a fresh linked stream and the configured review digest.
The successful retry emits the hash of the complete report and an
attempt-specific artifact name. Phase starts and elapsed times go to the
workflow log. Hosted cancellation, retry, and phase timings with the real
toolchain remain to be checked.

## Implemented Rust checks

| Harness | Checked inputs and property |
| --- | --- |
| `claim_v1_rejects_invalid_request_digests` | Every expected session binding for the Poseidon2 claim stage. A zero nonce or audience digest, and an explicitly supplied zero digest or absence sentinel, fail with a binding error. |
| `decoded_session_binding_requires_matching_request_digests` | Every pair of expected and decoded bindings and both transaction-capability settings at the production comparison. A transaction-bound circuit must carry the supplied digest or the reserved absence sentinel. |
| `claim_v1_descriptor_enforces_layout_length_and_revision` | The v1 claim descriptor fixes the nonce, audience, and transaction ranges and accepts exactly 332 bytes. Every other revision fails as unsupported. |
| `compact_public_input_transport_length_is_bounded` | Every `usize` length at the transport gate, including zero and values above the maximum, with the exact typed result. |
| `bundle_expiry_enforces_a_strict_bounded_lifetime` | Every pair of `u64` timestamps at the API's bundle lifetime helper, compared with a widened signed subtraction. A successful result requires expiry strictly after the verifier clock and within the configured maximum. |

## Canonical exact protobuf admission

The standalone exact proof, artifact manifest, and release index decoders
use the same wire admission checks before converting their generated
owners to domain types. Each route has byte and element-memory limits, a
16-level recursion limit, and a zero unknown-field budget. The standalone
proof compares the generated encoding in place. The manifest hashes the
original input slice after checking it against its canonical representation.
The resulting domain manifest must still reconstruct that same encoding.

Kani checks the inclusive size guard for every pair of `usize` lengths.
A separate harness models the parser and encoder to check the actual
gate with independent input and output slices of up to eight bytes. The
parser receives the original slice only within the cap. On a parse error
the encoder is never called. Only an encoder success with equal length
and matching bytes releases the same decoded owner. The generated
release-index version handler has a separate check for every nonzero
single-byte value and its two-byte alias. Both representations merge
the same value while consuming exactly the varint.

Native regressions run the concrete codecs with domain-valid fixtures.
They check original proof and public-input bytes, the original manifest
digest, canonical release-index round trips, and rejection of duplicate
singular fields and an overlong release version. Two exploratory
whole-parser Kani harnesses timed out at 150 seconds each. The bounded gate
and generated field checks do not establish whole-message parser behavior
for arbitrary nested payloads. Replacing the gate's byte comparison with
length equality in an isolated run failed the acceptance assertion.

### Release metadata and provider envelopes

The capability registry and both release-vector set decoders use the
streaming canonical comparator before interpreting the generated fields.
The original input limits, decoding budgets, and metadata checks apply at
each route. The registry hashes and owns the original canonical bytes.
Concrete tests require the registry and both vector routes to reject repeated
format-version fields and overlong encodings of version one.

The top-level provider request and response decoders also compare generated
bytes in place. The request still holds the generated witness data under
its erasure guard throughout comparison. Both paths check the measured
encoded size before comparing the stream. This removes the second
whole-envelope allocation while retaining the existing decoding budgets.
Tests reject duplicated and overlong response digest fields. The prepared
response builder also requires exact canonical presentation bytes, so
nesting the signed presentation preserves its bytes.

Four Kani harnesses check the shared stream comparison, including chunk
boundaries, rejection of differing bytes, over-budget encoded sizes, and
return of the original decoded owner only on an exact match. The concrete
route tests exercise the generated messages and their domain conversion.

### Length-delimited fields

Kani checks the pinned Buffa varint decoder against a base-128 integer
specification. It quantifies over every byte pattern at lengths zero
through ten and on the decoder's longer contiguous fast path, which
inspects only the first ten octets. On success the returned value is
exact and the buffer is the original slice after the terminator.
Truncated headers and tenth-octet overflow return their respective
errors. The encoder proof checks the measured size, minimum width, and
every emitted digit and continuation bit for every `u64`. A decodable
overlong representation therefore differs from its canonical encoding.

The nested-frame harnesses run Buffa's actual
`Message::merge_length_delimited`. They range over every declared
`u64` length and every available body length through
`MAX_ZK_PROTO_OPERATION_BYTES`. An exhausted recursion budget stops
before any header byte is consumed. Oversized and truncated declarations stop
before the child parser. For an admitted frame, the child receives one
less recursion level, the same field and memory allowances, and the exact
remaining-byte limit. The modeled child may consume any portion of the
enclosing input and may return an error. A child error propagates, and
reading past the frame boundary prevents success. On success the parent
resumes with exactly the enclosing suffix, including when the child
returns early and Buffa advances over the unconsumed part of the frame.

A separate proof runs the actual `merge_bytes` on truncated payloads
over the same length range. It requires the existing destination bytes
and allocation to stay intact. Any body read fails the harness.

### Successful payload copies

Kani runs the actual Buffa copy with a varint header followed by a
contiguous symbolic body. It checks every payload length through the
256 KiB proof cap and arbitrary contents at every payload position.
The output reuses the reserved allocation and the input retains the
identical suffix slice. The enclosing body can be as large as the
operation byte cap.

The generated handlers for compact proofs, common-root raw proofs, and
issuer credential status proofs each exercise the real copy into their
proof field. The two generated public-input handlers have separate
proofs through their compact and raw input caps. All five harnesses check
the original bytes at every position and the exact suffix after the
field. They assume allocation succeeds and omit generated-owner
destruction. Native regressions exercise the enclosing nested field in
each of the three proof envelopes, including both varint width
transitions and the maximum input size. They preserve the existing
proof and the enclosing suffix on success. They require rejection when
the nested length is one byte short, even when the next enclosing bytes
are available. The direct symbolic nested-parser attempts reached local
four- and five-minute harness caps. The remaining obligation is to
compose the generated nested parser with canonical comparison over
complete messages.

Z3 separately checks the copy loop's invariant for arbitrary chunk sizes
and legal protobuf extents. Each step installs the next source bytes in
the correct destination region, shrinks the remaining count, and leaves
the enclosing suffix beyond the cursor. The completion check limits
the published length to initialized bytes. It uses the disjoint byte-copy
contract and abstracts the allocator. Advancing by the entire chunk,
reading with the wrong offset, and publishing the allocation's capacity
each yield a counterexample.

### Streaming canonical comparison

The byte admission gate passes the original slice to the parser and
compares the generated encoding of the returned owner in place. Kani
runs the actual size checks, remaining-slice update, and admission gate
over original and generated lengths through the operation byte cap.
The comparison-step proof starts at any cursor and either state of the
sink. It checks that the equality primitive receives precisely the next
original bytes and the emitted chunk. A mismatch or overrun prevents
success on subsequent writes. A second harness models a parser and a
writer that emits two chunks. It checks both input and generated-size
limits, short and excess output, and return of the exact parsed owner
only after the complete stream matches.

The full-range harnesses assume the Rust slice-equality contract.
Executable Kani checks exercise real byte equality through the 256-byte
prepared request limit. A native regression compares distinct
allocations with a maximum-size proof chunk and checks mismatches at the
first, middle, and last bytes. A direct unrolling of the library
comparison cannot supply the full-range invariant.

Z3 establishes the combined stream result for any number of chunks,
including empty writes. The next state either records an exact prefix
or retains an overrun or a witness to a differing byte. The final check
requires exact length and contents, subject to both measured-size
guards. Mutations that restore a failed state, accept a proper prefix,
or skip the size guards produce counterexamples. The argument assumes
the generated writer is the canonical encoder of the parsed owner.
Whole-message field routing and normalization retain their own
obligations.

### Repeated proof fields

The repeated-field proof checks the complete generated size, write, and
merge methods for the compact bundle, common-root presentation, and
status-qualified envelope. It also checks the Rust types of the nested
owners and repeated vectors. The recognized append arm requires the
length-delimited wire type, charges the element budget, decodes a fresh
child, and pushes it only on success. Other arms leave the repeated
owner alone. Measurement and writing visit the same vectors in encounter
order. The status wrapper dispatches its compact child and issuer
credential status to their respective fields. Run
`python3 scripts/check-protobuf-repeated-fields.py` with Z3 on `PATH`.

Z3 composes the append step over arbitrary field extents and counts.
Each successful step keeps the previous sequence, stores the child at
the next index, advances to the frame end, and preserves a nonnegative
budget. A failed step cannot publish an element. A separate lemma
relates the resulting sequence to the wire occurrences at the typed
role boundary. Kani checks both production count gates for arbitrary
machine-length values, including four compact stages and nine
common-root slots. The composition assumes each nested decoder
establishes its framing and payload contract and the typed caller
checks the expected roles. It relies on Rust `Vec` and Buffa's shared
context and size-cache contracts.

Native tests decode complete generated envelopes with maximum-size
synthetic proof payloads. An equal-size alias moves a scalar after the
first repeated item. The parser reconstructs the original owner with
every repeated item in the same place, and canonical comparison rejects
the reordered bytes. The same test runs with the compact bundle nested
inside the status-qualified envelope. Direct Kani runs of the generated
nested append paths reached the four-minute harness cap. The source
check and compositional lemmas cover the outer transition.

### Nested proof fields and canonical normalization

The same source check covers every generated child reached from compact
proofs, common-root raw inputs and presentations, and the
status-qualified envelope. It checks the complete merge, measure, and
write methods and pins the field types before checking their parents.
This includes proof bytes, compact and raw public inputs, circuit
coordinates, session bindings, named fields, and both artifact identity
arms in each package that has a `oneof`. The identities have different
tag assignments in compact and raw packages. The check verifies each
assignment and the variant's boxed child type.

An identity merge starts from the existing child only when the incoming
tag selects the same arm. A different arm starts from a default child
and installs it after successful framing and parsing. Z3 checks these
state transitions. It also composes the deterministic tag and extent
contracts at corresponding message offsets. Identical streams must
count the same occurrences in any singular field or identity group.
A generated writer emits at most one occurrence, so exact byte
admission rejects a duplicate even when the parser can normalize it
into a valid owner.

Kani checks both 32-bit scalar wrappers against every decoded `u64`
using the checked varint primitives as contracts. Unsigned encoding
retains the low word. Signed encoding requires the canonical sign
extension. The harnesses also check that the writer uses the exact varint
tag before the payload for every one-byte field number and that the size
helper returns the matching payload width. Noncanonical high bits
therefore produce different bytes on re-encoding, and the input suffix
stays intact even when the incoming varint is overlong. Native regressions
check both orders of competing identities, same-arm updates, two circuit
reference fragments that normalize into one owner, scalar aliases, and
invalid UTF-8 inside a proof package.

This composition uses the established tag, frame, payload, repeated
element, and streaming comparison contracts. It trusts the pinned
Buffa UTF-8 validation and string-copy contract, the standard Rust
storage primitives, and Buffa's generated size cache. Metadata role
admission, proof verification, and erased-memory behavior retain their
own obligations.

### Standalone compact proof admission

The wire enum and canonical name must agree before the codec resolves the
circuit reference. The resolved source family must agree with the policy
identifier. The original circuit reference, suite, identity, proof bytes,
and compact public inputs enter the typed proof. The constructor checks
the compact ABI of the exact circuit. Typed artifact identities preserve
the distinction between a manifest digest and an artifact-set digest even
when their digest bytes coincide.

Kani checks the circuit and suite enum discriminants over the full signed
32-bit wire range. It checks canonical circuit names over bounded byte
strings through one byte beyond the longest name, and family binding
across every registered circuit reference. The generated proof field
handler preserves all payloads through eight bytes. The generated nested
inputs handler preserves every two-byte payload and leaves the proof
prefix unchanged. Both consume exactly their wire fields and preserve
the original suffix. The shared artifact digest check preserves every
nonzero 32-byte digest and rejects zero or malformed widths through 33
bytes. The compact public-input length gate covers every machine-length
value. An owned buffer is already under a zeroizing owner at that gate.

Native tests cover the 20 compact circuit references, all four codec
suite values, and both artifact identity forms, with maximum-size proof
bytes. They check both original payloads, allocation transfer from the
generated owner, and typed errors for competing named inputs, wrong
compact ABI lengths, and oversize payloads. Repeated proof and input
fields and competing artifact tags fail the canonical wire check. An
original wire at the size limit whose normalized form exceeds the limit
still reports the encoded-size error. With a modeled writer, Kani checks
over all reported sizes that an oversized canonical form returns the
size error before the writer runs.

### Standalone prepared proof admission

The stage-package and four-proof Wallet evidence decoders compare the
generated encoding directly against the original slice. They keep their
existing byte, element-memory, recursion, and unknown-field limits. The
streaming comparison requires every emitted byte and the complete length
to match, without allocating a second whole-package encoding.

Kani checks the stage-to-circuit lookup against the wire slot numbers and
the full registered circuit set. It quantifies over both disclosure modes,
all wire mode and slot discriminants, and arbitrary circuit revisions.
The nested metadata check requires the public-input owner to declare the
same mode, slot, and exact circuit as the outer package. It checks the
actual admission logic with typed circuit resolution modeled to return a
registered reference or one of the converter's typed errors. Mismatched
mode and slot declarations cannot invoke the resolver.
A separate four-slot check quantifies over independently selected modes,
registered circuit coordinates, revisions, and proof suites. It checks
the Wallet evidence slot order and the typed rejection for the first
inadmissible source.

Native tests exercise every stage in each mode and lane with maximum-size
proof bytes. The standalone stage and set decoders preserve the source
circuit, artifact identity, proof bytes, and original raw public inputs.
The concrete circuit decoder rejects a missing reference, a wrong
revision, an unknown circuit family, and a reference to the same stage
in the other hash lane.
The proof-set decoder rejects duplicate and swapped slots, empty input,
and oversized input. The compiled input layouts and cryptographic joins
retain their own evidence.

### Common-root and status-qualified transport admission

Both standalone decoders compare the generated encoding in place. The
original wire cap, measured encoding cap, and parser budgets remain in
force. The generated message erases untransferred raw fields. The typed
owner takes the original allocation and validates the circuit ABI under
erasure.

Kani checks every wire mode and slot number against the v1 source map.
Circuit resolution is modeled as a registered reference or a typed error.
Bad mode or slot values stop resolution. A second proof compares all
individually valid outer and nested sources. It requires equal modes,
exact role slots, and equal circuit references in both hash lanes.
Shared circuits in different roles or modes still require equal wrapper
declarations. The status-qualified decoder uses the same predicate for its
fixed issuer-status role. The generated raw-fields handler preserves the
payload and original suffix for all lengths through eight bytes.

Native tests exercise all 36 mode, slot, and lane combinations in the
standalone raw-input and presentation codecs, with maximum-size proof
payloads in the presentation. They reject nested mode, role, and lane
substitution even when each nested package is independently admissible.
Status-qualified tests preserve all five original proof and input payloads
for both claim families and both hash lanes. That decoder rejects duplicate
status packages and the same nested-source substitutions.

Complete common-root verification requests and success reports require the
production Keccak UltraHonk suite. Kani ranges over every signed 32-bit wire
mode and suite value and every unsigned 32-bit proof count at the report
conversion. Only the two supported persona modes, production suite, and
exact count of nine can produce a report. The proof also checks the typed
errors for unknown modes, counts outside the accepted integer width,
in-range count mismatches, and unsupported suites. All seven cover
conditions passed, including successful conversion in both persona modes.

Canonical exchange tests independently construct the response envelope and
request digest. They reject a response carried to another request, the
opposite persona mode, and the wrong proof count. A request and response
that agree on a diagnostic suite are rejected with `UnsupportedProofSuite`,
even when all nine proof packages declare that suite. The exchange check
correlates the bytes and metadata returned by the trusted provider. The
verifier and the linked backend establish verification of the nine proofs.
The linked mobile fixture test passed in both hash lanes and persona modes
against staged index SHA-256
`9260afdb9a3a0133a679af141a310b6aacbf2e814724692ca964d2711ae49ce7`.
It exercises the full provider dispatch, including mixed valid slots and
independent proof and public-input changes in every slot.

The status-qualified credential join uses one predicate in transport
admission and live verification. Kani checks it over arbitrary issuer key
coordinates, expiry times, and credential commitments. These checks concern
the typed public statements. Proof validity and issuer status feed
authentication remain separate conditions for verifier acceptance.

### Signed root-status snapshot protobuf

The production snapshot decoder uses the shared streaming canonical
comparison with a 256-byte cap, eight levels of recursion, and a zero
unknown-field budget. The generated owner erases its root and signature
on drop. The decoder checks the canonical stream against the original
input before admitting the decoded fields. Kani checks the shared length
gate and the measured-size check on the same path.

The snapshot codec harness runs the actual field conversion on arbitrary
format versions, signer presence, and independent byte fields of every
length through the wire cap. It requires v1 and the exact root, coordinate,
and signature widths. An admitted record preserves the original root,
both signer coordinates, all signature bytes, and each of the three
unsigned scalars. A separate proof exercises the generated version, issue
time, expiry, and sequence handlers with arbitrary values and the original
buffer suffix. The generated signer coordinate handlers preserve every
payload byte and the original suffix for lengths through 256 bytes. The
generated root and signature handlers route their original buffer to the
corresponding field, preserve the other field, and propagate a copy error.
That routing proof models the copy, which has its own shared proof over
arbitrary payloads. Generated-code checks cover owner erasure.

The API constructor proof quantifies over arbitrary roots, signer
coordinates, timestamps, sequences, and compact P-256 signatures. Its
reference uses two unsigned 128-bit limbs per scalar to compare against the
P-256 group order. The constructor requires a nonzero root, signer, and
sequence, a positive issue time, and a strictly later expiry. It admits
signature scalars with `1 <= r < order` and `1 <= s <= floor(order / 2)`
and preserves every admitted field. Snapshot intake checks low-S directly.
The authority can separately normalize a signer output before publication.

Native regressions cover overlong varints, field reordering, duplicate
version fields, split signer messages, unknown fields, truncation at every
byte boundary, and canonical protobuf with invalid domain fields. The
proofs cover the shared matching logic, generated scalar handlers, and
domain conversion. The pinned generated parser and the native malformed
vectors supply the remaining parser evidence. Signature authentication,
freshness, and rollback protection are checked at the verifier boundary.

The combined field and constructor harness reached a two-minute local
limit. Separate proofs of the fixed-width conversion and typed constructor
passed in about 58 and 57 seconds respectively. The generated payload
routing and signer coordinate copy checks passed in about 36 and 65
seconds. These are targeted local runs of the pinned Kani toolchain.

### Wallet root-assurance attestation record

The Wallet record uses the streaming canonical admission gate with a
256-byte wire and element-memory cap, eight levels of recursion, and a zero
unknown-field budget. The generated owner erases the commitment, policy
identifier, and signature. The typed record keeps those fields in zeroizing
owners.

The wire projection harness checks v1, signer presence, and the exact
widths of the commitment, assurance policy, both signer coordinates,
and compact signature. It ranges over independent field lengths through
the wire cap, arbitrary payload bytes, and the full unsigned timestamp
and epoch domains. Each success preserves the projected fields exactly.
The constructor proof checks the nonzero fields, positive issuance, and
strictly later expiry. It uses the independently verified P-256 scalar
contract `1 <= r < order` and `1 <= s <= floor(order / 2)`, proved
against a two-limb numeric reference over every compact signature. Epoch
zero and `u32::MAX` are admissible and preserved. Authority issuance can
normalize its signer output before encoding. Wallet intake requires the
compact signature to be canonical already.

Native vectors exercise duplicate and unknown fields, an overlong version
varint, invalid widths, a high-S signature, and timestamp and epoch
boundaries. A real signature authenticates the decoded Wallet record and
produces the same attestation ID as authority publication. The codec and
constructor proofs establish record admission and field preservation.
Native tests exercise signature authentication, policy pinning, and the
root opening. The [compiled attestation checks](#common-credential-root-attestation)
cover the corresponding circuit transcript.

The [generated Wallet routing checks](#generated-wallet-field-routing)
cover the exact attestation tags and nested signer coordinates. Kani
runs the generated scalar handlers and the integer conversions with
the independently verified varint contract. The proof ranges over
every decoded word and its available widths for the version, issuance,
expiry, and epoch. It checks the exact value and suffix on success,
the propagation of a truncated varint, and preservation of the fields
and buffer on a wrong wire type. A native vector splits
the signer across two occurrences. Buffa merges the coordinates into
the original signer, and exact admission rejects the split encoding.

The combined constructor harness reached the two-minute local cap. The
separate scalar and constructor proofs passed in about 33 and 56 seconds.
The wire projection proof passed in about 71 seconds.
The combined generated-scalar harnesses reached the two-minute local cap.
Each tag now has its own routing proof using the verified varint contract.
The four proofs passed in about two to four seconds of solver time each.

### Wallet credential and prepared claim records

The stored credential decoder uses the bounded streaming comparison at
both protobuf layers. It admits format v2, a nonempty issuer envelope of
at most 1 MiB, and a nonempty prepared-claim payload of at most 32 KiB.
The entire envelope must equal the caller's authenticated envelope. The
separate prepared payload has its own 32 KiB cap and requires format v1
and 2 to 64 openings. Both parsers use 16 levels of recursion and a zero
unknown-field budget.

Kani quantifies over all version and length values for the header
limits. The envelope comparison proof checks arbitrary byte sequences
and lengths through 64 bytes, including unequal sequences of the same
length and matching prefixes with different lengths. The size proof
covers the full 1 MiB bound, and the larger comparison relies on Rust
slice equality. Native tests compare an entire envelope at that bound
and change its final byte.

Prepared metadata requires the exact 32-byte issuer claims root and
32-byte issuance binding. The lane check ranges over every protobuf
enum value and both authenticated lanes. It accepts only the known
SHA-256 or Poseidon2 value matching the caller's lane. Unknown and
unspecified values have a typed encoding error once the fixed bindings
match. Native restoration uses those authenticated values for the
actual opening checks.

For a fixed-width opening, Kani ranges over arbitrary name hashes,
salts, up to 64 value bytes, every leaf index, and every byte in the
six ordered siblings. The projection transfers the original value
allocation and preserves each of those fields. The shared depth guard
allows only six siblings. The fixed-array conversion checks exact
16- and 32-byte widths and preserves the admitted bytes. Its proof
ranges over input lengths through 64 bytes. Larger invalid widths
rely on Rust's slice-to-array conversion contract. Native tests
exercise wrong name, salt, and path widths and reject an overlong
digest in each sibling position in both lanes.

The lineage projection checks presence, the 32-byte root and nonce,
and the relationship identifier's byte count through the 2,048-byte
limit. It preserves both fixed fields and transfers the original UTF-8
allocation. The generated owners erase the private fields left behind.
Native vectors restore the original envelope, openings, and lineage
under the correct lane, reject duplicate fields in either layer, and
exercise a multibyte identifier at the byte cap. Substituting the
issuer, subject, nonce, or claims binding fails at the corresponding
restore boundary.

The Wallet supplies authenticated decryption and a validated issuer
receipt. The codec checks correspondence to those trusted inputs.
The shared gate and projection proofs assume the pinned generated
parser supplies its typed fields. Merkle hashing and lineage derivation
are exercised by native tests and the compiled common-root checks.

Attempts to combine malformed layouts, allocation cleanup, and exact
field projection reached two-minute local caps. The fixed-width opening
projection passed in about 81 seconds. The width and depth guards have
separate proofs, with native regressions for their use inside the decoder.

#### Generated Wallet field routing

The generated-source checker covers the complete merge, size, and
write methods for the attestation, its signer, the Wallet credential,
the private lineage child, prepared claims, each opening, and each
sibling. It pins the field types, wire tags, child destinations, and
matching size-cache slots. The repeated-field lemma applies to both
opening and sibling lists. The generated code charges the element
budget before decoding a child, appends only after success, and writes
the list in encounter order. The canonicality lemma applies to the
singular signer and lineage children. Native vectors reconstruct the
original owner from split children and reject both aliases at the
exact admission gate.

The sensitive-field generator erases the previous relationship DID
before Buffa merges the replacement string. This covers replacement
that grows the allocation and errors after a recognized string tag.
The source checker requires erasure in that branch, and the native
handler test checks truncated, invalid UTF-8, and multibyte fields.
The argument relies on the pinned Zeroize implementation, Buffa's
UTF-8 and length-delimited copy contracts, and the field routing and
streaming comparison lemmas. It treats the complete generated parser
through those component contracts. Run the checker and its mutation
tests with `python3 scripts/check-protobuf-repeated-fields.py` and
`python3 scripts/test-protobuf-repeated-fields.py`.

#### Wallet claim and lineage restoration

The opening traversal proof covers every admitted count from 2 to 64
and a failure at any opening. Each call receives the original opening,
its exact preceding slice, the total leaf count, and the caller's
authenticated hash lane and issuer root. Success requires all calls to
succeed. The field checks require the opening index to equal its
position and reserve slot zero for the lineage name and its 64-byte
value. A later opening must have a different name from the reserved
name. Every opening also needs a nonzero salt and an admitted value length.

The Merkle step proof covers all occupied positions and widths through
64. It rejects a missing neighbor with noncanonical padding, chooses
the exact left and right operands for the current index, and advances
the position and width only after the selected parent hash succeeds.
The path proof checks the original leaf and six sibling references,
digest chaining, missing or extra siblings, hash failure propagation,
and equality with the exact issuer root. The traversal harness uses
equal sibling and empty digests to exercise the path under canonical
padding and varies a digest at any level. The step proof separately
ranges over arbitrary sibling and empty digests. The
[compiled membership checks](#common-credential-root-claim-membership-and-subject-join)
and native vectors cover the concrete hash transcripts.

The lineage check passes the original secret root, relationship DID,
nonce, issuer key, and subject key to the derivation. It requires
the first opening to contain exactly the derived context hash followed
by the tag. A matching later value cannot stand in for the reserved
opening. The comparison proof ranges over arbitrary context hashes,
tags, and lengths through 65 bytes. The Wallet composition proof
propagates a claim failure before lineage validation, passes the same
verified claim owner to that validation, and requires both results for
success. Native tests restore 64 openings in both lanes, then reject a
changed last path and a different relationship identifier. When both
are wrong, the claim failure is returned first.

The proofs model hash and derivation outcomes at their typed call
boundaries. The [compiled lineage checks](#common-credential-root-lineage-derivation-and-reserved-leaf)
and reviewed derivation vectors cover concrete transcript agreement.
The proof suite relies on the selected hash and HKDF implementations
for their cryptographic properties.

The combined path and padding harness reached its two-minute local
cap. The single-level proof passed in 4 to 7 seconds and the six-level
proof in 30 to 42 seconds. The opening traversal proof passed at the complete
64-opening bound in about 81 seconds.

### Bulk active-set publication

The publication codec compares the canonical encoding as a stream. The
bounded Buffa parser owns the packed IDs, and successful admission moves
that allocation into a zeroizing owner. The comparison includes the
embedded snapshot's exact bytes. The same decoded snapshot goes through
its own byte cap and the signed snapshot field conversion. Admission
does no Merkle or signature work.

Kani checks arbitrary packed lengths. A partial 32-byte identifier fails
even if the number of complete identifiers would fit. A whole list is
bounded to `2^20` identifiers. A separate proof checks that the unpacked
slice borrows the original packed bytes. For every possible pair of IDs,
the actual loop step requires a nonzero current ID and a strict increase
from its predecessor. It returns the current identifier as the next
accumulator. The empty prefix starts with no predecessor, and transitivity
of unsigned 256-bit order extends the invariant to the full list.

The authentication harness models the snapshot verification and tree
construction outcomes. A rejected snapshot prevents the tree call.
Successful verification passes the original identifiers in order and
requires the computed set root to equal all 32 authenticated root bytes.
It returns the original verified snapshot and constructed set. The
production calls obtain each root from that same returned owner. Native
tests exercise signed snapshot verification and Merkle construction,
including substitution of a different canonical list under a valid
snapshot. Native admission also covers empty and full sets, excess
capacity, and duplicate or unknown fields in the embedded snapshot.

### Wallet active-set path assignment

The assignment decoder uses the streaming check with the existing wire
cap and the separate element-memory budget for a full-depth path. It
requires v1, three nonzero fixed-width bindings, a nonzero sequence, and
a present sibling message. Its declared count must equal the actual
number of 32-byte siblings. Depth is bounded to 20 and the index must be
less than `2^depth`. Depth zero admits index zero. Both the encoder and
decoder enforce the index bound, so an assignment with a previously
accepted out-of-range index now fails before use. The path copy retains
its zeroizing owner even if a later sibling fails.

Kani checks arbitrary bindings, sequences, indexes, declared lengths, and
actual sibling counts against these predicates. With the decoder's
reservation in place, the append proof checks every possible prior path
prefix and sibling length through the assignment's wire cap. A
32-byte node appends its exact bytes without altering the prefix or moving
the allocation. A bad width leaves the prefix intact for erasure. Repeating
the checked step from an empty prefix preserves each original sibling in
order across the full depth. The first whole-loop proof reached the
two-minute cap. The append proof passed in about 100 seconds locally.
Native regressions cover every valid depth, the last legal and first
illegal index at each depth, normalized nested aliases, and a malformed
final sibling. The signed publication integration test reloads the
assignment and uses its decoded index and siblings for membership and
holder admission. The Wallet supplies the expected feed and the trusted
snapshot and remains responsible for securely storing the path and
enforcing its durable sequence floor.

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

### Native verifier command and response handoff

Staged bundle verification, exact compact verification, and the common-root
and prepared raw entry points send their admitted command through the same
native handoff. The compact admission harness checks proof and artifact
identity, circuit, suite, and the session-binding result for session inputs
in both hash lanes. The common-root harness checks circuit, suite and
artifact identity for a public session in both lanes. They use tagged
inputs at the layout and command encoders and check that the encoder receives
the original proof and public-input bytes and the key from the admitted
artifacts. The prepared artifact selection harness varies the requested and
resolved source stages and lanes independently. It reaches rejection for an
otherwise exact reference in the opposite lane and for an issuer-envelope
reference paired with the claim-root artifacts, which use the same raw
layout. The prepared command harness checks the original owners at the
validated route and models serialization.
Provider harnesses separately check exact key resolution and stage dispatch
for the required slots.

The shared handoff harness models CRS readiness and the FFI call. It checks
that a rejected command never acquires the process lock, an unavailable or
poisoned state never calls transport, and a ready state passes the exact
command allocation to the transport while holding the guard. The production
response decoder runs on that call's response. Transport errors, an explicit
false result, malformed responses, and truncation all prevent success.
The mutex implementation, FFI, and proof system remain outside this model.

Linked regressions use independently generated valid and tampered proof
vectors. The compact session test checks its original transaction and
modified public inputs. The common-root public-session test calls the raw
native verifier on the linked proof and cross-checks it with the pinned
Barretenberg CLI. The prepared regression exercises every required stage
through linked native verification and mobile FFI in both lanes and modes.

### Common credential root raw ABI

The pinned Noir gate checks every named public parameter and struct member
in all 14 common credential root sources and the two private-persona session
sources used by the same verifier. It compares types, array lengths, member
order, and consecutive ACIR public witness indexes. Independently encoded
fields must survive Rust admission unchanged. Every field rejects nonzero
padding, and every stream rejects a missing or excess field. The claim
length is checked at 0, 1, 64, and 65.

Three Kani proofs check the Rust admission used by those compiled vectors.
The first relates every registered circuit and arbitrary revision to the
eight compiler-order field counts. The second proves the scalar kind at
every position in those layouts in both hash lanes. The third checks every
256-bit word against an independent pair of big-endian limbs. Byte fields
fit in eight bits, time and list-size fields fit in 64 bits, and the claim
length is in 1 through 64. Exact stream length and the field loop apply
these predicates before the owner can enter proof verification.

The same test checks that the public Rust readers find the challenge,
audience, and transaction in every ABI. It also checks claim name and
value, the root-status Merkle root, lineage expiry and credential binding,
and the issuer-status key, list pointer, binding, and validation time.

```sh
scripts/check-claim-acir.sh /absolute/path/to/nargo common-root
```

### Common credential root input guards

Each of the seven raw circuits per lane and the reused private-persona
session requires a nonzero challenge, audience hash, and transaction-data
hash. The compiled checker maps the guards to the ABI witnesses established
by the same layout check. It substitutes zero for one required input at a
time and requires an ACIR equation that contradicts the substitution.
Removing that equation must defeat the corresponding check.

| Circuit stage | Additional nonzero inputs checked |
| --- | --- |
| Root attestation | Attestation authority key, wallet root, and assurance policy ID |
| Root status | Wallet root, attestation ID, and public active-set root |
| Lineage | Wallet root, issuer and subject keys, envelope hash, claims root, relationship DID hash, and relationship nonce |
| Issuer credential status | Issuer key, envelope hash, and claims root |
| Public and private persona claims | Issuer, subject, and persona keys, envelope hash, and claims root |
| Public and private persona sessions | Persona key in its corresponding public or private witness position |

A key guard requires at least one nonzero byte across both coordinates.
The signature checks establish the required use of those coordinates.
Claim and join salt guards are checked with their respective membership
and transcript equations.

### Common credential root claim membership and subject join

The compiled public and private claim circuits have the six-level
`CLM1`, `LEAF1`, and `NODE1` membership checks in both lanes. The
checker derives the disclosed value, name digest, hidden claim root, salt,
and path from the exact ABI. It verifies all 64 value lengths, both
directions at each Merkle level, and every byte of the hidden root.

The public and private claim circuits and lineage circuits in both lanes
bind the subject join to the exact SHA-256 transcript
`RMSJOIN1 || subject_x || subject_y || join_salt || challenge ||
audience_hash || transaction_data_hash`. The checker verifies all four
compression blocks, the nonzero salt constraint, and the public digest
equality. Reordering subject-key words or removing the salt check fails
the compiled gate. The Rust join check compares these request-scoped
subject commitments between the claim and lineage proofs. Relating equal
commitments to equal hidden subjects uses SHA-256 collision resistance.

### Common credential root persona authorization

In both lanes, the public and private persona-session circuits require a
successful P-256 signature under the persona key at the exact ABI inputs.
The signed digest is the lane hash over the challenge, audience hash,
transaction-data hash, and big-endian expiry, prefixed by `PERS1` for public
mode or `PERS2` for private mode. The session and selected-claim circuits
both require their public session binding to be the lane hash over those
request fields preceded by the same persona coordinates and the matching
`PSESB1` or `PSESB2` tag. Private mode takes both coordinates from private
witnesses. These digest relations support the Rust equality join between
the session and claim stages.

Each selected-claim circuit verifies a signature under the issuer key over
`SHA256(BINDSUB1 || envelope || subject_x || subject_y)`. The circuit also
verifies a signature under that subject key over the lane's `LINK1` hash
of the compressed persona key. The checker resolves the prefix in both
parity cases and derives contradictions from equal subject and persona x-coordinates and
from the reserved lineage name hash. Mutations swap signature-message
bytes, remove signature success assertions, change the expected mode tags,
and remove the checks that rule out the two forbidden inputs.

The Rust helpers use a shared framer for each purpose before selecting
SHA-256 or Poseidon2. Kani checks each of the six production entry
points with a modeled hash. The selected hash receives exactly one
preimage and returns its arbitrary digest bytes to the caller. The
proofs cover every byte of the 38-byte `LINK1` frame, the 109-byte
authorization frame, and the 174-byte session-binding frame. They range
over both persona modes, both SEC1 parity prefixes, all key and request
bytes, and all expiry values. The Poseidon2 helpers propagate the modeled
backend failure. The key-bearing temporary frames are zeroized on drop.
An isolated mutation that swapped the audience and transaction hashes
in the authorization frame failed the exact-byte assertion.

The reviewed set of 12 domain prefixes is pairwise prefix-disjoint.
The set includes the persona authorization and binding domains,
credential-subject session domains, and prepared-token and presentation
domains. `LINK1` is the shared subject-to-persona key authorization.
The common-root private session deliberately selects the same
`PrivatePersonaClaimV1/Session` circuit as the baseline private-persona
session. Its `PERS2` signature and `PSESB2` binding therefore have the
same meaning in both consumers. A registry proof checks every common-root
slot against every baseline stage, with independently selected hash
lanes and modes. Only the private session in the same lane has an
identical source reference and package name. The complete presentations
have their own remaining stages and acceptance joins.

The common-root compiled tests keep the same key, request and expiry
while signing the opposite persona domain or `SESS1`. They also replace
only the public session binding with the opposite persona binding or
`SESSB1` binding. The compiled credential-subject circuit is checked
in the reverse direction with each persona domain. All combinations
reject in both hash lanes. The witness runner requires a compiled
execution failure for these cases.

### Common credential root attestation

In both lanes, the compiled root-attestation circuit requires P-256
verification under the exact public authority key. The signed digest is
`SHA256(RMRA1 || SHA256(RMROOT1 || root) || policy_id ||
u64_be(issued) || u64_be(expires) || u32_be(epoch))`. The checker proves
the exact commitment, transcript, and integer encodings. The bounded
integer comparisons require `issued <= request < presentation_expiry <
expires`; they also directly require `request < expires`.

The attestation ID is `SHA256(RMRAID1 || authority_x || authority_y ||
signed_digest || signature)`. Both stages compute the SHA-256
`RMATJOIN1` digest from the attestation ID and the `RMRJOIN1` digest
from the hidden root. Both transcripts include the same nonzero join salt,
challenge, audience, and transaction fields. In root status the ID is a
private input. The Rust verifier compares both public joins across the stages.
Binding equal joins to the same attestation identity and root requires
SHA-256 collision resistance.

Mutations remove the signature success equation, alter the signed times
or signature bytes in the identity, remove the presentation-expiry
comparison, change the root or ID in its join, and remove the salt
constraint.

### Common credential root active-set membership

The root-status circuit hashes the same private attestation ID used by
`RMATJOIN1` as `SHA256(RMSTL2 || attestation_id)`. The checker verifies
the emitted bounds on the index and path depth. The index is below
`2^20`. At every depth from 0 through 20 the checker verifies both child
orders for `SHA256(RMSTN1 || left || right)` at each active level. The
index bits apply least significant first. Every unused direction bit and
sibling is zero. The final selected digest equals all 32 public active-set
root bytes. Mutations remove the depth bound, change node input order,
remove unused sibling padding, and drop an equation binding a public
root byte.

The native publisher and wallet verifier share the framing helpers for
`RMSTL2` and `RMSTN1`. Kani checks every byte of the six status
hash frames, including the issuer-list padding and length commitment,
with SHA-256 modeled at its input and output boundary. A separate proof
checks the order of every pair handed to the node function for any path
depth from 0 to 20, any position, and arbitrary modeled node outputs.
The compiled reference witnesses reject an active-set root formed with
the issuer-list leaf domain or node domain in either hash lane.

Both lineage circuits also prove the exact `RMRJOIN1` commitment to their
private root, using the same join salt and request fields as their
`RMSJOIN1` commitment. The Rust verifier compares the root join across
root attestation, root status, and lineage. The active-set root is
authenticated separately by the verifier's signed snapshot policy.

### Common credential root issuer status and credential binding

Both compiled issuer-status circuits require P-256 verification under the
public issuer key over the exact `BINDVLD1` transcript. It includes the
hidden envelope and claim root, validity endpoints, status URL hash and
list ID, private index, and status purpose. Only purpose bytes 1 and 2
satisfy the constraints. The checked window is
`valid_from <= verifier_now <= presentation_expiry < valid_until`.

The emitter constrains the public list length to 1 through 1,000,000 and the
signed index below that length. The checker follows that index to its
chunk and byte, requires the selected bit to be zero, verifies the
canonical path depth, and reconstructs the public root with the same
`RMCSL1`, `RMCSN1`, and `RMCSR1` checks as prepared current state. It
also checks that unused direction bits and siblings are zero.

Both prepared and common-root fixtures compare the independent tree with
the native opening builder and verifier. The issuer status witnesses
reject the active-set leaf and node domains, a bare tree digest, and a
root committed to a different bit length in both lanes. Kani checks bit
selection for arbitrary chunk bytes and indices. A separate frame check
compares the four issuer-list prefixes and the two active-set prefixes
with the reviewed signed status and credential-binding prefixes.

Z3 checks that the bounded width calculation gives the least covering
power of two and that any in-range signed index selects a real chunk
and the original list bit. The check reaches both sides of a chunk
boundary and the maximum list length. Growing the width at an exact
chunk boundary yields a counterexample. The ACIR checker independently
checks the compiled path depth for every admitted chunk count.

The compiled public and private claim, lineage, and issuer-status circuits
all publish the lane hash of
`CREDB1 || issuer_x || issuer_y || envelope_hash || claims_root ||
challenge || audience_hash || transaction_data_hash || u64_be(expiry)`.
The checker verifies the entire transcript and digest equality, including
canonical digest bytes in the Poseidon2 lane. Swapping the envelope and
root fails the check. Under collision resistance, the Rust credential
join links the authenticated status data to the same issuer credential
used by the claim and lineage proofs.

Kani checks every byte of the 238-byte native frame for arbitrary field
bytes and expiry. The paired baseline references compare the native
derivation with the independently computed binding checked by their
credential-root and claim circuits. The common-root references perform
the same comparison for their stages. Both comparisons preserve the
intentional reuse of `CREDB1` in the two families and exercise SHA-256
and Poseidon2. The prepared credential binding uses `PRECB2`.

### Common credential root lineage derivation and reserved leaf

The lineage circuits require the public issuer key to verify P-256 over
`SHA256(BINDMRK1 || envelope_hash || claims_root)`. They derive the exact
SHA-256 context from `RMCTX1`, the issuer coordinates, relationship DID
hash, subject coordinates, and relationship nonce in that order. The
checker follows HKDF-Extract on the private wallet root using
`SHA256("ReallyMe/common-credential-root/v1/HKDF-Extract")` as salt, and
one HKDF-Expand block with the context digest and counter byte 1. It
recomputes both folded SHA-256 chaining states and verifies both HMAC pad
layouts. The pinned Barretenberg XOR gadget supplies byte bounds where
the compiler omits explicit range opcodes. It checks the width of the
chunks and their recomposition to the original operands.
[Barretenberg 6.0.0 logic gate](https://github.com/AztecProtocol/aztec-packages/blob/v6.0.0/barretenberg/cpp/src/barretenberg/stdlib/primitives/logic/logic.cpp)

The reserved claim is the exact 64-byte concatenation of the context
digest and derived lineage tag, committed with the private nonzero claim
salt and the lane's `CLM1` hash. The leaf uses the fixed
`SHA256("reallyme.lineage.v1")` name. The emitted constraints fix the
index to zero and the path to six levels. The checker traces the
accumulated digest on the left at every level and requires equality with
all 32 bytes of the signed claim root. Mutations change the extract
chaining state, HMAC pad, relationship context, or envelope, or remove
the signature success, slot, salt, or root equation.

### Common credential root reference witnesses

The public and private selected-claim circuits accept independently
constructed disclosures at the value-length and Merkle index bounds.
The cases include both sides of the SHA-256 padding transition, both
compressed persona key prefixes, and an expiry of `u64::MAX`. The typed
builders preserve the compiled ABI inputs and agree with the wallet's
mode-specific session binding. Each mode's compiled session circuit
accepts a separately signed witness with the same request, persona, and
session binding. A signature over the original session expiry fails after
the expiry and its corresponding session binding change.

Both claim circuits reject a valid membership opening for the reserved
lineage name and a subject link signed for a persona that matches the
subject. The negative cases also exercise length, padding, path, salt,
and commitment mismatches. In each lane a paired private-claim check
changes the persona and its authorization while preserving every public
input except the request-scoped session binding. The public mode exposes
the persona coordinates as explicit inputs.

The root attestation, active-set membership, lineage, and both selected-claim
circuits accept a join salt with only the final bit set. For each circuit
and hash lane, the reference recomputes every affected public commitment
for an all-zero salt and holds the credential, request fields, signatures,
and Merkle openings fixed. The compiled constraints reject that witness
even with matching public commitments.

The common-root scope constructs the relationship context and both HMAC
steps of HKDF-SHA-256 independently of Noir and compares the context and
tag with the wallet derivation. In both hash lanes it builds the reserved
leaf and a selected claim in the same tree, derives their six-level
openings, and signs the exact issuer root with a synthetic P-256 key.
The compiled lineage and selected-claim witnesses share the issuer,
root, subject join, and credential binding. The lineage circuit rejects
independently signed roots for a different leaf slot or claim name. It
also rejects altered relationship data, joins, signature, or opening.

The attestation reference independently derives the root commitment,
signed digest, low-S signature, and attestation ID. The wallet and
authority transcript APIs agree on the ID from their respective input
forms. Accepted cases exercise inclusive issuance, the strict time
ordering, both epoch endpoints, and expiry at `u64::MAX`. Rejection
cases cover equal endpoints, a request before issuance, and mutations to
the signed transcript or joins. The active-set witness uses the ID of
the attestation accepted by the compiled circuit and the same root and
request joins.

The active-set cases include depth zero, both sides of a depth-one tree,
and openings at depths 19 and 20, including index `2^20 - 1` and mixed
directions. The singleton and two-leaf roots match the active-set builder.
The large openings use synthetic commitments for the adjacent subtrees.
The circuit rejects index and depth overflow, unused index bits and
siblings, and a root constructed with the opposite child order. Signed
snapshot admission is checked at the authority and verifier boundaries.

Issuer status reuses the lineage fixture's issuer and claim root. The
test derives the same `CREDB1` binding for the same request and expiry
and compares it with the wallet API. The independent status tree and
wallet agree on the chunk, root, and path across every depth transition,
all eight bit positions, and the one-million-entry limit. The compiled
checks cover the inclusive issuer start and verifier time bounds and the
exclusive issuer expiry, including an interval ending at `u64::MAX`.
The selected-bit and path-depth rejections carry independently
recomputed roots. Every accepted reference uses the production typed
builder and preserves all decoded public and private ABI inputs.

### Paired common-credential-root witnesses

One synthetic request and verifier policy are used in both hash lanes and
persona modes. Each lane independently derives and signs the commitments for
two credentials with distinct issuers, subjects, claims, and issuer status
entries. The paired check captures the original public fields from all 36
solved slot witnesses in the sealed common-root scope. The production decoder
checks the field layout and session binding, and the production join checker
accepts each complete presentation under the same policy.

The fixtures with the original request, a rotated salt, and a fresh request
also pass through the canonical verification request and response codecs in
each lane and mode.
The injected verifier checks all nine original streams byte for byte in
order, including each slot's exact circuit, mode, suite, and fixture
artifact identity. The private session carries a manifest digest and the
raw circuits carry artifact-set identities, as in the release path. The
injected verifier models linked verification for those solved inputs.
The response reproduces the verified mode, count, and suite and carries
the independently computed SHA-256 of its exact request bytes. A report
from the original request fails correlation with either alternate request.
The linked release checks separately verify proof bytes under the pinned
keys.

Replacing any one slot with its independently solved witness from a fresh
request fails the joins over the compiled inputs after the injected verifier
accepts all nine slots. That verifier also accepts each lineage, claim, or
issuer-status witness for the same circuit in the opposite credential role.
The join checker then rejects the unexpected issuer. Advancing the verifier
clock to expiry returns a typed failure bound to the exact request. The
request and proof diagnostics are identical across the success and rejection
cases.

For each credential role, the reference builder also changes one unrelated
status bit while keeping the signed index active. The update changes the
opened chunk for one role and a sibling chunk for the other. Both openings
match the native wallet's root and path and satisfy the compiled circuit
at the same check time. The alternate witness changes only the public root.

For the global active set, the paired fixture solves a two-member opening
and a singleton opening for the same attestation. A separate synthetic
status authority signs both roots using the reviewed `RMRSTAT1` transcript.
The signed snapshots round-trip through canonical protobuf and verify
against the pinned status-authority key. The native wallet returns the
same position and siblings as each independent opening. At the same clock,
advancing the supplied sequence floor to the newer authenticated sequence
rejects the older publication with `SequenceRollback`. The deployment
owns persistence of the floor. [Signed root-status admission and rollback protection](#signed-root-status-admission-and-rollback-protection)

The canonical exchange checks all 64 pairings of proof and trusted
selections across the global active set and the two issuer lists in each
lane and persona mode. The global policy root comes from the corresponding
authenticated snapshot. Acceptance requires all three proof roots to match
their trusted values. Every mismatch returns `BindingMismatch` after the
injected backend accepts the exact streams. Updating one snapshot while
holding the other two fixed preserves the verification report metadata.

The linked mobile proving gate adds one root-status proof for each hash
lane and persona mode against the staged release index. It reproduces
the fixture's singleton root, then adds an unrelated fixture identifier
and uses the native wallet's opening under the second signed snapshot.
Only the root changes in the compiled public field stream. Both proof
packages use the same exact circuit, suite, and release artifact identity.
The C ABI accepts the matching updated snapshot with the other eight proofs intact.
Both directions of proof and policy root mismatch return `BindingMismatch`.
Presenting the new proof with the original raw inputs returns `InvalidProof`
under the release-pinned verification key. The test correlates each decoded
response with the SHA-256 of its exact request.

The same linked gate generates an updated issuer-status proof for each
credential role in every lane and persona mode. The two fixture lists
start at the same root. Changing a different unrelated bit in each list
leaves both signed credential indices active and creates two distinct
roots. The wallet rebuilds each opening. The linked prover preserves
every other public field, and both versions verify under the same
release-pinned key for that slot. Each update succeeds with its own matching policy root, and
both updates succeed together. In either role, proof-to-policy root
mismatches and exchanged policy roots fail with `BindingMismatch`.
Pairing either updated proof with its previous public fields fails with
`InvalidProof`. The trusted list bytes come from the fixtures. Issuer
list authentication and rollback protection are checked at authority
admission. [Encrypted verifier status floors](#encrypted-verifier-status-floors)

Each corresponding slot exposes identical named public fields after removing
its lane-specific credential and session bindings. Each removed binding is
checked against its independent derivation. Both lanes reject a changed
challenge, a changed second issuer status root, and reversed credential roles.
The agreement check covers this paired fixture. The compiled constraint checks
and symbolic join proofs establish their own separately stated properties.

The paired test also solves four issuer-status witnesses for each role in
both hash lanes and persona modes. Their decoded check times are one tick
before the request, at the request, one tick after it, and at presentation
expiry. With one role refreshed, the join checker accepts unequal times
through the older proof's maximum age. One tick later the older role fails
while the refreshed role remains current. Refreshing both roles restores
acceptance. Each role independently rejects a status witness from before
the request or after the verifier clock. The circuit admits a check time
equal to presentation expiry. The host requires a live presentation and
rejects at that boundary, even with a permissive maximum age.
The rotated-salt and fresh-request fixtures solve only the status witnesses
used in their exchange checks.

#### Presentation expiry across common-root slots

In each hash lane and persona mode the reference builder solves a second
presentation with an expiry one tick earlier. It keeps the request,
attestation identity, ordered credentials, and trusted status roots fixed. The
compiled public fields agree outside the expiry and its dependent session
and credential bindings. The root-status stream is byte-identical.

The production join checker evaluates all 256 ways to select the original
or earlier expiry for the eight expiry-bearing slots. It accepts the two
coherent presentations and rejects every mixed selection with
`BindingMismatch`. The canonical exchange checks both coherent selections,
each one-slot substitution in both directions, and a complete
lineage, claim, and status substitution for either credential role. Its
backend accepts the exact solved input streams for all nine slots.
With a verifier status-age policy that leaves both sets of status proofs
current, both presentations pass one tick before the earlier expiry.
The earlier presentation returns `PresentationExpired` at its boundary
while the later presentation still verifies. Both expire at the later
boundary. These checks exhaust the substitutions for the two compiled
witness sets. The linked proof gate checks cryptographic verification
under the release keys.

The linked mobile test also shortens the presentation expiry by one second
in the checked-in synthetic stage requests. It derives the dependent
credential and session bindings and signs the new session prehash with
the fixture persona. The issuer signatures, attestation identity, and
trusted status roots remain fixed. In each lane and mode, the C ABI
produces eight fresh proofs under the same exact release pins and accepts
the coherent shorter presentation with the original root-status proof.
The test verifies that only expiry and its dependent bindings changed in
the compiled public fields. It substitutes each shortened proof and each
complete credential role into the original, and the original attestation
into the shorter presentation. Every substitution returns `BindingMismatch`.
The shortened attestation paired with its previous public fields returns
`InvalidProof`. The linked verifier accepts each coherent proof set
immediately before its expiry and rejects it at the exclusive deadline.
The native proving gate completed in 158 seconds on macOS arm64 with
staged mobile artifacts required.

### Common-root presentation observations

The paired sealed test solves complete nine-slot presentations in both
hash lanes and persona modes. It holds the attestation, two issued
credentials, persona, verifier, clock, and status snapshots fixed. One
variant rotates the join salt at the same challenge. Another changes both
the salt and challenge. With only salt rotation, every root, attestation,
and subject join changes, while the credential and persona-session
bindings remain equal. With a fresh challenge, those bindings change as
well. Every other public field agrees. Public mode exposes the same
persona coordinates in the session and both claim slots. Private mode
keeps those coordinates in the witness.

The test sends the exact solved public inputs through the Rust request
and verifier with a modeled proof verdict. The returned mode, proof
count, and suite are equal across the three cases. The diagnostic output
also agrees and redacts the join policy and raw field streams. A wrong
trusted issuer feed returns `BindingMismatch`, and verification at
presentation expiry returns `PresentationExpired`, in every case.

The verifier sees the disclosed claims, issuer keys, active-set root, and
each issuer's status locator and evaluation time. The root authority
publishes one complete active set for all holders of a feed. The wallet
can select a path locally using this publication. The model compares the
feed, the two issuer locators, and the validation time as status
observations. Two different records or members can share these
observations when the feeds serve both. A feed assigned to a single
record or a small set narrows the candidates.

An issuer that shares the matching envelope digest and claims root can
recompute that role's `CREDB1` for the verifier's public request and
expiry. The reference compares this recomputation with the production
binding helper. Exact candidate recomputation for `RMATJOIN1` also
requires the private presentation salt, even when the authority supplies
the attestation identifier. The Z3 model checks these recomputation
conditions and the equality of persona and status observations. It
requires distinct session-commitment outputs for the modeled pair of fresh
requests. Its mutation tests expose hidden persona coordinates, forward
an attestation identifier in the status observation, and change the salt
requirements of the two transcripts. The model covers those fields and
the stated record-sharing assumptions. Network metadata, proof bytes,
and deployment timing remain independent sources of observations.

## Rust claim bundle verifier

The production Rust provider requires the session, credential-envelope,
credential-root, and claim stages in that order. Kani checks that the
production stage loop requires all four successful results and returns the
first error. The model varies each stage label and outcome, with counts
from zero through five to exercise both sides of the exact count check.

The constructor and statement decoder share one agreement rule. Kani proves
that an absent field preserves the accumulator, the first present value is
retained, and every conflicting value returns `BindingMismatch`. The single
step holds for arbitrary previous and incoming values, including both key
roles, all digest and claim bytes, lengths, and expiries. Applying the step
successively requires agreement among every stage that supplies a field.

Separate harnesses prove that the production commitment and statement
accumulators observe the exact decoded fields. They reject a conflict in
any of those fields and preserve the correct values on success. A further
harness checks that constructing the claimed statement requires all
mandatory fields, admits the optional persona key, and preserves the
issuer, persona, commitments, expiry, and original claim prefix. This
property includes the length and zero-padding rules. The harnesses model
erasure only after the affected values' final use.

The compact descriptor proof covers both baseline profiles and hash lanes,
including exact absence for optional fields. A separate proof checks the
fixed-width reader for arbitrary bytes, start and end indexes, and every
baseline compact length. It checks the exact original bytes on success and
rejects a range with an invalid length or offset. The baseline join regression
uses the real decoder and constructor for 384 cases across those profiles
and lanes. It changes each join field across every subset of stages. An
isolated mutation that routed the credential binding into the envelope join
failed the Kani mapping assertions. The full compact decoder's selection of
named fields is exercised against independent offsets by native tests. Its
combined symbolic runs reached their local time limits.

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

### Status-qualified verifier acceptance

The four-stage verifier supplies presentation-bound evidence. Its proved
stage loop requires every original proof and an authorized key for each
circuit. The status-qualified verifier then requires the fifth proof over
the admitted issuer-status public inputs. Only after the credential and
purpose checks can it consult the issuer authority. The lookup takes the
verified claim issuer, the fifth proof's list identifier, location digest
and purpose, and the original request clock. The result carries the
original verified claim statement.

The acceptance harness uses the real control flow from the four-stage
result to the final statement. It varies the first failed claim stage,
fifth-stage outcome, decoded status statement, authority result, proof
age, and root match. It checks call order, original owner identity,
typed failures, and the returned claim. The model varies every byte of the
claim name, full-width value, and session link, and both cases of the optional
persona key. The four-stage result, raw ABI, and credential and feed
predicates are modeled at their typed boundaries.
Their independent proofs and the native regressions provide evidence for
those boundaries. Erasure of synthetic proof fixtures is outside the
call-order model.

The native dispatch test generates and verifies five linked proofs for each
baseline profile in each hash lane. It compares every returned statement and
report field with the inputs of the solved Noir witnesses, including the exact
unpadded claim value, the commitment shared with the status proof, the session
link, expiry, and status purpose. It also checks rejection at the expiry
boundary, for a different issuer or purpose, and for a different status root.
The native test supplies the current feed as verifier policy. Signature,
freshness, and rollback-floor checks belong to the status authority.

Kani checks the fifth-stage provider in both lanes. An unsupported suite
prevents artifact resolution. Resolution uses the canonical issuer-status
slot, exact circuit reference, and suite. A resolver error, mismatched
reference, or mismatched typed identity prevents native verification.
The provider forwards the admitted verification-key allocation and the
original proof and public-input owners. Native failure propagates.
The harness models resolution, artifact hashing on short fixtures, ABI
admission, and linked proof verification. The release-index and linked
command checks establish the corresponding production boundaries.

Two separate Kani proofs check the feed predicate. The time check
quantifies over every pair of unsigned 64-bit timestamps and uses a
widened interval to check the inclusive 300-second window, including
future, zero, and maximum timestamps. At an admissible proof age, the
field check quantifies over two independent complete feeds and the
required purpose. It varies all three 32-byte fields, both lengths,
and the purposes simultaneously. Reachable cases include each isolated
field mismatch and multiple mismatches in the same feed. The issuer,
expiry, and credential commitment join has its own proof. The authority
authenticates the signed feed and enforces its durable rollback floor.

The native API regression runs both claim families in both lanes. It
checks original request and proof identities at each injected boundary,
the order of calls, and the first rejection. The linked platform
regression uses the pinned library and reviewed artifacts in both hash
lanes. It generates five real proofs for each claim family in each lane,
checks the successful five-proof report, and requires rejection for a
different trusted issuer, a changed root, and a mutation of each proof.
The generator selects the hash for the circuit's session, claim, and
credential transcripts. Both issuer-status circuits use SHA-256 for their
signed validity and status-tree transcripts. The default SHA-256 fixtures
reproduce their previous bytes. The test supplies the current feed from
its synthetic fixture. Deployments must obtain that feed from their
authenticated status authority before it enters the platform request.

### Paired status-qualified claim presentations

The `status-qualified-paired` scope independently derives and solves the
baseline statements and the issuer-status circuit for two credentials of
one issuer. The credentials have different signed claim roots and different
status indices on the same list. For each baseline profile in both hash
lanes, it also solves a fresh challenge and an opening against a second
snapshot of the same list. The snapshot changes an unrelated bit, so the
selected credential has a valid opening under both roots. The reference
constructs the list tree in leaf order and checks the wallet opening.

The production Rust verifier receives the exact solved public fields with
modeled proof verdicts. Matching evidence for either credential and either
snapshot reaches the issuer authority and preserves the verified claim and
request commitments. The returned name hash and exact disclosed bytes
match the original reference claim. Crossing request challenges fails at request
admission. Crossing credentials for the same request, issuer, expiry,
and feed fails before the authority lookup. A valid proof for the other
snapshot fails when the authority supplies the current root. With the same
current root, status proofs at age 300 seconds are admitted, while proofs
one second older or one second ahead of the verifier clock are rejected.
Every age case independently solves in ACIR with a valid signed interval.

The fifth proof also solves with the independently derived absence
digest for the same credential, clock, challenge, audience, and status
root. A fully matched absent-transaction presentation returns the exact
five-stage result. Moving the fifth proof between the supplied and
absent transaction cases fails during request admission, before either
proof verification or the status authority lookup.

For both hash lanes, the reference signs and solves otherwise identical
revocation and suspension status statements with their respective wire
purpose bytes. Each proof is used with both baseline profiles. Matching
policy and feed return the exact typed status purpose and the original
disclosed claim. An opposite-purpose proof fails after proof verification
and before the authority lookup. When the proof matches policy and the
authority replies with the other purpose, feed validation rejects it.
The list root, length, ID, and location are held fixed in these cases.

The same sealed scope accepts a proof at the signed start and an actual
verification at the last second before presentation expiry. These cases
use a signed end one second after presentation expiry. The circuit rejects
freshly signed cases with a proof one second before the signed start,
a signed end equal to presentation expiry, a proof one second after
presentation expiry, and an empty signed interval. A proof timestamp at
presentation expiry solves. Using it at the last live verifier second
fails the future-proof check, and verification at expiry fails during
presentation admission.

The timing lemma in `scripts/check-acir-radix-lemma.py` composes the
checked circuit interval with the Rust expiry join, live presentation
check, and non-future status timestamp. Over the full unsigned 64-bit
domain it establishes
`valid_from <= verifier_now < presentation_expiry < valid_until`.
It reaches the inclusive signed start, both one-second upper gaps, and
the maximum signed end. The lemma assumes the signed interval proved by
the compiled circuit and the exact public inputs admitted by the verifier.

Sealed qualification requires all 18 paired records to identify the same
source closure, dependency digest, program, key, and reviewed index as
their corresponding constraint checks. This joins the compiled statement
evidence to the verifier's policy. The linked native regression checks
cryptographic verification against the pinned keys. The Rust verifier
supplies its clock and relies on the authority to authenticate the current
feed.

### Status-qualified presentation observations

The Rust verifier regression pairs presentations with different nonces,
session links, and credential commitments for each baseline profile and
hash lane. It holds the audience, transaction, issuer, feed, claim, and
verifier clock fixed. With modeled proof verdicts, the authority receives
the same issuer, list identifier, location digest, purpose, and clock in
both runs. Each accepted statement preserves its own commitments and the
original shared claim. Crossing the fifth proofs gives `BindingMismatch`
before either the proof verifier or the authority is called. The compiled
baseline observations cover how the commitments change with fresh requests.
The linked status-qualified verifier checks bind the fifth proof to that
statement and the configured feed.

Swift and Kotlin exercise the credential-subject result projection with
paired synthetic native reports and different request nonces. Both preserve
each request's session binding, each report's exact commitments, and the
shared issuer and status purpose. Both send the same current feed in the
native request, and result descriptions are identical across the pair.
The issuer and list locator remain stable observations at the lookup
boundary. The disclosed claim remains visible to the verifier. A privacy
claim across those observers requires a model of the records they share,
including clock and transport metadata.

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

### Exact-source artifact identity

The shared encoder streams the legacy transcript to SHA-256. It hashes
the domain line `reallyme-zk-linked-all30-v1\n`, the source path
`{hash}/families/{family}/{stage}\n`, the production proof suite followed
by a newline, then the three fixed 32-byte digests for source closure,
program bytecode, and verification key in that order. The packager,
release-index decoder, and exact-source diagnostic loader use that
encoder.

Kani checks the actual transcript segments for every registered source
circuit, arbitrary revisions, and arbitrary digest bytes. It checks the
delimiter-free path components and distinguishes all 46 registry entries.
The artifact prefix is disjoint from the five reviewed request,
holder-authentication, status, credential-binding, and token-authorization
prefixes. Native tests compare the streamed digest with the original
concatenation for all 46 source circuits and with independent SHA-256
vectors for both hash lanes.

The legacy digest carries the source coordinate and content hashes.
The revision and source-lock digest travel alongside it in the exact pin.
With SHA-256 modeled at the identity boundary, Kani checks all 26 raw
common-root and prepared source entries with nonzero digest fixtures.
Both pin constructors reject any other revision before hashing, supply
the exact source coordinate and content digest roles to the encoder,
require the computed identity, and retain the exact pin. A native test
recomputes the same legacy identity for another revision and confirms
that each pin still rejects it. Swapping the bytecode and key digest
segments in an isolated build fails the framing proof. Digest-level
separation depends on SHA-256 collision resistance.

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
first-error behavior. The exact circuit check varies the expected and resolved
lanes independently and rejects a foreign circuit even when the digest bytes
and identity kind agree. A dispatch harness checks that every slot forwards the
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

The linked regression also substitutes the other lane's complete proof
package and then its release identity alone, in every slot, both directions,
and both persona modes. Platform admission rejects all 36 substitutions of
each kind. In the staged release the two SHA-256-only circuits, root
attestation and active status, have byte-identical keys across lanes and
distinct release identities. For the remaining 28 substitutions the exact
destination key pin rejects the foreign key. Using the destination key with
the original foreign public fields and proof yields 24 linked cryptographic
rejections and four session proof length rejections.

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
- The snapshot harness chooses one of two active-set roots independently
  for the proof and verifier policy. Each issuer proof and policy value
  independently choose any combination of changes to the status root,
  list length, list identity, URL hash, and purpose. The checker succeeds
  exactly when the active-set roots match and both complete issuer snapshots
  match their own roles. The proof models decoding and status values
  supplied by the verifier. A separate harness proves the issuer status
  time window and maximum age for arbitrary `u64` timestamps.
- The expiry harness gives all eight expiry-bearing slots independent
  `u64` values, along with the attestation request time, the verifier's
  request time and clock, both status check times, and the maximum status
  age. With matching non-time fields, success requires the attestation's
  public request time to match the active request, a common expiry within
  the maximum lifetime, a verifier clock at or after a nonzero request
  and before expiry, and two fresh status checks within that window.
  The model holds the session and credential commitments fixed so the
  expiry comparisons must detect every mismatch independently of the
  commitments. A separate harness verifies the exact lifetime errors
  against a widened arithmetic specification across the full `u64` range.

The expanded snapshot harness passed in 107 seconds locally and reached
all four cover conditions. These include matching updated snapshots and
rejection for an active-set mismatch, exchanged issuer roles, and an
independently updated second issuer. The request-subset harness passed in
188 seconds in a separate local run.

With Kani 0.68.0 on macOS arm64, the expiry join took 229 seconds and the
lifetime check finished in under one second. Both reached all of their
cover conditions, including acceptance with an expiry of `u64::MAX`, rejection
at the verifier clock boundary, and a mismatched second claim expiry.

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

Every prepared stage requires a nonzero token nonce, hidden envelope hash,
and hidden claims root. The issuer, subject, and holder key checks each
require at least one coordinate byte to be nonzero. For each obligation
the checker sets only those ABI witnesses to zero and derives a
contradiction in the compiled input constraints. It also finds the
strict comparison of the two prepared endpoints. The existing SMT
comparison check establishes that the ranged 64-bit operands and
remainder imply unsigned order in BN254. Its converse constructs a
bounded remainder for every ordered pair, with reachable cases at both
ends of the unsigned range. Widening the complement-form remainder by
one admits equal endpoints for a strict comparison. The constraint gate
requires each check in both lanes and verifies that removing its
identified assertion defeats that check.

For both compiled private claim circuits, the checker also traces the
`PKAUTH1` SHA-256 digest through both compression blocks to the enabled
P-256 signature check under the hidden persona key. Bounded equations
determine the holder's y-coordinate parity. The checker verifies both
parities, the exact holder x coordinate, the nonce, and both endpoints.
Disabling signature verification or removing its success assertion fails
the check.

In both lanes the issuer-envelope stage requires the issuer's P-256
signature over the exact envelope digest. The issuer-envelope and both
claim stages also require a separate issuer signature over
`SHA256(BINDSUB1 || envelope_hash || subject_x || subject_y)`.
The claim-root stage requires the issuer's signature over
`SHA256(BINDMRK1 || envelope_hash || claims_root)`.

The public and private claim stages require a subject signature over the
lane hash of `LINK1 || compressed_key`. The compressed key uses the
public holder coordinates in the public claim stage and the same hidden
persona coordinates used by `PKAUTH1` in the private claim stage. The
checker verifies both compressed-key prefixes and the canonical
Poseidon2 digest supplied to P-256. Swapping signed digest bytes or removing
the signature success constraint fails each edge check.

For the public claim, the compiled input constraints forbid the linked
holder and subject from sharing an x-coordinate. For the private claim,
they require a nonzero hidden persona key and forbid that persona from
sharing an x-coordinate with either the subject or the one-time holder.
The checker aliases each byte of the two x-coordinates to one independent
symbol. The contradiction covers every equal x-coordinate, with the y
coordinates left free. Removing each rejection assertion defeats its
corresponding check. One-time key selection and subject-to-holder
separation in the private flow are wallet obligations.

The compiled public and private claim circuits meet the same claim membership
contract as the baseline single-claim circuit. For all 64 value lengths, the
checker verifies the big-endian length, the exact value prefix, and the
nonzero salt in `CLM1`. The public value is zero after its declared length.
The checker traces that digest and the public name through `LEAF1` and six
`NODE1` steps into the same hidden claim root committed by `PRECB2`. The
index is below 64 and its bits select the child order from least to most
significant. The baseline constraint mutations also run against all four
prepared claim artifacts.

### Prepared claim reference witnesses

The prepared scope runs both claim modes in both lanes with independent
leaf, Merkle path, and signature construction. The cases include value
lengths 1 and 64, both sides of the SHA-256 claim padding transition, leaf
indices 0 and 63, mixed directions, both compressed-key prefixes, and an
interval ending at `u64::MAX`. The wallet's credential-binding and private
token-authorization digests equal the reference digests. Each typed
witness preserves all decoded inputs. The typed builder rejects using
the other mode's artifact.

The negative checks execute the exact compiled circuits. They cover claim
framing, path bounds, signature checks, and credential binding. A shallow
opening carries the corresponding root and credential binding. Private
token substitutions carry a newly computed credential binding for the
changed holder key, nonce, or endpoint while retaining the original token
authorization signature.

The paired prepared fixtures use a token nonce with only the final bit set.
All six circuits reject the all-zero nonce after the reference recomputes
the credential binding. The private claim case also signs the authorization
over the zero nonce so signature verification remains valid.

The two modes have the same eleven public arguments. For each hash lane,
two accepted private witnesses preserve all eleven arguments while changing
the hidden persona and the signatures that authorize it. This checks the
public statement projected from the witness. Protocol unlinkability also
depends on the disclosed values, token handling, and the observer's metadata.
The public circuit distinguishes the linked holder from the subject. The
private circuit distinguishes the hidden persona from the subject and the
holder. The typed private builder also requires different subject and holder
x-coordinates. The application privacy analysis must account for role
separation and fresh one-time key selection.

### Prepared presentation observations

Paired codec tests pass synthetic presentations through the production
decoder, stage joins, holder authentication, and replay handoff in both
hash lanes. The fixture injects the stage verifier. Compiled constraint
checks supply the relation between the decoded fields and their hidden
credential inputs.

The accepted Rust result exposes mode, hash lane, proof suite, holder key,
and proof window. The proof packages also expose issuer key, selected
claim, token nonce, `PRECB2` binding, and status fields. The recorded status
lookup receives the issuer key, list id, URL hash, purpose, and verification
time. In public mode the holder key remains visible across fresh requests.
In private mode the test varies the holder key and token nonce. It also
changes the underlying credential across otherwise comparable sessions
and observes identical status lookups for a shared feed. Assigning a
different trusted locator changes the lookup even when the token binding
is unchanged.

The Swift and Kotlin prepared-stage provider tests use both disclosure
modes in both hash lanes. They preserve the mode, selected slot, exact
circuit, and suite on success. A substituted native slot produces the
same typed rejection in every case. The Kotlin bridge fixture also
observes the original serialized request and response arrays after the
managed call. Both arrays are cleared on success and on rejection.

The observation model checks two presentations. A status authority with
shared locator values sees the same lookup for the same clock value,
whether the credential is the same or different. A stable locator assigned
to a single credential identifies that record when the locator is
observed. A verifier and issuer who share the matching envelope digest,
claims root, and subject key can recompute `PRECB2` from the public token
context. The paired tests recompute the digest for two candidate records
and identify the actual candidate in each lane. Z3 checks the two-record
match when each token has a unique candidate result and checks that the
lookup requires access to the records. Removing that access check or
allowing an ambiguous candidate produces a counterexample. Additional
mutations exercise inclusion of a holder key in the status view and reuse
of a locator across credentials.

The model records equality of selected observations. A verifier's full view
also includes disclosed claim values, proof and signature bytes, request
metadata, and protocol timing. The issuer controls which credentials share
a locator. Wallet owns one-time token freshness and reuse prevention. The
model supports the stated correlation conditions under those assumptions.

### Prepared status constraints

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

The compiled current-state path length equals the smallest depth with room
for every chunk. The checker derives the chunk count by dividing the
authenticated list length plus 255 by 256 with a bounded remainder. It
checks the depth equality for every possible count from one to 3,907.
Ranged arithmetic and the field modulus bound the comparison equations over
the integers. Removing the path length equality fails the check in both
lanes.

The status tree uses SHA-256 in both lanes. The checker traces the same
private chunk used for the status bit to the exact leaf preimage,
`RMCSL1 || chunk`. At every active level, the corresponding bit of
`floor(status_index / 256)` selects the child order, least significant bit
first. A zero bit places the accumulated digest on the left. The checker
verifies both orders of `RMCSN1 || left || right`, including SHA-256
padding and compression chaining. The remaining direction bits and siblings
are zero. At each possible depth, the final preimage uses the exact
accumulated digest regardless of the inactive compression outputs.
`SHA256(RMCSR1 || u64_be(status_length) || accumulated_digest)` equals all
32 public root bytes. Mutations reorder child bytes and list length words,
remove an inactive sibling's zero constraint, and drop a public root byte
equality.

### Prepared status reference witnesses

The prepared scope also runs independent reference witnesses through the
typed signed-validity and current-state builders. In each hash lane it
executes both stages for the minimum and maximum list lengths, both sides
of each of the 12 depth transitions, and each of the eight bit positions
with every other valid bit set. It covers revocation and suspension and
prepared intervals that equal the issuer interval at both endpoints,
including the full unsigned 64-bit range and adjacent endpoints ending at
`u64::MAX`. The reference constructs the SHA-256 list tree in leaf order
and compares the root, chunk, and siblings with the wallet API. It signs the
exact issuer transcript with a synthetic P-256 key and independently
derives the lane-specific credential binding. The typed witnesses must
preserve every decoded public and private input.

The generic executor checks rejection by the compiled circuit. Invalid
intervals and status purposes carry regenerated issuer signatures and
credential bindings. Current-state cases include a set selected bit with
its corresponding root, index equal to the list length, lengths zero and
one above capacity, short and long paths with recomputed roots, a
nonzero unused sibling, and child order inconsistent with the signed
index. The signed-validity circuit rejects the first index above its
supported range.

```sh
scripts/check-claim-acir.sh /absolute/path/to/nargo prepared
```

### Paired prepared presentations

One synthetic identity, claim, and verifier policy are used in SHA-256 and
Poseidon2. The test independently derives each lane's Merkle root, token
binding, and authorizations. The public mode uses the persona key and the
private mode uses a distinct authorized holder key. The typed builders
preserve all public and private ABI inputs on the five required stages in
each lane and mode. This includes the issuer envelope and the separately
signed root edge. Both compiled issuer stages reject a valid signature over
the other transcript while the credential binding stays the same.

Across lanes, the observed public fields agree after accounting for each
stage's independently checked credential binding. The production verifier
decodes the original raw inputs, checks the selected claim and all joins,
and requires agreement with a separately constructed issuer status policy.
The injected backend checks which exact stage owner is submitted in order
and models cryptographic success for those solved witnesses. Every slot
rejects a same-mode stage from the other hash lane or from a second token
that has its own valid witnesses. The checks also reject use at the exclusive
expiry and an independently solved opening for a different snapshot of the
same signed list.

The same solved public inputs also pass through the canonical prepared
presentation codec in both lanes and both modes. A real P-256 signature
authenticates the request under the holder key from the selected claim.
The injected proof verifier requires the original proof bytes and raw
public inputs, circuit, suite, mode, and artifact identity in each slot.
A signature from the same holder over the second token's proof envelopes
is rejected after the five original stages verify. A different live request
is rejected before stage verification. Neither rejection reaches the replay
store. The accepted response carries the expected holder key, mode, hash
algorithm, proof suite, and proof interval. A retry of the same bytes gets
the typed nonce-replay error. The test store checks the exact challenge and
verification time. [Prepared presentation admission](#prepared-presentation-admission)

Within each lane, a second public presentation uses the same public
holder key, token, and issuer credential as the private presentation.
Its subject signs the direct link to that holder. The private presentation
uses a distinct hidden persona to authorize the holder. Both independently
solved presentations have byte-identical raw inputs at all five stages.
The request constructor rejects an opposite-mode package in every slot
in both directions, and the proof constructor rejects changing only the
selected claim's mode. Kani checks the request admission rule for an
arbitrary slot, lane, and requested mode with already admitted field
streams and identical modeled proof bytes.

Linked qualification regenerates the actual keys for all 12 prepared source
circuits and requires each destination pin to reject the other lane's key.
The native verifier rejects both foreign circuit metadata and foreign
artifact identity before using the key. With the exact destination metadata,
the original foreign proof and field stream are checked under the pinned
destination key. All 20 substitutions reached linked verification and were
rejected. The matrix covers both directions, both selected-claim circuits,
and both modes for shared stages.

The linked qualification also pairs each public claim's
`ProverSharedHolder.toml` with the corresponding private claim fixture.
The pair must have byte-identical public inputs and equal proof lengths.
In both directions and both lanes, the destination rejects the foreign
key, the original foreign metadata, and the foreign artifact identity.
With exact destination metadata, the unchanged foreign proof and public
inputs reach the linked verifier and return `InvalidProof` under the
regenerated destination key. The reconciler requires the two linked
records in each lane to identify the same public-input digest and
distinct pinned keys.

### Prepared proof and status admission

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
registered-source lookup, raw owner validation, and command serialization.
The admitted key bytes, original proof bytes, and original public inputs
reach that serializer unchanged. The sealed and linked matrices exercise
the actual raw owner constructor for each registered prepared circuit.
The raw framing and linked verifier response checks apply to the resulting
command.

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

## Prepared presentation admission

The protobuf verifier requires a current authenticated request, a bounded
canonical presentation, the selected mode and hash lane, and the production
suite. It compares the presentation's request bytes with the canonical
encoding of the request held by the verifier. After a match, the request
transcript borrows the original presentation bytes for hashing under the
request domain. The authenticated request supplies the nonce, audience,
and expiry to the replay store. The verified claim supplies the only holder
key used by the live signature check.

The verifier compares the complete generated presentation encoding with
the original input as the encoder writes it. After this comparison, it
locates the five original proof-envelope spans and pairs each span with
its decoded owner inside transport admission. The credential proof set
uses tags 1 through 4 followed by each original envelope's length prefix
and payload, in outer field order. The status digest uses the fifth
envelope's original payload bytes. The request comparison, holder
authentication digest under `RMPAUTH1`, and signature check also use
slices of the original presentation.

The standalone verifier-request decoder checks a 208-byte prefix containing
the two supported enum fields and six exact-width digests. The timestamp
suffix follows schema order and omits fields at their protobuf default of
zero. Present values must be nonzero and use the shortest unsigned protobuf
varint. The decoder requires exhaustion of the suffix and validates the
interval, digest values, and protocol response mode. The fixed-frame path
admits at most 230 bytes.
The bounded generated decoder supplies error classification for rejected
layouts. Differential tests compare typed outcomes at byte substitutions,
truncations, unsupported enum encodings, and timestamp width boundaries.

Kani checks the production prefix projection at every digest byte. A separate
field proof compares the production timestamp reader against a base-128
accumulator over every input length through 22 bytes. It checks the recovered
value and the pointer and length of the exact unconsumed suffix. Composition
uses that field contract to check the two tag positions and final exhaustion.
The public decoder harness varies the two parser outcomes, checks that they
receive the original spans, and executes the request policy with a separately
verified model for the nonzero digest test. Error classification and erasure
after the assertions are modeled. Removing the minimal-width check in an
isolated mutation made the decoder accept an extra expiry varint group.
Kani detected that acceptance on a concrete encoding of expiry one.

The standalone holder authentication decoder admits the fixed 104-byte v1
frame. It checks the mode tag, supported mode, and three digest tag and
length pairs in order. The typed result copies the original digest spans
and requires each digest to be nonzero. The bounded generated decoder
classifies rejected layouts as malformed protobuf or invalid fields. Its
return type permits only a rejection on that path. A differential
regression compares the fixed-frame and generated decoders in both persona
modes, including every substitution of a framing byte, truncations,
invalid digest widths, unsupported enum values, and the wire size boundary.

Kani checks the production decoder on arbitrary bytes in a 104-byte frame
and separately checks every other length through 129 bytes. Admission
requires the advertised mode, framing bytes, and nonzero digests. Every
returned digest byte is compared with its original position. A separate
proof checks the nonzero model against the production check for every
32-byte digest. The exact-frame proof models error classification and
destruction after the assertions. The generated writer proof checks that
its output occupies the same positions and has the same size. It models
only erasure after the writer assertions. An isolated mutation returned
the evidence digest in the status slot. Kani rejected the mutant on a
canonical frame whose status byte differs from the evidence byte.

The transport harnesses check the byte limit for arbitrary lengths and
the mode, lane, and suite for arbitrary protobuf enum values. With modeled
decoding and matching, the canonicality harness requires a current
request, forwards the original input to both operations, and returns the
same decoded owner only when the encoding matches. The production
request comparison is checked for all equal lengths through the 256-byte
limit and arbitrary bytes in both buffers. A separate harness rejects
independent unequal lengths through the first oversized supplied length.
Those byte-equality harnesses use the actual constant-time slice comparison.
A separate harness models its result and checks that the matcher receives
both original slices and returns the supplied address and length after a
match. It also checks the missing and mismatched request errors throughout
that length range.

The request admission harness models an encoder that returns three or four
arbitrary bytes or fails. The real comparison retains the authenticated
request and returns the matched presentation slice. Missing, unequal, and
unencodable requests fail. A separate harness follows a matched three-byte
request through the authentication binding constructor and requires one
encoding and one hash of the original slice. The direct hash handoff proof
checks the original pointer and length for arbitrary slices through the
256-byte request limit. These harnesses model digest computation at the
signing-domain boundary. The full-width comparison, generated writer, and
signing preimage have separate proofs. An isolated mutation that re-encoded
the typed request during signing failed the single-encoding assertion on a
matching request.

The stage handoff harness uses symbolic labeled packages and models
transcript assembly, conversion, proof verification, and the final authentication
boundary. It covers arbitrary combinations of missing packages and conversion
failures across all five slots, plus failure to allocate the credential
transcript. The four credential packages and current
status package sent for authentication come from the owners converted for
verification. The exact verified result reaches authentication and is
returned only after that call succeeds. An isolated swap of the issuer and
claim-root packages in the authentication transcript failed the harness.

Kani checks the frame reader against original prefix, payload, and suffix
pointers. The length is arbitrary across `u64`, with a bounded physical
buffer. Truncation leaves the input cursor unchanged. The outer routing
check reads five distinct envelope positions through the real extractor.
The pairing harness models the generated owners with arbitrary labels
and checks their association with the original bytes and matching
presence. A separate harness checks the actual transcript assembler.
Z3 composes the span constraints
for arbitrary positive envelope lengths, including the length-varint
boundaries. Reordering credential envelopes or including the status length
prefix produces a counterexample.

An independent native fixture builds and signs the exact outer envelopes
with P-256. In both persona modes and both hash lanes, the observing
verifier receives the original proof, public inputs, circuit, and artifact
identity for each role. The fixture includes a presentation with five
maximum-size proof buffers. Changing any envelope while retaining the
original signature fails holder authentication. A noncanonical encoding
that merges into the original owner fails before proof verification.
A mutation that used signed-validity bytes for the claim root failed
the fixture's positive signature case.

Kani checks all six required request digests, protocol and response-mode
compatibility, and the inclusive issue time and exclusive expiry for an
arbitrary verifier clock. The holder-authentication harness checks the
production comparison of the evidence, status, and request digests and the
mode. It varies mismatches at any digest position and requires a signature
of the exact JOSE width before the signature adapter is invoked. Neither a
binding mismatch nor signature failure can consume a nonce. The replay
adapter receives the original authenticated nonce, audience digest, expiry,
and verifier time. Its typed failures prevent acceptance.

The P-256 adapter harness checks original signature bytes passed to DER
transcoding, the returned DER bytes, the exact typed prehash, and the
uncompressed SEC1 key formed from the original X and Y coordinates. All
modeled transcoding, digest, and low-S verification failures propagate. The
harnesses model digest computation and the cryptographic adapters. A
separate store proof covers durable one-time consumption.

A separate holder signing harness supplies arbitrary 104-byte inputs and
models the decoder's result independently of the input. It checks that the
decoder and domain hash receive the original buffer address and full
length, and that the modeled prehash reaches the signature adapter. A
decoder rejection skips signing, and a signature failure rejects the
presentation. The harness models domain hashing, DER conversion,
signature verification, and erasure after observation. The exact-frame
proof supplies the real decoder's acceptance and projection contract.
The framer and P-256 adapter proofs cover the full bounded inputs
independently.

Native regressions use real protobuf and holder signatures in both persona
modes and both hash lanes. They reject a duplicate encoding of a canonical
field, an oversized presentation, and changed credential or status package
bytes even when the injected stage verifier succeeds. These failures occur
before nonce consumption. The stage verifier also checks the exact proof,
original public-input stream, circuit reference, and artifact identifier for
each role. A valid signature over the original transcript under an unrelated
key is rejected before nonce consumption.
The native matrix independently hashes the exact request and authentication
bytes and signs the result with P-256 for direct and OpenID4VP JWT requests,
both persona modes, and both hash lanes. It rejects an old signature when
the verifier's authenticated request and the embedded request are both
replaced. A duplicate field inside either nested message fails before any
proof verification, even when ordinary protobuf merges it into the same
owner.

A linked run with the pinned compiler, backend, and CRS checked all 20
prepared stage proofs and matched the frozen mobile requests to fresh Noir
witnesses. The same run exercised the prepared proof and tamper cases
through the mobile protobuf FFI.

### Signing transcript framing

The active-root snapshot signing preimage is exactly 64 bytes. Kani
checks the versioned prefix `RMRSTAT1`, the 32 root bytes, and recovery
of the three unsigned 64-bit big-endian words for issuance, expiry and
sequence. It checks every fixed-width input, including the timestamp and
sequence extremes. This proof applies before hashing. Admission and
freshness are checked by the separate snapshot proofs.

Kani checks that the five prefixes for verifier requests, holder
authentication, active-root status, prepared credential bindings, and
private token authorization are pairwise prefix-disjoint. It also checks
that the production signing framer preserves every domain and payload
byte, returns only the populated range for hashing, and rejects the
first payload above the 256-byte framing capacity. This check covers
any input of the bounded length. The request and authentication codecs
apply their own limits before framing.

The Buffa varint proof checks recovery, minimal length, and consumption
of the exact encoded bytes for every `u64` timestamp, reaching both the
one- and ten-byte endpoints. Digest separation after hashing relies on
SHA-256 collision resistance.

The generated writer harnesses use the production typed-to-Protobuf
conversion, size calculation, and writer. An observing sink checks a
symbolic byte position and the total length against independent field
tags, digest contents, scalar ordinals and timestamp varints. It verifies
the omitted zero issue time and the 210- and 230-byte request endpoints.
The holder-authentication encoding has exactly 104 bytes in both modes.
The nested writer harnesses check each message in a generated
presentation with that field set. The holder case checks tag 10, its
length, and the same 104 payload bytes over both modes, arbitrary contents
of all three digests, and every byte position. The request case checks
tag 9, the two-byte length varint, and the same 210 through 230 payload
bytes over all supported protocol and response-mode pairs, arbitrary
digests, and every valid timestamp interval. Each case checks the
reported size and the emitted stream independently.

The decoder harnesses check a single field on the generated handlers.
They verify canonical tag selection, all nine digest fields, the three
single-byte enum fields, and both timestamp fields over the full `u64`
range. The following byte remains available to the parser. The typed
conversion checks verify that all field roles survive the structural
round trip, every supported enum has its exact meaning over the full
`i32` input space, and only 32-byte digest fields convert. The public
codecs reject arbitrary bytes at the first oversized lengths of 257
and 129 bytes, respectively.

The shared Buffa merge loop is checked with the tag and field-consumption
contracts. The holder harness runs that loop on a contiguous byte slice
with arbitrary digest bodies and both modes. The request harnesses use
an explicit byte cursor over the canonical field shape. The prefix proof
checks the default owner and every fixed field boundary through byte 208.
It leaves the exact timestamp suffix, current owner, and context available
to continue parsing. The suffix proof starts there or at either later
boundary and uses the generated field proofs' exact consumption spans for
every timestamp width, including an omitted zero issue time. It checks the
final owner, cursor, and context. The holder harness stops at an arbitrary
canonical field boundary and resumes with the same owner, cursor, and context.

For a contiguous input within the request byte limit, Kani also checks
the actual Buffa digest merge with a 32-byte length prefix and a fresh
destination. A complete field copies the exact payload and leaves the
original suffix in place. An incomplete field fails without populating
the destination. For one-byte enum values, the actual decoder consumes
exactly that byte independently of the suffix. A separate proof checks
every wire type and field number under the shared parser's zero
unknown-field allowance. Buffa rejects the field before reading any
payload or charging the element memory budget, including for unknown
groups.

The generated field steps execute Buffa's actual `merge_to_limit` on
the generated owner. The supplied limit stops at the end of the next
field. The tag model reads the actual input byte exactly once. A separate
proof checks that tag contract against Buffa for each canonical one-byte
tag and every possible suffix length within the request limit. Each step
checks that the original suffix remains at the expected cursor and that
the production unknown-field and element-memory counters stay unchanged.
Buffa uses the limit only in the loop guard. Each real handler establishes
the next prefix state, so the same step composes when a full parse runs to
the end of the message.

The digest steps start with the earlier fields already populated.
The next digest lands in its own field and preserves the previously parsed
fields. A holder harness covers all three roles. Six independent request
harnesses check one tag each with arbitrary digest contents and earlier
scalar values. An isolated mutation that reset the holder mode while
decoding the status digest failed the mode-preservation assertion.
The generated request enum proof preserves the original unselected
enum over all `i32` values and leaves the remaining fields at their
defaults. The timestamp steps preserve all six digest fields, protocol,
response mode, and the unselected timestamp. They range over every
`u64` timestamp and every suffix length through the maximum size of the
following timestamp field.

Both entry points use the shared canonical wire gate before typed
validation. With independent parse and encode results, Kani checks that
equal bytes return the original decoded owner for every length through
256 bytes, including empty input. Unequal lengths reject for arbitrary
contents. Equal lengths reject if any byte differs, including the last
byte at the request limit. An isolated mutation that compared lengths
alone failed the equal-length rejection assertion.

The prepared decoders compare the generated encoding with the input as
the encoder emits it. The reported size must equal the input length,
each chunk must match the next bytes, and the writer must exhaust the
input. Kani checks that a matching chunk advances to the original
suffix, a changed byte or excess chunk makes the comparison fail, and
later writes cannot restore a failed comparison. The chunk proofs cover
the full request byte cap and arbitrary contents on both sides of a
compared chunk. Native tests reject same-length field reordering for
both codecs. An isolated mutation that accepted chunks by length failed
that regression.

The inverse typed projection proofs start from generated owners with
arbitrary digest bytes, known field widths, empty unknown fields, and
arbitrary raw enum ordinals. A supported owner can be reconstructed
from the projected typed values with every original field, including
both unsigned timestamps for a request. Unsupported ordinals fail.
The exact-width conversion and zero unknown-field budget have separate
proofs.

These results give an admission implication. The comparison accepts only
when the input equals the generated encoding of the owner returned by the
parser. Reconstructing that owner from a successfully validated typed value
therefore gives the same encoding. Request and holder signing use the
admitted bytes under their respective domains. The argument applies to any
input that reaches successful typed admission, including when the parser
normalizes an input before the canonical comparison.

Z3 composes the generated field contracts from the default owner to the
end of either canonical nested payload. The field offsets specify the
incoming layout. The transition updates the owner slot selected by the
decoded tag and preserves every other slot. The proof checks that the
loop stops with the exact enclosing suffix, and that every expected
field is populated with its original value. An omitted issue time stays
at its default. The modeled writer computes its offsets from the decoded
values. For every byte, its field tag, original value, and offset within
the field match the input layout. The earlier generated-writer proofs
check the byte encoding at that interface. The composition covers both
holder modes, all supported request modes, arbitrary digest bytes, and
valid request intervals at every feasible timestamp width. Changing either
of two digest routes or extending the nested boundary yields a
counterexample.

Kani runs Buffa's actual length-delimited entry point with the holder
field model and a symbolic enclosing suffix length. It checks the field
visits and preserved suffix. For requests, a separate harness checks the
exact argument passed to the child loop at every canonical request
length. Both harnesses forbid reads or advances into the suffix. A native
regression constructs the enclosing request and authentication tags,
compares the complete generated owners, and checks that the decoder
retains the original suffix through both nested fields. The composition
relies on the field, writer, and typed conversion contracts checked by
the corresponding Rust harnesses.

```sh
python3 scripts/check-prepared-transcript-composition.py
python3 scripts/test-prepared-transcript-composition.py
```

Native tests check all 65 ordered pairs of timestamp widths and reject
alternate wire encodings, unknown fields, and zero digests in each slot.
The composition covers canonical nested payloads. The streaming gate and
native rejection cases provide separate evidence for malformed inputs.
The complete enclosing presentation parser still has separate transport
and native checks.

Replacing the verifier-request prefix with the holder-authentication prefix
in an isolated build failed the framer's exact-byte assertion. Substituting
the request digest for the current-state digest failed the generated
holder-authentication writer's exact-byte assertion. The persona-evidence
fuzz target exercises round-trip equality for both accepted wire types.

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

### Encrypted verifier status floors

Identity's OpenID4VP product store checks a root snapshot by feed identifier
and an issuer list by list identity. The corresponding floor records the
authenticated sequence or issue time and its exact digest. The prepared
status authority selects the single configured feed for the credential
issuer and status purpose. Native tests cover its list identifier, URL
hash and purpose checks, signature and freshness checks, and refusal to
return a feed when the floor rejects admission.

The Kani harnesses `zk_status_floor::proofs::exact_floor` and
`zk_status_floor::proofs::uncertain_write` execute the production floor
transition and the snapshot commit routine. They model two keys in each
namespace and quantify over the selected observation and prior floor.
An advance succeeds only after persistence of the exact observation.
Replaying the same version and digest requires no write. A lower version
fails, and a conflict at the same version rejects the observation and
persists an equivocation marker with the original version and digest.
The modeled updates preserve unrelated floors, including a floor with
the same key bytes in the other namespace.

On a failed replacement, the store returns an error and retains its
in-memory snapshot. It rejects further status admissions and writes until
restart.
Kani considers both complete snapshots that may be recovered. A prior
observation is rejected after reopening if the replacement containing a
newer floor or an equivocation marker took effect. Native tests inject
errors immediately before and after the filesystem rename and reopen
the real encrypted state. The prepared-status test verifies the exact
recovered issue time and signed-payload digest before using the feed.

The model assumes exclusive store ownership and atomic replacement with
the durability guarantees of the filesystem. The native tests exercise
rename errors and reopen behavior. Their scope is process recovery on the
supported store.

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

### Caller deadline during the verifier host's commit

The verifier host delegates presentation processing to a blocking worker.
The caller's response deadline can expire while that worker holds a live
reservation or after it has committed. Kani checks the replay and recovery
rules for retries before and after a successful commit, using the
production lease transitions and receipt authorization. Before commit, no
receipt exists and the reservation refuses a contender's lease. After
commit, a retry can recover the original code only with the authentic
credential and before expiry. Recovery leaves the lease spent.

Identity tests expire the wait on the host's blocking response adapter at
each boundary and submit the same request again while the original
worker is paused. They exercise the runtime's plain and encrypted response
routes, real compact JWE decryption, and the encrypted file store. The
fixture supplies the accepted holder binding. The first worker can still
finish and commit exactly once after the early caller timeout. The owner
recovers the exact code after reopening the store. A foreign token or
session key cannot recover it, and follow-back still requires the original
browser binding. The configured outbound status-list timeout covers
provider I/O. End-to-end service cancellation and latency at deployment
concurrency require measurements under that deployment's policy.

The ten Identity store harnesses passed in 2 minutes 36 seconds in the
local run that included the deadline proof.

Run the deadline regressions and recovery proofs from the Identity
checkout.

```sh
cargo nextest run --locked -p reallyme-identity-oidf-openid4vp-verifier-host deadline_
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options \
  -p reallyme-identity-openid4vp-product-store --lib \
  --harness response_recovery::proofs --jobs 2 --output-format terse
```

## Native operation ingress bounds

The native platform admits at most 20 MiB of request bytes before creating
a slice over the caller's allocation. Kani quantifies over every oversized
`usize` declaration with a null pointer or a one-byte allocation. These
paths return the stable message-too-large status and never invoke the
operation dispatcher. For small valid buffers, the dispatcher receives
the original address, length and bytes exactly once. A nonempty null
buffer is rejected. A native test checks the exact cap and the first
oversized byte. Passing this byte gate only admits the input to decoding.
An isolated change that forwarded an empty request after an oversized
declaration failed the dispatch-order assertion.

The Rust binary operation decoder applies a 32-level nesting allowance,
rejects unknown fields in every descended context, and configures a shared
20 MiB element-memory budget. Kani checks the configured values and the
actual Buffa context operations. Any two registered charges at parent and
child levels reduce the same remaining allowance. A charge above the
remainder fails without changing it. The 32nd descent consumes the last
level and the 33rd fails. The element-memory budget covers allocations
that register a charge. Whole-operation memory and latency under the
largest accepted inputs still need measurement.

A local macOS baseline used the pinned linked verifier and the four
retained common-root requests, from 162,550 to 169,078 bytes. Three runs
of the existing regression took 4.31 to 4.43 seconds each, with a peak
process resident set of 13.1 MiB. Each run includes all nine proof
checks for each accepted request, rejection of mixed valid slots, and
proof and public-input mutations. The timings cover the entire test
process and exclude compilation.

### Native response-buffer ownership

The C response registry owns each nonempty `Zeroizing<Vec<u8>>` and
issues the pointer, length, capacity, and opaque owner id for that
allocation. A registration error drops the unissued owner. Destruction
matches every descriptor field and removes the owner while holding the
registry mutex. The removed owner erases the vector on drop after the lock
is released. The Rust pointer operations use the allocation without
borrowing its bytes during descriptor validation. [Rust vector pointer contract](https://doc.rust-lang.org/std/vec/struct.Vec.html#method.as_mut_ptr)

Kani checks two consecutive owner-id allocations from every `usize`
counter state, including the last issued id and permanent exhaustion. It
also checks that the production removal guard calls its removal action
only when the pointers agree and the length, capacity, and owner id match.
The numeric fields range over every `usize` value. The removal action
models one occupied entry and returns its original owner. A failed match
leaves that owner available. The time-bounded harness uses the standard
map's occupied-entry contract. An earlier run through the map and
allocator internals reached its solver limit.

A native registry test verifies that a failed second registration preserves
the original allocation. Removing that allocation returns the original
pointer and contents, and subsequent removal attempts fail.

A native C-ABI regression races two destruction calls and requires exactly
one successful release. The ABI suite also checks that a buffer remains
readable and writable after rejecting an incorrect descriptor. The seven
ABI tests passed under Miri with strict provenance. The concurrency argument
uses the mutex contract and requires callers to end all access to the bytes
before destruction.

The allocation-erasure test fills an entire output allocation with nonzero
bytes, then registers a shorter initialized response. A descriptor with a
substituted length leaves the owner live. Destruction using the original
descriptor erases the entire capacity before the allocator releases it.
The test observes initialized storage at deallocation entry and passed
under Miri with strict provenance.

#### JNI context handoff

Both JNI context creation operations transfer the native context only after
the Java result array has been allocated and populated successfully. A VM
exception during allocation or publication destroys the unpublished context
once and preserves the pending exception. A C++ regression exercises the
actual JNI handoff with a test JNI function table and observes native
destruction on both failures and ownership transfer on success. It passed
with AddressSanitizer and UndefinedBehaviorSanitizer.

On macOS, compile and run this isolated regression with the JDK headers:

```sh
scratch=$(mktemp -d)
clang++ -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -I "$JAVA_HOME/include" -I "$JAVA_HOME/include/darwin" \
  -I crates/proto-codec/include packages/kotlin/native/tests/context_handoff_test.cc \
  -o "$scratch/context-handoff"
"$scratch/context-handoff"
```

Ten native platform ABI integration tests and the full linked `0.3.2`
qualification phase passed with Rust AddressSanitizer on macOS arm64. The
sanitized linked records reconciled with the same compiled report. The Rust
build linked the pinned Barretenberg archive as shipped.

### Native SDK release vectors

The Swift binary-package transport and Kotlin JNI transport consume the same
released claim-bundle success and wrong-nonce cases for each hash lane and
bundle kind. The native context admits the configured index digest. The SDK
tests match every vector-set digest to that index and compare the entire
response, including the exact request digest, successful public statement,
or typed binding rejection. A request one byte over the operation cap must
receive the oversized-buffer error. Both tests reuse the same context for
successful verification after the oversized request. JNI returns the
matching native reason before allocating a copy of that request.

Both transports passed against the retained `0.3.2` release on macOS
arm64. Swift ran with AddressSanitizer. Kotlin ran with the JVM's JNI
checks and an AddressSanitizer build of the JNI bridge in a native JVM
launcher. Both linked the regular Rust and pinned Barretenberg archives.
The same Kotlin test against the preceding JNI implementation failed at
the oversized request with `MalformedProtobuf` in place of `MessageTooLarge`.

The same Swift test passed on an arm64 iPhone 18 Pro simulator running iOS
27.0. Xcode instrumented the Swift test build with AddressSanitizer and
loaded its simulator runtime. The XCFramework linked the regular Rust FFI
and pinned iOS Simulator Barretenberg archives. The result bundle records
the release-vector test as passed with the fixture directory set.

The Kotlin test passed on a Pixel 10 Pro arm64 emulator running Android
17 (API 37) with 16 KiB pages. D8 compiled the Kotlin provider and test
classes for Android Runtime. The run enabled ART JNI checks and
HWAddressSanitizer for the C++ JNI bridge. The Rust FFI and pinned
Barretenberg archives used the regular Android build. The launcher required
one executed JUnit test with no skips and checked that the JNI library and
the sanitizer runtime were both mapped into the test process.

Set `REALLYME_ZK_SDK_TEST_FIXTURE_DIR` for the Swift and Kotlin test processes.
The directory contains `release`, which resolves to the sealed artifact
root, and `version`, which contains the release version. Provide the
reviewed 32-byte digest as `index-sha256.bin` and the verifier's 64-byte G1
prefix and 128-byte G2 value as `bn254_g1.dat` and `bn254_g2.dat`.
Link Swift to the platform XCFramework and run `swift test --sanitize=address`
on the host. For the simulator, use the simulator slice of the XCFramework
and run the package scheme with `xcodebuild` and
`-enableAddressSanitizer YES`. Set the fixture directory in the test
runner's environment. Confirm the named Swift test passed in the result
bundle, since the fixture directory controls whether the test runs.
Build the host JNI library with Clang AddressSanitizer and make it available
on the test JVM's `java.library.path` with the matching sanitizer runtime
loaded. Run the Kotlin provider tests with JVM JNI checks enabled.

For Android, link the arm64 JNI bridge with `-fsanitize=hwaddress` and
the pinned Android static archives. Use D8 to package the Kotlin release
test and its runtime dependencies. Run the JUnit test on an arm64 Android
Runtime that provides the HWAddressSanitizer linker and runtime, with
`LD_HWASAN=1`, `-Xcheck:jni`, and the instrumented JNI library on the
native library path. Require the named test to execute and verify that
the process loaded both libraries.

#### Common-credential-root SDK results

Swift and Kotlin dispatch all four checked-in common-credential-root
verification cases through the managed provider against the pinned native
fixtures. Each lane and persona mode must return the requested mode and
exactly nine verified proofs. With the proof bytes and session fixed,
changing the verifier's trusted issuer status root for either credential
role must return the typed proof rejection. Repeating the valid request
through the same context must return the original result.

The SDK suites also check the response boundary with a recording transport.
For every lane and mode it compares the dispatched operation to the
original fixture and returns one response variation at a time. The SDK
rejects an incorrect request digest, a missing or different result, a
different, unspecified, or unknown mode or suite, and zero, eight, or ten
verified proofs. A native binding error retains the typed proof rejection.
These cases exercise the managed decoders and result projection. The linked
cases exercise the real native verdict and transport.

Both linked SDK checks passed on macOS arm64 against the mobile index
`9260afdb9a3a0133a679af141a310b6aacbf2e814724692ca964d2711ae49ce7`.
The Swift host XCFramework slice and Kotlin JNI bridge used the same
Rust archive from the checkout. The Kotlin run enabled JVM JNI checks.

To enable the linked checks, set `REALLYME_ZK_SDK_COMMON_ROOT_FIXTURE_DIR`
to a directory with the admitted mobile `artifacts` root, `release-index.pb`,
the independently approved `index-sha256.bin` in binary form, and the
verifier's `bn254_g1.dat` (64 bytes) and `bn254_g2.dat` (128 bytes).
Use the checkout's Swift XCFramework and Kotlin JNI library. Require
`linkedVerifierPreservesCommonRootResults` to execute in both suites.

#### Wallet conformance response admission

The Identity wallet product uses the ZK API for common-root policy. The
conformance wallet host builds and decodes provider operations in the
adapter. Its response check binds the result to the digest of the original
request bytes, the selected persona mode and hash lane, the production
proof suite, the active session, both selected claim disclosures, and the
issuer receipts in role order.

The Identity adapter test covers both hash lanes and both persona modes.
Each accepted result preserves the session and the complete ordered proof
slots. A substituted digest, mode, lane, session, claim, or credential
returns a binding mismatch. A missing or reordered slot returns an invalid
response. An encoded provider error or a transport failure returns a
provider failure. The test uses synthetic proof packages to exercise
wallet-side response admission. The verifier establishes proof validity
using the release-approved key for each stage.

### JavaScript and WebAssembly release vectors

The JavaScript adapter tests observe the caller's witness and the backend's
copies when the injected prover or verifier throws after receiving input.
The adapter clears the consumed witness and both backend copies and returns
only the typed backend failure. The caller retains its original proof.
Concurrent teardown waits for the same destruction outcome, including when
the underlying instance opens after teardown begins. A failed cleanup
during construction closes the adapter and preserves the typed destruction
failure. In-flight operations that settle after teardown return a typed
backend failure and clear their input copies. These tests cover buffers
owned by the adapter and operations whose peer promise settles.

The optional `bb.js` adapter verified all 42 linked `0.3.2` circuit fixtures
using the pinned `6.0.0` WebAssembly runtime in Node. The same checks passed
in Chrome 157 with the browser build of `bb.js`. The test requires a
cross-origin-isolated page and observes both the main worker and its
compute worker for every circuit. The test authenticates
each compiled program, proof, and public-input stream against the reconciled
qualification report. It checks that the key derived in WebAssembly matches
the pinned native key and that the verifier receives the exact proof and
public inputs. Changing the first field to a different canonical scalar
returns `invalid_proof`. Setting that field to the BN254 modulus returns
`invalid_proof_data` before the runtime is called. On macOS arm64, the
standalone browser run completed in 102 seconds including teardown. The
initial standalone Node run took about 145 seconds. A Node rerun that
overlapped the browser run took 324 seconds.

Run the linked and reconciliation phases of
`scripts/check-sealed-release-qualification.sh` with a retained scratch
directory containing `linked` and `reconciled.binpb`. With the pinned `bb.js`
peer installed, set `REALLYME_ZK_BBJS_TEST_QUALIFICATION_DIR` to that
directory, `REALLYME_ZK_BBJS_TEST_CRS_DIR` to the pinned CRS directory, and
`REALLYME_ZK_BBJS_TEST_REPORT_SHA256` and `REALLYME_ZK_BBJS_TEST_INDEX_SHA256`
to the reviewed report and index digests. Run `npm --prefix packages/bbjs-provider test`.

For the browser worker run, make `esbuild` and `puppeteer-core` available to
the test module and set `REALLYME_ZK_BBJS_TEST_BROWSER` to the Chromium
executable. The test bundles the published browser modules and serves only
the fixture assets and pinned CRS over loopback. The recorded run used
`esbuild` `0.28.2` and `puppeteer-core` `25.4.0`.

The Identity TypeScript SDK also exercised its actual compiled WebAssembly
executor on the same four successful bundle cases and four wrong-nonce
cases as Swift and Kotlin. It preserves the original provider request and
the successful public statement, rejects a response bound to another
request, and transfers a completed response once. The TypeScript facade
returns the exact canonical `BindingMismatch` envelope for a wrong nonce
without invoking the host provider. The Rust executor builds that response
from the original request digest and local preflight error. The legacy
constructor retains its `InvalidInput` result for such requests. The
successful exchanges use host responses already exercised by the native
release-vector replay. The local run used Identity revision `4c9a0cb` and
its published `reallyme-zk-proto-codec` `0.3.2` dependency.

To run the composed boundary test, use the same fixture directory as the
native SDK tests. Set `REALLYME_ZK_IDENTITY_WASM_TEST_MODULE` to the Identity
`wasm-bindgen --target nodejs` module and `REALLYME_ZK_IDENTITY_TS_TEST_ENTRY`
to the built TypeScript SDK entry point. The test uses Buf and the canonical
schema to encode the selected request and response fixtures. It checks the
request digest against each shipped response before entering the executor.

### Claim-bundle policy admission

The claim-bundle and status-qualified operation decoders admit one through
64 trusted issuers. Kani checks the stable error for every `usize` count.
It also executes the shared converter with an exact-size iterator whose
first key read must be unreachable for any invalid count. The binary
operation tests preserve all 64 entries in order and reject a 65th entry
before converting it.

The status-qualified operation requires an exact nonzero 32-byte root,
list identifier, and location digest. The byte gate checks arbitrary
buffer contents from empty through the first oversized length. The
standard fixed-array conversion requires the exact length for larger
buffers as well. A separate harness executes the feed converter with that
byte gate modeled. It checks the original buffer passed for each field,
the original list length over the full `u64` range, and the purpose over
the full `i32` protobuf enum range. The length must be in `1..=1_000_000`,
and the purpose must be revocation or suspension. The feed model covers
validation and output fields before generated message and domain erasure.

The native dispatch gate uses the operation decoder result. Kani observes
that count and feed rejections reach only the failure encoder with the
original request bytes and typed error. An admitted operation reaches the
dispatcher once. The harness supplies the decoder result and models the
failure encoder. The linked five-proof tests combine a rejected policy with an
independently rejected proof for both hash lanes and credential profiles.
They require the policy error through the full protobuf response path.
Feed shape admission establishes the verifier-supplied metadata. Snapshot
authentication and freshness belong to the authority and verifier checks.

### Structured provider failures

Kani checks the conversion of a decoded `ZkError` over two arbitrary
signed 32-bit values, every detail arm, and an absent detail. The converter
accepts exactly the pair emitted for the declared stable reason and
returns that domain error. An unknown, missing, or inconsistent reason or
detail returns `MalformedProtobuf`. The earlier canonical protobuf gate
owns wire parsing and rejection of unknown fields.

A native paired test checks the complete failure response against an
independent wire expectation. For distinct bounded requests with the same
failure reason, the only differing field is the SHA-256 of the original
request bytes. The structured error carries the same reason and detail in
both responses. An observer can correlate requests with the same digest.
The check covers the failure encoder, while the decision that
selects the error reason needs its own disclosure analysis.

### Baseline and status-qualified proof lengths

Native dispatch checks the four compact stages against their exact
production lengths before building the artifact resolver. The linked bundle
provider applies the same checks for every production bundle before reading
its first key. Status-qualified dispatch adds the issuer-status stage to
the same preflight. The standalone issuer-status adapter checks length
before resolving its exact-source artifacts. The linked command builder
enforces the ABI at the final backend boundary.

Kani checks the production length loop for every vector of four or five
`usize` lengths in the two credential profiles and two hash lanes. The oracle
lists expected lengths independently of the implementation. One adapter
harness checks that an incorrect length skips artifact lookup and linked
verification in both lanes. The handoff harness models length admission
for a small proof owner and checks that successful dispatch passes the
original proof and public-input owners and the authorized key.

Both linked operation routes use all four profile and hash-lane combinations.
A proof one byte below or above its exact length produces
`InvalidProofEncoding`. At every later stage the regression also changes
the first proof's contents while preserving its length. This checks that an
incorrect length in a later stage takes precedence over linked verification
of an earlier proof. An observing provider confirms that every incorrect
baseline length produces zero verification-key reads and zero backend calls.

### Prepared proof lengths

The prepared stage verifier now has an encoding preflight. The API checks
all five original proof owners in canonical order before invoking any stage
verification. The native Barretenberg provider requires the production
suite and its exact length for each stage. Standalone prepared verification
through native dispatch uses the same check before resolving artifacts.
Other injected backends supply any additional encoding checks through the
same preflight. Typed proof construction supplies the shared bounds.

Kani checks the production table for the six prepared source stages in both
hash lanes and every `usize` length. A standalone harness exercises the
real dispatcher with symbolic lane, mode, and stage and confirms that a
short proof reaches neither artifact resolution nor linked verification.
The API dispatch harness models the preflight and cryptographic results. It
checks exact proof owners and order, and proves that every preflight error
skips all verification. It models the registry lookup and raw field
admission while constructing the fixture and completed in about 62 seconds.
The linked prepared regression verifies all five
proofs through the native provider in each lane and mode, then submits a
malformed last proof and observes no resolver calls. The native operation
regression checks that all twenty standalone fixtures produce a typed
encoding error one byte below and above their exact length.

### Diagnostic stage proof lengths

The opt-in diagnostic stage operation preflights proof length before
resolving the compact stage key or loading the exact-source four-claim
artifacts. Both paths use the same suite and exact length check as the
linked compact command builder. Kani checks the four-claim lengths for
every `usize` input against an independent table for both profiles and hash
lanes. The native operation regression uses a regular file as the artifact
root. In every profile and lane, compact session and four-claim proofs one
byte below or above their pinned lengths fail with `InvalidProofEncoding`.
Proofs with the pinned lengths reach artifact lookup and fail with
`ArtifactMismatch`.

### Native proving command limits

Both linked proving paths bound expanded ACIR to 64 MiB and expanded
witness stacks to 4 MiB. The decompressor counts through zeroizing
scratch storage and allows one extra decoded byte to distinguish an exact
limit from excess output. It reserves the counted size and checks every
second-pass chunk before copying it. A successful second pass copies exactly
the counted size. The prove command reserves space after checked payload
and framing arithmetic. Its MessagePack appends use the reservation as
their limit, so appending private witness bytes cannot grow the buffer.

Kani checks the read budget, chunk length arithmetic, command reservation,
and append limits for every `usize` input on its 64-bit target. A two-chunk
model exercises the real reader loop with arbitrary chunk bytes, sizes
from one through four bytes, every cap, and either EOF or an I/O error
after the chunks. Only admitted chunks reach the copy callback. The model
uses the `Read` and `Vec` contracts. Native gzip tests check the exact
witness limit, a stream one byte over it, and trailer validation at the
limit. These checks cover the Rust-owned buffers and command boundary.
The witness execution policy below covers opcode dispatch. Compression
internals and native prover runtime require separate bounds.

### Witness serialization limit

The typed and fixture-based witness generators share the 4 MiB native
prover limit. The first serialization pass counts all expanded bytes,
including the format marker. It returns `WitnessTooLarge` before
allocating the plaintext buffer if a write would cross the limit. The
plaintext writer checks the counted size and the reserved capacity before
each append. Gzip output is checked against the same limit before copying
each chunk into its reserved buffer. The native platform maps the size
failure to `WitnessTooLarge`. The CLI reports `InputTooLarge`.

Kani checks the length arithmetic for all `usize` sizes, the real counting
writer at every initial count through the limit with slices up to four
bytes, and the real plaintext writer with a small reserved buffer and
arbitrary declared limits. The plaintext proof checks the allocation
pointer, the exact appended bytes, and preservation on rejection. The
proof uses the standard `Vec` contract. Removing the bound in an isolated
copy caused the arithmetic harness to fail its equality assertion.
Native tests cover exact-limit counting, rejection of the next byte,
overflow, and an oversized stack through the real MessagePack serializer.
The 20 request-bound fixtures
round-trip to the pinned Noir witnesses. The largest expanded fixture
is the Poseidon2 private-persona four-claim stack at 3,394,466 bytes.
The CLI-generated stacks match the expanded pinned Noir bytes for all 14
common-credential-root source circuits. The largest of those fixtures is
the Poseidon2 public-persona claim stack at 549,555 bytes.
The prepared-credential regression also matched the typed and pinned Noir
witnesses and produced and verified 20 linked proofs across both hash
lanes and both disclosure modes. The mobile protobuf FFI regression
verified the prepared cases using the staged package.

### Witness execution limits

Each generated witness has a shared allowance of 131,072 ACIR dispatches
and 1,048,576 Brillig instructions. Child ACIR calls use the same allowance
as the caller. The executor charges the initial dispatch and the dispatch
that resumes a child result. It steps through Brillig instruction by
instruction. The pinned ACVM finalizer repeats the terminal `Stop` when
installing the outputs. Finalization requires an explicit `Stop` at the
same program counter and consumes another credit from each allowance.
Exhaustion returns `ExecutionBudgetExceeded` and the platform maps it to
`ResourceExhausted`. Foreign calls still produce their typed failure.

The fixture parity test computes an ACIR upper bound from each reachable
call graph. It counts both dispatches and the full child cost at each call
site, including calls that a predicate can skip. The largest static bound
across the 46 registered programs is 117,640, rounded up to 131,072 for the
policy. Canonical pinned Noir witnesses matched the metered executor in all
46 programs. The largest observed Brillig count was 127,684. The Brillig
allowance is a power of two above eight times that observed maximum and
leaves room for witness-dependent paths. These measurements use the
SHA-256 private-persona four-claim circuit for both maxima.
Alternate common-root status and lineage fixtures also matched pinned
Noir output in both hash lanes. The alternate status case reached 6,614
Brillig steps in each lane, with a static ACIR bound of 13,354.

Kani checks that one dispatch requires a positive credit and decrements it
before running the callback for every `usize` count. It also checks that a
mixed sequence of dispatches consumes the selected counter and preserves
the other. Running the callback before charging in an isolated copy caused
the callback reachability assertion to fail. Native regressions exercise
exhaustion across ACIR frames and Brillig calls, exact-credit success, a
repeating Brillig jump, a foreign call, and typed rejection of implicit
Brillig termination. Linked tests
proved and verified 20 prepared cases and exercised all 36 common-root
stage requests through the mobile FFI. The runtime limit bounds dispatch
count even when a Brillig path repeats. The fixture
measurements do not establish the Brillig allowance needed by every valid
witness. The operand checks below bound individual requests for slots and
copies. Upstream erasure and the duration of a linked prover call require
separate evidence.

Set `REALLYME_ZK_ALL_CIRCUITS_V1_ROOT` to a circuit tree containing pinned
Nargo artifacts and witnesses from the canonical `Prover.toml` for each
coordinate. The common-credential-root public session uses
`../session_fixtures/public/Prover.toml` from its package directory.

```sh
cargo test --locked -p reallyme-zk-noir-witness-core --lib -- \
  execution::tests::budget::opt_in_pinned_execution_budget_witness_parity \
  --ignored --exact --nocapture
```

### Witness operand and memory limits

Before constructing an ACVM instance, the executor checks the compiled
program against the dispatch limit and checks the size of each instruction's
operands. Each instruction can contain at most 64 multiplication and linear
terms across its expressions. Each ACIR frame can declare up to 8,192
memory block entries and slots, counted together. This count charges empty
blocks as well. Ordinary ACIR calls are limited to 512 input and output
witness references combined, and each circuit can return up to 512 fields.
The Brillig boundary limits both input and output descriptors and their
flattened widths to 512 each. Memory-backed inputs count the full length
from the preceding ACIR block initialization. ACIR reads and writes keep
that length fixed.

The reviewed ACIR black boxes are bounded-width AND, XOR, and range checks,
fixed-shape SHA-256 compression and P-256 verification, and the four-field
Poseidon2 permutation. Other native shapes fail with a typed unsupported
error. The pinned circuits use no Brillig black boxes, so that family is
rejected before invocation. Brillig foreign calls are rejected before the
VM materializes any inputs for them.

The Brillig executor checks scalar addresses, indirect pointers, calldata
copies, and terminal payloads before dispatch. These checks bound the
logical memory to 512 slots and apply even when a zero-length copy asks
the VM to grow to its destination. A nonempty return or trap payload must
fit initialized memory. The guard mirrors the pinned VM's cached stack
pointer by observing writes to the direct stack-pointer address when the
updated cell contains a `u32`. Relative aliases do not update that cache.
Bounds violations are typed `ExecutionMemoryLimitExceeded` errors and
surface as `ResourceExhausted` at the platform boundary.

Across the 46 canonical pinned fixtures, the largest ACIR instruction had
33 expression terms. The largest frame declared 5,868 block entries and
slots combined. Brillig calls needed at most 3 input and 32 output fields,
and the peak Brillig memory size was 42 slots. The static ACIR limits round
up the measured maxima. The Brillig limit allows headroom for runtime
addresses. The native tests use the same bounds on all canonical fixtures
and alternate common-root status and lineage witnesses in both lanes.

Kani checks the shared size arithmetic over every `usize` value, mixed
memory-backed and scalar calldata widths, relative and indirect addresses,
the stack-pointer update rule, and copy and terminal payload ranges. The
terminal guard is checked for empty, oversized, and remaining spans. A
native regression exercises its dispatch through both `Stop` and `Trap`.
Native regressions cover the final slot and first excess slot, empty copy
growth, writes through relative aliases, indirect writes to the stack pointer,
empty block accounting, and declared return widths. Removing the
destination range check caused Kani to reject the modified calldata-copy
guard. The logical bounds use the pinned Noir opcode and memory contracts.
They do not quantify parser allocations, allocator capacity, upstream
secret erasure, or wall-clock time spent in an admitted native primitive.

### ACVM witness storage across frames

Before Noir encodes the initial witness, the caller checks the declared
input types with checked sums and products. It admits up to 8,192 field
elements, 16,384 expanded value nodes, and 32 levels of ABI types. The
value count includes empty structures and the array containing them.
Successful Noir encoding validates these types and enumerates their
elements into the initial witness map. The generic TOML route checks
the declaration before parsing the supplied values.

One execution reserves up to 262,144 logical field and record units
across its active and completed frames. Before entering a frame, it
charges the initial map, the maximum number of witness insertions from
its instructions, and one witness-stack entry. It also reserves its
memory blocks and one pending child call's input map and clone. It
charges a field slot for each result and a record for every call result
that the pinned ACVM may retain. The caller checks that a requested
callee's result width matches that reservation before entering it.
For a solved frame, the map moves into the witness stack, and the
reservation releases the temporary units after the ACVM drops. A
sibling call draws from the same budget with the earlier maps still
charged. The typed failure path omits ACIR assertion-message payloads.

The instruction bounds follow the pinned ACVM's insertion rules.
An arithmetic assertion or a memory read can solve one witness. A
memory write, initialization, or range check adds none. The reviewed
black boxes use their declared outputs. Brillig and ACIR calls use the
declared destination widths, including the skipped-call zero writes.
The reservation charges these potential writes even when they reuse an
existing witness. Before dispatching a Brillig call, the executor reserves
1,795 temporary units from the same budget. The reservation covers 512 VM
slots, 512 calldata fields, 512 temporary copy values, 64 return addresses,
and three error traces of at most 65 entries. The trace count accounts for
the pinned VM's status, its clone, and the locations created by ACVM.
The trace limit follows from checking each push and pop before upstream
dispatch. The memory guard returns a typed error before a 65th push or an
unmatched return. The executor checks trap spans and returns its typed
execution error before the VM can materialize a private trap payload.
Brillig's reservation is released after the solver is dropped, including
when dispatch skips the call or returns a failure.

Executor tests record peak shared reservations, initialized Brillig slots,
and Brillig call depth. Production uses a zero-sized observer that leaves
the post-step Brillig probes unevaluated.

Kani checks admission over symbolic 16-bit storage costs, preservation of
the budget on rejection, and reclamation after a frame exits. An 8-bit
sequence checks the overlap between a caller and siblings. The shared
checked-sum proof covers every `usize` value. An isolated mutation that
released a retained stack entry failed the sibling proof. Separate harnesses
check initial ABI array widths and the value count for arrays of empty
structures. Native tests compare declared ABI widths with real encoding
and exercise the exact shared budget and first excess through the ACVM.
Two further Kani harnesses check the Brillig call/return transition and
shared storage admission with a live caller and retained child. Native
tests exercise 64 nested calls followed by returns, the rejected 65th
call, an unmatched return, and shared-budget exhaustion before the VM is
constructed. Across all 46 canonical fixtures, the final stacks match
Nargo, peak Brillig memory is 42 slots, and no Brillig instruction pushes
a return address. The fixtures use at most 1,806 initial fields, retain
at most 90,408 fields and one frame record, and reserve at most 108,453
units. The alternate status and lineage fixtures also match Nargo in both
lanes. Logical counts cover the named execution structures. Allocator
capacity and transient reallocation, artifact and TOML decoding, opaque
primitive scratch space, and upstream erasure require separate evidence.

### Compiled artifact expansion limits

The witness parser admits at most 16 MiB of compiled artifact JSON. Before
deserializing that JSON as a Noir program, it streams the gzip-compressed
ACIR bytecode and the raw DEFLATE debug symbols through independent output
limits of 32 MiB and 4 MiB. The check discards the expanded bytes and reads
through at most the first byte past each limit. An exact-size gzip stream
still reaches the trailer and checksum check. Excess expansion is reported
as `ArtifactTooLarge`.

The preflight borrows unescaped compressed fields from the source JSON.
It rejects duplicate compressed fields before invoking the pinned Noir
parser on the same immutable source. The pinned parser still validates the
artifact version, ABI, and ACIR representation. Admitted streams are
therefore decompressed twice. The 46 pinned artifacts use at most 13,911,233
expanded ACIR bytes and 1,250,401 expanded debug bytes. The witness fixture
gate exercises the bounded parser for both hash lanes.

The preflight limits all three sources to 32 nested collections. The JSON
visitor validates syntax and consumes children without building a value
tree. The ACIR scanner follows one MessagePack value in the named, compact,
or tagged wire format. It charges the complete declared collection before
walking any of its children, then requires the declared children to exist.
It counts each map key and value as separate children. JSON keys count
toward the object entry limit, and JSON values count separately toward the
total. The decompressed byte limit covers any remaining MessagePack bytes.

| Source | Maximum array entries | Maximum map or object entries | Maximum total values |
| --- | ---: | ---: | ---: |
| Outer artifact JSON | 1,024 | 1,024 | 16,384 |
| Expanded ACIR | 262,144 | 4,096 | 4,194,304 |
| Expanded debug symbols | 262,144 | 262,144 | 524,288 |

The pinned ACIR fixtures use at most 11 levels, 104,181 entries in one
array, and 1,575,068 values. The outer JSON uses at most 10 levels and 978
values. The debug symbols use at most eight levels, 102,440 entries in
one object, and 105,223 values. The scanner checks exact-size and malformed
collections before the typed decoder runs.

Kani checks the byte-probe arithmetic and the exact admitted length range
over every `u64` value, and the structural credits, depth, collection arity,
and extension length arithmetic over every `u32` value. Kani rejected a
mutation that charged one value per MessagePack map entry. Native tests
exercise the production caps, exact limits, gzip trailers, malformed and
empty compressed fields, duplicate fields, escaped strings, and the legacy
schema version. The budget relies on `Read::take` honoring its output limit,
and both passes use the pinned compression library. An aggregate heap bound
requires accounting for the pinned typed decoders and allocator behavior.

### Common-credential-root resource admission

The operation codec admits exactly nine canonical slots. Each proof buffer
may contain 1 through 262,144 bytes at transport admission. Kani checks both
bounds for every `usize` input and distinguishes a missing slot, an excess
slot, an empty proof, and an oversized proof. Native tests admit nine
synthetic maximum-length buffers to the typed operation and reject the
first excess byte. The count tests reject eight or ten slots before
converting the deliberately invalid proof package to its domain type.

The linked provider checks the exact circuit reference, suite, and pinned
proof length of all nine slots before resolving any verification key.
Length admission for every slot is checked in both hash lanes and persona
modes. A slot outside its circuit's exact length returns
`InvalidProofEncoding`, even if it occurs after other individually valid
slots. Kani checks that the shared slot loop invokes no resolver or
verifier callback after a layout failure, and an observing backend exercises
every slot with an incorrect length. Valid layouts still send each exact
input and proof owner to its own verifier in canonical order.

The native context lease covers operation decoding through encoded
response. Kani checks the admission transition with a modeled
contender and checks release after both a success and a typed error.
A native second thread exercises contention against the same gate. A busy
context rejects access before the operation decoder runs.

An unwind-capable native test injects a failure after the same gate acquires
its lease. The outer catch observes the injected unwind, the lease is free,
and a retry on the same context succeeds. The test covers unwinding within
the native dispatch thread. A fail-stop build exits before any retry.

### Linked common-root verification under load

The ignored native profiling test submits bursts of 32 successful
verifications with one, two, or four contexts in one process. Every burst
contains eight of each retained hash-lane and persona-mode fixture. Each
context serves its assigned requests in sequence. Queue time runs from
submission of the burst to entry into native dispatch. Dispatch time
includes canonical decoding, artifact access, any wait for the
process-global Barretenberg lock, all nine proof checks, and response
encoding. Context setup and fixture warm-up occur before timing.

With the staged assets and pinned linked library available, run the
optimized profile with `REALLYME_ZK_DEMO_ASSET_ROOT` and
`REALLYME_BARRETENBERG_LIB_DIR` set to those directories. Each output row
records one request's length and its queue, dispatch, and end-to-end time
in microseconds.

```sh
cargo test --locked --profile mobile-release -p reallyme-zk-platform-ffi \
  --features native --lib -- \
  dispatch::tests::common_root_load::profile_linked_common_root_dispatch_load \
  --ignored --exact --nocapture
```

Three runs on arm64 macOS used Rust 1.99.0, the `mobile-release`
profile, and the staged index with SHA-256
`9260afdb9a3a0133a679af141a310b6aacbf2e814724692ca964d2711ae49ce7`.
All 288 requests succeeded. Sizes ranged from 162,550 to 169,078 bytes.
Peak resident memory for the complete test process ranged from 15.05 to
16.12 MiB. Percentiles below use 96 samples per context count.

| Contexts | Median dispatch | p95 dispatch | p95 queue | p95 end to end | Verifications per second over each burst |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 23.7 ms | 26.5 ms | 718.3 ms | 741.9 ms | 41.4–42.1 |
| 2 | 42.0 ms | 44.4 ms | 630.5 ms | 672.6 ms | 46.9–47.6 |
| 4 | 84.0 ms | 90.8 ms | 592.5 ms | 678.0 ms | 46.8–47.4 |

Four contexts doubled p95 dispatch time compared with two and sustained
similar throughput. The measurements cover the warmed common-root workload
in one process. A deployment deadline also depends on its worker pool,
request mix, cold artifact access, and competing proof work.

### Release process and linked prover deadlines

On Linux and macOS, the release runner starts each pinned tool in a
separate process group. The same monotonic deadline covers waiting for
the tool and draining its bounded version output. The runner rechecks
the deadline before returning a tool result. On timeout, it signals the
group with `SIGKILL` and reaps the direct child. Keeping the group leader
waitable until signaling prevents reuse of its process ID during cleanup.
Native regressions exercise a live child, an exited child whose descendant
still holds stdout open, and the exact version output size boundary. A
proof-cycle regression checks that a timeout disqualifies even a full
set of emitted files and that a fresh cycle requires an empty directory.
The guarantee assumes the kernel schedules the supervisor and the pinned
tools keep their descendants in the original group. Other targets use
direct-child termination and bounded waiting for the version reader.

The linked proving backend enters one synchronous Barretenberg call while
holding process-global CRS state. The pinned ABI has no cancellation
operation. The formal CI checks do not promise a hard deadline for a
production proving request. CI harness, suite, and job limits bound the
verification jobs; they do not add cancellation to native SDK calls.

A deployment that requires hard proving deadlines needs its own supervised
process boundary linked against the same ABI. That boundary would need
bounded private request transfer, deadline enforcement before accepting a
result, cleanup before reusing a worker slot, and cross-verification under
the original artifact pins. This is a deployment requirement outside the
current code-quality scope. The release process supervision does not enclose
the linked call used by native SDKs, including on iOS and Android.

## Kani execution limits

CI runs every library harness in the matrix. The four codec jobs partition
the compiled inventory into the holder decoder, the remaining
holder-authentication modules, prepared presentation, and the other codec
modules. Each entry goes to exactly one partition. The jobs use exact Kani harness names and the same
crate features. A successful dispatch requires every proof job to pass. A harness
timeout fails its job and leaves the other jobs running.
The full suite runs only through the manually dispatched Formal Verification
workflow. Select the intended branch or tag when dispatching; every proof job
checks out and verifies the event's exact candidate SHA. A failed or cancelled
proof job fails that dispatch. Routine CI and release preflight do not run the
suite or claim proof coverage. Run the formal workflow before releases and
significant changes to verified logic, and review the result for that candidate.
The individual limit gives the log a specific harness and result before the
job's outer deadline. [GitHub Actions workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstrategyfail-fast)

The workflow policy test checks the matrix against proof annotations in
the source crates and fails if a crate with harnesses is missing. Each
proof job streams Kani's harness outcomes and timings to its log and
retains the suite log as a run artifact after the proof step, including
when Kani reports a failure. A separate suite deadline covers the proof
build and all harnesses and exits the proof step with a failure and a
timing record. A local workflow-policy regression runs the same shell
command with a controlled verifier. It checks that success, proof failure,
and timeout preserve output, and that failures propagate across the log
pipeline. Toolchain setup and dependency fetch have a 15-minute
step limit. Kani jobs have a fixed 75-minute outer limit, with at least
five minutes beyond setup and the suite limit for checkout, termination,
log retention, and runner overhead. A job that
the runner cancels externally can still lose the artifact.

| Crate | Harness limit | Suite limit | Job limit | Completed local suite |
| --- | ---: | ---: | ---: | ---: |
| API | 30 minutes | 55 minutes | 75 minutes | 37 passed, 18 min 50 s |
| Artifacts | 5 minutes | 8 minutes | 75 minutes | 3 passed, 41 s |
| Barretenberg adapter | 25 minutes | 35 minutes | 75 minutes | 34 passed, 20 min 15 s |
| Noir witness core | 5 minutes | 10 minutes | 75 minutes | 23 passed, 4 min 1 s |
| Platform FFI | 25 minutes | 30 minutes | 75 minutes | 12 passed, 1 min 18 s |
| Protobuf codec, holder authentication | 12 minutes | 25 minutes | 75 minutes | 17 passed, 15 min 12 s |
| Protobuf codec, holder decoder | 12 minutes | 25 minutes | 75 minutes | 22 passed, 16 min 6 s |
| Protobuf codec, prepared presentation | 12 minutes | 25 minutes | 75 minutes | 15 passed, 6 min 17 s |
| Protobuf codec, other modules | 12 minutes | 25 minutes | 75 minutes | 61 passed, 22 min 22 s |
| Root-status authority | 12 minutes | 15 minutes | 75 minutes | 1 passed, 17 s |

The measured suites include the proof build. The 99-harness unpartitioned
codec run reached the 25-minute cap with 60 verified harnesses and zero
reported solver failures. The longest completed harness took 5 minutes
28 seconds. Workspace validation ran alongside the first part of this local
run. The codec jobs each retain a 25-minute cap, including compilation and
proof discovery. The fixed-prefix and timestamp proofs took about 42 and
5 seconds in the targeted run. The previous combined request loop took
328 seconds in the unpartitioned run. The exact-byte equality proof still
executes the full production comparison through the maximum request length.
Both measured partition layouts passed their 100-harness inventory with
Kani 0.68.0 and Crypto 0.4.2. The three job logs cover that inventory exactly
once.
Splitting the 39 holder-authentication harnesses into two jobs allowed
both to finish in 16 minutes 6 seconds in the local concurrent run. The
previous single job took 22 minutes 18 seconds. The other codec job took
22 minutes 22 seconds alongside the new jobs and the Barretenberg suite.
Its full request comparison took 508 seconds. This left 2 minutes
38 seconds before the suite deadline. Cold hosted runs are needed to
measure the margin on Linux.
Splitting the full request comparison into arbitrary equal prefixes and
arbitrary differing-byte positions passed in 533 and 566 seconds with
concurrent native tests. Kissat and Bitwuzla reached five-minute trial
limits on the original harness, and ordinary Rust slice equality as the
oracle reached a four-minute trial limit. CI runs the original check with
the pinned Kani default solver.

The direct 256-byte comparison passed in 240 seconds in a later targeted
run. The split equality and mismatch proofs took 213 and 219 seconds when
run together on two workers. CI retains the direct check. The required
prepared-presentation job now runs the transport, verification, and replay
handoff proofs in parallel with the other codec jobs. The harness and job
limits are the same across codec partitions. The runner discovers every
compiled harness and selects each in exactly one partition.
The first local run verified all 15 prepared-presentation harnesses in
6 minutes 17 seconds, including compilation and proof discovery.
Sequential single-worker runs with Kani 0.68.0 took 265 seconds for the
fixed-array comparison oracle and 373 seconds for an oracle that encodes
the bytewise differences with XOR. Both reached all three cover conditions.

The generated issuance and expiry parser-loop harnesses now write the
timestamp into fixed symbolic storage. This removes the test's temporary
allocation and suffix copy while retaining arbitrary `u64` timestamps,
the same suffix domain, and the checks on the real generated parser. The
targeted harnesses passed in 83 to 88 seconds with other local proof
jobs running. They took about 97 seconds each in the previous full suite.
The standalone and nested request-writer harnesses still check every
canonical byte and the total size against the generated writers. Those
harnesses model erasure after their assertions. The standalone writer took
134 seconds and the nested writer took 172 seconds in the targeted run,
compared with 182 and 245 seconds in the previous full suite.
The API, artifacts, platform FFI, and root-status authority timings come
from the status-tree and credential framing revision. These are macOS
results with two workers per job, except for the status authority, which
uses one. The adapter ran alongside the codec jobs and linked tests.
The longest proof in the API run was the five-stage prepared dispatch at
8 minutes 55 seconds.

All 47 harnesses then present passed in a local macOS run of the four suites.
The longest individual proofs in that run took about 11 minutes for API,
4 minutes for the Barretenberg adapter, 79 seconds for platform FFI, and
12 seconds for the root-status authority. The prepared status join took
about 5 and 18 minutes in earlier local runs and 109 seconds in a later
isolated single-worker run. A subsequent run with Kani 0.68.0 took 127
seconds for verification and 133 seconds including build and setup, and
reached all five cover assertions. The five-stage prepared dispatch took about
3 and 14 minutes in separate local runs. All seven
harnesses for baseline agreement, field mapping, statement construction,
descriptor lookup, and fixed-width reads passed in a separate local run.
The longest took about 69 seconds.

The prepared codec's request-time and P-256 adapter harnesses took 18–28
and 12–18 seconds. The holder-authentication and replay handoff took
113–124 seconds. An isolated mutation that swapped the replay nonce and
audience was caught by the harness's exact nonce assertion. Attempts to
compose those proofs with the generated protobuf type and all five proof
package conversions hit a six-minute local cap, including after splitting
the transport and stage obligations. With the generated wire codec behind
its typed boundary, transport admission checks took under two seconds and
the stage handoff took 28–35 seconds. Splitting the variable-length request
comparison into equal and unequal lengths took about 289 seconds and under
one second respectively. The native compact and common-root admission and
transport handoff harnesses took about 161, 29, and 82 seconds.

The full request and authentication transcript round-trip attempts hit a
three-minute local harness cap. Running only the generated encoders and
the heap-backed framing still hit a two-and-a-half-minute cap. Separating
the timestamp encoding and moving the bounded framing buffer to the stack
gave independently checked properties. The framing, timestamp, and
active-root transcript checks took about 16, 23, and 3 seconds locally.
All 13 codec harnesses passed in a 6-minute 10-second macOS suite run
with two workers. The equal-length request comparison took about 324
seconds and was the longest harness in that run.

The expanded 25-harness codec suite passed in 11 minutes 10 seconds
under the 15-minute suite limit on macOS with two workers. The exact
generated request writer took about 163 seconds, the generated request
digest field decoder about 88 seconds, and the equal-length request
comparison about 319 seconds. The attempt to compose the holder
authentication decoder and canonicality gate over a fully symbolic
message hit its 150-second local harness cap.

The 29-harness codec suite with the parser-loop and operation-budget
models passed in 12 minutes 54 seconds under the former 15-minute suite
cap. Its request merge-loop model took about 22 seconds, and the
equal-length request comparison took 321 seconds. The 25-minute cap gives
the expanded suite more room for compilation and solver variability.
The per-harness limit is still 12 minutes.

The local 33-harness run under the revised limits passed in 12 minutes
21 seconds, including compilation. The equal-length request comparison
was the longest harness at 308 seconds. The three exact wire checks took
less than four seconds each.

The holder-authentication and replay harness took 276 seconds in the
targeted request transcript run. The shared canonical gate's typed oversize
and presentation owner checks took three and six seconds respectively. The
request owner and signing handoff checks passed in 16 and nine seconds
after separating admission from the signing path.

The targeted holder authentication update passed the exact prehash handoff
in 24 seconds, the nested generated writer in 95 seconds, and the replay
handoff in 189 seconds. A combined generated holder decoder and
canonicality harness hit the six-minute local cap, even when varying one
digest byte. The generated field checks, merge-loop model, outer writer,
and signing handoff have separate results. Experiments with the generated
borrowed view also timed out at 150 seconds for the combined decoder and
120 seconds for each separate reader and writer. The fixed holder frame
makes the successful admission path independent of the protobuf merge
loop. The generated decoder remains in the rejection diagnostics. The
104-byte admission proof took 28 seconds, the other-length proof took
27 seconds, and the nonzero check took 3.5 seconds. The generated writer
took 37 seconds with erasure modeled after the assertions. A combined
decoder and signing harness also reached the 150-second limit. The
separate signing handoff proof took 18 seconds.

Separate attempts to instantiate the complete request and holder parsers
with generated owners also hit the five-minute local cap. The field-step
proofs check how each real handler preserves the owner accumulated by
earlier iterations. The request digest proofs assign one tag per
harness to avoid analyzing all six allocation paths together. They
passed in 35 to 39 seconds each. The targeted holder digest, request
timestamp, and nested request writer harnesses passed in 107, 138, and
236 seconds respectively.

The standalone request frame prefix proof took 20 seconds. The timestamp
field and suffix proofs took 55 and 33 seconds respectively. The check on
lengths outside the frame took seven seconds. In a separate run the public
admission composition took 103 seconds, and the full-length signing hash
handoff took seven seconds.

The next pass checked the real merge loop one field at a time with the
verified tag model. Keeping Buffa's full tag decoder in the same harness
hit the four-minute cap. The bounded step retains the actual generated
handler and checks the exact suffix pointer and context counters.
The exact-byte gate proofs over the complete prepared request limit
each passed in under 13 seconds.
The holder boundary proof took 100 seconds. The request boundary proof
passed in 213 seconds with an eight-bit cursor that covers all positions
through the largest canonical request.

The inverse typed projection proofs took about 48 and 180 seconds. The
streaming comparison proofs took about 7 and 61 seconds. The attempt to
execute both generated encoders inside the byte-admission proof hit the
five-minute local cap. The parser, projection, and writer checks retain
their separate bounds.

The nested transcript composition checks completed in under a second
locally. The request length handoff and holder nested-loop harnesses took
about 2 and 34 seconds. The direct nested request loop attempt reached
its three-minute local cap. The request frame proof checks the actual
length handoff, and the field-loop and SMT proofs establish the result
inside that bound.

The standalone prepared metadata checks took about one second for stage
routing, two seconds for nested metadata admission, and 11 seconds for
all four Wallet evidence slots. Attempts that combined nested admission
with generated message ownership and circuit resolution hit their local
caps. The passing nested harness quantifies over typed resolution outcomes,
and native decoder tests exercise the concrete circuit paths.

The compact proof admission field and metadata proofs passed in targeted
runs. With two workers, the proof field took about 14 seconds and the
two-byte nested field took about eight seconds. The name check took
about 15 seconds. Combining the wire identifier, name, and full registry
in one harness, and broadening the nested-field heap proof to variable
lengths, hit their local limits. The remaining full parser composition
requires separate evidence.

The common-root source checks took under two seconds each, and the
generated raw-fields handler took about 11 seconds. The Rust ABI
length, position, and word-range checks took about four to six seconds
each. Combining position selection and symbolic words in one harness
hit its 90-second cap. The shared status-qualified credential join
passed in about 10 seconds. The pinned common-root constraint gate
passed all three tests in about 86 seconds, excluding compilation.

A direct run that combined the generated scalar wrappers and varint
primitives hit the four-minute cap on the unsigned path. The scalar
checks use the independently verified varint contracts and still range
over every decoded word and allowed width. Both passed in about 10 seconds
of solver time with two workers and reached all five cover conditions.

The status-qualified acceptance call-order harness passed in 58 seconds
after isolating the proved credential and feed checks. Combining it with
the full comparisons and fixture erasure exceeded the local caps. The
fifth-stage provider took about 30 seconds and the feed and time proofs
took about 22 and 26 seconds. The linked two-lane regression generated
all four five-proof sets, exercised the proof rejection cases, and
finished in about 18 seconds against the staged release index with SHA-256
`9260afdb9a3a0133a679af141a310b6aacbf2e814724692ca964d2711ae49ce7`.

The expanded 11-harness platform FFI suite passed in 1 minute 34 seconds.

The artifact identity suite passed all three harnesses in 41 seconds
locally. The targeted exact-source release-pin proof took about
10 seconds. The linked common-root regression passed against the
retained release index in both hash lanes and persona modes.
The five status-tree and credential-frame harnesses passed with a
two-minute per-harness cap. The longest took 45 seconds.

The sealed paired baseline witness check took about 49 seconds locally
with the expiry boundary cases. An earlier baseline constraint check took
about 31 seconds, and the prepared check took about 51 seconds. The
common-root check took about 72 to 78 seconds.
The paired status-qualified witness test took about 25 seconds locally
against the reviewed `0.3.2` release. The Kani proof over two complete
status feeds took about 25 seconds and satisfied all seven cover properties.
The sealed common-root run with the paired presentation witnesses took
74 seconds across its three tests. A later concurrent local run with the
status-tree checks took 92 seconds. The targeted four-harness provider and
proof-length run passed with a two-minute per-harness limit. Its longest
harness took 27 seconds.
The four-claim membership and transcript checks took about 79 and 190
seconds respectively, with a test per hash lane in each scope. The bundle
scope took about 186 seconds in the local sealed run that added the
reference witnesses. These times exclude Nargo compilation. The constraint
checks run in the 180-minute
production-circuits job with toolchain setup and linked proving and
verification. A Rust test runner message after 60 seconds reports a test
that is still running.

Kani job limits include toolchain installation, dependency fetch, and build
time. The prepared status join has taken the largest fraction of its
harness budget in the measured local runs. Hosted Linux runtimes for the
expanded matrix remain to be measured. Record the outcome and elapsed
time for each harness and the job total from the same run. Include a cold
setup and the configured number of solver workers. Compare the slowest
repeated runs against the harness, suite, and job limits. Apply the same
measurement to sealed qualification, where the 120-minute job includes
dependency setup, all nine constraint scopes, key regeneration, and
linked proof checks. The qualification log records phase start and elapsed
time to identify the furthest completed work if the overall job stops.
A timeout leaves the affected properties and any unreported obligations
unverified.

On a timeout, rerun the individual harness using the pinned Kani release.
Identify the costly solver work and use a typed boundary with its own proof
when splitting the obligation. Preserve the input coverage and rerun the
success and rejection reachability checks. A larger job budget can address
measured setup time or several expensive harnesses sharing the same job.
Service deadlines and execution budgets need separate evidence from the
actual runtime and deployment configuration. Measure the largest accepted
requests under the supported concurrency and memory limits. At the
transaction boundary, exercise cancellation and restart before and after
durable commit, including receipt lookup after the client misses a reply.

Run the same suites as CI with Kani 0.68.0 and locked dependencies.

Kani-only modules use Rust test paths for release-readiness source checks.
The relocation audit compiled both layouts with the workflow feature sets.
All 230 harnesses across seven crates matched by module-qualified name,
proof body, and verification attributes.

```sh
cargo install --locked kani-verifier@0.68.0
cargo kani setup
cargo fetch --locked
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options -Z stubbing -p reallyme-zk-api --lib --features native --jobs 2 --harness-timeout 30m --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options -p reallyme-zk-artifacts --lib --jobs 2 --harness-timeout 5m --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options -Z stubbing -p reallyme-zk-backend-bb --lib --jobs 2 --harness-timeout 25m --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options -p reallyme-zk-noir-witness-core --lib --jobs 2 --harness-timeout 5m --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options -Z stubbing -p reallyme-zk-platform-ffi --lib --jobs 2 --harness-timeout 25m --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options -Z stubbing -p reallyme-zk-proto-codec --lib --features native --jobs 2 --harness-timeout 12m --output-format terse
CARGO_NET_OFFLINE=true cargo kani -Z unstable-options -p reallyme-zk-root-status-authority --lib --jobs 1 --harness-timeout 12m --output-format terse
git diff --exit-code -- Cargo.lock
```

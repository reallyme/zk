# Protobuf

The ZK message definitions are in
[`../crates/proto/proto/reallyme/zk/v1/manifest.proto`](../crates/proto/proto/reallyme/zk/v1/manifest.proto).
The transport-neutral service declaration is separate in
[`../crates/proto/proto/reallyme/zk/v1/zk_service.proto`](../crates/proto/proto/reallyme/zk/v1/zk_service.proto).

Use these protobuf definitions for artifact manifests, vector metadata,
durable service configuration, and Connect-style provider interfaces. Ordinary
identity, OpenID4VP, policy, and wallet-core Rust code should use
`reallyme-zk-api` types directly.

JSON for ZK application contracts must be generated from these protobuf/Buffa
models. External standard protocols retain their specified encodings and use
the owning shared protocol libraries. Do not maintain a parallel hand-written
JSON schema for provider, artifact, proof-bundle, or persisted release messages.

## JSON contract ownership

The [ReallyMe architecture standard](https://github.com/reallyme/.github/blob/e06ea96b209f3e2037f3414024508b78832d0986/ARCHITECTURE.md)
requires protobuf definitions for application messages, persisted records,
and SDK interfaces. The representation alone does not determine ownership:

| Boundary | Authoritative definition and implementation |
| --- | --- |
| ZK operations, manifests, proof packages, stored credentials, and SDK messages | The Buf-managed ZK schemas, generated Buffa bindings, and validated Rust codecs. |
| Noir witness fixtures and compiled artifacts | The pinned Noir toolchain's format. ZK may project fields and check resource bounds without defining another application contract. |
| OpenID, OAuth, JWT, and SD-JWT conformance traffic | The protocol specifications and shared ReallyMe protocol libraries. Fixtures supply synthetic values; those libraries own protocol encoding and signing. |
| Externally defined build configuration and locks, GitHub API responses, and generated CI configuration | The owning external tool or shared CI library. This does not exempt ZK-owned approval or provenance records from schema ownership. |
| Malformed and mutation fixtures | Deliberately invalid test inputs. They must not become production serialization paths. |

Release attestations and publication ledgers use
`reallyme.zk.release.v1` in `release/v1/evidence.proto`. These are persisted
application records. The private `release-evidence` Rust tool constructs,
validates, and persists their generated Buffa messages. JavaScript release
adapters pass command arguments and consume validated results, without
defining another JSON record schema. These messages use standard generated
ProtoJSON, including string-valued `uint64` fields and base64 digests.

The release record generation template is `buf.release.gen.yaml`. It generates
Rust-only release-tool bindings, separately from the runtime SDK messages. The
public Rust message crate packages only `reallyme.zk.v1` runtime schemas.

`check-proto-breaking.sh` checks the runtime and release-evidence contracts
against separate, digest-pinned descriptors. It checks compatibility and exact
descriptor freshness for both, so additions cannot disappear unnoticed and
private tooling changes cannot alter the published runtime baseline.
The generation driver makes the generated Serde owners reject unknown fields;
strict record decoding also rejects duplicate fields and unknown enum values.
Legacy handwritten preflight and ledger JSON is rejected. An in-flight release
must rerun preflight after this contract migration; historical published
artifacts remain immutable.

The signed sealed-release qualification report uses
`reallyme.zk.release.v1.SealedReleaseQualificationReport` from
`qualification.proto`. Its private binary fragments are reconciled in Rust
against the canonical API circuit registry. The final report requires all
constraint scopes, paired checks, linked proofs, and vector sets and binds the
reviewed index and executable identities. Signing uses the exact admitted
`.binpb` bytes.

Native provenance uses `NativeBuildReceipt` from `native_build.proto` for Apple
XCFrameworks, Android platform/JNI libraries, Android Barretenberg source
reproductions, and the Rust CLI. `CrsDownloadReceipt` records public CRS download provenance
and is revalidated against the pinned digests when a toolchain is reused.
Builders use the generated codec; freshness
checks compare the complete canonical receipt with the reviewed inputs and
current output digests. Unknown fields, noncanonical binary encodings, and
legacy TSV receipts are rejected. This release requires fresh qualification
and rebuilt native receipts. Previously published artifacts and historical
evidence remain immutable.

The sample applications share `reallyme.zk.fixture.v1.FixtureInventory`.
The Rust producer, Swift codec, and Kotlin codec use bindings generated from
`fixture/v1/inventory.proto`. The inventory authenticates existing protobuf
requests; it never contains witness bytes. All adapters require bounded,
strictly ordered, complete filenames and exact nonzero SHA-256 digests. They
reject unknown and duplicate wire fields before semantic validation. Only the
sample support targets depend on the generated fixture modules. The production
runtime descriptor and the five public Rust package schemas remain unchanged.

The source archive checks share a compiler cache partitioned by the complete
ordered archive wave's SHA-256 identities. Changes get a new cache directory,
including when reproducible archive extraction preserves old timestamps. The
checks still compile normalized package contents offline and run publication
in dry-run mode; they do not use the workspace compilation as release evidence.

Validated Rust domain owners and idiomatic SDK wrappers remain appropriate for
invariants, ownership, and platform integration. They project the shared schema;
they do not define another serialized contract or independent error vocabulary.
The same operation failure maps to its protobuf-defined reason across SDKs.

The boundary policy checks all runtime Rust crates and the Swift, Kotlin,
and JavaScript adapter source roots. New direct JSON implementations and handwritten Serde owners require
review at the owning boundary. Generated bindings and the named external
artifact adapters remain separate from these checks.

The ProtoJSON operation gate resolves a bounded operation name through the
generated request decoder before inspecting its value. A single exhaustive
match on the generated operation enum controls both input and output policy.
Private operation values remain unread until that policy is known; the
adapter does not maintain another table of JSON field spellings.

The schema distinguishes circuit semantics from exact source identity:

- `ZkCircuitId` is the stable semantic registry key consumed by policy and
  proof-format logic.
- `ZkCircuitRef` is the exact imported source circuit selected for artifacts,
  vectors, and providers: credential hash algorithm, VC family, stage, and circuit version.
- `ZkClaimProofBundleKind` and `ZkClaimProofBundle` define the four-stage request-bound
  claim evidence returned by platform providers. Credential validity and current
  status require the separate status-qualified contract:
  `ZkStatusQualifiedClaimProofBundleVerifyOperation` carries the joined bundle
  with the verifier's authenticated current issuer status list and its
  `expected_issuer` credential issuer key, and
  `ZkStatusQualifiedClaimProofBundleVerification` is its distinct result.
- `ZkCircuitStage` identifies an exact source program. A proof slot identifies a
  position in a composed proof set; the selected-claim slot can use a public or
  private source stage. These concepts must not share an enum name.
- `ZkCredentialHashAlgorithm` selects credential commitment hashing independently
  of the proof suite's transcript hash.
- `ZkP256PublicKey` carries neutral public coordinates. Its enclosing field names
  the role; Rust domain boundaries distinguish issuer, persona, attestation, and
  status-authority keys.
- `ZkIssuerStatusPurpose` is the shared revocation/suspension vocabulary. Default
  and unknown enum values are rejected before witness conversion.
- `may_be_correlated` describes a capability and its privacy limit. It does not
  grant permission or promise unlinkability.

## Generated bindings

| Language | Bindings |
| --- | --- |
| Rust | `reallyme-zk-proto` with the `generated` feature |
| Swift | `packages/swift/Sources/Generated/ReallyMeZkProtoGenerated` |
| Kotlin/Android | `gen/java/zk` and `gen/kotlin/zk` |
| TypeScript/WASM | generated and packaged by downstream consumer SDKs from the canonical schemas and fixtures |

Protobuf wire compatibility is the supported contract for these schemas.
The Buffa-generated Rust structs are transport bindings, and their public
fields include generator-owned types and unknown-field storage. Adding a
wire-compatible protobuf field can therefore require a Rust source change in
code that constructs those structs directly. Consumers should generate from
the schema and convert at the boundary; the generated Rust struct layout is
not a stable domain API. Changes to the published Rust package follow Cargo
versioning separately from protobuf wire compatibility.

## Transport Adapters

The message schema does not declare RPC services. `zk_service.proto` declares
the transport-neutral operation service separately. Connect or HTTP handlers
are downstream adapters: they accept `ZkProviderOperationRequest`, call an
injected provider, and return `ZkProviderOperationResponse` with a typed result
or `ZkError`. Connect-generated code cannot enter the message crate.

## Public Error Surface

`reallyme.zk.v1.ZkErrorReason` defines stable reason codes for public ZK errors.
The API crate generates its numeric constants from that enum and maps its
Rust domain types to them without importing the transport crate.

`reallyme-zk-api::ZkError` stores a structured `ZkErrorKind` and normalizes it
to a stable top-level `ZkErrorReason`. Boundary adapters that emit the identity
common envelope must set `IdentityStackError.domain` to
`IDENTITY_STACK_ERROR_DOMAIN_ZK` and `IdentityStackError.reason_code` to
`ZkError::reason_code()`. `correlation_id` is optional and must remain non-PII.
The application or protocol layer that owns a cross-stack envelope performs
that mapping. ZK does not import identity protobufs.

The generated `reallyme.zk.v1.ZkError` message carries the same shape: a stable
top-level `reason` plus a granular `detail` oneof for circuit, input, proof,
bundle, binding, artifact, backend, or transport failures. The top-level reason
and the detail must match. Mismatches, protobuf defaults, missing detail, and
unknown open-enum values fail closed before leaving the adapter.

`reallyme-zk-proto-codec` owns explicit conversion helpers between generated
Buffa error enums/messages and Rust domain errors. Do not hand-maintain parallel
error maps in OpenID4VP, wallet, SDK, or service code.

Private implementation errors may remain Rust-native only when they never cross
a crate, RPC, FFI, package, storage, audit-log, telemetry, vector, or SDK
boundary and are normalized into `ZkErrorReason` before leaving the component.
Backend exception text, witness bytes, proof bytes, public inputs, raw buffers,
PII, and secrets must never be embedded in public errors.

Public identity service APIs and generated Connect adapters belong in
`reallyme/identity` or a dedicated runtime package.

Every proof package and artifact-backed provider request requires an exact
`ZkCircuitRef`. A semantic identifier alone is insufficient for proving or
verification. Format adapters may begin from a `ZkCircuitId`, but
must resolve it to a supported circuit reference and exact manifest before
constructing the provider request.

Proving, verification, and artifact-lookup operations also require an exact
`ZkProofSuite`. Verification requires the caller's expected suite to match the
suite carried by the proof. The value fixes transcript hash, witness-masking
mode, and accumulation policy; an unspecified, unknown, or mismatched value is
rejected before backend dispatch. The circuit reference's SHA-256/Poseidon2
credential hash algorithm is independent from the proof suite's Keccak/Poseidon2 transcript
choice.

Production provider adapters should return `ZkClaimProofBundle` for complete
platform proofs. The single-proof `ZkProofPackage` remains available for
low-level stage testing, vectors, and backend diagnostics.

`ZkClaimProofBundleProveOperation.witness_bundle` contains exactly four ordered
`ZkWitness` values. Every witness is a provider-generated serialized stack
pinned to the exact stage `ZkCircuitRef` and the closed
`ZK_WITNESS_ENCODING_NOIR_WITNESS_STACK_V1` representation; the strict codec
rejects missing or unknown encodings as well as missing, extra, reordered,
cross-bundle-kind, and cross-hash stacks.

`ZkRetainedClaimProofBundleProveOperation` proves the same four stages using native
handles. Its `ZkRetainedClaimProofBundleWitness` carries ordered opaque witness handles
from one provider context, so Swift and Kotlin do not serialize private witness
stacks back across the ABI. The native owner validates the entire handle set
before taking it. Once dispatch transfers ownership, a backend or response
failure may consume the handles; callers must generate a new set before
retrying. Both operations return the same complete `ZkClaimProofBundle` contract.

Handlers must treat `ZkWitness.encoded` and the containing `ZkClaimProofBundleWitness` as
secret input. Do not log request bodies, witness bytes, proof bytes, public
inputs, backend exception text, or raw artifact contents.

Executable adapters must decode `ZkProviderOperationRequest` through
`reallyme-zk-proto-codec::operation`. That boundary applies named binary and
JSON size limits, recursion and materialized-element budgets, rejects binary
unknown fields, converts every selected operation to domain types, and rejects
secret-bearing proving operations before ProtoJSON deserialization. Generated
message constructors and generic Buffa decode helpers are not executable
provider boundaries by themselves.

`reallyme-zk-proto` supplies schemas and generated types. Consumers that
accept untrusted provider operations use the reviewed validation in
`reallyme-zk-proto-codec` at that boundary.

The strict ProtoJSON decoder accepts a canonical subset of
the proto3 JSON mapping. It rejects alternate field spellings, numeric enum
values, noncanonical base64, and other equivalent encodings when they do not
round-trip byte-for-byte through the canonical encoder. It must not be
advertised as a general-purpose proto3 JSON decoder.

The public sealed ProtoJSON helper independently enforces the same transport
policy for `ZkProviderOperationRequest`; direct generic encode or decode cannot
admit a proving variant. `ZkProvingVectorSet` has no public ProtoJSON
implementation because its transitive proving operations are binary-only.

## Boundary Rule

Convert at API, storage, and message boundaries:

```text
protobuf manifest/provider message -> reallyme-zk-api request/type -> backend
backend result -> reallyme-zk-api type -> protobuf response
```

Do not pass generated protobuf types through core policy or proof-format logic.
Those layers depend on `reallyme-zk-api`, not on generated transport crates.

## Generate

From the repository root:

```sh
buf lint
scripts/generate-zk-platform-protos.sh
scripts/check-generated-protos.sh
```

The generation config follows the ReallyMe convention:

- Buffa Rust message and view types are emitted under
  `crates/proto/src/generated/buffa`.
- The same generation step refreshes the API error codes under
  `crates/api/src/generated`.
- `reallyme-zk-proto` exposes generated Rust behind its `generated` feature.
- `reallyme-zk-proto-codec` exposes validated conversion helpers from generated
  Buffa messages into `reallyme-zk-api` and `reallyme-zk-artifacts` types.
  Provider adapters should use these helpers instead of duplicating enum,
  digest, proof-bundle, or optional-field conversion.
- Cross-stack error-envelope adapters belong to the application or protocol
  layer that owns that envelope; this repository exports stable numeric domain
  and reason codes without importing sibling protobuf packages.
- Swift and Kotlin/Android generated output is produced from the canonical
  schemas for this repository's first-party platform packages and, when
  checked in, lives only in the designated generated directories.
- TypeScript/WASM and any Connect runtime output are generated and packaged by
  downstream consumer SDKs or runtime packages.

This repository expects `protoc-gen-reallyme-buffa` and
`protoc-gen-reallyme-buffa-packaging` `0.1.3`.

The Buf configuration generates borrowed-only Rust views and disables JSON
export for sensitive views and their containing messages. The generation
driver applies ZK's cleanup, redaction, and owned-witness JSON policies to
those same generated bindings. The pinned release-readiness check verifies
the result.

Use a zero unknown-field allowance when admitting untrusted operation and
artifact bytes. Raw bindings retain unknown fields so validation can also
detect them on a generated value supplied by an enclosing message. For
example, artifact-manifest conversion compares the generated manifest with
the encoding of its admitted fields, including nested capabilities. Buffa
0.1.3 requires disabling unknown-field storage on messages that opt into
its native recursive cleanup. Its native JSON denial selector applies to
views. The generation driver still enforces whole-message JSON denial on
owned witnesses, including empty ones.

## Identity and version compatibility

`ZkArtifactManifestDigest` is SHA-256 of a canonical binary protobuf manifest.
`ZkArtifactSetIdentity` is a separately domain-separated digest of exact circuit,
source, bytecode, and verification-key pins. Proof envelopes preserve the
construction with an `artifact_identity` oneof. Equal digest bytes with different
identity variants must never compare as the same artifact identity. Common-root
private sessions may reuse a claim-bundle manifest; other exact-source stages
use their reviewed artifact-set identity.

`ZkCircuitRef.circuit_revision` is the sole source-circuit revision authority.
The duplicate outer circuit-version fields have been removed.
`ZkClaimProofBundle.format_version` identifies its
composition envelope independently of the circuit revision. Crate/package
release versions and compiler/backend versions describe their own artifacts.

The 0.3.0 transport contract uses consecutive enum codes in declaration order,
without compatibility aliases or retired-code reservations. `ZkErrorReason`
retains the shared cross-stack error reason codes.

Proof envelopes, common-root stage inputs and provider responses place ordinary
metadata fields before their `oneof` alternatives, with increasing field tags.
This keeps Buffa, SwiftProtobuf and protobuf Java serialization in the same
canonical order. Swift and Kotlin fixture tests compare their encoded requests
byte for byte with the native fixtures. Native admission continues to reject
noncanonical encodings.

The terminology migration is a coordinated pre-1.0 compatibility change.
Generated type, enum, field, and operation names change source APIs and
ProtoJSON. Retiring duplicate version fields and replacing the legacy textual
bundle version changes binary envelopes too: strict decoders reject legacy
encodings. Rebuild provider packages, regenerate synthetic fixtures and artifact
manifests, and produce a newly sealed release/index before distribution. Existing
signed releases remain immutable. Circuit proof bytes, circuit identifiers,
public-input layouts, and transcript domains are not changed by these renames.

The schemas own transport contracts. Generated files must be regenerated and
hardened rather than edited, and SDKs must not define parallel wire messages or
registries. `reallyme-zk-api` owns circuit semantics and narrow Rust domain
projections without depending on protobuf; `reallyme-zk-proto-codec` owns the
validated conversions between those boundaries.

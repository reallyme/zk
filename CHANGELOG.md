# Changelog

## 0.4.3

- Update the five Rust crates to ReallyMe Crypto `0.6.1` and regenerate the
  Rust protobuf bindings with ReallyMe Buffa `0.1.7`.
- Clarify the distinction between the persona key and the one-time
  presentation key in the SDK documentation and protobuf comments.

## 0.4.2

- Update the Rust crates and native SDKs to ReallyMe Crypto `0.5.3`.
- Update the linked OpenID4VP verifier harness for SSI `0.8.4`, JOSE `0.8.3`,
  and COSE `0.5.2`.
- Adopt Release Readiness `0.9.17` and declare public Cargo dependencies with
  explicit caret requirements. Cargo lockfiles record exact resolved versions.

## 0.4.1

- Fix compilation of the lineage restoration proof harness by checking subject
  public key equality without requiring `Debug`.
- Align the five public Rust crates and Swift/Kotlin SDK versions at `0.4.1`.

## 0.4.0

- Migrate the shared sample fixture inventories to a protobuf contract with
  bounded Swift and Kotlin validation, preserving every existing request byte.
- Reuse isolated archive build caches by complete archive-wave identity while
  retaining package inventory, offline compilation, and dry-run publication checks.

- Define sealed qualification and native build provenance in private protobuf
  contracts, with canonical binary validation and complete evidence reconciliation.
  New releases require fresh qualification and native receipts; historical artifacts
  remain immutable.

- The optional `stack-error` adapter returns `ZkStackError` projections.
  Callers map the projected fields into their host's generated
  `IdentityStackError` using the same domain, reason, and correlation values.
- Align the five public Rust crates and Swift/Kotlin SDKs at `0.4.0`.
- Adopt Release Readiness 0.9.12, ReallyMe Crypto 0.5.1 and Codec 0.4.7, and
  ReallyMe Buffa 0.1.3. Public Rust packages now require Rust 1.100.
- Update Gradle to 9.9.3 and Android Gradle plugin to 9.5.3; align
  SwiftProtobuf generation and runtime on 1.41.0.
- Run the formal verification suite through manual GitHub Actions dispatch.
  Automatic Required CI retains source, circuit, SDK, dependency, and fuzz checks.
- Define crate preflight attestations and publication ledgers in protobuf, with
  generated Buffa owners and strict record validation. Existing in-flight
  releases require a fresh preflight; published artifacts remain immutable.
- Restrict public proto archives to the runtime schemas, pin a separate
  compatibility descriptor for private release records, and extend serialization
  boundary checks to handwritten Serde records.

## 0.3.2

- Align API, artifacts, proto, proto-codec, and backend-bb Rust packages at
  `0.3.2`, including their workspace and fuzz dependency versions.
- Update the optional SSI stack-error contract and linked-wallet conformance
  dependency pins to SSI `0.6.2`.

## 0.3.1

- Swift and Kotlin retain their existing provider interfaces and Boolean
  `verifyDiagnosticStage` signatures. Production native builds reject standalone
  stage verification with the typed `UNSUPPORTED_TRANSPORT` error. Credential
  acceptance requires status-qualified bundle verification and atomic consumption
  of the active session.
- Refreshed Apple and Android native binaries include the standalone verification
  guard. Linked regression tests cover production refusal, diagnostic verification
  of a forged envelope relation, and rejection of that envelope in a joined bundle.
- Swift and Kotlin SDK package versions are validated independently of the public
  Rust crates, which remain at `0.3.0`.

## 0.3.0

Initial release.

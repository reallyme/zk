# Sealed Release Attestation

> Release maintainer reference for artifact validation and signing.

The pinned release-process adapter generates the proof matrix, which is then
assembled into the canonical sealed tree. Transfer the reviewed sealed tree to
CI byte for byte so package admission can confirm the reviewed index digest.

## Candidate Asset

Transfer the reviewed sealed tree as an uncompressed POSIX ustar archive.
The current release layout includes `v1/`, `common-credential-root-v1/`, and
`persona-credential-evidence-v1/` at the archive root. Release `0.3.2` uses
the following asset name and candidate tag.

```text
reallyme-zk-sealed-release-0.3.2.tar
zk-candidate-v0.3.2
```

Create the archive directly from the admitted sealed root.

```sh
COPYFILE_DISABLE=1 tar --format=ustar -cf reallyme-zk-sealed-release-0.3.2.tar \
  -C /absolute/path/to/admitted-sealed-root \
  v1 common-credential-root-v1 persona-credential-evidence-v1
shasum -a 256 reallyme-zk-sealed-release-0.3.2.tar
```

The candidate GitHub release must target the exact lowercase 40-character
current-main commit and remain a draft or prerelease. Review the asset digest
and the canonical `index.pb` digest independently. Dispatch
`sealed-release-package-attestation.yml` from `main` with `release_sha`,
`version` (without a leading `v`), `candidate_archive_sha256`, and
`expected_index_sha256`.

Before using this workflow for a release, retain a controlled dry run showing
that the repository-scoped `contents: read` token can read the
private draft release metadata and download the exact asset. A public release
is not an acceptable workaround. If draft visibility or asset download fails
under the workflow token, stop the release until the repository permissions
are corrected and independently reviewed.

## Ingress Boundary

The workflow queries the candidate through the authenticated GitHub Releases
API. It checks the tag, source commit, asset name, and GitHub-reported SHA-256
against the expected values and rejects assets larger than 128 MiB. It hashes
the download again and compares digests using a timing-safe comparison.

The repository-owned ustar reader does not shell out to `tar` or `unzip`. It
accepts only regular files and directories, validates every header checksum,
requires the two-block terminator, rejects nonzero trailing bytes, and bounds:

- archive size to 128 MiB;
- extracted content to 96 MiB;
- each file to 32 MiB; and
- entry count to 512.

Absolute paths, `..`, duplicate paths, links, devices, GNU extensions, PAX
extensions, paths outside the exact release/hash roots, and an existing output
root fail closed. Files are written create-new through `O_NOFOLLOW`, synchronized,
and never replace prior content.

After extraction, the Rust `SealedRelease` validation tool reopens the files,
recomputes every manifest, program, verification-key, proving-vector,
verification-vector, and release-index relationship, and requires the reviewed
canonical index digest. The attestation gate also requires the reviewed modern
toolchain versions, compares the index capability-registry digest with the
current registry, and recomputes each packaged circuit's normalized Noir
source digest from the exact release commit. Only then is the release uploaded
as a same-run Actions artifact.

## Protected Attestation

The producer invokes `sealed-release-attestation.yml` in the same workflow run.
Its validation job runs without signing credentials, downloads the same-run
artifact, and repeats the package, toolchain, registry, and source checks.
It checks the compiled constraints, regenerates the release-pinned keys, and
cross-verifies fresh proofs from the linked library with the pinned CLI for
all 42 packaged circuits. It also runs the 72 shipped verification cases
through the linked provider and compares each full result or typed error.
Compact and prepared stages must reject the other hash lane's artifact and
proof when the original public inputs are preserved.
The qualification report binds the checked program, key, proof, public-input,
and vector-set digests to the reviewed index.
[Formal verification and release qualification](formal-verification.md#constraint-results-and-sealed-release-artifacts)

The bundle-session rejection vector with consistent changed bindings is
generated with `InvalidProof`. Earlier sets that declare `BindingMismatch`
remain readable. Requalifying a candidate with that expectation requires
regenerating its vector sets and reviewing the new index digest.

Configure the `sealed-release-attestation` environment in the repository with
required reviewers and deployments limited to `main`. The signing job waits
for environment approval, then downloads the admitted index and the same-run
qualification report. It checks the independently reviewed SHA-256 of the
index and the report digest from the successful validation job. It attests the
report first, then issues the Sigstore/SLSA attestation for the canonical
index. The protected job has
read access plus `attestations: write` and `id-token: write`. Platform
retained-proof and browser conformance consume the attested index in
`reallyme/identity`.

A successful local proof run, archive digest alone, GitHub asset digest alone,
or reusable workflow definition without this reviewed caller is not release
attestation evidence.

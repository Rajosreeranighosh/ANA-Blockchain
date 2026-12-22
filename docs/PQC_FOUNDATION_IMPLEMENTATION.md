# ANA PQC Foundation Implementation (Research Boundary)

## Scope

This change adds a Rust integration boundary for the planned FIPS 204 ML-DSA-65
transaction-signature suite and FIPS 203 ML-KEM-768 key-establishment suite.
It does **not** add a cryptographic implementation and does not enable either
algorithm in transaction consensus, wallets, TLS, or production networking.

## Implemented

- Stable, explicit suite identifiers; unknown IDs are rejected with no
  implicit Ed25519 fallback.
- A length-delimited, network-bound, domain-separated signing transcript.
  Callers must supply canonical transaction bytes, not JSON.
- Strict FIPS-defined encoded-length checks for ML-DSA-65 and ML-KEM-768.
- Backend traits for separately reviewed implementations.
- Best-effort zeroizing wrapper for ML-KEM shared-secret output.
- Unit tests for suite selection, downgrade rejection, transcript binding,
  malformed lengths, and adapter behavior.

## Security limitations

The unit-test signature backend is deliberately insecure and exists only to
exercise the adapter contract. It is not a signature scheme. No concrete
ML-DSA or ML-KEM backend is included. This change does not make ANA
post-quantum secure.

The selected RustCrypto ml-dsa and ml-kem crates document that they have not
been independently audited. Before selecting either for production, pin and
review exact versions, run applicable NIST known-answer/ACVP vectors, review
constant-time and zeroization properties, fuzz parsers, benchmark supported
targets, and obtain independent cryptographic review.

ML-KEM does not authenticate peers. Future transport integration must bind
KEM output to authenticated node identity, ANA network, complete handshake
transcript, and negotiated protocol version. Do not implement a bespoke TLS
replacement or accept downgrade/fallback negotiation.

## Activation restrictions

- No consensus activation or address/transaction format change.
- Existing Ed25519 transaction behavior remains unchanged.
- No change to RandomX, supply cap, block rewards, or historical chain rules.
- No private transactions or production payments are enabled.
- Future activation requires a separate protocol proposal, deterministic
  activation height, cross-platform conformance vectors, migration plan, and
  independent audit.

## Local verification

Run `cargo fmt --all -- --check` and `cargo test --locked --all-targets` on the pinned stable Rust toolchain for both Ubuntu and Windows. This boundary is not an approval to enable a PQ suite.

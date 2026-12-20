# Post-Quantum Rust Dependency Evaluation

**Decision date:** 2026-12-20  
**Status:** research only; no PQ dependency approved for consensus or wallet use

## Decision

Do not add ML-DSA or ML-KEM to ANA's production dependency graph yet. ANA currently uses Ed25519 for transaction authorization and classical public-key algorithms in its peer certificate profile. They are not post-quantum secure. A migration is needed, but adopting a crate without independent assurance would merely replace one unreviewed risk with another.

## Candidates

### RustCrypto ML-DSA

The current docs.rs page describes `ml-dsa` as a pure-Rust implementation of final NIST FIPS 204 and lists ML-DSA-44, ML-DSA-65, and ML-DSA-87. The same documentation explicitly says the implementation has never been independently audited.

Reference: https://docs.rs/ml-dsa/latest/ml_dsa/

**Assessment:** a credible research candidate for transaction signatures, not approved for production consensus. ML-DSA-65 is the initial parameter-set candidate because it is NIST Category 3; final selection requires performance, key/signature-size, conformance, and audit review.

### RustCrypto ML-KEM

The current docs.rs page describes `ml-kem` as a pure-Rust implementation of final NIST FIPS 203. It provides key encapsulation for shared-secret establishment and explicitly says the implementation has never been independently audited.

Reference: https://docs.rs/ml-kem/latest/ml_kem/

**Assessment:** a research candidate for peer-channel key establishment, not peer authentication. It cannot replace X.509 identity validation, ANA node IDs, CA trust, revocation, or ALPN binding. Do not add it as a custom application-layer handshake; first verify support in the selected TLS stack.

## Required approval checklist

- Pin the exact crate version and review its source, maintainer/release activity, dependencies, licenses, advisories, and provenance.
- Confirm final FIPS 204 / FIPS 203 conformance and supported parameter sets.
- Run official NIST known-answer tests and applicable ACVP/CAVP vectors; record coverage and test harness.
- Review constant-time behavior, RNG requirements, zeroization, memory copies, parsing limits, and side-channel exposure on Windows and Linux.
- Benchmark public/secret key sizes, signatures/ciphertexts, signing/verification, peer handshake costs, transaction/block propagation, and wallet backup impact.
- Obtain independent cryptographic review before using either implementation for real value.

## Protocol requirements before implementation

- Versioned transaction and address formats, explicit network/domain separation, and canonical encoding.
- Deterministic activation height and block validation rules.
- Explicit legacy Ed25519 transition and wallet migration/recovery.
- No silent fallback and no attacker-controlled downgrade. Any hybrid mode must be fully specified and tested.
- For transport, authenticated peer identity must remain bound to the key exchange. A KEM alone does not authenticate a peer.
- Cross-platform vectors and multi-node reorganization/upgrade tests.

## Current conclusion

ML-DSA-65 remains a transaction-signature research candidate. ML-KEM-768 remains a peer-channel key-establishment research candidate, subject to TLS-stack support. Neither is approved for consensus, wallet custody, or production transport. No claim that ANA is quantum-resistant is made.

# Post-Quantum Rust Dependency Decision

**Decision date:** 2026-12-20  
**Status:** provisional research decision; no production dependency approved  
**Applies to:** ANA Blockchain experimental development

## Decision

Do not add a post-quantum cryptography dependency to consensus or wallet code yet. Keep the current Ed25519 prototype isolated and do not treat it as quantum-resistant. A crate implementing a NIST standard is not, by itself, evidence that the crate is independently audited, constant-time on all supported targets, or suitable for consensus-critical use.

## Candidates reviewed

### ML-DSA (FIPS 204)

RustCrypto's `ml-dsa` crate documents ML-DSA-44, ML-DSA-65, and ML-DSA-87. Its documentation explicitly states that the implementation has not been independently audited. It is a plausible research candidate, not an approved production dependency.

Reference: https://docs.rs/ml-dsa/latest/ml_dsa/

### ML-KEM (FIPS 203)

RustCrypto's `ml-kem` crate documents the standardized ML-KEM construction and its key encapsulation use. Its documentation also explicitly states that the implementation has not been independently audited. ML-KEM establishes a shared secret; it does not authenticate a peer by itself. ANA would still need a formally specified authenticated handshake and transcript binding.

Reference: https://docs.rs/ml-kem/latest/ml_kem/

### Alternative implementations

Other Rust packages and bindings exist, including implementations built on liboqs and other pure-Rust projects. Their existence does not establish stronger assurance. Any alternative must undergo the same provenance, maintenance, conformance, side-channel, platform, and audit review.

## Required approval checklist before adoption

- Pin an exact crate version and review its source, release history, maintainers, dependency tree, license, and security advisories.
- Confirm the implementation targets the final FIPS 204 / FIPS 203 standards, not an earlier competition or draft variant.
- Run official NIST known-answer tests and applicable ACVP/CAVP vectors; record exactly which vectors and modes are covered.
- Review secret-key zeroization, RNG requirements, error handling, parsing limits, and side-channel properties on supported targets.
- Verify reproducible builds and Windows/Linux/Ubuntu compilation and tests.
- Benchmark public-key, secret-key, signature/ciphertext sizes, signing/verification costs, and network/storage impact.
- Obtain independent cryptographic review before using the implementation for real value.
- Specify versioned wire formats, address/key identifiers, domain separation, activation height, replay protection, and downgrade-resistant migration before consensus integration.

## Consensus integration is explicitly blocked

No dependency selection or test passing may independently activate a new signature scheme. A later protocol change must define deterministic transaction validation and a coordinated migration. No node-local fallback or attacker-controlled downgrade is permitted.

## Current conclusion

ML-DSA-65 remains the leading transaction-signature design candidate and ML-KEM-768 remains a peer-channel key-establishment candidate. Both are research candidates only. No claim of quantum resistance, production readiness, or independent audit is made for ANA.

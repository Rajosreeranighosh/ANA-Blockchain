# ANA Post-Quantum Security Roadmap

**Status:** architecture and migration plan; no post-quantum primitive is enabled in consensus  
**Target:** a future versioned ANA protocol, not an immediate mainnet release  
**Last reviewed:** 2026-12-20

## 1. Current implementation baseline

The `ana-mtls-transport-v1` integration branch contains substantially more than a mining demo:

- A Rust account-based ledger with signed transactions, sender/recipient/amount/fee/network/nonce binding, checked arithmetic, and atomic block application.
- A consensus-derived block subsidy clamped to the 21,000,000 ANA supply cap; fees are transfers and do not increase minted supply.
- RandomX proof of work, a fixed testnet seed, testnet difficulty retargeting, median-time-past, chain replay, cumulative-work fork choice, and reorganization handling.
- A node, persistent local mempool, wallet CLI and GUI, encrypted wallet storage, RPC, and transaction status/confirmation support.
- An mTLS 1.3 peer-transport implementation using rustls, certificate validation, ANA network/node identity checks, CRLs, pins/allowlists, and resource controls. Some negative-test and operational rollout gaps remain documented in `docs/PEER-TRANSPORT-DESIGN.md`.
- Experimental privacy-related code and design work. Private transactions are not enabled in consensus and the existing privacy modules must not be represented as a complete Monero-equivalent protocol.

**Quantum-security status:** transaction authorization currently uses Ed25519. The mTLS identity and certificate profile is also based on classical public-key cryptography. These choices are not post-quantum secure against a cryptographically relevant quantum computer. The current branch does not implement ML-DSA, SLH-DSA, or ML-KEM.

## 2. Threat model and design principles

Prepare for a future attacker with a cryptographically relevant quantum computer capable of running Shor's algorithm against deployed public-key cryptography. Also account for conventional cryptanalysis, implementation flaws, malicious dependencies, compromised endpoints, network interception, and consensus attacks.

Principles:

- Use standardized algorithms and maintained libraries; never invent signature, KEM, hash, or zero-knowledge constructions.
- Treat algorithm standardization, implementation assurance, and system-level security as separate questions.
- Do not claim that a PQ algorithm makes the entire blockchain quantum-proof.
- Preserve the existing 21,000,000 ANA cap, zero-premine rule, fee accounting, RandomX PoW and network separation unless a separately reviewed consensus proposal changes them.
- No post-quantum activation by local configuration, peer negotiation, or silent fallback.

## 3. Candidate cryptographic profile

### Transaction authorization

Candidate: **ML-DSA-65 (NIST FIPS 204, Category 3)**.

Before adoption, measure its public-key and signature sizes, transaction bandwidth, block weight, wallet storage, signing/verification throughput, hardware requirements, and fee implications. The migration must define new address and transaction versions, exact encodings, domain separation, network binding, and key backup/recovery.

SLH-DSA (FIPS 205) may be evaluated as a conservative hash-based signature alternative, but its signature sizes and performance need separate analysis. It is not an automatic replacement.

### Peer key establishment and identity

Candidate: **ML-KEM-768 (NIST FIPS 203)** for quantum-resistant key establishment, only through a reviewed, standards-compatible TLS integration or another formally specified authenticated channel protocol.

ML-KEM is a KEM, not a signature and not peer authentication. ANA must continue to authenticate the peer's identity and bind the key exchange to the expected ANA network and node identity. Do not build a bespoke hybrid handshake in application code.

The existing rustls mTLS configuration uses classical certificate and key algorithms. A future PQ/hybrid transport change must be supported by the selected TLS implementation and certificate ecosystem, tested end-to-end on Windows and Linux, and introduced without a plaintext or classical-only downgrade path.

### Hashing and proof of work

Do not replace SHA-256 or RandomX merely because quantum computers are discussed. Grover's algorithm gives a quadratic generic search speedup, not Shor's catastrophic break of public-key discrete-log systems. Evaluate hash output sizes and security margins per use. RandomX is a proof-of-work function and is not a transaction signature scheme.

## 4. Rust implementation selection gate

The RustCrypto `ml-dsa` crate documents final FIPS 204 parameter sets, but its documentation states that it has never been independently audited. The RustCrypto `ml-kem` crate documents final FIPS 203 and likewise states that it has never been independently audited.

References:
- ML-DSA: https://docs.rs/ml-dsa/latest/ml_dsa/
- ML-KEM: https://docs.rs/ml-kem/latest/ml_kem/

Therefore, neither crate is approved for production consensus use solely on the basis of its standard name or API. Before choosing any implementation:

1. Pin an exact version and inspect source, maintainers, release history, dependency tree, license, advisories, and build provenance.
2. Verify conformance to final FIPS 204 / FIPS 203, not draft or pre-standard variants.
3. Run official NIST known-answer tests and applicable ACVP/CAVP vectors; record the exact modes and coverage.
4. Review randomness, secret-key zeroization, memory handling, parsing limits, constant-time claims, and target-specific side-channel risks.
5. Test Windows and Ubuntu builds, reproducibility, and performance on supported hardware.
6. Obtain independent cryptographic review before any value-bearing deployment.

## 5. Versioned migration plan

1. Publish a protocol version and cryptographic-agility specification before adding PQ dependencies to wallet or consensus code.
2. Define new PQ transaction/address/key versions and exact binary encodings; retain legacy Ed25519 only for explicitly versioned legacy transactions during a defined transition.
3. Define a deterministic activation height and consensus validation rules. Every node must agree on exactly which signature types are valid at every height.
4. If a hybrid transition is selected, define the exact composition and require both signatures where specified. Never accept whichever one happens to validate, and never permit an attacker-controlled fallback.
5. Define wallet migration, backup/restore, key rotation, transaction history, and recovery for users who hold legacy Ed25519 keys.
6. Define PQ/hybrid node certificate issuance, identity fingerprints, revocation, and peer transport rollout. Do not infer identity from an unauthenticated ML-KEM public key.
7. Generate cross-platform known-answer vectors and multi-node consensus/transport tests before activation.

## 6. Privacy remains a separate research problem

Post-quantum signatures do not provide transaction privacy. ANA's existing privacy modules and commitment/range-proof prototypes are not a complete private transaction system and remain disabled in consensus.

A future PQ privacy design must separately review stealth-address derivation, output ownership, linkability/double-spend prevention, confidential amount commitments, range proofs, balance proofs, wallet scanning, metadata leakage, and reorganization-safe state. Existing Monero constructions must not be assumed quantum-resistant or copied without cryptographic analysis.

## 7. Required verification and release gates

- FIPS-conformance and known-answer tests for every adopted primitive.
- Negative tests for malformed keys/signatures/ciphertexts, altered messages, wrong network/domain, replay, downgrade, and mixed-version transactions.
- Property tests and fuzzing for key/transaction parsing and signature verification.
- Benchmarks for transaction size, block propagation, wallet operations, and node validation.
- Multi-node tests across Windows and Ubuntu for activation, reorgs, legacy migration, and PQ/hybrid transport.
- Dependency provenance, SBOM, reproducible builds, and advisory monitoring.
- Independent cryptographic, consensus, wallet, and transport audits.
- A documented rollback/incident process that does not permit security downgrade.

No mainnet, real funds, or production custody until the protocol is complete, independently audited, and explicitly approved. CI passing is necessary but not sufficient.

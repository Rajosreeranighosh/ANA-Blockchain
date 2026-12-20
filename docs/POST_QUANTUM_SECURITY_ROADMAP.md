# ANA Post-Quantum Security Architecture and Roadmap

**Status:** design baseline; implementation and audit outstanding  
**Scope:** experimental research/testnet only  
**Non-goal:** claiming that any software is absolutely attack-proof

## 1. Existing baseline and constraints

The repository currently contains a small Rust RandomX mining demonstration, not a complete blockchain. It does not yet implement a validated ledger, signed transactions, wallet key management, P2P networking, persistent chain state, difficulty adjustment, or consensus enforcement of the 21,000,000 ANA supply cap. The current RandomX key is explicitly development-only. JSON serialization is not a suitable long-term consensus encoding.

Preserve these project goals unless a documented design review changes them:
- RandomX proof of work.
- Maximum supply of 21,000,000 ANA.
- Rust implementation and Windows/Linux/Ubuntu support.
- Privacy as a design goal, without claiming Monero-equivalent privacy before a reviewed protocol exists.

## 2. Threat model

Protect against:
- Forged, malformed, replayed, or duplicated transactions.
- Unauthorized issuance and supply-cap bypass.
- Invalid blocks, timestamp/difficulty manipulation, and unsafe reorgs.
- Peer impersonation, downgrade, replay, denial-of-service, and malformed network messages.
- Wallet seed/key theft, insecure backups, and accidental secret logging.
- Classical cryptanalytic advances and cryptographically relevant quantum computers.
- Dependency compromise, build pipeline compromise, and implementation bugs.

Out of scope for a software-only guarantee: compromised user devices, coercion, physical extraction from an unlocked device, global network partition, and denial of service by an attacker with overwhelming resources.

## 3. Cryptographic profile (proposed, subject to implementation review)

Use standardized, well-reviewed primitives and maintained implementations; do not invent algorithms.

- Transaction authorization candidate: NIST ML-DSA-65 (FIPS 204). Specify exact parameter set, encoding, domain separation, key/address versioning, and signature validation rules.
- Stateless/high-assurance signature alternative for specialized use: SLH-DSA (FIPS 205), after performance and size analysis.
- Key establishment candidate for authenticated peer channels: ML-KEM-768 (FIPS 203), combined with a separately specified authenticated handshake. KEM is not a signature and does not authenticate peers by itself.
- Hashing: define a versioned, domain-separated hash suite. Do not assume SHA-256 is broken; assess SHA-256 and SHA-3 independently for each use.
- Entropy: operating-system CSPRNG through a maintained Rust cryptographic library. Never use general-purpose PRNGs for keys.
- Key derivation: a reviewed KDF with explicit context separation and versioned parameters.

Do not select a crate solely because its name resembles a NIST standard. Verify current maintenance, exact FIPS conformance claims, safe API use, test vectors, dependency provenance, and independent review before adoption.

## 4. Migration and compatibility

- Introduce explicit protocol/transaction/address versioning before enabling new signatures.
- Define activation height and deterministic consensus rules; no node-local feature negotiation may change consensus validity.
- Avoid silent fallback from post-quantum signatures to classical signatures. Any hybrid mode must require both signatures or use a formally specified transition rule; never permit attacker-controlled downgrade.
- Existing Ed25519 code is not automatically quantum-resistant. Keep it isolated to legacy/dev paths until a reviewed migration is implemented.
- Define recovery and migration for old keys before any value-bearing deployment.

## 5. Consensus engineering prerequisites

Before a testnet can be considered meaningful:
1. Canonical, versioned binary encoding for headers and transactions.
2. Deterministic genesis parameters and RandomX seed epoch schedule.
3. Full independent block and transaction validation.
4. Ledger accounting with checked arithmetic and enforceable 21,000,000 ANA cap.
5. Emission schedule, fee rules, difficulty adjustment, timestamp bounds, and chain selection/reorg rules.
6. Persistent storage with crash recovery and state consistency checks.
7. P2P protocol, peer authentication, rate limits, message bounds, and DoS controls.
8. Wallet generation, signing, encrypted backup, restore, and secret-handling rules.

## 6. Privacy is a separate hard problem

Post-quantum signatures do not provide transaction privacy. Ring signatures, stealth addresses, confidential amounts, and zero-knowledge systems require separate protocol design and cryptographic review. Do not copy Monero constructions or claim Monero-level privacy without a sound post-quantum construction, parameter analysis, and independent audit. Privacy features must not weaken consensus accounting or supply enforcement.

## 7. Required verification

- Official algorithm known-answer tests and published test vectors.
- Negative tests for malformed keys/signatures, altered messages, wrong contexts, downgrade attempts, and replay.
- Property tests, fuzzing, sanitizers where applicable, and differential tests.
- Multi-node consensus tests, reorg tests, crash/restart and database corruption tests.
- Windows, Ubuntu, and other supported platform CI.
- Dependency/license/SBOM review and reproducible-build investigation.
- External cryptographic and protocol audit before real-value use.

## 8. Release policy

Passing CI means only that the configured checks passed. It does not prove cryptographic security. No mainnet, real funds, exchange listing, or production custody until the protocol is complete, testnet-stable, and independently audited. Security claims must describe the exact threat model and limitations.

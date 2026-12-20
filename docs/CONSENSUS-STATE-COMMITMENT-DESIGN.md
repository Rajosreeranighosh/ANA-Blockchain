# ANA Consensus State Commitment and Reorganization Design

**Status:** design only; no consensus fields or private-transaction activation are implemented by this document. The current block format and transparent ledger remain authoritative.

## 1. Current implementation boundary

The current `ChainState` stores a vector of blocks and a derived transparent `Ledger`. `append` validates a block, applies its transparent transactions to a cloned ledger, then appends the block. `replace_if_more_work` rebuilds a candidate chain from genesis and selects the greater cumulative-work chain (with a deterministic tip-hash tie-break). `load` rebuilds the ledger from stored blocks and compares it with the serialized ledger.

This replay-from-genesis model is useful as a correctness baseline, but it is not yet an efficient state database or a privacy-spend accumulator. Blocks do not currently commit a post-state root. The privacy key-image registry is not read by consensus. No private transaction may be accepted on the strength of the local registry.

### Existing serialization is consensus-sensitive

The current testnet implementation derives the RandomX block input from a `serde_json` serialization of the `PowHeader` struct, signs a `serde_json` serialization of the transaction payload, and derives transaction IDs from serialized transaction JSON. The current field order and JSON representation therefore affect proof-of-work hashes, signatures, and transaction identifiers.

This is a compatibility constraint, not a recommended permanent wire format. Do not reorder fields, change number/string representations, alter omitted/default-field behavior, or replace the serializer as a cleanup. First publish byte-for-byte fixtures for block preimages, transaction signing payloads, and transaction IDs; then introduce a separately versioned encoding with an explicit activation/migration rule. Existing testnet data must either remain verifiable under its original encoding or be migrated through a documented network reset; never silently reinterpret historical hashes.

The current legacy JSON representation is now pinned by deterministic regression fixtures in `serialization_compatibility_tests`:

- Sender Ed25519 seed: bytes `00` through `1f`; recipient seed: bytes `20` through `3f`.
- Transaction: amount `123456789`, fee `1000`, nonce `7`, network `ANA-TESTNET-1`.
- Transaction signing-payload SHA-256: `248f8b2119f92975ca1882fdd7e967753649e6a92c014075561e42e5b4375ac2`.
- Deterministic Ed25519 signature: `0407b314d54f423040a9f2d08e71307f2453ad5c26a5dc884e4866ca4bfd870ec21b18324aa52253f65d986f7550944bb3ed5386daefdc5cb678a77ebfb8f70b`.
- Serialized transaction ID: `06ad4d51703a8c23b08d53b50893a4202c76c47515252f6864da1e88e281a8b8`.
- Block PoW preimage fixture: height `1`, previous hash `11` repeated 32 times, timestamp `1764096030`, nonce `42`, difficulty `8`, and the transaction above; serialized length `706` bytes and SHA-256 `fd9459bb25ca2d48ddf39d0e9875d02e87ca76aec9d1eb3868d3f9816620f7f3`.

These are compatibility fixtures for the current testnet implementation, not a proposal to preserve JSON forever or an endorsement of mainnet activation.



## 2. Existing shadow-root test vector (non-consensus)

The current implementation exposes `Ledger::shadow_state_root()` only as a diagnostic shadow value. It is not part of a block header, does not affect block acceptance, and must not be used as a consensus commitment.

The empty-ledger test vector on `ANA-TESTNET-1` is:

- Domain tag: UTF-8 bytes `ANA-TRANSPARENT-STATE-SHADOW-v1`.
- Network length: unsigned 64-bit little-endian value `13`.
- Network: UTF-8 bytes `ANA-TESTNET-1`.
- Minted supply: unsigned 64-bit little-endian value `0`.
- Balance-entry count: unsigned 64-bit little-endian value `0`.
- Nonce-entry count: unsigned 64-bit little-endian value `0`.
- SHA-256 result: `1adc2311d680e8cb73396c26e494c465ff5cad2ef03a5798913596189c571d78`.

A second vector exercises populated, sorted state and proves that insertion order does not affect the root:

- Minted supply: `42` atomic units.
- Balances: `ana1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa = 1`, `ana1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb = 2`.
- Nonces: `ana1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa = 3`, `ana1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb = 4`.
- SHA-256 result: `437a1c408f3e6e9e0b18ed4717637448710892b128d38b9c0fc37faaa65de57b`.

A regression test pins this digest so changes to the shadow encoding are deliberate and visible. These vectors are regression checks for the current shadow implementation, not approval of a consensus encoding. More populated-state and malformed-input vectors, independent implementations, explicit versioning, and protocol review are still required.

## 3. Consensus commitment target

A future, versioned block header should commit to a deterministic post-state commitment. At minimum the commitment must bind:

- network/genesis identifier and consensus ruleset version;
- block height and parent block hash;
- transparent ledger state (balances, account nonces, and cumulative minted supply);
- privacy output accumulator root and output count;
- spent-key-image accumulator root;
- any other consensus state that can affect future transaction validity.

The commitment must be computed from the state produced after applying every transaction in canonical block order and then applying the block reward/fees. A block-provided root is untrusted input: every validating node independently recomputes it and rejects a mismatch.

Do not use ordinary JSON serialization as a permanent consensus encoding. Specify a canonical, versioned binary encoding with fixed-width integer endianness, explicit length prefixes, bounded collection counts, canonical key ordering, and domain-separated hashes. Publish test vectors before activation.

## 4. Accumulator requirements

The key-image structure must support deterministic membership/non-membership checks and efficient updates. Select the data structure only after documenting:

- collision and hash assumptions;
- canonical key-image encoding and network/domain separation;
- deterministic root computation independent of map iteration or platform;
- proof format and maximum proof size;
- update and deletion semantics (deletion is needed only for reverting a disconnected branch);
- historical root lookup or a deterministic rebuild strategy.

A sorted-list hash is acceptable only as a slow prototype, not as a scalable production accumulator. A Merkleized sparse tree or another reviewed authenticated data structure is a candidate. Cryptographic primitive and tree parameters require independent review and fixed cross-language test vectors.

## 5. Atomic state transition

For each candidate block, execute against an isolated candidate state:

1. Validate parent, height, timestamp, difficulty, PoW, and canonical block encoding.
2. Validate all transactions against the parent state plus prior transactions in this block.
3. For private transactions, verify ownership/signature proofs, range proofs, commitment balance, fees, output rules, and key-image non-membership. Structural parsing is not cryptographic verification.
4. Apply all spends, output insertions, transparent balance/nonce changes, and issuance accounting to the candidate state.
5. Enforce the 21,000,000 ANA maximum supply with checked arithmetic.
6. Compute the complete post-state commitment.
7. Compare it with the header commitment.
8. Commit block and state changes as one durable database transaction. If any stage fails, neither block nor state becomes visible.

No caller-supplied boolean or callback precondition may stand in for a consensus verifier. The verifier must be part of the deterministic consensus path and shared by block validation and mempool policy where appropriate.

## 6. Reorganization and undo model

Maintain a per-block state transition record sufficient to disconnect a block exactly, or maintain immutable versioned state roots with deterministic parent-state reconstruction. A disconnect must reverse every state domain, including key-image spends and output-index changes; reversing only balances is insufficient.

For a reorganization:

1. Find the common ancestor of the current and candidate canonical chains.
2. Validate the candidate branch from the ancestor using the exact consensus rules and parent state.
3. Stage all disconnect/connect operations in an isolated transaction.
4. Recompute every intermediate and final state root.
5. Select the branch using the existing cumulative-work rule (subject to any later consensus change being separately versioned).
6. Atomically publish the new canonical tip, state root, and database generation.
7. Retain enough undo/history data for the documented reorg window; define safe pruning and deep-reorg recovery.

A crash at any point must recover to either the complete old canonical state or the complete new canonical state. It must never expose a block tip paired with a ledger or privacy accumulator from another height.

## 7. Durable storage and freshness

Use a transactional database or append-only journal with documented durability guarantees, cross-process writer coordination, bounded recovery, schema migrations, and corruption handling. Store network ID, schema version, block height/hash, parent root, resulting root, and transition identifiers with each committed state version.

A database transaction prevents partial updates; it does not by itself prevent restoration of an old database backup. On startup, compare the restored database tip/root with the independently validated canonical chain and the rollback-protection anchor described in `PRIVACY-STATE-ROLLBACK-DESIGN.md`. If freshness cannot be established, refuse private-spend validation and block production that depends on private state. Never silently create an empty privacy accumulator when prior state is missing or unverifiable.

## 8. Migration and activation plan

- Phase A: keep current transparent consensus unchanged; publish canonical encoding and state-root test vectors.
- Phase B: implement a shadow state commitment for transparent state only; compare roots during full replay without affecting block validity.
- Phase C: implement versioned state storage, undo/reorg journal, crash recovery, and cross-platform tests; keep private transactions disabled.
- Phase D: add the privacy output and key-image accumulators in shadow mode; independently verify roots against full replay.
- Phase E: integrate fully audited transaction cryptography and consensus accounting under an explicitly versioned activation rule. Require external cryptographic, consensus, and implementation audits before activation.
- Phase F: test multi-node forks, reorgs, database rollback, interrupted writes, upgrades, and independent rebuilds on Windows and Linux before any public network release.

There must be no silent consensus upgrade and no fallback that accepts a block with a missing or mismatched state commitment after activation.

## 9. Required acceptance tests

- Identical state roots across Windows and Linux for fixed canonical test vectors.
- Root changes for every state mutation and remains unchanged for no-op transitions.
- Rejection of incorrect, missing, wrong-network, wrong-height, and wrong-parent roots.
- Replay of the same block is rejected or idempotently recognized without double-applying state.
- Reorg disconnect/connect restores the exact ancestor state and yields the same root as a clean replay of the winning branch.
- Crash injection at every database write/commit boundary yields only old-complete or new-complete state.
- Concurrent processes cannot lose updates or double-spend a key image.
- Old database snapshot restoration is detected by chain replay or independent freshness anchor.
- Supply, fee, nonce, output-index, and key-image invariants survive forks and reorgs.
- Property-based, fuzz, differential, and independent audit coverage for encodings, accumulators, and transitions.

## 10. Release restriction

This document is a design specification, not implementation evidence. The current chain has no consensus state-root field and the privacy registry is not integrated into `ChainState`. Keep private transactions disabled in consensus. Do not describe ANA as mainnet-ready until implementation, cross-platform validation, independent audits, and operational recovery procedures are complete.

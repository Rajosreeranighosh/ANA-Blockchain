# ANA Canonical Binary Encoding v1 — Proposal

**Status:** specification proposal only; not implemented or consensus-active  
**Network:** future protocol version only  
**Last reviewed:** 2026-12-20  
**Related:** issue #47; `docs/CONSENSUS-STATE-COMMITMENT-DESIGN.md`

This document proposes a language-independent byte format for future ANA transaction signing, transaction identifiers, and RandomX block preimages. It does not change current testnet behavior. The current JSON serialization remains authoritative for existing testnet history until a separately approved migration or explicit network reset.

## 1. Safety and compatibility rules

1. No implementation may select this encoding merely because it understands the format. A block's parent-defined protocol rules determine the accepted encoding version.
2. A parser must reject unknown versions, non-canonical encodings, duplicate logical fields, truncation, trailing bytes, and values above declared limits.
3. There is no "try v1, then fall back to legacy JSON" behavior. Fallback creates ambiguous signatures and consensus interpretation.
4. Existing legacy transaction signatures, IDs, and RandomX preimages must continue to be verified with their exact historical JSON bytes for as long as legacy history is supported.
5. This proposal does not alter the 21,000,000 ANA cap, issuance schedule, fee accounting, RandomX algorithm, or private-transaction activation status.
6. The encoding is not approved for activation until independent implementations reproduce every golden vector and a separate consensus migration proposal is reviewed.

## 2. Primitive encodings

All multi-byte integers are unsigned little-endian unless a field is explicitly signed (no signed integers are used in v1). There are no variable-width integers and no implicit padding.

| Type | Encoding | Valid range |
| --- | --- | --- |
| `u8` | one byte | 0..255 |
| `u16` | two bytes, little-endian | 0..65,535 |
| `u32` | four bytes, little-endian | 0..2^32-1 |
| `u64` | eight bytes, little-endian | 0..2^64-1 |
| `bytes<N>` | exactly N bytes | exactly N |
| `bytes16` | `u16 length || bytes` | 0..4,096 bytes |
| `bytes32` | `u32 length || bytes` | 0..1,048,576 bytes |

Length prefixes count payload bytes, not characters. UTF-8 strings must be valid UTF-8, must not contain invalid encodings, and must satisfy the field-specific maximum. No Unicode normalization is performed: consensus identifiers should use restricted ASCII grammars rather than free-form text.

A decoder must check the declared length against both the field maximum and remaining input length before allocating. Integer conversion, length addition, and allocation sizing must use checked arithmetic.

## 3. Domain and network separation

Every top-level preimage begins with the exact four-byte magic `41 4e 41 00` (ASCII `ANA\0`), followed by:

- `encoding_version: u16` — value `1` for this proposal;
- `network_id: bytes<32>` — the SHA-256 digest of the network's fixed genesis identity, not a user-supplied display name.

The genesis identity must itself be specified as immutable bytes in the network parameters. A network must never reuse the same network ID for a different genesis or consensus configuration.

Each hash/signature purpose then has its own distinct ASCII domain tag, encoded as a one-byte length followed by the tag bytes. Proposed tags:

- `ANA-TX-SIGN-v1`
- `ANA-TX-ID-v1`
- `ANA-BLOCK-POW-v1`
- `ANA-STATE-ROOT-v1`

A parser rejects a tag that does not exactly match the expected purpose. Tags are not case-folded or NUL-terminated.

## 4. Transaction signing payload

The signing payload is the common domain/network prefix, followed by fields in this exact order:

1. `domain_tag = ANA-TX-SIGN-v1`;
2. `tx_version: u16`;
3. `sender_address: bytes16` (ASCII, maximum 128 bytes);
4. `recipient_address: bytes16` (ASCII, maximum 128 bytes);
5. `amount_atomic: u64`;
6. `fee_atomic: u64`;
7. `nonce: u64`;
8. `sender_public_key: bytes16` (maximum 256 bytes).

The signature is not part of its own signing payload. The signature algorithm and public-key encoding are selected by the transaction version; a verifier must reject a key/signature encoding that does not match that version. The signing payload binds the network, domain, transaction version, sender, recipient, amount, fee, nonce, and public key.

No floating-point values, decimal currency strings, optional omitted fields, or serializer-generated defaults are permitted.

## 5. Transaction identifier

The transaction-ID preimage is the common domain/network prefix, followed by:

1. `domain_tag = ANA-TX-ID-v1`;
2. `tx_version: u16`;
3. `signing_payload_length: u32`;
4. the exact canonical signing payload bytes;
5. `signature_scheme: u16`;
6. `signature_length: u16`;
7. the exact signature bytes.

The proposed identifier is `SHA-256(transaction_id_preimage)`. The digest is represented externally as 32 bytes; hexadecimal display is lowercase and exactly 64 characters. The identifier must not hash JSON, a language-specific object representation, or a re-serialized decoded object.

## 6. RandomX block preimage

The RandomX input is the common domain/network prefix, followed by:

1. `domain_tag = ANA-BLOCK-POW-v1`;
2. `block_header_version: u16`;
3. `height: u64`;
4. `previous_block_hash: bytes<32>`;
5. `timestamp: u64`;
6. `miner_address: bytes16` (ASCII, maximum 128 bytes);
7. `difficulty: u64`;
8. `nonce: u64`;
9. `transaction_count: u32`;
10. each transaction identifier as exactly 32 bytes, in the block's consensus-defined transaction order.

The transaction count is capped by the protocol's explicit maximum block transaction count. The decoder checks the count and the exact remaining byte length before allocating. Duplicate transaction IDs are rejected unless a future, separately versioned rule explicitly defines otherwise. The block hash remains the RandomX result over these bytes; this proposal does not replace RandomX with SHA-256.

The consensus specification must separately define transaction ordering (including any dependency/order constraints). Sorting IDs lexicographically is not silently assumed by this format.

## 7. State-root preimage

If a future consensus version activates a state root, its preimage uses `ANA-STATE-ROOT-v1` and a separately specified state schema. At minimum, that schema must define:

- canonical account/address key encoding and byte ordering;
- balance and nonce integer widths;
- total minted supply and the 21,000,000 ANA cap representation;
- all state domains included in the commitment;
- empty-state representation;
- duplicate-key rejection;
- whether privacy outputs and key-image/nullifier state are included, and at what activation;
- deterministic handling of absent, zero, and deleted entries.

This proposal intentionally does not define or activate a state root. The existing shadow root remains diagnostic only.

## 8. Parser and rejection requirements

A conforming parser must reject:

- unsupported magic, encoding version, transaction version, block-header version, or signature scheme;
- wrong network ID or domain tag;
- truncated fixed-width fields or length prefixes;
- lengths/counts above the protocol maximum;
- lengths that exceed remaining input bytes;
- trailing bytes after the final field;
- invalid UTF-8 or invalid address grammar;
- duplicate logical entries or transaction IDs where prohibited;
- non-canonical public-key/signature lengths or encodings;
- arithmetic overflow while computing offsets, lengths, fees, or supply;
- any encoding that decodes to a value but is not byte-for-byte identical to the canonical re-encoding.

The final byte-for-byte re-encoding check is a defense-in-depth invariant, not a replacement for strict field validation.

## 9. Activation and historical compatibility

A future migration proposal must specify one of these mutually exclusive strategies:

**A. Dual historical verification, single active format.** Legacy blocks are verified with the legacy JSON rules; after a deterministic activation boundary, only the new binary format is accepted. The boundary, parent/child interpretation, reorg behavior, and software upgrade policy must be explicit.

**B. Explicit testnet reset.** A new genesis and network ID are created, with a published snapshot/migration policy if balances are carried forward. The old testnet remains identifiable and its historical blocks are not reinterpreted as v1.

A node must not infer activation from peer capability, local configuration, wall-clock time, or whether parsing succeeds. Activation must be a consensus rule. During a reorganization spanning activation, each block is verified using the rules assigned to its height/parent context.

## 10. Golden-vector plan (not yet supplied)

Before implementation approval, publish independent vectors containing:

- every primitive type, empty and maximum-length values;
- a transaction signing payload with exact hex preimage and signature;
- transaction-ID preimage and resulting 32-byte ID;
- a block preimage with zero, one, and multiple transactions, plus RandomX output;
- state-root preimages for empty and populated state if/when specified;
- wrong-network, wrong-domain, unknown-version, truncated, trailing-byte, oversized-length, duplicate-ID, and non-canonical encodings.

Each vector must include the decoded field values, exact preimage hex, expected digest/result, and a second independently written implementation's output. Do not invent expected digests; generate and cross-check them from two independent implementations.

## 11. Implementation and review gates

1. Freeze this byte-level specification and record an explicit spec version.
2. Implement a standalone encoder/decoder that is not yet used by consensus.
3. Add property tests, fuzz targets, malformed-input tests, and differential tests against an independent implementation.
4. Generate and review golden vectors; compare on Windows and Linux.
5. Prove legacy JSON vectors remain unchanged.
6. Write a separate activation proposal with replay/reorg/rollback and network-upgrade rules.
7. Obtain independent consensus and cryptographic review before activation.

Until all gates are met, existing testnet JSON behavior remains unchanged and this proposal must not be described as deployed, active, or mainnet-ready.

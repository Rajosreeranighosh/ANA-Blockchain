# ANA Blockchain

ANA is an experimental independent-chain project targeting Rust, Proof of Work, and RandomX CPU mining.

## Target network parameters

- Project: ANA
- Consensus target: Proof of Work
- Intended mining algorithm: RandomX
- Implementation language: Rust
- Maximum supply target: 21,000,000 ANA
- Initial block reward proposal: 50 ANA (not a finalized emission schedule)
- Atomic units: 100,000,000 per ANA
- Initial mining focus: CPU

## Current status — experimental prototype

The miner calls the **RandomX** hashing library through the Rust `randomx-bindings` crate and uses RandomX light mode. Light mode needs roughly 256 MiB of memory for the cache. The first initialization can take time.

This is a single-process proof-of-work demonstration, **not a complete blockchain**. The 21 million supply cap is not yet enforced by chain state. The new `consensus::issuance` module contains a tested, pure calculation helper that clamps a proposed block subsidy to remaining supply and treats transaction fees as transfers rather than new issuance. It is **not yet connected to validated ledger state or block acceptance**, so it must not be described as full supply-cap enforcement.

The current development key is a placeholder:
`ANA-DEVNET-RANDOMX-SEED-v1`.
It is not a finalized consensus seed schedule. All nodes in a real network must derive identical RandomX keys from a formally specified epoch/seed rule.

## Build requirements

- Stable Rust toolchain
- CMake
- A C/C++ compiler toolchain

On Ubuntu/Debian:

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake git
```

Install Rust from https://rustup.rs, then run:

```sh
cargo fmt --all -- --check
cargo test --all-targets
cargo run --release -- 8
```

The argument is the number of leading zero bits required in the RandomX hash. This is a demonstration target only, not a calibrated network difficulty.

## What is implemented

- RandomX light-mode cache and VM initialization
- RandomX hash calculation for candidate block headers
- Nonce search until a simple leading-zero target is met
- Fixed prototype genesis block
- Leading-zero target boundary tests
- Checked block-height increment
- Isolated supply-cap-aware issuance calculation helper with unit tests

## Critical work before a public testnet

1. Specify canonical binary block-header and transaction encoding.
2. Define deterministic, network-specific RandomX seed epochs and genesis constants.
3. Implement full independent block and transaction validation.
4. Build a UTXO or account ledger with checked arithmetic, conservation rules, fee validation, and consensus-enforced 21,000,000 ANA cap.
5. Specify an emission schedule, difficulty retargeting, timestamp rules, chain selection, and reorganization handling.
6. Add signed transactions, versioned post-quantum-capable wallet/key management, and mempool rules.
7. Add durable storage, crash recovery, P2P networking, peer discovery, and RPC.
8. Add multi-node integration tests, fuzzing, dependency audits, and independent security review.

**Do not launch mainnet or distribute coins until consensus rules are complete, deterministic, and independently reviewed.**

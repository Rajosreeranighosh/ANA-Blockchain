# Dependency advisory triage

Last reviewed: 2026-12-20  
Branch baseline: `ana-mtls-transport-v1`

This inventory records the current RustSec findings for the integrated ANA testnet stack. An ignored advisory is a documented, temporary risk acceptance—not a claim that the affected crate is fixed or secure.

## Vulnerability advisory

| Advisory | Resolved dependency | Technical scope | Current mitigation and exit condition |
| --- | --- | --- | --- |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) | `curve25519-dalek 4.1.3`, used directly and through `ed25519-dalek 2.x` and `bulletproofs 5.0.0` | Incorrect scalar multiplication only when the AVX-512 IFMA backend is compiled and used. For 4.0.0–4.1.3, RustSec says the affected backend requires nightly plus an AVX-512-capable x86_64 CPU. Stable builds do not compile that nightly-only backend. | Select the stable Rust channel in rust-toolchain.toml; do not use nightly or `-C target-cpu=native` for this dependency graph. A narrowly scoped cargo-audit exception is recorded in `.cargo/audit.toml`. Remove the exception only after Bulletproofs and all Ed25519/Dalek dependencies can move to patched `curve25519-dalek >=5.1.0` and Windows/Ubuntu tests pass. |

This is a temporary mitigation, not a source-level fix. The advisory is tracked at https://rustsec.org/advisories/RUSTSEC-2026-0620 and the upstream fix is in curve25519-dalek 5.1.0. The published Bulletproofs 5.0.0 dependency currently requires curve25519-dalek 4.1.x, so upgrading only ANA's direct dependency would leave the vulnerable 4.x crate in the graph. Do not claim the advisory is fixed until the complete dependency graph is updated and verified.

## Unmaintained dependency warnings

The audit also reports four unmaintained advisories. They are lifecycle warnings, not proof of an exploitable vulnerability, but they remain visible and must be revisited.

| Advisory | Resolved dependency path / status | Current decision |
| --- | --- | --- |
| RUSTSEC-2026-0283 (`clear_on_drop 0.2.5`) | `ana-blockchain -> bulletproofs 5.0.0 -> clear_on_drop` | Do not patch cryptographic internals ad hoc. Evaluate a maintained Bulletproofs implementation/fork with fixed test vectors and independent review. |
| RUSTSEC-2024-0436 (`paste 1.0.15`) | Present in the generated lockfile; earlier `cargo tree --locked --target all --edges all --invert paste` returned no active path. | Keep investigating which locked/optional package declares it. Do not claim it is unused or add a blanket ignore. |
| RUSTSEC-2025-0134 (`rustls-pemfile 2.2.0`) | Direct dependency used to parse PEM certificate/key material for peer TLS. | Evaluate maintained PEM parsing APIs from `rustls-pki-types` or another supported library. Replace only with tests for CA, CRL, leaf cert, and malformed PEM behavior. |
| RUSTSEC-2026-0192 (`ttf-parser 0.25.1`) | `eframe 0.31 -> egui/epaint -> ab_glyph -> owned_ttf_parser -> ttf-parser`. | Evaluate a tested GUI stack migration. Do not remove font support without confirming the wallet remains usable on Windows and Linux. |

## CI policy

- RustSec vulnerability findings remain blocking except the single documented RUSTSEC-2026-0620 exception above.
- Unsound-code and yanked-package findings remain blocking.
- Unmaintained advisories remain visible as warnings and are tracked in this file.
- A passing audit with the exception configured means the configured policy passed; it does not mean the dependency graph is free of advisories.
- Re-run the full audit after every dependency graph change and remove the temporary exception as soon as the complete patched dependency graph is available.

## Exit criteria

1. Upgrade or replace Bulletproofs and its Dalek dependency without losing privacy test coverage.
2. Migrate Ed25519 usage and dependent RNG APIs to a compatible maintained release that uses patched curve25519-dalek.
3. Remove the RUSTSEC-2026-0620 exception and verify no affected 4.x package remains in `Cargo.lock`.
4. Replace or explicitly retire `clear_on_drop`, `rustls-pemfile`, `ttf-parser`, and the unresolved `paste` dependency.
5. Run the full Windows and Ubuntu test matrix and the dependency audit after each migration.

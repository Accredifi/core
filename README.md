# Accredifi Core

Accredifi Core is a Bitcoin-first, privacy-preserving verification library. It parses addresses and extended public keys, derives public receive and change addresses, verifies explicit Bitcoin signatures, checks derived-address membership, and builds or structurally validates challenges.

The library is independently usable. Callers supply addresses, keys, signatures, and challenge timestamps. Core returns parse, derivation, and verification results.

The same verification engine can run in native Rust, WebAssembly, and AWS Lambda. The Lambda crate is an execution adapter over Core, not a second verifier.

## What this release does

- Parse Bitcoin addresses for an explicit network, with checksum and script-type classification
- Parse BIP-32 `xpub`/`tpub` and SLIP-132 `ypub`/`zpub`/`upub`/`vpub` encodings
- Derive public receive (`0`) and change (`1`) children from an account extended public key
- Verify Electrum/BIP-137 legacy compact signatures with address-type header validation
- Verify single-signature BIP-322 simple and full proofs and report BIP-322 timelock fields (`lock_time`, `sequence`)
- Check that a signed address equals a derived child, then verify the signature
- Parse and EIP-55-validate Ethereum addresses
- Verify Ethereum EIP-191 `personal_sign` signatures (65-byte `r || s || v` and 64-byte EIP-2098 compact hex)
- Build canonical challenge messages and validate structure, domain, audience, purpose, chain, network, optional address, and expiry
- Expose the same operations through a thin WebAssembly interface
- Expose Bitcoin and Ethereum signature verification through a versioned AWS Lambda contract

Verification methods are explicit. The library never tries BIP-322 and then falls back to legacy verification.

## What this release does not do

- Ethereum EIP-712 typed data, SIWE, or EIP-1271 smart-contract wallet verification
- BIP-322 Proof of Funds
- Hardware transport, signing, seed phrases, or extended private keys
- Balance lookups, gap-limit discovery, or proof-of-funds
- Challenge issuance, replay stores, or trusted clocks
- Persistence, telemetry, or implicit HTTP

A valid signature proves control of one address for one message. It does not prove exclusive ownership, whole-wallet control, or funds. See [docs/privacy.md](docs/privacy.md).

## Crates

| Crate | Role |
| --- | --- |
| `accredifi-bitcoin` | Bitcoin addresses, extended public keys, derivation, signatures, membership |
| `accredifi-ethereum` | Ethereum EIP-55 address validation and EIP-191 `personal_sign` verification |
| `accredifi-core` | Facade plus challenge primitives |
| `accredifi-wasm` | `wasm-bindgen` bindings that return JSON envelopes |
| `accredifi-lambda` | Stateless AWS Lambda adapter for direct IAM-authenticated invocation |

## Example

```rust
use accredifi_core::{
    derive_address, verify_address_signature, Address, Branch, ExtendedPublicKey, Network,
    ScriptType, VerificationMethod,
};

fn verify_child(
    account_xpub: &str,
    address: &str,
    message: &str,
    signature: &str,
) -> accredifi_core::Result<()> {
    let network = Network::Bitcoin;
    let account = ExtendedPublicKey::parse(account_xpub, network)?;
    let derived = derive_address(&account, Branch::Receive, 0, ScriptType::P2wpkh, network)?;
    let parsed = Address::parse(address, network)?;
    if derived.as_str() != parsed.as_str() {
        return Err(accredifi_core::Error::Bitcoin(
            accredifi_core::BitcoinError::AddressMismatch,
        ));
    }
    verify_address_signature(&parsed, message, signature, VerificationMethod::Legacy)?;
    Ok(())
}
```

SLIP-132 prefixes are encodings only. Script type is always an explicit caller input.

## Challenges

Core can construct a canonical UTF-8 challenge and check domain, audience, purpose, chain, network, optional address, and expiry against a caller-supplied timestamp. Single-use enforcement is the consuming application's job.

## WebAssembly

Build the bindings with a `wasm32-unknown-unknown` toolchain:

```bash
cargo build -p accredifi-wasm --target wasm32-unknown-unknown --release
```

See [examples/wasm](examples/wasm) for a TypeScript usage sketch. Each exported function returns `{ ok: true, value }` or `{ ok: false, error: { code, message } }`.

`secp256k1-sys` compiles C. WASM builds need a rustup toolchain with the `wasm32-unknown-unknown` target and a wasm-capable clang. A Homebrew `rustc` rebuild cannot load the official `wasm32` standard library. CI builds this target on Linux with the official toolchain.

## AWS Lambda

`accredifi-lambda` accepts a versioned JSON request and returns a structured verification result. Invoke it directly with the AWS Lambda API. It does not require API Gateway, a database, or blockchain RPC calls.

Ordinary CI validates, lints, and tests `accredifi-lambda` as part of the Cargo workspace without cross-compiling deployment archives. Pre-built Linux ARM64 and x86-64 deployment ZIPs (`accredifi-lambda-linux-arm64.zip`, `accredifi-lambda-linux-x86_64.zip`, and `SHA256SUMS`) are published on tagged GitHub Releases so consumers can deploy without installing Rust, Zig, or Cargo Lambda.

```bash
cargo test -p accredifi-lambda
cargo run -p accredifi-lambda --example invoke < request.json
```

See [docs/lambda.md](docs/lambda.md) for the contract, release verification, and deployment workflow.

## Development

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

The documented MSRV is 1.85. The workspace uses edition 2024.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Privacy](docs/privacy.md)
- [Compatibility](docs/compatibility.md)
- [Proof format](docs/proof-format.md)
- [AWS Lambda adapter](docs/lambda.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

This project does not claim an independent audit, formal verification, or production-ready status.

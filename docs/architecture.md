# Architecture

Accredifi Core is a verification library. Callers supply cryptographic inputs. The library parses, derives, verifies, and structurally validates those inputs. It does not persist data, open network connections, or sign messages.

## Responsibilities

Accredifi Core owns:

- Address, network, and extended-public-key parsing
- Public child derivation for receive and change branches
- Explicit Bitcoin signature verification
- Membership checks against supplied derivation data
- Ethereum EIP-55 address validation and EIP-191 `personal_sign` verification
- Challenge construction and structural validation
- WebAssembly bindings for the same operations
- An AWS Lambda adapter for server-side signature verification

Consuming applications own:

- Challenge issuance, atomic consumption, replay stores, and trusted clocks
- Hardware transport, pairing, and device interaction
- Balance lookups, gap-limit discovery, and fiat conversion
- Persistence, encryption at rest, consent, and monitoring
- User accounts, authorisation, and product workflow

```mermaid
flowchart LR
  subgraph callers [Callers]
    Native[NativeRust]
    Wasm[WebAssemblyHost]
    Lambda[AwsLambdaAdapter]
  end
  subgraph core [AccredifiCore]
    Parse[ParseAndDerive]
    Verify[VerifySignature]
    Challenge[ChallengePrimitives]
  end
  Native --> Parse
  Native --> Verify
  Native --> Challenge
  Wasm --> Parse
  Wasm --> Verify
  Wasm --> Challenge
  Lambda --> Verify
  Parse -->|"derived address"| Verify
```

## Crate layout

```text
accredifi-core/
  crates/accredifi-bitcoin
  crates/accredifi-ethereum
  crates/accredifi-core
  crates/accredifi-wasm
  crates/accredifi-lambda
```

- `accredifi-bitcoin` parses Bitcoin addresses and extended public keys, derives public children, and verifies signatures.
- `accredifi-ethereum` validates EIP-55 Ethereum addresses and verifies EIP-191 `personal_sign` signatures (including EIP-2098 compact hex).
- `accredifi-core` re-exports the Bitcoin and Ethereum APIs and adds chain-agnostic challenge helpers.
- `accredifi-wasm` exposes the same operations to JavaScript.
- `accredifi-lambda` adapts Bitcoin and Ethereum signature verification to a versioned AWS Lambda JSON contract. AWS dependencies stay in this crate.

## Verification

Verification methods are explicit. Core never tries BIP-322 and then falls back to legacy verification.

Bitcoin membership verification derives the expected child from the supplied account key, script type, branch, and index, then checks that the signed address matches before verifying the signature. An account extended public key cannot authenticate its ancestors.

A valid signature proves control of one address for one message. It does not prove exclusive ownership, whole-wallet control, or funds.

BIP-322 2.1.0 says the legacy format MUST be restricted to P2PKH. Core also verifies legacy P2WPKH and P2SH-P2WPKH signatures as a compatibility path when the caller names the legacy method explicitly. Callers that want strict BIP-322 policy should require the BIP-322 method.

## Dependencies

| Crate | Role |
| --- | --- |
| `bitcoin` 0.32.x | Addresses, networks, BIP-32, scripts |
| `secp256k1` via `bitcoin` | ECDSA recovery for Bitcoin |
| `secp256k1` | ECDSA recovery for Ethereum |
| `tiny-keccak` | EIP-55 checksums and EIP-191 hashing |
| `bip322` 0.0.12 | BIP-322 simple and full verification (wrapped with strict single-sig and trailing-byte checks) |
| `thiserror` | Structured errors |
| `zeroize` | Clearing extended-key material where practical |
| `wasm-bindgen` | Browser bindings |

`miniscript` is not a direct dependency. Single-signature P2PKH, P2SH-P2WPKH, P2WPKH, and P2TR do not require it.

`bip322` is still 0.0.x, so it is pinned exactly and wrapped behind the Core API. `Verification::Inconclusive` is treated as failure.

Core does not implement cryptographic primitives.

## Ethereum

Ethereum support lives in `accredifi-ethereum`. Address parsing requires a `0x`-prefixed 20-byte hex address and validates EIP-55 mixed-case checksums. Signature verification accepts EIP-191 `personal_sign` 65-byte `r || s || v` signatures and 64-byte EIP-2098 compact signatures.

EIP-712 should be added only if a consumer needs it. EIP-1271 stays out of the offline verifier because it requires chain state.

## Integration boundaries

Core operates on explicitly supplied cryptographic data. It accepts proofs from any wallet or manually supplied source.

The native API is usable from any Rust host, including a future Laravel Rust integration that would call Core directly without Lambda. Hardware USB, device discovery, and user interaction remain outside Core.

Core is a verification library. It does not store private keys, handle seed phrases, sign transactions, or provide custody.

## Current limitations

- Ethereum EIP-712, SIWE, and EIP-1271 smart-contract wallets are not implemented
- BIP-322 Proof of Funds is not implemented
- Hardware transports remain outside Core
- WASM builds need a rustup `wasm32-unknown-unknown` target and a wasm-capable C toolchain for `secp256k1-sys`
- `bip322` is still 0.0.x and is pinned exactly
- Legacy verification of P2WPKH and P2SH-P2WPKH is a compatibility path; BIP-322 2.1 restricts legacy proofs to P2PKH
- Testnet, signet, and regtest share some encodings, so callers must still pass the intended network

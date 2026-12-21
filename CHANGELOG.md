# Changelog

## 0.1.0 - unreleased

Initial Bitcoin-first milestone:

- Address, network, and extended-public-key parsing (Bitcoin)
- Public receive and change derivation (Bitcoin)
- Explicit legacy and BIP-322 verification (Bitcoin)
- Derived-address membership checks (Bitcoin)
- EIP-55 address validation and EIP-191 `personal_sign` verification (Ethereum)
- Challenge construction and structural validation
- WebAssembly bindings
- AWS Lambda adapter with a versioned signature-verification contract

Known limitations:

- Ethereum EIP-712, SIWE, and EIP-1271 smart-contract wallets are not implemented
- BIP-322 Proof of Funds is not implemented
- Hardware transports are out of scope
- WASM builds depend on a rustup `wasm32-unknown-unknown` target and a wasm-capable C toolchain for `secp256k1-sys`
- `bip322` is still 0.0.x and is pinned exactly
- Legacy verification of P2WPKH and P2SH-P2WPKH is a compatibility path; BIP-322 2.1 restricts legacy proofs to P2PKH

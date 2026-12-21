# Compatibility

This matrix describes the first Accredifi Core milestone. Unsupported combinations fail explicitly.

## Address and script types

| Type | Parse | Derive | Legacy verify | BIP-322 simple | BIP-322 full |
| --- | --- | --- | --- | --- | --- |
| P2PKH | Yes | Yes | Yes | No | Yes |
| P2SH-P2WPKH | P2SH only; nested SegWit is known from derivation | Yes | Yes | No | Yes |
| P2WPKH | Yes | Yes | Yes | Yes | Yes |
| P2TR | Yes | Yes | No | Yes | Yes |
| P2WSH / multisig | Parsed, verification unsupported | No | No | No | No |

A raw P2SH address does not reveal whether it is P2SH-P2WPKH. Derivation requires an explicit script type.

## Networks

`bitcoin`, `testnet`, `signet`, and `regtest` are explicit inputs. An address or extended key that belongs to another network is rejected.

SLIP-132 encodings (`ypub`, `zpub`, `upub`, `vpub`) are accepted as encodings. They do not silently select the address type; callers that want to check agreement with an explicit `ScriptType` can call `ExtendedPublicKey::is_consistent_with`. BIP-32 master keys (`depth == 0`) with non-zero parent fingerprint or child index are rejected.

## Verification methods

Callers must name the method. Core never tries BIP-322 and then falls back to legacy verification.

Legacy compact verification accepts standard Base64 (padded or unpadded), Base64url (padded or unpadded), and 130-character hex encodings of a 65-byte recoverable signature. Recovery headers are checked against the target address type to prevent cross-type confusion: P2PKH accepts `27..=34`, P2SH-P2WPKH accepts `31..=38`, and P2WPKH accepts `31..=34` or `39..=42`.

BIP-322 verification accepts `smp` simple encodings, unprefixed simple encodings for backward compatibility with pre-final BIP-322 implementations, and `ful` full encodings. Trailing bytes after the consensus-encoded witness or transaction are rejected. For `ful` proofs on P2SH addresses, only consensus-valid single-signature P2SH-P2WPKH proofs (2-element witness and non-empty `scriptSig`) are accepted; P2SH multisig, P2SH-P2WSH multisig, P2WSH, and `pof` Proof of Funds are rejected. Valid BIP-322 results report the proof's `Timelock` (`lock_time`, `sequence`) so callers can evaluate BIP-322's "valid at time T and age S" semantics.

BIP-322 2.1.0 says legacy verification MUST be restricted to P2PKH. Core still verifies legacy P2WPKH and P2SH-P2WPKH signatures as a compatibility path. Callers that want strict BIP-322 policy should require the BIP-322 method.

Core verifies BIP-322 proofs for P2TR when a caller supplies them.

## Derivation

- Public child derivation only
- Receive branch `0` and change branch `1`
- Unhardened indices
- Script type is an explicit caller input
- An account extended public key cannot authenticate its ancestors

## Ethereum

Ethereum single-address EOA verification is supported via `accredifi-ethereum` (re-exported through `accredifi-core::ethereum` and `accredifi-wasm`):

- **Address parsing:** `0x`-prefixed 20-byte hex addresses with EIP-55 mixed-case checksum validation. All-lowercase and all-uppercase addresses are accepted and canonicalised to EIP-55 mixed-case; invalid mixed-case checksums are rejected.
- **Signature verification (`personal_sign` / EIP-191 `0x45`):** Accepts 65-byte hex signatures (`r || s || v`, with or without `0x`, `v` in `{0, 1, 27, 28}`) and 64-byte EIP-2098 compact hex signatures (with or without `0x`, canonical low-`s`).
- **Unsupported:** EIP-712 structured data, SIWE, and EIP-1271 smart-contract wallets (which require chain state).

## AWS Lambda contract

Lambda contract version 1 exposes the Bitcoin `legacy` and `bip322` methods and Ethereum `personal_sign`. Callers must name the chain, network, and standard. Membership verification and challenge helpers remain native and WASM operations.

The current commercial Node.js verifier infers the Bitcoin method from the address prefix, uses legacy verification for P2PKH, P2SH, and P2WPKH, uses BIP-322 only for P2TR, accepts mainnet prefixes only, and rejects empty messages. Lambda follows Core instead: the standard is explicit, BIP-322 P2WPKH proofs verify when requested, test networks are supported, and empty messages are allowed. Compatibility fixtures live in `crates/accredifi-lambda/tests/fixtures/compatibility.json`.

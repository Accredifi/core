# Proof format

The first release verifies explicit inputs. It does not introduce a proprietary proof envelope or zero-knowledge proofs.

## Current verification inputs

A Bitcoin verification takes:

- Network
- Address
- Message
- Signature
- Explicit verification method

A membership verification additionally takes:

- Account extended public key
- Script type
- Branch
- Index

An Ethereum verification takes:

- Address
- Message
- Signature
- Explicit verification method (`personal_sign`)

These inputs are independently verifiable. They are not an application attestation.

## Future envelope

If a serialised evidence format is added later, it should be versioned and carry:

- Proof format version
- Blockchain and network identifiers
- Verification method
- Challenge
- Signed message
- Address or other explicitly disclosed public information
- Signature
- Domain and audience binding
- Intended verification purpose
- Optional expiry and issuance metadata

Raw cryptographic evidence must remain separate from application-level attestations and blockchain balance observations.

Locally supplied balances and timestamps are not independently verified facts.

If canonical serialisation becomes necessary, use RFC 8785 JSON Canonicalization Scheme rather than a custom canonical form.

## Replay and expiry

Challenge expiry can be checked against a caller-supplied timestamp. Single-use enforcement requires trusted application state and is not provided by this library.

## Future extensions

The architecture should allow later support for:

- Ethereum EIP-712, where justified
- BIP-322 Proof of Funds, with independent UTXO checks
- Additional proof encodings

Those extensions are not implemented now. Zero-knowledge proofs are out of scope for this release.

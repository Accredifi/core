# Privacy

Privacy is an architectural requirement of Accredifi Core.

## Sensitive data

Extended public keys reveal the addresses and activity of an account. Core:

- Does not persist extended public keys
- Does not transmit extended public keys
- Does not make implicit network requests
- Does not log wallet material
- Returns only the information required for the requested operation

Callers that need membership evidence can derive addresses locally and disclose only the addresses they choose.

## Evidence distinctions

These statements are different. One does not automatically establish another.

| Evidence | What it shows | What it does not show |
| --- | --- | --- |
| Proof of control of a particular address | A key that satisfies that address signed a message | Exclusive ownership, continued control, or control of other addresses |
| Membership in a derived wallet | The signed address equals a child derived from supplied public derivation data | That the account path or ancestors are authentic, or that every funded child was disclosed |
| Proof of ownership of an entire wallet | Not established by message signing | Completeness of addresses or funds |
| Observed on-chain balances | A provider reported balances for queried addresses at an observation time | Control of those addresses, or completeness of the wallet |
| Proof of funds at a particular point in time | Control of selected UTXOs, if independently checked against chain state | That all funds were disclosed, or that the UTXOs remain unspent later |

BIP-322 Proof of Funds is not implemented in this release.

## Memory handling

Extended public keys are wrapped so they are not printed by default (`Debug` is redacted and `Display` is omitted). `ExtendedPublicKey` stores its 78-byte key payload in an owned array cleared on drop with `zeroize`, and intermediate Base58Check decode buffers are wrapped in `Zeroizing`. Temporary `bitcoin::bip32::Xpub` values created on the stack during derivation are `Copy` types from upstream `bitcoin` and cannot be zeroized in safe Rust. Best-effort zeroization also does not guarantee erasure in WebAssembly linear memory, garbage-collected hosts, allocators, or after serialisation.

## Application responsibilities

Consuming applications decide whether an extended public key ever leaves the client. If a server receives an extended public key, Core cannot restore the privacy lost by that disclosure.

Applications must not treat verification timestamps, locally supplied balances, or client clocks as independently verified facts.

# Threat model

This threat model covers Accredifi Core as a verification library. It does not claim that consuming applications are secure.

## Assets

- Extended public keys and other wallet metadata
- Signing challenges and signatures
- Verification results consumed by applications
- The integrity of address, network, and method selection

Extended public keys are sensitive financial information. Knowledge of an account extended public key reveals the account's address set and transaction graph.

## Trust boundaries

Core trusts:

- The caller to supply the intended network, script type, and verification method
- The caller-supplied timestamp when checking challenge expiry
- The underlying cryptographic libraries for curve operations and script verification

Core does not trust:

- Address, key, signature, challenge, or proof encodings supplied by clients
- Locally supplied balances or timestamps as independently verified facts
- A successful signature as proof of exclusive ownership or complete funds

## Threats

### Sensitive wallet metadata

A caller or host application may log, persist, or transmit extended public keys. Core avoids persistence, implicit network access, and revealing `Debug` or `Display` implementations for extended keys. Consuming applications remain responsible for request logs, crash reports, and backups.

Memory clearing is best-effort. `zeroize` can clear owned buffers, but copies in allocators, WASM linear memory, logs, and operating-system swap may remain.

### Untrusted proof inputs

Malformed addresses, keys, signatures, and challenges must fail explicitly. Core rejects checksum failures, network mismatches, unsupported scripts, ambiguous encodings, and unsupported methods. It does not fall back from BIP-322 to legacy verification.

### Replay attacks

A valid signature over an old challenge can be replayed unless the consuming application binds and consumes challenges. Core can construct and structurally validate challenges. It cannot enforce single-use without trusted application state.

### Malicious clients

A client can submit an address that is not derived from a claimed account, a signature for a different message, or a proof for another network. Membership verification derives the expected child and compares it with the signed address before accepting the signature.

A client can also omit funded addresses. Message signing does not prove that every address in a wallet was disclosed.

### Dependency risks

Core depends on `bitcoin`, `secp256k1`, and `bip322`. `bip322` is pre-1.0. CI runs vulnerability and licence checks. Callers should pin versions and review updates.

### Consuming application responsibilities

Applications must:

- Issue challenges with cryptographic nonces
- Bind domain, audience, purpose, chain, network, and address where applicable
- Inspect BIP-322 `Timelock` (`lock_time`, `sequence`) values if proofs with non-zero timelocks are unacceptable for the application's policy
- Consume challenges atomically
- Enforce expiry with a trusted clock
- Authorise the requesting user or institution
- Revoke outstanding challenges when needed
- Prevent replay
- Keep extended public keys off servers unless a documented product requirement exists

## Out of scope

- Hardware-wallet firmware attacks
- Blockchain reorganisations and provider integrity
- Side channels in host runtimes
- Formal verification or an independent audit

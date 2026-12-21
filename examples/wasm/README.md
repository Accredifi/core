# WebAssembly example

This example shows how a browser or other JavaScript host can call Accredifi Core.

Build the crate for `wasm32-unknown-unknown`, then generate bindings with `wasm-bindgen`. Each function returns a JSON string.

```ts
import init, {
  parse_address,
  derive_public_address,
  verify_signature,
  verify_membership,
  create_challenge,
  check_challenge,
} from "./pkg/accredifi_wasm.js";

type Envelope<T> =
  | { ok: true; value: T }
  | { ok: false; error: { code: string; message: string } };

function parseEnvelope<T>(raw: string): Envelope<T> {
  return JSON.parse(raw) as Envelope<T>;
}

await init();

const address = parseEnvelope<{ address: string; address_type: string }>(
  parse_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "bitcoin"),
);

const derived = parseEnvelope<{ address: string }>(
  derive_public_address(accountXpub, "bitcoin", "p2wpkh", "receive", 0),
);

const verified = parseEnvelope<{
  address: string;
  network: string;
  method: string;
  address_type: string;
  timelock: { lock_time: number; sequence: number } | null;
}>(verify_signature(derivedAddress, "bitcoin", message, signature, "legacy"));

const membership = parseEnvelope<{ address: string }>(
  verify_membership(
    accountXpub,
    "bitcoin",
    "p2wpkh",
    "receive",
    0,
    derivedAddress,
    message,
    signature,
    "legacy",
  ),
);

const challenge = parseEnvelope<{ message: string }>(
  create_challenge(
    "verify.example",
    "accredifi-app",
    "wallet-control",
    "bitcoin",
    "bitcoin",
    derivedAddress,
    expiresAt,
    nonceHex,
  ),
);

const checked = parseEnvelope<{ domain: string }>(
  check_challenge(
    challengeMessage,
    "verify.example",
    "accredifi-app",
    "wallet-control",
    "bitcoin",
    "bitcoin",
    derivedAddress,
    now,
  ),
);
```

The caller must name the verification method. The library does not fall back from BIP-322 to legacy verification.

Challenge helpers do not prevent replay. The consuming application must issue, bind, expire, and consume challenges.

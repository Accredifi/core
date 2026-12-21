import init, {
  check_challenge,
  create_challenge,
  parse_address,
  verify_membership,
} from "./pkg/accredifi_wasm.js";

type Envelope<T> =
  | { ok: true; value: T }
  | { ok: false; error: { code: string; message: string } };

function parseEnvelope<T>(raw: string): Envelope<T> {
  return JSON.parse(raw) as Envelope<T>;
}

export async function verifyDerivedLegacySignature(input: {
  accountXpub: string;
  address: string;
  message: string;
  signature: string;
  nonceHex: string;
  expiresAt: bigint;
  now: bigint;
}): Promise<boolean> {
  await init();

  const parsed = parseEnvelope<{ address: string }>(
    parse_address(input.address, "bitcoin"),
  );
  if (!parsed.ok) {
    return false;
  }

  const challenge = parseEnvelope<{ message: string }>(
    create_challenge(
      "verify.example",
      "accredifi-app",
      "wallet-control",
      "bitcoin",
      "bitcoin",
      parsed.value.address,
      input.expiresAt,
      input.nonceHex,
    ),
  );
  if (!challenge.ok || challenge.value.message !== input.message) {
    return false;
  }

  const checked = parseEnvelope<{ domain: string }>(
    check_challenge(
      input.message,
      "verify.example",
      "accredifi-app",
      "wallet-control",
      "bitcoin",
      "bitcoin",
      parsed.value.address,
      input.now,
    ),
  );
  if (!checked.ok) {
    return false;
  }

  const membership = parseEnvelope<{
    address: string;
    network: string;
    method: string;
    address_type: string;
    timelock: { lock_time: number; sequence: number } | null;
  }>(
    verify_membership(
      input.accountXpub,
      "bitcoin",
      "p2wpkh",
      "receive",
      0,
      parsed.value.address,
      input.message,
      input.signature,
      "legacy",
    ),
  );
  return membership.ok;
}

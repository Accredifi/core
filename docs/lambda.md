# AWS Lambda adapter

`accredifi-lambda` is an execution adapter for Accredifi Core. It exposes the existing Bitcoin and Ethereum signature verification APIs through a versioned JSON contract that can be invoked directly with the AWS Lambda API.

The adapter is not a separate verification engine. Native Rust, WebAssembly, and Lambda callers all use the same Core implementations.

## Responsibilities

The Lambda function:

- Verifies explicit Bitcoin and Ethereum signatures
- Rejects unsupported versions, operations, networks, and standards
- Distinguishes invalid signatures from malformed requests and internal failures
- Returns a structured JSON result for every completed invocation

The Lambda function does not:

- Issue challenges, enforce expiry, or prevent replay
- Authenticate users or associate wallets with accounts
- Authorise organisations
- Look up balances or query blockchain APIs
- Persist verification results
- Accept private keys, seed phrases, or extended public keys

A cryptographically valid signature proves control of one address for one message. It does not prove legal ownership, identity, exclusive wallet control, or current asset balances.

## Supported methods

| Chain | Network | Standard | Core API |
| --- | --- | --- | --- |
| `bitcoin` | `bitcoin`, `testnet`, `signet`, `regtest` | `legacy` | `verify_address_signature(..., Legacy)` |
| `bitcoin` | `bitcoin`, `testnet`, `signet`, `regtest` | `bip322` | `verify_address_signature(..., Bip322)` |
| `ethereum` | `mainnet` | `personal_sign` | `verify_ethereum_signature(..., PersonalSign)` |

Callers must name the standard. The adapter never tries BIP-322 and then falls back to legacy verification.

`personal_sign` accepts the Core alias `eip191` and reports the canonical name `personal_sign`. Bitcoin network parsing follows Core, which also accepts the alias `mainnet` for `bitcoin`.

Ethereum `mainnet` is an explicit identifier only. EIP-191 verification does not consult chain state. Callers that need chain binding must put it in the signed message.

## Request contract

Version 1 requests are JSON objects:

```json
{
  "version": 1,
  "operation": "verify_signature",
  "proof": {
    "chain": "bitcoin",
    "network": "bitcoin",
    "standard": "bip322",
    "address": "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
    "message": "Hello World",
    "signature": "smpAkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI="
  }
}
```

`proof` is discriminated by `chain`. Unknown fields are rejected.

### Bitcoin legacy

```json
{
  "version": 1,
  "operation": "verify_signature",
  "proof": {
    "chain": "bitcoin",
    "network": "bitcoin",
    "standard": "legacy",
    "address": "15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz",
    "message": "Chancellor on brink of second bailout for banks",
    "signature": "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY0Y="
  }
}
```

### Bitcoin BIP-322

Use the BIP-322 request above. Simple and full proofs follow the Core compatibility matrix.

### Ethereum personal_sign

```json
{
  "version": 1,
  "operation": "verify_signature",
  "proof": {
    "chain": "ethereum",
    "network": "mainnet",
    "standard": "personal_sign",
    "address": "0x14791697260E4c9A71f18484C9f997B308e59325",
    "message": "hello world",
    "signature": "0xddd0a7290af9526056b4e35a077b9a11b513aa0028ec6c9880948544508f3c63265e99e47ad31bb2cab9646c504576b3abc6939a1710afc08cbf3034d73214b81c"
  }
}
```

## Response contract

Successful verification:

```json
{
  "version": 1,
  "status": "verified",
  "valid": true,
  "chain": "bitcoin",
  "network": "bitcoin",
  "standard": "legacy",
  "address": "15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz",
  "address_type": "p2pkh"
}
```

BIP-322 success also includes `timelock.lock_time` and `timelock.sequence`.

Unsuccessful cryptographic verification:

```json
{
  "version": 1,
  "status": "invalid_signature",
  "valid": false,
  "chain": "bitcoin",
  "network": "bitcoin",
  "standard": "legacy"
}
```

| Status | Meaning | `valid` |
| --- | --- | --- |
| `verified` | Signature verified | `true` |
| `invalid_signature` | Signature did not verify | `false` |
| `malformed_request` | JSON, fields, sizes, or address encoding were invalid | `false` |
| `malformed_proof` | Signature or proof encoding was invalid | `false` |
| `unsupported_version` | Contract version is not supported | `false` |
| `unsupported_operation` | Operation is not supported | `false` |
| `unsupported_network` | Chain or network is not supported | `false` |
| `unsupported_standard` | Standard is not supported for this request | `false` |
| `internal_error` | Verification could not be completed reliably | `false` |

`valid` is `true` only when `status` is `verified`. Callers must treat every other combination as unverified.

Error responses do not include implementation details, stack traces, addresses, signatures, or messages.

A completed Lambda invocation returns this JSON body even when verification fails. AWS SDK errors, timeouts, throttling, and `FunctionError` are infrastructure failures and must not be interpreted as successful verification.

## Limits

| Limit | Value |
| --- | --- |
| Request payload | 32,768 bytes |
| Message | 16,384 bytes |
| Address | 128 bytes |
| Signature or proof | 16,384 bytes |

Requests that include private-key, seed, or extended-public-key fields are rejected.

## Security and privacy

- The function is stateless and needs no database or persistent storage
- Signature verification makes no blockchain API calls
- Raw payloads, signatures, addresses, and public keys are not logged
- Structured logs may include request ID, operation, status, validity, and duration
- No telemetry or external data collection is introduced
- Malformed and oversized inputs fail closed

See [privacy.md](privacy.md) and [threat-model.md](threat-model.md).

## Local development

```bash
cargo test -p accredifi-lambda
cargo run -p accredifi-lambda --example invoke < request.json
```

Install [Cargo Lambda](https://www.cargo-lambda.info/) and Zig to emulate the Lambda runtime:

```bash
cargo lambda watch -p accredifi-lambda
```

In another terminal:

```bash
cargo lambda invoke -p accredifi-lambda --data-file request.json
```

## CI, releases, and deployment artefacts

Ordinary CI (`.github/workflows/ci.yml`) runs workspace formatting, Clippy, tests (including `accredifi-lambda` handler, contract, parity, and compatibility suites), docs, `cargo audit`, and `cargo deny` on every pull request and push. It does not install Zig or Cargo Lambda or cross-compile Linux deployment ZIPs.

Deployment archives are built by `.github/workflows/release.yml`:

- **Versioned releases (`v*` tags):** Validates the workspace, builds Linux ARM64 and x86-64 archives with `--locked`, verifies each ZIP contains an executable root `bootstrap` binary for the target architecture, generates `SHA256SUMS`, an SPDX SBOM, and GitHub build provenance attestations, and publishes all assets to the GitHub Release.
- **Manual packaging (`workflow_dispatch`):** Maintainers can trigger the `Release` workflow manually from the GitHub Actions UI or with `gh workflow run release.yml` to validate both architecture builds and download the `accredifi-lambda-release-bundle` workflow artefact without creating or modifying a GitHub Release.

Consumers do not need Rust, Zig, or Cargo Lambda to deploy. Download a pinned release directly from GitHub Releases:

```bash
VERSION=v0.1.0
gh release download "$VERSION" \
  --repo Accredifi/core \
  --pattern "accredifi-lambda-linux-arm64.zip" \
  --pattern "SHA256SUMS"
```

Verify archive integrity and build provenance before deploying:

```bash
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify accredifi-lambda-linux-arm64.zip --repo Accredifi/core
```

To build deployment archives locally from source instead:

```bash
cargo lambda build -p accredifi-lambda --bin accredifi-lambda --release --locked --arm64 --output-format zip
cargo lambda build -p accredifi-lambda --bin accredifi-lambda --release --locked --x86-64 --output-format zip
```

Each archive contains a single executable `bootstrap` binary at its root (`target/lambda/accredifi-lambda/bootstrap.zip`).

## Deploy

Recommended runtime: `provided.al2023`. Recommended architecture: `arm64`. Direct IAM-authenticated invocation is the recommended integration method. The function does not need API Gateway or a public Function URL.

```bash
aws lambda create-function \
  --function-name accredifi-verify \
  --runtime provided.al2023 \
  --architectures arm64 \
  --handler bootstrap \
  --role arn:aws:iam::123456789012:role/accredifi-lambda-execution \
  --zip-file fileb://accredifi-lambda-linux-arm64.zip \
  --timeout 5 \
  --memory-size 256
```

Replace the example account ID and role with values from the deploying account. Do not put production credentials in this repository.

### Invoke with the AWS CLI

```bash
aws lambda invoke \
  --function-name accredifi-verify \
  --cli-binary-format raw-in-base64-out \
  --payload file://request.json \
  response.json
```

Inspect `response.json`. Treat a non-zero CLI exit, missing payload, or `FunctionError` as an infrastructure failure.

## IAM

The execution role needs only CloudWatch Logs permissions, for example the AWS managed policy `AWSLambdaBasicExecutionRole`.

Callers need `lambda:InvokeFunction` on the specific function ARN or alias:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "lambda:InvokeFunction",
      "Resource": "arn:aws:lambda:eu-west-2:123456789012:function:accredifi-verify"
    }
  ]
}
```

Do not grant `lambda:*` or public invoke permissions.

## Memory, timeout, logging, and rollback

On a local Apple Silicon host, 200 release-mode invocations of the published Electrum P2PKH vector averaged 2.2 ms per process, including process start. A 256 MB function with a 5 second timeout is a conservative starting point. Increase memory only if CloudWatch duration metrics show CPU throttling.

Retain Lambda logs for the shortest period that satisfies operational needs. Log groups contain request IDs and outcome categories, not verification payloads.

Publish numbered versions and invoke a pinned alias rather than `$LATEST`:

```bash
aws lambda update-function-code \
  --function-name accredifi-verify \
  --zip-file fileb://accredifi-lambda-linux-arm64.zip \
  --publish

aws lambda update-alias \
  --function-name accredifi-verify \
  --name prod \
  --function-version 2
```

To roll back, point the alias back to the previous published version (or re-upload the verified archive from the earlier GitHub Release):

```bash
aws lambda update-alias \
  --function-name accredifi-verify \
  --name prod \
  --function-version 1
```

## Infrastructure examples

- [SAM](../examples/lambda/sam/template.yaml)
- [Terraform](../examples/lambda/terraform/main.tf)

These examples are generic. They do not include Accredifi production account identifiers or environment configuration.

## Versioning

The JSON contract is versioned independently of the crate version. Version 1 is the current contract. Additive response fields may appear in later revisions of version 1. Breaking request changes require a new contract version.

Release artefacts are built from the same tagged source revision as the corresponding Accredifi Core release.

## Known limitations

- Membership verification and challenge helpers are available in native and WASM APIs, not in Lambda contract version 1
- Ethereum EIP-712, SIWE, and EIP-1271 are not implemented
- BIP-322 Proof of Funds is not implemented
- The adapter does not replace application challenge, replay, or authorisation controls

## Compatibility with the current commercial verifier

The commercial Accredifi application currently shells out to a Node.js verifier that:

- Infers the Bitcoin method from the address prefix
- Uses legacy verification for P2PKH, P2SH, and P2WPKH
- Uses BIP-322 only for P2TR
- Accepts mainnet address prefixes only
- Rejects empty messages
- Returns `{ "valid": true|false }` or `{ "error": "..." }`

The Lambda adapter requires an explicit standard and network, verifies BIP-322 for P2WPKH when asked, and accepts empty messages because Core does. Laravel callers replacing Node.js must pass `legacy` for the signatures currently produced by Ledger, Trezor, and BitBox Bitcoin flows, and `bip322` for Taproot.

See [compatibility.md](compatibility.md).

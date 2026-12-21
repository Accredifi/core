# Security policy

## Scope

This policy covers Accredifi Core, the verification library in this repository. It does not cover consuming applications, hardware wallets, or balance providers.

## Reporting

Report suspected vulnerabilities privately to the repository maintainers. Do not open a public issue for an unfixed vulnerability.

Include:

- Affected crate and version or commit
- Reproduction steps using synthetic or published test data
- Impact on parsing, derivation, signature verification, membership, or challenge validation

Do not include real extended public keys, customer data, seed phrases, or production signatures.

## Supported versions

The current `0.1.x` line is the supported development line. There is no long-term support promise yet.

## Handling notes

- Extended public keys are sensitive financial metadata
- Challenge replay prevention is an application responsibility
- This project has not been independently audited

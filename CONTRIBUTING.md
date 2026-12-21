# Contributing

Thank you for considering a contribution to Accredifi Core.

## Development

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Use published test vectors or synthetic keys. Do not add real customer wallet material.

## Design rules

- Do not implement cryptographic primitives from scratch
- Do not add silent verification fallbacks
- Keep network, script type, and verification method explicit
- Do not persist or transmit extended public keys
- Do not add telemetry or implicit HTTP
- Keep hardware transports, replay stores, and balance providers out of this repository

## Documentation

Update README and docs to match implemented behaviour. Do not claim that the repository is already public, independently audited, formally verified, or production-ready.

## Licence

By contributing, you agree that your contributions are dual-licensed under MIT OR Apache-2.0.

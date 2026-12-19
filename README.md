# corant-spec

Open verification surface for Corant claims. The closed core is not in this repository.

- Specification: `spec/claim-and-proof-v1.md`
- Bundle schema: `spec/proof-bundle.schema.json`
- Offline checker: `crates/corant-verify`
- Sample bundle: `examples/m17-3host-sample/`
- Diligence note: `docs/verification-and-controls.md`

## Check a bundle

```bash
cargo test
cargo run -p corant-verify -- bundle examples/m17-3host-sample/bundle.json
cargo run -p corant-verify -- --json bundle examples/m17-3host-sample/bundle.json
cargo run -p corant-verify -- bundle examples/m17-3host-sample/bundle.tampered.json
```

The sample exits 0. The tampered fixture exits 1.

## License

Apache-2.0. See `LICENSE`.

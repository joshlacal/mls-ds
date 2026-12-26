# `mls-codegen` (`gen-lexicons`)

Standalone workspace CLI crate (`codegen/`) retained for explicit local AT Protocol lexicon code generation.

## Status & Role

- `Cargo.toml` sets `default-members = ["server"]`, so ordinary `cargo build` and `cargo test` commands at the `mls-ds` workspace root skip `mls-codegen` unless `--package mls-codegen` is requested explicitly.
- `catbird-server` (`server/`) **does not** consume generated Jacquard types from `mls-codegen`; it imports canonical Petrel-generated Rust bindings directly from `petrel-catbird` (`server/src/blue_catbird.rs`) alongside `petrel-core`, `petrel-crypto`, `petrel-lexicon`, and `petrel-spaces`.
- Like `catbird-server`, `mls-codegen` enforces `#![forbid(unsafe_code)]`.

## Build & Run

```bash
cargo build --locked --package mls-codegen --bin gen-lexicons
cargo run --locked --package mls-codegen --bin gen-lexicons -- --help
```

To modify shipping `blue.catbird.chat.*` or `blue.catbird.mlsDS.*` API schemas, update the canonical Lexicon definitions in `PetrelCatbird`, regenerate `petrel-catbird`, and repin `PETREL_CATBIRD_REV` in [`.github/workflows/mls-deploy.yml`](../.github/workflows/mls-deploy.yml).

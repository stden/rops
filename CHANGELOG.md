#  Changelog

The format is based on the latest version of [Keep a Changelog](https://keepachangelog.com/en),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Workspace Rust and Clippy lints, so `cargo clippy` enforces the same warning denial as CI.
- Criterion benchmarks for YAML encrypt and decrypt (`cargo bench -p rops`).

### Changed

- YAML parsing now uses `noyalib-serde-yaml` under the `serde_yaml` name, which removes the unmaintained `unsafe-libyaml` dependency (RUSTSEC-2024-0449).

### Fixed

- Update dependencies which in turn patch RUSTSEC-2026-0662 (`p521` 0.14.0 → 0.14.1, pulled in by `hpke`/`age`).
- CI `cargo fmt` and `cargo clippy` jobs failed because the setup action installed a different toolchain than the `rust-toolchain.toml` pin; the setup now installs the pinned `1.100.1` with `rustfmt` and `clippy`.
- Lint workflow `Workflow lint` job failed before linting because `taiki-e/install-action` has no `actionlint` manifest and its `cargo-binstall` fallback could not find it; `actionlint` is now installed with `go install` pinned to `v1.7.12`.

## [0.1.7] - 2026-02-14

### Fixed

- docs.rs build failure caused by the deprecation of `doc_auto_cfg`
- Update dependencies which in turn patch RUSTSEC-2026-0007 and RUSTSEC-2026-0009.
- Deprecation of `output.html.curly-quotes` in mdBook 0.5 config.
- `mdbook-cmdrun` incompatibility with mdBook 0.5.

## [0.1.6] - 2026-01-02

### Fixed

- Update dependencies which in turn patch RUSTSEC-2025-0134.
- Deprecation of `book.multilingual` in mdBook 0.5 config.

## [0.1.5] - 2025-05-03

### Fixed

- Several spelling errors brought up by improvements to `typos`.

### Changed

- Update upstream dependencies.
- Use `std::sync::LazyLock` instead of `once_cell::Lazy`.

## [0.1.4] - 2024-09-27

### Fixed

- Suppress `RUSTSEC-2024-0370` `proc-macro-error` unmaintaned library advisory.

### Changed

- Update upstream dependencies.

## [0.1.3] - 2024-06-20

### Fixed

- Spelling with the use of `typos`.
- Apply creation rules with fallback regex for encrypt subcommand when stdin is used. [#39](https://github.com/gibbz00/rops/pull/39)

## [0.1.2] - 2024-03-05

### Added

- CLI subcommand documentation for `rops keys {add,remove}`.
- Short description and attribution to SOPS in README.md

### Fixed

- Update `mio` with `RUSTSEC-2024-0019` patch.
- `Cargo.lock` being present in `.gitignore`.

## [0.1.1] - 2024-02-11

### Added

- Additional status badges to REAME.md.
- Workspace crate point the `package.readme` to the repo README.md.
- Publish to crates.io release workflow job.

### Changed

- README.md badges now use "for-the-badge" styling.
- Release workflow is not triggered by creating git tags.

### Fixed

- Conditional compilation flags above `AgeConfig` visibility export.

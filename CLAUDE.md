# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Mandatory Rules

- **English Only**: All code, comments, documentation, and commit messages MUST be in English
- **No Emoji**: Never use emoji in any file (code, docs, comments, commits)
- **No Local Paths**: Never expose local machine paths in code, tests, or documentation
- **No Backward Compatibility**: Breaking changes are acceptable. Prioritize optimal design and elegant code over backward compatibility. Do not deprecate, just remove or redesign

## Project Overview

**keychainbreaker** reads and decrypts macOS Keychain files (`login.keychain-db`) without macOS APIs. It is a Cargo workspace with two crates:

- `crates/keychainbreaker/`: the library. No CLI dependencies.
- `crates/keychainbreaker-cli/`: the `keychainbreaker` binary.

Both are edition 2024, MSRV 1.100. The MSRV follows the latest stable Rust, so the newest syntax and std APIs are fair game.

The Go version lives on the `go` branch and only gets bug fixes. HackBrowserData v1 builds on it.

## Development Workflow

```bash
cargo +nightly fmt --all                                              # format (rustfmt.toml uses nightly-only options)
cargo clippy --workspace --all-targets --all-features -- -D warnings  # lint
cargo test --workspace --all-features                                 # test
cargo build -p keychainbreaker                                        # the library alone, without the CLI's features
cargo deny check                                                      # supply chain
taplo fmt                                                             # format TOML
```

Only formatting needs nightly; everything else stays on stable. CI runs all of these, the tests on Linux, macOS and Windows, and `gate` is the one check the ruleset requires.

Workspace lints deny bare `#[allow]`: every suppression must be `#[expect(<lints>, reason = "...")]`, listing only the lints that actually fire (an unfulfilled `expect` is itself an error). In tests that means a module-level `#![expect(clippy::unwrap_used, clippy::expect_used, reason = "...")]` with whatever the test code triggers.

## Core Rules

- No `unsafe` (`unsafe_code = forbid`).
- Library code uses `Result`, not `panic!`/`unwrap`/`expect`.
- The library does not depend on `clap`, `rpassword`, `serde_json` or `anyhow`.
- Test with real keychain fixtures in `crates/keychainbreaker/tests/data/`.
- `.gitignore` is a whitelist: a new file outside `crates/**/*.rs` has to be added to it.

## Release

There is no release workflow for the Rust version yet. Never push a `vX.Y.Z` tag that points at Rust code: Go would take it for the newest version of `github.com/moond4rk/keychainbreaker`, and every Go project that updates would stop building. `go` keeps the `v0.3.x` tags.

# Contributing

1. Fork and branch from `main`.
2. Before pushing, run:
   ```sh
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
3. Add tests for behavior changes (see `crates/*/tests`). Keep `unsafe` out: every crate forbids it.
4. Open a pull request; it is squash-merged. Use conventional titles (`feat:`, `fix:`, `docs:`).

Bugs: use the issue templates. Security issues: see `SECURITY.md`.

# AGENTS.md

Unofficial Rust SDK for Tuta. See `README.md` for the API and security model.
Dependency update policy and Renovate decisions: `docs/dependency-updates.md`.

## Layout

- `crates/`: the workspace crates (SDK, `tuta-helper`, `tuta-ffi`, bindings).
- `android/`: Gradle build of `org.tunaos.tuta:tuta-sdk-android`.
- `upstream/`: git submodule of `spartanz51/tutabridge` (`.gitmodules`), with
  tutanota nested inside. Source only; never edit it.
- `sdk-patches/`: our `NN-name.patch` files against the Tuta SDK, applied in
  name order.
- `prepare.sh`: builds `prepared/` (gitignored) from the submodule's SDK plus
  `sdk-patches/`.
- `scripts/cargo-sources.sh`: regenerates `cargo-sources.json`.
- `scripts/vendor.sh`: makes the `vX.Y.Z-vendored` tag (release use).

## Submodule and patches

- The library builds only from `prepared/`. Initialise the submodules
  (`git submodule update --init --recursive`) and run `sh prepare.sh` first;
  rerun it after changing the submodule or `sdk-patches/`.
- `prepare.sh` runs tutabridge's `upstream/scripts/sdk-prepare.py`, copies the
  prepared SDK into `prepared/`, applies `sdk-patches/*.patch` there with
  `git apply`, and rewrites `prepared/sdk/EXPECTED` (patch list and content
  digest) so the build script's check still passes.
- Never patch `upstream/sdk/generated` in place: the build script rejects an
  SDK that differs from `EXPECTED`.
- Patch file names must match `[A-Za-z0-9_.-]+`, be plain files (no symlinks),
  and are applied in byte-wise name order. Keep the `NN-` prefix.
- A patch that no longer applies fails `prepare.sh`; review it against
  `upstream/sdk/EXPECTED`.
- Patches expose SDK internals only. Add no cryptography of our own.
- Bumping the submodule pointer needs a fresh `prepare.sh` run.

## Checks (as CI runs them)

- `cargo fmt -p tuta-unofficial-sdk -p tuta-helper -p tuta-ffi -p tuta-ffi-bindgen --check`
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`
- `cargo test --workspace --locked --offline`
- `cargo-deny`
- Regenerate `cargo-sources.json` after any `Cargo.lock` change.
- Android: `./gradlew :tuta-sdk-jvm:test` in `android/`.

## Conventions

- Commits use Conventional Commits style (`fix(deps): ...`, `ci: ...`); PRs
  reference the issue number.
- Mark each security fix so that the daily release check sees it: a title that
  starts with `fix(security)`, or the line `Security-Fix: yes` in the commit
  message, or the `security` label on the pull request.
- Record user-visible changes in `CHANGELOG.md` (Keep a Changelog).

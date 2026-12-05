# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

bip39key generates deterministic OpenPGP (EdDSA/ECDH Curve25519), OpenSSH (Ed25519) and age (X25519) keys from BIP39 or Electrum mnemonic seed phrases. It uses Argon2id to expand the seed entropy, with the user ID as salt. An optional passphrase can be combined via concatenation (`-c`, preferred) or XOR (legacy) before key derivation.

## Build & Development

This project uses [Nix](https://nixos.org/) with [devenv](https://devenv.sh/) for development tooling. Enter the dev environment with `devenv shell`.

```bash
cargo build --release                    # Build release binary
cargo clippy --all-targets -- -D warnings # Lint (test code included)
cargo fmt --all -- --check               # Format check
cargo fmt                                # Auto-format
cargo test --release                     # Run the whole suite
cargo test --release --lib               # Unit and property tests only (fast)
cargo test --release --test integration  # Integration tests only
devenv test                              # Run the whole suite (via devenv)
```

Tests come in two layers. `tests/integration.rs` exercises the binary end-to-end against GPG and ssh-keygen; these are slow, because each one pays for a real Argon2id derivation (about 0.5s on the default config on a machine with 8 or more cores, since its 8 lanes are hashed in parallel, and 2 to 3s on RFC 9106, which has a single lane). Golden test files (`test/message-*.gpg`) contain encrypted messages that must decrypt correctly with known seed/passphrase combos.

Unit and property tests live in `#[cfg(test)]` modules inside the library (`src/pgp.rs`, `src/ssh.rs`, `src/age.rs`, `src/seed.rs`, `src/passphrase.rs`, `src/plan.rs`) and run in microseconds, since they test the pure encoders rather than key derivation. `proptest` covers packet length headers, MPI encoding, the armor CRC-24, and the OpenSSH length-prefix framing and padding. Prefer adding coverage here when the behavior under test does not need a derived key.

Known-answer tests in `src/keys.rs` and `src/seed.rs` check each derivation stage against its published vectors (Trezor BIP39, Electrum, RFC 5869, 9106, 7748, 8032), so a dependency upgrade that moves the golden vectors points at the stage that changed. They also pin two quirks that can never change: `-r` uses `argon2::Config::rfc9106()`, which has 1 lane (not the RFC's p=4), and the Electrum seed's PBKDF2 salt is the base64-*decoded* `"electrum"`, so it is not Electrum's own seed.

`tests/differential.rs` puts random key bytes straight into `Keys` (no Argon2id) and checks the output against independent implementations: rPGP (`pgp`), RustCrypto `ssh-key`, and the `age` crate. Beyond parsing, the oracle must verify every self-signature, sign and verify with the key, and decrypt a message encrypted to it. User IDs straddle the 191/192 and 8383/8384 packet length boundaries. Those crates are dev-dependencies only.

### Golden vectors

`test/golden/*.golden` pins the exact bytes bip39key produces for each
combination of flags, covering PGP, SSH and age across every algorithm, seed
format, subkey layout, and timestamp setting. Passphrase-protected secret
output is not pinned (S2K and bcrypt draw a random salt each run); those
combinations pin the deterministic *public* key instead, which still detects
any change in how the passphrase feeds derivation.

**A diff in `test/golden/` is a breaking change, not a test failure to fix.**
Those bytes are the keys existing users regenerate from their seed phrase. To
add a new vector, add it to the `golden_vectors!` table and run
`BIP39KEY_UPDATE_GOLDEN=1 cargo test --release --test integration`; only
regenerate existing files when the change in key material is itself the
intended, released change.

### Receipt tests

`receipt.rs` and `html_receipt.rs` have unit tests in the library.
`receipt::tests::test_encode_golden` pins the exact receipt string and its
checksum, so any change to the receipt format must bump the receipt version.

## Dependency auditing

Three things run in CI and can be run locally (`devenv shell` provides
`cargo-audit` and `cargo-deny`):

```bash
cargo audit --deny warnings              # advisories; config in .cargo/audit.toml
cargo deny check licenses bans sources   # license, duplicate and source policy
cargo build --locked                     # any command: resolve exactly Cargo.lock
```

`cargo audit` exits 0 on `unsound`, `unmaintained` and `yanked` advisories by
default, which is why CI passes `--deny warnings`. Advisories that genuinely
cannot affect bip39key go in `.cargo/audit.toml` with a written reason; an entry
without one should not be accepted. The audit also runs on a daily schedule,
because advisories appear against dependencies that have not changed.

`cargo deny` deliberately does not check advisories, since the audit job already
covers them. It checks what cargo-audit cannot see: license terms, duplicate
versions (a warning, as some are forced by upstream), and crates from anywhere
other than crates.io.

Pass `--locked` to every cargo command in CI and in releases. The
`CARGO_NET_LOCKED` environment variable does **not** do this — it is silently
ignored and the lockfile gets updated anyway.

## Generated files

`build.rs` regenerates three things from `src/cli.rs` on every build: the usage
block in `README.md` (between the `BEGIN USAGE` and `END USAGE` markers), the
manpage in `man/`, and the shell completions in `completions/`. Do not edit them
by hand. After changing a flag or its help text, build and commit the result; CI
fails if the committed copies differ from what the build writes.

## Pre-commit Hooks

devenv configures git hooks for `rustfmt` and `clippy`.

## Architecture

- **`lib.rs`** — Library root. The modules below live here so tests can exercise them in process; `main.rs` is a thin wrapper over it.
- **`main.rs`** — CLI entry point (clap). Parses args, builds a `Plan`, then carries it out: reads the seed, gets the passphrase, generates keys, writes output. It makes no decisions of its own.
- **`plan.rs`** — Pure function from `Args` plus terminal state (`Env`) to a `Plan` or a rejection: seed source, passphrase source and what the passphrase is used for, resolved algorithm, output target, warnings. No I/O. Its tests enumerate every flag combination (about 590k) and check invariants, plus proptest for free-text and timestamp values. **Any decision that depends on flags or on whether stdin/stdout is a terminal goes here, with an invariant, not in `main.rs`.**
- **`keys.rs`** — Core key derivation. `Keys::new_with_concat` (preferred) and `Keys::new_with_xor` (legacy) run Argon2id to expand seed+passphrase into 64 bytes, split into sign key (first 32) and encrypt key (last 32). `KeySettings` holds all derivation parameters.
- **`pgp.rs`** — OpenPGP v4 packet serialization. Handles packet encoding, MPI format, S2K passphrase encryption (AES-256-CFB), self-signatures, subkey binding signatures, and ASCII armor output. Implements RFC 4880 directly without external PGP libraries.
- **`ssh.rs`** — OpenSSH private/public key serialization. Handles the `openssh-key-v1` format with optional AES-256-CTR encryption via bcrypt-pbkdf.
- **`age.rs`** — age identity (`AGE-SECRET-KEY-1...`) and recipient (`age1...`) output. Uses its own X25519 key from HKDF info `bip39key-age-v1` (hkdf only), Bech32 (BIP 173) via the `bech32` crate. `-f age-pq` is the post-quantum variant: an X-Wing (ML-KEM-768 + X25519) seed from HKDF info `bip39key-age-pq-v1`, public key via the `x-wing` crate, encoded as Bech32 without its 90-character limit (as age-core does). Always plaintext: age identities have no passphrase protection.
- **`seed.rs`** — BIP39 and Electrum seed phrase parsing/validation. Includes interactive prompt with autocomplete and Levenshtein-based typo suggestions. Wordlist bundled from `resources/bip39.txt`, overridable via `WORDLIST_BIP39` env var.
- **`passphrase.rs`** — Passphrase input via pinentry subprocess (configurable with `BIP39_PINENTRY` env var) or interactive terminal prompt.
- **`wrap.rs`** — Fixed-width base64 line wrapping (64 for armor, 70 for OpenSSH), every line full except the last, as GnuPG and OpenSSH write them.
- **`console.rs`** — Terminal detection and `console_logln!` macro that suppresses output when not on a TTY. `NO_INTERACTIVE_OUTPUT=1` forces non-interactive mode.
- **`types.rs`** — Type aliases (`Result<T>`, `ByteCursor`).

## Key Design Details

- The default creation timestamp is the Bitcoin genesis block (1231006505). GPG treats this as part of the key fingerprint, so it must remain consistent.
- PGP packet construction follows GPG's actual behavior, not always the RFC spec (see S2K implementation note from passphrase2pgp).
- Curve25519 encrypt keys require clamping per RFC 7748. Sign keys use Ed25519 directly.

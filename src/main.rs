use bip39key::cli::{Args, KeyAlgorithm, OutputFormat};
use bip39key::keys::*;
use bip39key::plan::{self, Env, OutputTarget, PassphraseSource, Plan, Recovery, SeedSource};
use bip39key::types::*;
use bip39key::{age, console, console_logln, html_receipt, passphrase, pgp, receipt, seed, ssh};

use anyhow::{bail, Context};
use clap::Parser;
use inquire::Text;
use std::io::BufWriter;
use std::io::IsTerminal;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

// Everything in this file carries out a Plan. Decisions about flags and the
// terminal belong in plan.rs, where they are tested for every combination.

fn write_keys<W: std::io::Write>(
    plan: &Plan,
    keys: &Keys,
    output: W,
    output_as_text: bool,
) -> Result<()> {
    // Private encoders own zeroizing packet buffers. Avoid copying them into
    // another allocation that BufWriter would release without clearing.
    let mut writer = if plan.public_key {
        BufWriter::new(output)
    } else {
        BufWriter::with_capacity(0, output)
    };
    match plan.format {
        OutputFormat::Pgp => {
            if plan.public_key {
                if output_as_text {
                    pgp::output_public_armored(keys, &mut writer)?;
                } else {
                    pgp::output_public_as_packets(keys, &mut writer)?;
                }
            } else if output_as_text {
                pgp::output_armored(keys, &mut writer)?;
            } else {
                pgp::output_as_packets(keys, &mut writer)?;
            }
        }
        OutputFormat::Ssh => {
            if plan.public_key {
                ssh::output_public_as_pem(keys, &mut writer)?;
            } else {
                ssh::output_secret_as_pem(keys, &mut writer)?;
            }
        }
        OutputFormat::Age => {
            if plan.public_key {
                age::output_public(keys, &mut writer)?;
            } else {
                age::output_secret(keys, &mut writer)?;
            }
        }
    };
    writer.flush().context("Could not flush key output")?;
    Ok(())
}

fn get_passphrase(plan: &mut Plan) -> Result<Zeroizing<Option<String>>> {
    let pass = Zeroizing::new(match &mut plan.passphrase_source {
        PassphraseSource::Pinentry => Some(passphrase::from_pinentry()?),
        PassphraseSource::Flag(pass) => Some(std::mem::take(pass)),
        PassphraseSource::Prompt => {
            let passphrase = passphrase::from_interactive_prompt(plan.confirm_passphrase)?;
            // An empty answer normally means "no passphrase". When the receipt
            // says one was used, it can only mean the empty passphrase: the
            // key was made with -p "" or an empty pinentry entry.
            Some(passphrase).filter(|p| !p.is_empty() || plan.passphrase_required)
        }
        PassphraseSource::None => None,
    });
    if plan.passphrase_required && pass.is_none() {
        bail!(
            "The receipt records that a passphrase was used in key derivation. \
             Provide it with -p/--passphrase or -e/--pinentry."
        );
    }
    plan.validate_output_passphrase(pass.as_deref())?;
    Ok(pass)
}

fn get_seed(plan: &Plan) -> Result<Vec<u8>> {
    let mut phrase = Zeroizing::new(String::new());
    match &plan.seed_source {
        SeedSource::File(input_filename) => {
            std::fs::File::open(input_filename)
                .and_then(|mut file| file.read_to_string(&mut phrase))
                .with_context(|| format!("Could not read seed phrase from {input_filename}"))?;
        }
        SeedSource::Prompt => {
            return seed::from_prompt_with_policy(&plan.seed_format, plan.allow_short_electrum)
        }
        SeedSource::Stdin => {
            std::io::stdin().read_to_string(&mut phrase)?;
        }
    }
    let mut stripped = Zeroizing::new(String::with_capacity(phrase.len() + 1));
    for word in phrase.split_whitespace() {
        if word.is_empty() {
            continue;
        }
        stripped.push_str(word);
        stripped.push(' ');
    }
    seed::decode_with_policy(
        &plan.seed_format,
        stripped.trim(),
        plan.allow_short_electrum,
    )
}

fn output_keys_to_stdout(plan: &Plan, keys: &Keys) -> Result<()> {
    write_keys(
        plan,
        keys,
        std::io::stdout(),
        /*output_as_text=*/ plan.text_to_stdout,
    )
}

/// Commit regular files only after encoding and flushing succeed. Keep the
/// temporary file in the destination directory so replacement is atomic.
fn write_output(
    path: &str,
    public: bool,
    write: impl FnOnce(&mut std::fs::File) -> Result<()>,
) -> Result<()> {
    let dest = resolve(path);
    let metadata = match dest.metadata() {
        Ok(meta) if !meta.is_file() => {
            // Devices and pipes cannot be replaced by a regular file.
            let mut file = std::fs::OpenOptions::new().write(true).open(&dest)?;
            if file.metadata()?.is_file() {
                bail!("Output type changed while opening {path}");
            }
            return write(&mut file);
        }
        Ok(meta) if meta.permissions().readonly() => bail!("{path} is read-only"),
        Ok(meta) => Some(meta),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Never broaden access to an existing public key or receipt.
        let mode = if public {
            metadata.map_or(0o644, |m| m.permissions().mode() & 0o644)
        } else {
            0o600
        };
        builder.permissions(std::fs::Permissions::from_mode(mode));
    }
    let mut tmp = builder.tempfile_in(dest.parent().context("Missing output directory")?)?;
    write(tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest).map_err(|err| err.error)?;
    Ok(())
}

/// The file a path names, for comparing two paths. A file that does not exist
/// yet is resolved through its directory, so two new outputs still compare
/// equal when they are spelled differently. Falls back to the path as written.
fn resolve(path: &str) -> PathBuf {
    let path = Path::new(path);
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return resolved;
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(parent), path.file_name()) {
        (Ok(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

/// Canonical paths catch aliases of new files. Existing regular files may
/// also be hard links. Avoid opening pipes or devices to compare identities.
fn same_output(a: &Path, b: &Path) -> Result<bool> {
    Ok(a == b || (a.is_file() && b.is_file() && same_file::is_same_file(a, b)?))
}

/// Refuse to write `output` over a file this run reads, or over its other
/// output. plan.rs rejects the same path spelled the same way; this catches
/// other spellings (./seed.txt, symlinks) and a filename typed at the prompt.
fn ensure_distinct_output(plan: &Plan, output: &str, other_output: Option<&str>) -> Result<()> {
    let resolved = resolve(output);
    for input in &plan.input_files {
        if same_output(&resolved, &resolve(input))? {
            bail!(
                "Output file {} is also read by this run ({}): writing it would overwrite the seed phrase or the receipt.",
                output,
                input
            );
        }
    }
    if let Some(other) = other_output {
        if same_output(&resolved, &resolve(other))? {
            bail!(
                "The key and the receipt would be written to the same file ({}).",
                output
            );
        }
    }
    Ok(())
}

fn output_keys(plan: &Plan, keys: &Keys) -> Result<()> {
    let target = match &plan.output {
        OutputTarget::Ask => OutputTarget::from_answer(
            &Text::new("Provide an output filename for the key (empty for stdout): ").prompt()?,
        ),
        target => target.clone(),
    };
    let filename = match target {
        OutputTarget::File(filename) => filename,
        OutputTarget::Stdout | OutputTarget::Ask => return output_keys_to_stdout(plan, keys),
    };
    ensure_distinct_output(plan, &filename, plan.receipt_output.as_deref())?;
    write_output(&filename, plan.public_key, |output| {
        write_keys(plan, keys, output, plan.text_to_file)
    })
    .with_context(|| format!("Cannot write key to {filename}"))
}

/// Group a raw PGP fingerprint as GPG displays it: blocks of 4 hex chars
/// separated by spaces, with a double space in the middle
/// (e.g. "67EA E069 0476 6020 FB5B  41B3 14B8 857D 6EFD 7E9F").
fn pgp_fingerprint_display(fp: &[u8]) -> String {
    let hex: Vec<String> = fp.iter().map(|b| format!("{:02X}", b)).collect();
    hex.chunks(2)
        .map(|pair| pair.join(""))
        .collect::<Vec<_>>()
        .chunks(5)
        .map(|group| group.join(" "))
        .collect::<Vec<_>>()
        .join("  ")
}

/// Format the key fingerprint for display.
/// SSH: SHA256 hash of the public key in base64 (e.g. "SHA256:...").
fn format_fingerprint(plan: &Plan, keys: &Keys) -> Result<String> {
    match plan.format {
        OutputFormat::Pgp => {
            let fp = pgp::key_fingerprint(&keys.sign_key)?;
            Ok(format!("PGP fingerprint: {}", pgp_fingerprint_display(&fp)))
        }
        OutputFormat::Ssh => {
            let fp = ssh::key_fingerprint(keys)?;
            Ok(format!("SSH fingerprint: SHA256:{}", fp))
        }
        OutputFormat::Age => Ok(format!("age recipient: {}", age::recipient(keys)?)),
    }
}

/// The public key as the text a receipt carries: the armored OpenPGP block,
/// the OpenSSH public key line, or the age recipient.
fn public_key_text(plan: &Plan, keys: &Keys) -> Result<String> {
    let mut writer = BufWriter::new(Vec::new());
    match plan.format {
        OutputFormat::Pgp => pgp::output_public_armored(keys, &mut writer)?,
        OutputFormat::Ssh => ssh::output_public_as_pem(keys, &mut writer)?,
        OutputFormat::Age => age::output_public(keys, &mut writer)?,
    }
    let bytes = writer
        .into_inner()
        .map_err(|err| anyhow::anyhow!("Could not render the public key: {}", err))?;
    Ok(String::from_utf8(bytes)?.trim_end().to_string())
}

/// A receipt loaded from disk, plus the fingerprints stored alongside it in
/// an HTML receipt (absent for a raw receipt string) for post-generation
/// verification.
struct LoadedReceipt {
    receipt: receipt::Receipt,
    fingerprint: Option<String>,
    subkey_fingerprints: Option<Vec<(String, String)>>,
    public_key: Option<String>,
}

/// Load a receipt file: either a full HTML receipt or a raw receipt string.
fn load_receipt(path: &str) -> Result<LoadedReceipt> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("Cannot read receipt {}", path))?;
    // A file that parses as a receipt string is one, whatever its user ID
    // happens to contain. Anything else is treated as an HTML receipt.
    if let Ok(receipt) = receipt::Receipt::parse(&content) {
        return Ok(LoadedReceipt {
            receipt,
            fingerprint: None,
            subkey_fingerprints: None,
            public_key: None,
        });
    }
    if !html_receipt::looks_like_html_receipt(&content) {
        // Not HTML either: report why it is not a valid receipt string.
        receipt::Receipt::parse(&content)?;
    }
    let parsed = html_receipt::parse_html_receipt(&content)?;
    if parsed.fingerprint.as_deref().is_none_or(str::is_empty) {
        bail!("HTML receipt is missing its fingerprint. The receipt is damaged or was altered.");
    }
    Ok(LoadedReceipt {
        receipt: receipt::Receipt::parse(&parsed.receipt_string)?,
        fingerprint: parsed.fingerprint,
        subkey_fingerprints: parsed.subkey_fingerprints,
        public_key: parsed.public_key,
    })
}

/// Compare the regenerated key against the fingerprints stored in the
/// receipt. A mismatch means the wrong mnemonic or passphrase was entered, or
/// the receipt was altered.
fn verify_against_receipt(plan: &Plan, keys: &Keys, loaded: &LoadedReceipt) -> Result<()> {
    let Some(expected) = &loaded.fingerprint else {
        return Ok(());
    };
    let actual = match plan.format {
        OutputFormat::Pgp => hex::encode_upper(pgp::key_fingerprint(&keys.sign_key)?),
        OutputFormat::Ssh => format!("SHA256:{}", ssh::key_fingerprint(keys)?),
        // An age key has no fingerprint of its own; the recipient is its
        // public identity.
        OutputFormat::Age => age::recipient(keys)?,
    };
    if &actual != expected {
        bail!(
            "Fingerprint mismatch: receipt has {}, derived {}.\n\
             The seed phrase or passphrase is wrong, or the receipt was altered.",
            expected,
            actual
        );
    }
    if plan.format == OutputFormat::Pgp {
        // A receipt with a primary fingerprint always lists the subkeys too.
        // If the list is gone the receipt is damaged, and saying "matches"
        // without comparing the subkeys would be a lie.
        let actual = pgp::subkey_fingerprints(keys)?;
        // A key with no subkeys has no list in its receipt. Any other receipt
        // without one is damaged.
        let expected = match &loaded.subkey_fingerprints {
            Some(expected) => expected.clone(),
            None if actual.is_empty() => vec![],
            None => bail!(
                "The receipt has a key fingerprint but no subkey fingerprints, so the \
                 subkeys cannot be verified. The receipt is damaged or was altered."
            ),
        };
        if actual != expected {
            bail!(
                "Subkey fingerprint mismatch: receipt has {:?}, derived {:?}.\n\
                 The seed phrase or passphrase is wrong, or the receipt was altered.",
                expected,
                actual
            );
        }
    }
    // The fingerprints cover the key material. The public key in the receipt
    // also carries the user ID and self-signatures, and it is what the owner
    // has been handing out, so a copy that differs from the regenerated key
    // means the receipt was damaged or altered.
    if let Some(expected) = &loaded.public_key {
        if expected.trim_end() != public_key_text(plan, keys)? {
            bail!(
                "The public key in the receipt is not the public key of the regenerated \
                 key, although the fingerprints match. The receipt is damaged or was altered."
            );
        }
    }
    console_logln!("Fingerprint matches the receipt.");
    Ok(())
}

/// Write the HTML recovery receipt. It carries only public parameters and
/// fingerprints — never the mnemonic, passphrase, or key material.
fn write_receipt(plan: &Plan, keys: &Keys, path: &str, has_passphrase: bool) -> Result<()> {
    let rec = receipt::Receipt {
        seed_format: plan.seed_format.clone(),
        pass_role: plan.receipt_pass_role(has_passphrase),
        algorithm: plan.algorithm.clone(),
        rfc9106: plan.use_rfc9106_settings,
        auth_subkey: plan.generate_auth_key,
        sign_auth: plan.use_authorization_for_sign_key,
        just_signkey: !plan.generate_encrypt_key,
        format: plan.format.clone(),
        created: plan.creation_timestamp_secs,
        expires: plan.expiration_timestamp_secs,
        user_id: plan.user_id.clone(),
    };
    let receipt_string = rec.encode();
    let (fingerprint_raw, fingerprint_display, subkey_fingerprints) = match plan.format {
        OutputFormat::Pgp => {
            let fp = pgp::key_fingerprint(&keys.sign_key)?;
            (
                hex::encode_upper(&fp),
                pgp_fingerprint_display(&fp),
                pgp::subkey_fingerprints(keys)?,
            )
        }
        OutputFormat::Ssh => {
            let fp = format!("SHA256:{}", ssh::key_fingerprint(keys)?);
            (fp.clone(), fp, vec![])
        }
        OutputFormat::Age => {
            let recipient = age::recipient(keys)?;
            (recipient.clone(), recipient, vec![])
        }
    };
    let html = html_receipt::generate_html(&html_receipt::HtmlReceiptData {
        receipt: rec,
        receipt_string: receipt_string.clone(),
        fingerprint_raw,
        fingerprint_display,
        subkey_fingerprints,
        public_key: public_key_text(plan, keys)?,
    })?;
    write_output(path, true, |file| Ok(file.write_all(html.as_bytes())?))
        .with_context(|| format!("Cannot write receipt to {}", path))?;
    console_logln!("Receipt: {}", receipt_string);
    console_logln!("Receipt written to {}", path);
    Ok(())
}

fn main() -> Result<()> {
    // Parse first: --version, --help and usage errors exit inside parse(),
    // and should not be preceded by a greeting.
    let mut args = Args::parse();
    console_logln!("Welcome to BIP39Key");
    let loaded_receipt = match args.from_receipt.clone() {
        Some(path) => {
            let loaded = load_receipt(&path)?;
            plan::apply_receipt(&mut args, &loaded.receipt);
            Some(loaded)
        }
        None => None,
    };
    let env = Env {
        stdin_is_terminal: console::is_input_interactive(),
        stdout_is_terminal: std::io::stdout().is_terminal(),
    };
    let recovery = loaded_receipt.as_ref().map(|loaded| Recovery {
        has_fingerprint: loaded.fingerprint.is_some(),
        with_pass: loaded.receipt.pass_role == receipt::PassRole::WithPass,
    });
    let mut plan = plan::plan(&args, env, recovery)?;
    drop(args);
    if let Some(loaded) = &loaded_receipt {
        console_logln!("Regenerating key from receipt:");
        console_logln!("{}", loaded.receipt.display());
    }
    for warning in &plan.warnings {
        if warning.always_shown() {
            eprintln!("{}", warning.message());
        } else {
            console_logln!("{}", warning.message());
        }
    }
    // Before the slow derivation, for every output already named.
    if let OutputTarget::File(filename) = &plan.output {
        ensure_distinct_output(&plan, filename, plan.receipt_output.as_deref())?;
    }
    if let Some(receipt_path) = &plan.receipt_output {
        ensure_distinct_output(&plan, receipt_path, None)?;
    }

    let mut seed = Zeroizing::new(get_seed(&plan)?);
    let pass = get_passphrase(&mut plan)?;
    let has_passphrase = pass.is_some();
    if pass.is_none() {
        console_logln!("WARNING: Using no passphrase");
    }
    let settings = plan.key_settings(std::mem::take(&mut *seed), pass.as_deref());
    console_logln!("Generating key entropy");
    let mut keys = match plan.algorithm {
        KeyAlgorithm::Hkdf => Keys::new_with_hkdf(settings),
        KeyAlgorithm::Concat => Keys::new_with_concat(settings),
        KeyAlgorithm::Xor => Keys::new_with_xor(settings),
    }
    .context("Could not build keys")?;
    // Keys.passphrase is what pgp.rs and ssh.rs encrypt the key file with.
    // The plan decides that separately from derivation, so -n cannot leave a
    // key file unprotected.
    if !plan.passphrase_encrypts_output {
        keys.passphrase.zeroize();
    } else if !plan.passphrase_in_derivation {
        keys.passphrase = plan.output_passphrase(pass.as_deref());
    }
    drop(pass);
    console_logln!("Done generating key entropy");
    if let Some(loaded) = &loaded_receipt {
        verify_against_receipt(&plan, &keys, loaded)?;
    }
    console_logln!("{}", format_fingerprint(&plan, &keys)?);
    // The receipt goes first: it holds no secrets, so a failure here leaves
    // nothing behind, where a failure after the key was written would exit
    // non-zero with a secret key already on disk.
    if let Some(receipt_path) = &plan.receipt_output {
        write_receipt(&plan, &keys, receipt_path, has_passphrase)?;
    }
    output_keys(&plan, &keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_write_keeps_original_file_and_removes_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, b"original").unwrap();
        let result = write_output(key.to_str().unwrap(), false, |file| {
            file.write_all(b"partial")?;
            bail!("encoding failed")
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(key).unwrap(), b"original");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}

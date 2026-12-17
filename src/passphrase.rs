use anyhow::Context;
use zeroize::{Zeroize, Zeroizing};

use crate::types::*;
use inquire::{Confirm, Password};
use std::io::{BufRead, BufReader, Error, Write};
use std::process::{Command, Stdio};

/// One complete Assuan response: any `D` data lines followed by `OK`/`ERR`.
enum Response {
    Ok(Option<Zeroizing<Vec<u8>>>),
    Err(String),
}

/// Read one Assuan response, collecting `D` data (raw, undecoded) until the
/// terminating `OK` or `ERR` line. Status (`S`) and comment (`#`) lines are
/// ignored.
fn read_response<R: BufRead>(reader: &mut R) -> Result<Response> {
    let mut data: Option<Zeroizing<Vec<u8>>> = None;
    loop {
        let mut line = Zeroizing::new(Vec::new());
        if reader.read_until(b'\n', &mut line)? == 0 {
            anyhow::bail!("pinentry closed the connection unexpectedly");
        }
        while matches!(line.last(), Some(b'\r' | b'\n')) {
            line.pop();
        }
        if let Some(d) = line.strip_prefix(b"D ") {
            // A data stream can span multiple lines, even within a UTF-8 character.
            data.get_or_insert_with(Zeroizing::default)
                .extend_from_slice(d);
        } else if line.as_slice() == b"OK" || line.starts_with(b"OK ") {
            return Ok(Response::Ok(data));
        } else if line.starts_with(b"ERR ") {
            return Ok(Response::Err(String::from_utf8(std::mem::take(
                &mut *line,
            ))?));
        }
    }
}

/// Decode Assuan percent-escapes (`%25`, `%0A`, `%0D`, ...). pinentry escapes
/// `%`, CR, and LF in `D` lines; decoding any `%XX` sequence covers all of
/// them. Without this, a passphrase containing such bytes derives a
/// different key via pinentry than via the interactive prompt.
fn assuan_decode(bytes: &[u8]) -> Result<String> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok([v]) = <[u8; 1] as hex::FromHex>::from_hex(&bytes[i + 1..i + 3]) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|err| {
        err.into_bytes().zeroize();
        anyhow::anyhow!("pinentry returned invalid UTF-8")
    })
}

/// Get a passphrase from a pinentry program. Returns the empty string when
/// the user submits an empty passphrase; errors when the user cancels the
/// dialog or pinentry fails.
pub fn from_pinentry() -> Result<String> {
    let pinentry_executable =
        std::env::var("BIP39_PINENTRY").unwrap_or_else(|_| "pinentry".to_string());
    let mut child = Command::new(&pinentry_executable)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("Could not find executable {}, try using -p/--passphrase or use BIP39_PINENTRY env var to set the path.", pinentry_executable))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::other("Could not capture standard output"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::other("Could not pipe to pinentry"))?;
    let mut reader = BufReader::new(stdout);

    // Greeting.
    if let Response::Err(err) = read_response(&mut reader)? {
        anyhow::bail!("pinentry greeting failed: {}", err);
    }

    // UI setup is best-effort: an ERR here (e.g. SETREPEAT unsupported by an
    // old pinentry) must not abort passphrase entry.
    for command in [
        "SETREPEAT",
        "SETTITLE bip39key",
        "SETPROMPT BIP39 Key",
        "SETDESC Please input your passphrase",
    ] {
        writeln!(stdin, "{}", command)?;
        stdin.flush()?;
        let _ = read_response(&mut reader)?;
    }

    writeln!(stdin, "GETPIN")?;
    stdin.flush()?;
    let response = read_response(&mut reader)?;
    let _ = writeln!(stdin, "BYE");
    match response {
        Response::Ok(data) => assuan_decode(data.as_deref().map_or(&[], Vec::as_slice)),
        Response::Err(err) => {
            // 83886179 is GPG_ERR_CANCELED from the pinentry error source.
            if err.contains("83886179") || err.to_lowercase().contains("cancel") {
                anyhow::bail!("Passphrase entry was cancelled");
            }
            anyhow::bail!("pinentry failed: {}", err);
        }
    }
}

/// Ask for the passphrase on the terminal. `confirm` asks for it twice, which
/// guards against a typo when nothing else can catch one; callers that verify
/// the derived key afterwards (recovery from a receipt with a fingerprint)
/// pass false.
pub fn from_interactive_prompt(confirm: bool) -> Result<String> {
    loop {
        let mut prompt = Password::new("Enter your password:");
        if !confirm {
            prompt = prompt.without_confirmation();
        }
        let password = prompt.prompt()?;
        if !password.is_empty() {
            return Ok(password);
        }
        if Confirm::new("The password is empty, are you sure about this?").prompt()? {
            return Ok(password);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assuan_decode() {
        assert_eq!(assuan_decode(b"plain").unwrap(), "plain");
        assert_eq!(assuan_decode(b"pass%25word").unwrap(), "pass%word");
        assert_eq!(assuan_decode(b"line%0Abreak").unwrap(), "line\nbreak");
        assert_eq!(assuan_decode(b"cr%0Dhere").unwrap(), "cr\rhere");
        // Trailing or malformed escapes pass through unchanged.
        assert_eq!(assuan_decode(b"dangling%2").unwrap(), "dangling%2");
        assert_eq!(assuan_decode(b"not%zzhex").unwrap(), "not%zzhex");
        // Trailing spaces are preserved (no trimming).
        assert_eq!(assuan_decode(b"spaces  ").unwrap(), "spaces  ");
    }

    #[test]
    fn multiline_response_preserves_bytes_and_spaces() {
        let mut input = &b"D one %2\r\nS status\nD 5\xc3\nD \xa9 two \nOK\n"[..];
        let Response::Ok(Some(data)) = read_response(&mut input).unwrap() else {
            panic!("expected data");
        };
        assert_eq!(assuan_decode(&data).unwrap(), "one %é two ");
        assert!(assuan_decode(b"%FF").is_err());
    }

    #[test]
    fn test_read_response() {
        let mut input = "S KEYINFO fake\nD secret%25pass\nOK\n".as_bytes();
        match read_response(&mut input).unwrap() {
            Response::Ok(Some(d)) => assert_eq!(d.as_slice(), b"secret%25pass"),
            _ => panic!("expected data response"),
        }
        let mut cancel = "ERR 83886179 Operation cancelled <Pinentry>\n".as_bytes();
        assert!(matches!(
            read_response(&mut cancel).unwrap(),
            Response::Err(_)
        ));
    }
}

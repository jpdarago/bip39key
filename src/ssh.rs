use crate::keys::*;
use crate::types::*;
use zeroize::Zeroizing;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

use aes::cipher::{KeyIvInit, StreamCipher};
use bcrypt_pbkdf::bcrypt_pbkdf;
use byteorder::{BigEndian, ByteOrder, LittleEndian, WriteBytesExt};
use std::io::Write;

type Aes256Ctr = ctr::Ctr64BE<aes::Aes256>;

fn put_u32(v: u32, out: &mut ByteCursor) -> Result<()> {
    out.write_u32::<BigEndian>(v)?;
    Ok(())
}

fn put_bytes(s: &[u8], out: &mut ByteCursor) -> Result<()> {
    put_u32(s.len().try_into()?, out)?;
    out.write_all(s)?;
    Ok(())
}

fn put_string(s: &str, out: &mut ByteCursor) -> Result<()> {
    put_bytes(s.as_bytes(), out)
}

fn put_public_key(keys: &Keys, cursor: &mut ByteCursor) -> Result<()> {
    let mut public_key = ByteCursor::new(Vec::with_capacity(512));
    put_string("ssh-ed25519", &mut public_key)?;
    put_bytes(&keys.sign_key.public_key, &mut public_key)?;
    put_bytes(public_key.get_ref(), cursor)?;
    Ok(())
}

#[allow(unknown_lints, clippy::manual_is_multiple_of)]
fn pad(padding: usize, content: &mut Vec<u8>) {
    for i in 1..padding {
        if content.len() % padding == 0 {
            break;
        }
        content.push(i as u8);
    }
}

fn put_kdfoptions(salt: &[u8], rounds: u32, cursor: &mut ByteCursor) -> Result<()> {
    let mut tmp = ByteCursor::new(vec![]);
    put_bytes(salt, &mut tmp)?;
    put_u32(rounds, &mut tmp)?;
    put_bytes(tmp.get_mut(), cursor)?;
    Ok(())
}

fn put_private_key_payload(keys: &Keys, check: u32, cursor: &mut ByteCursor) -> Result<()> {
    // checkint times 2.
    put_u32(check, cursor)?;
    put_u32(check, cursor)?;
    put_string("ssh-ed25519", cursor)?;
    put_bytes(&keys.sign_key.public_key, cursor)?;
    let mut private_payload = SecretCursor::with_capacity(64);
    private_payload.write_all(&keys.sign_key.private_key)?;
    private_payload.write_all(&keys.sign_key.public_key)?;
    put_bytes(private_payload.get_mut(), cursor)?;
    let comment = keys.user_id.user_id.clone();
    put_string(&comment, cursor)?;
    Ok(())
}

fn put_ssh_key_with_passphrase(
    keys: &Keys,
    passphrase: &str,
    cursor: &mut ByteCursor,
) -> Result<()> {
    // ciphername - AES256 CTR mode.
    put_string("aes256-ctr", cursor)?;
    // kdfname - bcrypt.
    put_string("bcrypt", cursor)?;
    // Get a seed.
    let mut randbuf = [0u8; 20];
    getrandom::fill(&mut randbuf)
        .map_err(|err| anyhow::anyhow!("Could not get random bytes for the bcrypt salt: {err}"))?;
    let salt = &randbuf[..16];
    let check = LittleEndian::read_u32(&randbuf[16..20]);
    let rounds = 512;
    // kdfoptions - salt and rounds.
    put_kdfoptions(salt, rounds, cursor)?;
    // 1 secret key.
    put_u32(1, cursor)?;
    put_public_key(keys, cursor)?;
    let mut private_key = SecretCursor::with_capacity(512 + keys.user_id.user_id.len());
    put_private_key_payload(keys, check, &mut private_key)?;
    let content = private_key.get_mut();
    pad(16, content);
    // Run BCrypt to build the key and IV for AES 256 cipher, and encrypt the private key
    // buffer with it.
    let mut buf = Zeroizing::new([0u8; 48]);
    bcrypt_pbkdf(passphrase, salt, rounds, &mut buf[..])?;
    let mut stream = Aes256Ctr::new_from_slices(&buf[..32], &buf[32..])
        .map_err(|_| anyhow::anyhow!("bcrypt key or IV has the wrong length"))?;
    stream.apply_keystream(content);
    put_bytes(content, cursor)?;
    Ok(())
}

fn put_ssh_key_without_passphrase(keys: &Keys, cursor: &mut ByteCursor) -> Result<()> {
    // ciphername - none, no encryption.
    put_string("none", cursor)?;
    // kdfname - none, no encryption.
    put_string("none", cursor)?;
    // kdfoptions - none, no encryption.
    put_u32(0, cursor)?;
    // 1 secret key.
    put_u32(1, cursor)?;
    put_public_key(keys, cursor)?;
    let mut private_key = SecretCursor::with_capacity(512 + keys.user_id.user_id.len());
    put_private_key_payload(keys, /*check=*/ 0, &mut private_key)?;
    let content = private_key.get_mut();
    pad(8, content);
    put_bytes(content, cursor)?;
    Ok(())
}

pub fn output_secret_as_pem<W: Write>(keys: &Keys, out: &mut std::io::BufWriter<W>) -> Result<()> {
    // See https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.key?annotate=HEAD
    // for a detail of the contents of an OpenSSH private key.
    let mut cursor = SecretCursor::with_capacity(1024 + keys.user_id.user_id.len());
    cursor.write_all(b"openssh-key-v1\x00")?;
    if let Some(passphrase) = &keys.passphrase {
        put_ssh_key_with_passphrase(keys, passphrase, &mut cursor)?;
    } else {
        put_ssh_key_without_passphrase(keys, &mut cursor)?;
    }
    // Emit the header only after encryption has succeeded.
    out.write_all(b"-----BEGIN OPENSSH PRIVATE KEY-----\n")?;
    let encoded = Zeroizing::new(BASE64.encode(cursor.get_ref()));
    let wrapped = Zeroizing::new(crate::wrap::fixed_width(&encoded, 70));
    out.write_all(wrapped.as_bytes())?;
    out.write_all(b"\n-----END OPENSSH PRIVATE KEY-----\n")?;
    Ok(())
}

pub fn key_fingerprint(keys: &Keys) -> Result<String> {
    let mut cursor = ByteCursor::new(Vec::with_capacity(1024));
    put_string("ssh-ed25519", &mut cursor)?;
    put_bytes(&keys.sign_key.public_key, &mut cursor)?;
    use sha2::Digest;
    let hash = sha2::Sha256::digest(cursor.get_ref());
    // ssh-keygen -l prints SHA256 fingerprints in unpadded base64; match it
    // so users can compare the two outputs directly.
    Ok(BASE64.encode(hash).trim_end_matches('=').to_string())
}

pub fn output_public_as_pem<W: Write>(keys: &Keys, out: &mut std::io::BufWriter<W>) -> Result<()> {
    if keys.user_id.user_id.chars().any(char::is_control) {
        anyhow::bail!("SSH comments must not contain control characters");
    }
    let mut cursor = ByteCursor::new(Vec::with_capacity(1024));
    put_string("ssh-ed25519", &mut cursor)?;
    put_bytes(&keys.sign_key.public_key, &mut cursor)?;
    out.write_all(b"ssh-ed25519 ")?;
    out.write_all(BASE64.encode(cursor.get_mut()).as_bytes())?;
    out.write_all(&[0x20])?;
    out.write_all(keys.user_id.user_id.as_bytes())?;
    out.write_all(&[0x0a])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // openssh-key-v1 pads the private section up to the cipher block size.
        // ssh-keygen rejects the key outright if the length is not a multiple
        // of the block size, or if the filler is not 1, 2, 3, ... .
        #[test]
        fn prop_pad_reaches_a_block_multiple(
            padding in 1usize..=64,
            content in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let original = content.clone();
            let mut padded = content;
            pad(padding, &mut padded);

            prop_assert_eq!(padded.len() % padding, 0);
            prop_assert!(padded.len() >= original.len());
            prop_assert!(padded.len() - original.len() < padding);
            prop_assert_eq!(&padded[..original.len()], &original[..]);
            for (index, byte) in padded[original.len()..].iter().enumerate() {
                prop_assert_eq!(*byte as usize, index + 1);
            }
        }

        // Every field in the openssh format is a length prefixed byte string.
        #[test]
        fn prop_put_bytes_roundtrips(
            data in proptest::collection::vec(any::<u8>(), 0..1024),
        ) {
            let mut cursor = ByteCursor::new(vec![]);
            put_bytes(&data, &mut cursor).unwrap();
            let bytes = cursor.into_inner();

            let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            prop_assert_eq!(declared as usize, data.len());
            prop_assert_eq!(&bytes[4..], &data[..]);
        }

        #[test]
        fn prop_put_string_roundtrips(text in ".{0,256}") {
            let mut cursor = ByteCursor::new(vec![]);
            put_string(&text, &mut cursor).unwrap();
            let bytes = cursor.into_inner();

            let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            // The prefix counts bytes, not characters, so multi byte text must
            // not be truncated at the character count.
            prop_assert_eq!(declared as usize, text.len());
            prop_assert_eq!(&bytes[4..], text.as_bytes());
        }
    }
}

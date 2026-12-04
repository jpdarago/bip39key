//! age (https://age-encryption.org) X25519 identity and recipient output.
//!
//! The X25519 key comes from its own HKDF-Expand info string
//! (`bip39key-age-v1`), so it is independent of the OpenPGP encryption subkey:
//! leaking one does not leak the other. This needs `--algorithm hkdf`; xor and
//! concat only produce the 64 bytes the sign and encrypt keys already use.
//!
//! The encoding is Bech32 (BIP 173, not Bech32m), as specified by age:
//!
//! - recipient: HRP `age`, lowercase, e.g. `age1...`
//! - identity: HRP `age-secret-key-`, uppercase, e.g. `AGE-SECRET-KEY-1...`
//!
//! age identity files have no passphrase protection, so the secret output is
//! always plaintext.
//!
//! The post-quantum format (`-f age-pq`, age 1.3+ and `age-keygen -pq`) is the
//! hybrid ML-KEM-768 + X25519 KEM known as X-Wing. Its private key is a
//! 32-byte seed, which comes from its own HKDF info string
//! (`bip39key-age-pq-v1`), independent of the classic age key:
//!
//! - recipient: HRP `age1pq`, the 1216-byte X-Wing public key, e.g. `age1pq1...`
//! - identity: HRP `age-secret-key-pq-`, the seed, e.g. `AGE-SECRET-KEY-PQ-1...`
//!
//! The recipient is far longer than the 90 characters BIP 173 allows, so, as
//! age does, it is Bech32 without that length limit.

use crate::keys::*;
use crate::types::*;

use anyhow::Context;
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use bech32::{Bech32, Hrp};
use sha2::{Digest, Sha256};
use std::io::Write;
use x_wing::{Decapsulator, KeyExport};

const RECIPIENT_HRP: Hrp = Hrp::parse_unchecked("age");
const IDENTITY_HRP: Hrp = Hrp::parse_unchecked("age-secret-key-");
const PQ_RECIPIENT_HRP: Hrp = Hrp::parse_unchecked("age1pq");
const PQ_IDENTITY_HRP: Hrp = Hrp::parse_unchecked("age-secret-key-pq-");

/// Bech32 (BIP 173) with no limit on the string length, as age-core defines
/// it for post-quantum keys. Same checksum as Bech32; only the length check
/// differs.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}

impl bech32::Checksum for Bech32Long {
    type MidstateRepr = <Bech32 as bech32::Checksum>::MidstateRepr;
    type CorrectionField = <Bech32 as bech32::Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: core::ops::RangeInclusive<usize> = Bech32::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32::TARGET_RESIDUE;
}

fn age_pq_seed(keys: &Keys) -> Result<&[u8; 32]> {
    keys.age_pq_seed
        .as_ref()
        .context("age-pq output needs the age-pq key, which is only derived with --algorithm hkdf")
}

/// The 1216-byte X-Wing public key: the ML-KEM-768 encapsulation key
/// followed by the X25519 public key.
fn pq_public_key(keys: &Keys) -> Result<Vec<u8>> {
    let dk = x_wing::DecapsulationKey::from(*age_pq_seed(keys)?);
    Ok(dk.encapsulation_key().to_bytes().to_vec())
}

/// The `age1pq1...` recipient string for the derived post-quantum key.
pub fn pq_recipient(keys: &Keys) -> Result<String> {
    Ok(bech32::encode_lower::<Bech32Long>(
        PQ_RECIPIENT_HRP,
        &pq_public_key(keys)?,
    )?)
}

/// The `AGE-SECRET-KEY-PQ-1...` identity string for the derived
/// post-quantum key.
pub fn pq_identity(keys: &Keys) -> Result<String> {
    Ok(bech32::encode_upper::<Bech32Long>(
        PQ_IDENTITY_HRP,
        age_pq_seed(keys)?,
    )?)
}

/// A short stand-in for the ~2000-character post-quantum recipient, for
/// display and for the receipt check: `SHA256:` and the unpadded base64
/// SHA-256 of the public key, the way OpenSSH prints fingerprints. age has
/// no fingerprint format of its own.
pub fn pq_fingerprint(keys: &Keys) -> Result<String> {
    let hash = Sha256::digest(pq_public_key(keys)?);
    Ok(format!("SHA256:{}", STANDARD_NO_PAD.encode(hash)))
}

/// Write a post-quantum age identity file, as `age-keygen -pq` does but
/// without the `# created:` line.
pub fn output_pq_secret<W: Write>(keys: &Keys, out: &mut W) -> Result<()> {
    writeln!(out, "# public key: {}", pq_recipient(keys)?)?;
    writeln!(out, "{}", pq_identity(keys)?)?;
    Ok(())
}

/// Write the post-quantum age recipient, as `age-keygen -y` prints it.
pub fn output_pq_public<W: Write>(keys: &Keys, out: &mut W) -> Result<()> {
    writeln!(out, "{}", pq_recipient(keys)?)?;
    Ok(())
}

fn age_key(keys: &Keys) -> Result<&EncryptKey> {
    keys.age_key
        .as_ref()
        .context("age output needs the age key, which is only derived with --algorithm hkdf")
}

/// The `age1...` recipient string for the derived age key.
pub fn recipient(keys: &Keys) -> Result<String> {
    Ok(bech32::encode_lower::<Bech32>(
        RECIPIENT_HRP,
        &age_key(keys)?.public_key,
    )?)
}

/// The `AGE-SECRET-KEY-1...` identity string for the derived age key.
pub fn identity(keys: &Keys) -> Result<String> {
    Ok(bech32::encode_upper::<Bech32>(
        IDENTITY_HRP,
        &age_key(keys)?.private_key,
    )?)
}

/// Write an age identity file. Unlike age-keygen this has no `# created:`
/// line, so the output stays deterministic.
pub fn output_secret<W: Write>(keys: &Keys, out: &mut W) -> Result<()> {
    writeln!(out, "# public key: {}", recipient(keys)?)?;
    writeln!(out, "{}", identity(keys)?)?;
    Ok(())
}

/// Write the age recipient, as `age-keygen -y` prints it.
pub fn output_public<W: Write>(keys: &Keys, out: &mut W) -> Result<()> {
    writeln!(out, "{}", recipient(keys)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bech32::primitives::decode::CheckedHrpstring;
    use proptest::prelude::*;

    /// Decode with a strict Bech32 (not Bech32m) checksum check, returning the
    /// HRP and data bytes.
    fn decode_bech32(s: &str) -> (Hrp, Vec<u8>) {
        let checked = CheckedHrpstring::new::<Bech32>(s).expect("not valid Bech32");
        (checked.hrp(), checked.byte_iter().collect())
    }

    fn keys_with_age_key(secret: &[u8; 32]) -> Keys {
        Keys {
            user_id: UserId {
                user_id: String::new(),
            },
            sign_key: SignKey::new(secret, DEFAULT_CREATION_TIMESTAMP, None, false).unwrap(),
            encrypt_key: None,
            auth_key: None,
            age_key: Some(EncryptKey::new(secret, DEFAULT_CREATION_TIMESTAMP, None).unwrap()),
            age_pq_seed: Some(*secret),
            passphrase: None,
        }
    }

    fn decode_bech32_long(s: &str) -> (Hrp, Vec<u8>) {
        let checked = CheckedHrpstring::new::<Bech32Long>(s).expect("not valid Bech32");
        (checked.hrp(), checked.byte_iter().collect())
    }

    /// The test identity and recipient from the age crate's own pq tests
    /// (age 0.13, src/native/pq.rs), generated by Go age.
    const AGE_PQ_TEST_IDENTITY: &str =
        "AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR";
    const AGE_PQ_TEST_RECIPIENT: &str = "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrqtzdxz95paef6caq5aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jvev55l694v78snxg3yzvcl7yda0eyytqj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv9kfz35zsnxhsx8wwtmu9cy3ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj742479zrxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs9fxd0r7jzchzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq6j9rd7wgrpz7mf5dnj43jwsgvrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wddn2fy23t47sm20r8km8sd2pcyyafnet8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698vgutzqgny8usfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a2qxmm38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk9790rf8ws0axmr2t7z8aae5fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfmhayrkfpjhwtz5mp8j8guqe43k2q6m2kte03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshphnrk38ra6hx8w5f8q5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkxtmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7ajw7258ugf9wvkmk4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrhfuwj7ykysnq9jxy0uv3kuyt22djszjdtvpz6d0s0kwh8ryynddzud92emeyvvyqktd0jtj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2n3hs77lddeqyta2nch5k2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdqmkg5yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lwg3xdarsdlwe2y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk3s7qvp5cpepx24gvws3m2g433exgwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgmxmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0vjj96s0ypk60hr3jw4myd6m5hpn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5hkntzz9fe5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6yvm9nzavrg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqdkmhh6gjtqmwze9pyyzk3tlhl53k2ykx3qheyty7saeq0d3fzv49zc0k";

    #[test]
    fn pq_keys_match_the_age_test_vector() {
        let (hrp, seed) = decode_bech32_long(AGE_PQ_TEST_IDENTITY);
        assert_eq!(hrp, PQ_IDENTITY_HRP);
        let keys = keys_with_age_key(&seed.try_into().unwrap());
        assert_eq!(pq_identity(&keys).unwrap(), AGE_PQ_TEST_IDENTITY);
        assert_eq!(pq_recipient(&keys).unwrap(), AGE_PQ_TEST_RECIPIENT);
    }

    #[test]
    fn pq_recipient_is_bech32_without_the_length_limit() {
        let keys = keys_with_age_key(&[7; 32]);
        let recipient = pq_recipient(&keys).unwrap();
        assert!(recipient.starts_with("age1pq1"));
        assert!(recipient.len() > 90);
        // Plain Bech32 refuses it; only the length check differs.
        assert!(CheckedHrpstring::new::<Bech32>(&recipient).is_err());
        let (hrp, data) = decode_bech32_long(&recipient);
        assert_eq!(hrp, PQ_RECIPIENT_HRP);
        assert_eq!(data.len(), 1216);
        // The last 32 bytes are the X25519 public key of the expanded seed,
        // which is never the classic age key derived from the same bytes.
        assert_ne!(
            &data[1184..],
            &keys.age_key.as_ref().unwrap().public_key[..]
        );
    }

    #[test]
    fn missing_age_pq_seed_is_an_error() {
        let mut keys = keys_with_age_key(&[7; 32]);
        keys.age_pq_seed = None;
        assert!(pq_recipient(&keys).is_err());
        assert!(pq_identity(&keys).is_err());
        assert!(pq_fingerprint(&keys).is_err());
    }

    #[test]
    fn missing_age_key_is_an_error() {
        let mut keys = keys_with_age_key(&[7; 32]);
        keys.age_key = None;
        assert!(recipient(&keys).is_err());
        assert!(identity(&keys).is_err());
    }

    proptest! {
        #[test]
        fn age_output_encodes_the_age_key(secret in any::<[u8; 32]>()) {
            let keys = keys_with_age_key(&secret);
            let age_key = keys.age_key.as_ref().unwrap();

            let recipient = recipient(&keys).unwrap();
            prop_assert!(recipient.starts_with("age1"));
            prop_assert_eq!(&recipient, &recipient.to_lowercase());
            let (hrp, data) = decode_bech32(&recipient);
            prop_assert_eq!(hrp, RECIPIENT_HRP);
            prop_assert_eq!(data, age_key.public_key.to_vec());

            let identity = identity(&keys).unwrap();
            prop_assert!(identity.starts_with("AGE-SECRET-KEY-1"));
            prop_assert_eq!(&identity, &identity.to_uppercase());
            let (hrp, data) = decode_bech32(&identity);
            prop_assert_eq!(hrp, IDENTITY_HRP);
            prop_assert_eq!(data, age_key.private_key.to_vec());
        }
    }
}

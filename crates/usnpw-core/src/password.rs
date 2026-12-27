use crate::random::{OsRandom, Random, RandomSource};
use crate::{Encoding, Error, Secret, group, mnemonic_from_entropy};
use blake2::{Blake2b512, Blake2s256};
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};
use std::collections::HashSet;
use zeroize::Zeroizing;

pub const MAX_COUNT: usize = 10_000;
pub const MAX_LENGTH: usize = 4_096;
pub const MAX_ENTROPY_BYTES: usize = 4_096;
/// Settings below this strength produce a warning.
pub const WEAK_ENTROPY_BITS: f64 = 75.0;
pub const DEFAULT_SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,?/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha512,
    Sha3_256,
    Sha3_512,
    Blake2b,
    Blake2s,
}

impl Hash {
    pub const ALL: [Self; 6] =
        [Self::Sha256, Self::Sha512, Self::Sha3_256, Self::Sha3_512, Self::Blake2b, Self::Blake2s];

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
            Self::Sha3_256 => "sha3_256",
            Self::Sha3_512 => "sha3_512",
            Self::Blake2b => "blake2b",
            Self::Blake2s => "blake2s",
        }
    }

    pub fn output_bytes(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 | Self::Blake2s => 32,
            Self::Sha512 | Self::Sha3_512 | Self::Blake2b => 64,
        }
    }
}

pub fn hash(algorithm: Hash, data: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match algorithm {
        Hash::Sha256 => Sha256::digest(data).to_vec(),
        Hash::Sha512 => Sha512::digest(data).to_vec(),
        Hash::Sha3_256 => Sha3_256::digest(data).to_vec(),
        Hash::Sha3_512 => Sha3_512::digest(data).to_vec(),
        Hash::Blake2b => Blake2b512::digest(data).to_vec(),
        Hash::Blake2s => Blake2s256::digest(data).to_vec(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordCount {
    Twelve,
    Eighteen,
    TwentyFour,
}

impl WordCount {
    fn entropy_bytes(self) -> usize {
        match self {
            Self::Twelve => 16,
            Self::Eighteen => 24,
            Self::TwentyFour => 32,
        }
    }
}

/// What to generate. Each variant carries only the settings that affect it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// Characters drawn uniformly from `alphabet`.
    Characters { length: usize, alphabet: String },
    /// Random bytes as text.
    Token { bytes: usize, encoding: Encoding },
    /// The digest of random bytes as text. No stronger than the bytes that went in.
    HashedToken { bytes: usize, hash: Hash, encoding: Encoding },
    /// A random version 4 UUID.
    Uuid,
    /// A BIP39 mnemonic.
    Mnemonic { words: WordCount, delimiter: String },
}

impl Format {
    /// Letters, digits and the given symbols, which may be empty.
    pub fn password(length: usize, symbols: &str) -> Self {
        let alphabet = ('a'..='z').chain('A'..='Z').chain('0'..='9').chain(symbols.chars()).collect();
        Self::Characters { length, alphabet }
    }

    /// Entropy of the generator in bits. This is a property of the settings, not of any one output.
    pub fn entropy_bits(&self) -> f64 {
        match self {
            Self::Characters { length, alphabet } => *length as f64 * (alphabet.chars().count().max(1) as f64).log2(),
            Self::Token { bytes, .. } => *bytes as f64 * 8.0,
            Self::HashedToken { bytes, hash, .. } => (*bytes).min(hash.output_bytes()) as f64 * 8.0,
            Self::Uuid => 122.0,
            Self::Mnemonic { words, .. } => words.entropy_bytes() as f64 * 8.0,
        }
    }

    fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Characters { length, alphabet } => {
                if !(1..=MAX_LENGTH).contains(length) {
                    return Err(Error::invalid(format!("length must be between 1 and {MAX_LENGTH}")));
                }
                let mut seen = HashSet::new();
                if !alphabet.chars().all(|ch| seen.insert(ch)) {
                    return Err(Error::invalid("the character set repeats a character, which would bias the result"));
                }
                if seen.len() < 2 {
                    return Err(Error::invalid("the character set needs at least 2 different characters"));
                }
            }
            Self::Token { bytes, .. } | Self::HashedToken { bytes, .. } => {
                if !(1..=MAX_ENTROPY_BYTES).contains(bytes) {
                    return Err(Error::invalid(format!(
                        "entropy size must be between 1 and {MAX_ENTROPY_BYTES} bytes"
                    )));
                }
            }
            Self::Uuid | Self::Mnemonic { .. } => {}
        }
        Ok(())
    }

    fn generate<S: RandomSource>(&self, random: &mut Random<S>) -> Result<Secret, Error> {
        match self {
            Self::Characters { length, alphabet } => {
                let alphabet: Vec<char> = alphabet.chars().collect();
                Secret::build(4 * length, |out| {
                    for _ in 0..*length {
                        out.push(*random.choose(&alphabet)?);
                    }
                    Ok(())
                })
            }
            Self::Token { bytes, encoding } => encoding.encode(&random_bytes(random, *bytes)?),
            Self::HashedToken { bytes, hash: algorithm, encoding } => {
                encoding.encode(&hash(*algorithm, &random_bytes(random, *bytes)?))
            }
            Self::Uuid => {
                let mut bytes = random_bytes(random, 16)?;
                bytes[6] = bytes[6] & 0x0f | 0x40;
                bytes[8] = bytes[8] & 0x3f | 0x80;
                let hex = Encoding::Hex.encode(&bytes)?;
                let hex = hex.expose();
                Secret::build(36, |out| {
                    for (i, part) in [&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]].iter().enumerate()
                    {
                        if i > 0 {
                            out.push('-');
                        }
                        out.push_str(part);
                    }
                    Ok(())
                })
            }
            Self::Mnemonic { words, delimiter } => {
                mnemonic_from_entropy(&random_bytes(random, words.entropy_bytes())?, delimiter)
            }
        }
    }
}

fn random_bytes<S: RandomSource>(random: &mut Random<S>, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(vec![0; len]);
    random.bytes(&mut bytes)?;
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordRequest {
    pub count: usize,
    pub format: Format,
    /// Characters per group; zero disables grouping. UUIDs and mnemonics are never grouped.
    pub group_size: usize,
    pub group_separator: String,
    pub group_pad: Option<char>,
}

impl PasswordRequest {
    pub fn new(format: Format) -> Self {
        Self { count: 1, format, group_size: 0, group_separator: "-".to_owned(), group_pad: None }
    }
}

impl Default for PasswordRequest {
    fn default() -> Self {
        Self::new(Format::password(20, DEFAULT_SYMBOLS))
    }
}

#[derive(Debug)]
pub struct PasswordResult {
    pub secrets: Vec<Secret>,
    /// Entropy of the generator, the same for every secret in the batch.
    pub entropy_bits: f64,
}

impl PasswordResult {
    pub fn is_weak(&self) -> bool {
        self.entropy_bits < WEAK_ENTROPY_BITS
    }
}

pub fn generate_passwords(request: &PasswordRequest) -> Result<PasswordResult, Error> {
    generate_passwords_with(request, OsRandom)
}

/// Like [`generate_passwords`], with a caller-supplied random source.
pub fn generate_passwords_with(request: &PasswordRequest, source: impl RandomSource) -> Result<PasswordResult, Error> {
    if !(1..=MAX_COUNT).contains(&request.count) {
        return Err(Error::invalid(format!("count must be between 1 and {MAX_COUNT}")));
    }
    request.format.validate()?;
    let group_size = match request.format {
        Format::Uuid | Format::Mnemonic { .. } => 0,
        _ => request.group_size,
    };
    let mut random = Random::new(source);
    let secrets = (0..request.count)
        .map(|_| {
            let secret = request.format.generate(&mut random)?;
            group(&secret, group_size, &request.group_separator, request.group_pad)
        })
        .collect::<Result<_, Error>>()?;
    Ok(PasswordResult { secrets, entropy_bits: request.format.entropy_bits() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use crate::random::testing::{Broken, Repeatable};

    fn one(format: Format) -> Secret {
        generate_passwords(&PasswordRequest::new(format)).unwrap().secrets.remove(0)
    }

    #[test]
    fn default_password_is_strong_and_uses_its_alphabet() {
        let result = generate_passwords(&PasswordRequest::default()).unwrap();
        let text = result.secrets[0].expose();
        assert_eq!(text.len(), 20);
        assert!(text.chars().all(|ch| ch.is_ascii_alphanumeric() || DEFAULT_SYMBOLS.contains(ch)));
        assert!((128.0..129.0).contains(&result.entropy_bits));
        assert!(!result.is_weak());
    }

    #[test]
    fn password_characters_are_uniform() {
        let format = Format::password(4_000, DEFAULT_SYMBOLS);
        let request = PasswordRequest { count: 50, ..PasswordRequest::new(format) };
        let result = generate_passwords_with(&request, Repeatable(7)).unwrap();
        let mut counts = std::collections::HashMap::new();
        result.secrets.iter().flat_map(|s| s.expose().chars()).for_each(|ch| *counts.entry(ch).or_insert(0.0) += 1.0);
        assert_eq!(counts.len(), 85);
        let expected = 200_000.0 / 85.0;
        let chi2: f64 = counts.values().map(|c: &f64| (c - expected).powi(2) / expected).sum();
        assert!(chi2 < 84.0 + 5.0 * 168.0_f64.sqrt(), "chi2 {chi2}");
    }

    #[test]
    fn hashing_does_not_add_entropy() {
        let result = generate_passwords(&PasswordRequest::new(Format::HashedToken {
            bytes: 1,
            hash: Hash::Sha512,
            encoding: Encoding::Hex,
        }))
        .unwrap();
        assert_eq!(result.secrets[0].expose().len(), 128);
        assert_eq!(result.entropy_bits, 8.0);
        assert!(result.is_weak());
    }

    #[test]
    fn uuid_has_version_and_variant() {
        let uuid = one(Format::Uuid);
        let uuid = uuid.expose().as_bytes();
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid[14], b'4');
        assert!(b"89ab".contains(&uuid[19]));
    }

    #[test]
    fn mnemonics_have_the_requested_length() {
        for (words, count) in [(WordCount::Twelve, 12), (WordCount::Eighteen, 18), (WordCount::TwentyFour, 24)] {
            let mnemonic = one(Format::Mnemonic { words, delimiter: "_".to_owned() });
            assert_eq!(mnemonic.expose().split('_').count(), count);
        }
    }

    #[test]
    fn invalid_requests_are_refused() {
        let formats = [
            Format::password(0, ""),
            Format::password(MAX_LENGTH + 1, ""),
            Format::password(20, "a"),
            Format::Characters { length: 20, alphabet: "x".to_owned() },
            Format::Token { bytes: 0, encoding: Encoding::Hex },
            Format::Token { bytes: MAX_ENTROPY_BYTES + 1, encoding: Encoding::Hex },
        ];
        for format in formats {
            let error = generate_passwords(&PasswordRequest::new(format)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidRequest);
        }
        for count in [0, MAX_COUNT + 1] {
            assert!(generate_passwords(&PasswordRequest { count, ..Default::default() }).is_err());
        }
    }

    #[test]
    fn random_source_failure_yields_no_output() {
        let error = generate_passwords_with(&PasswordRequest::default(), Broken).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::RandomSource);
    }

    #[test]
    fn debug_output_hides_secrets() {
        let result = generate_passwords(&PasswordRequest::default()).unwrap();
        assert!(!format!("{result:?}").contains(result.secrets[0].expose()));
    }
}

use crate::{Error, Secret};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// The official English wordlist, shared with the Python reference.
const ENGLISH: &str = include_str!("../../../usnpw/data/bip39_en.txt");

pub fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| ENGLISH.lines().collect())
}

/// Encodes entropy as a BIP39 mnemonic. BIP39 allows 16, 20, 24, 28 or 32 bytes.
pub fn mnemonic_from_entropy(entropy: &[u8], delimiter: &str) -> Result<Secret, Error> {
    if !(16..=32).contains(&entropy.len()) || !entropy.len().is_multiple_of(4) {
        return Err(Error::invalid("BIP39 entropy must be 16, 20, 24, 28 or 32 bytes"));
    }
    let words = wordlist();
    // The checksum is at most 8 bits, so one extra byte always covers it.
    let mut data = Zeroizing::new(Vec::with_capacity(33));
    data.extend_from_slice(entropy);
    data.push(Sha256::digest(entropy)[0]);

    let count = entropy.len() * 3 / 4;
    Secret::build(count * (8 + delimiter.len()), |out| {
        for word in 0..count {
            let index = (word * 11..word * 11 + 11)
                .fold(0, |index, bit| index << 1 | usize::from(data[bit / 8] >> (7 - bit % 8) & 1));
            if word > 0 {
                out.push_str(delimiter);
            }
            out.push_str(words[index]);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_is_the_official_english_list() {
        assert_eq!(wordlist().len(), 2048);
        assert!(wordlist().iter().all(|word| (3..=8).contains(&word.len())));
        let digest = Sha256::digest(ENGLISH);
        assert_eq!(
            digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
    }

    #[test]
    fn matches_published_vectors() {
        let cases = [
            (vec![0x00; 16], format!("{}about", "abandon ".repeat(11))),
            (vec![0x7f; 16], "legal winner thank year wave sausage worth useful legal winner thank yellow".to_owned()),
            (vec![0xff; 32], format!("{}vote", "zoo ".repeat(23))),
        ];
        for (entropy, expected) in cases {
            assert_eq!(mnemonic_from_entropy(&entropy, " ").unwrap().expose(), expected);
        }
    }

    #[test]
    fn rejects_other_entropy_sizes() {
        for len in [0, 15, 17, 36] {
            assert!(mnemonic_from_entropy(&vec![0; len], " ").is_err());
        }
    }
}

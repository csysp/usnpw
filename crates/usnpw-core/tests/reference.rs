//! Holds this crate to the Python reference, and to Crockford's definition for Base32. Regenerate with `python tools/gen_vectors.py`.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use usnpw_core::{Encoding, Hash, PLATFORMS, Platform, Secret, group, hash, mnemonic_from_entropy};

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

fn hex(data: &[u8]) -> Secret {
    Encoding::Hex.encode(data).unwrap()
}

fn lexicon(name: &str) -> &'static [u8] {
    match name {
        "adjectives" => include_bytes!("../src/lexicon/adjectives.txt"),
        "nouns" => include_bytes!("../src/lexicon/nouns.txt"),
        "verbs" => include_bytes!("../src/lexicon/verbs.txt"),
        "syllables" => include_bytes!("../src/lexicon/syllables.txt"),
        _ => panic!("unknown lexicon {name}"),
    }
}

#[test]
fn matches_the_python_reference() {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for line in include_str!("vectors.tsv").lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [kind, name, input, expected] = fields[..] else { panic!("malformed vector: {line}") };
        *seen.entry(kind).or_default() += 1;
        match kind {
            "encode" => {
                let encoding = Encoding::ALL.into_iter().find(|e| e.name() == name).unwrap();
                assert_eq!(encoding.encode(&bytes(input)).unwrap().expose(), expected, "{line}");
            }
            "hash" => {
                let algorithm = Hash::ALL.into_iter().find(|h| h.name() == name).unwrap();
                assert_eq!(hex(&hash(algorithm, &bytes(input))).expose(), expected, "{line}");
            }
            "bip39" => assert_eq!(mnemonic_from_entropy(&bytes(input), " ").unwrap().expose(), expected),
            "platform" => {
                let platform = Platform::by_name(name).unwrap();
                assert_eq!(
                    (platform.min_len.to_string(), platform.max_len.to_string()),
                    (input.into(), expected.into())
                );
            }
            "normalize" => assert_eq!(Platform::by_name(name).unwrap().normalize(input), expected, "{line}"),
            "group" => {
                let (size, pad) = name.strip_suffix('=').map_or((name, None), |size| (size, Some('=')));
                let text = hex(&bytes(input));
                assert_eq!(group(&text, size.parse().unwrap(), "-", pad).unwrap().expose(), expected, "{line}");
            }
            "lexicon" => assert_eq!(hex(&hash(Hash::Sha256, lexicon(name))).expose(), expected, "{name}"),
            _ => panic!("unknown vector kind {kind}"),
        }
    }
    assert_eq!(seen["platform"], PLATFORMS.len());
    assert_eq!(seen.len(), 7, "{seen:?}");
}

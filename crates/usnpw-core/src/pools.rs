use crate::Error;
use crate::random::{Random, RandomSource};
use std::collections::HashSet;

/// Words available to one run, with no word in more than one pool.
#[derive(Clone, Debug, Default)]
pub struct Pools {
    pub adjectives: Vec<String>,
    pub nouns: Vec<String>,
    pub verbs: Vec<String>,
    pub invented: Vec<String>,
    pub tags: Vec<String>,
}

fn words(list: &str, used: &mut HashSet<String>) -> Vec<String> {
    list.lines().filter(|word| used.insert((*word).to_owned())).map(str::to_owned).collect()
}

/// Builds up to `count` new made-up words of two to `max_syllables` syllables.
fn invent<S: RandomSource>(
    random: &mut Random<S>,
    count: usize,
    max_syllables: usize,
    used: &mut HashSet<String>,
) -> Result<Vec<String>, Error> {
    let syllables: Vec<&str> = include_str!("lexicon/syllables.txt").lines().collect();
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let mut word = String::new();
        for _ in 0..2 + random.below(max_syllables - 1)? {
            word.push_str(random.choose(&syllables)?);
        }
        let tripled = word.as_bytes().windows(3).any(|w| w[0] == w[1] && w[1] == w[2]);
        if word.len() >= 5 && !tripled && used.insert(word.clone()) {
            out.push(word);
        }
    }
    Ok(out)
}

impl Pools {
    /// `scale` (1 to 6) sets how much of the vocabulary one run may use.
    pub fn build<S: RandomSource>(random: &mut Random<S>, count: usize, scale: usize) -> Result<Self, Error> {
        let mut used = HashSet::new();
        let size = count.saturating_mul(10).clamp(80, 600) * scale;

        let mut adjectives = words(include_str!("lexicon/adjectives.txt"), &mut used);
        let mut nouns = words(include_str!("lexicon/nouns.txt"), &mut used);
        let mut verbs = words(include_str!("lexicon/verbs.txt"), &mut used);
        random.sample(&mut adjectives, size / 2)?;
        random.sample(&mut nouns, size)?;
        random.sample(&mut verbs, size / 2)?;
        let invented = invent(random, (size * 2).clamp(800, 4000), 4, &mut used)?;
        let tags = invent(random, size.clamp(600, 2500), 3, &mut used)?;
        Ok(Self { adjectives, nouns, verbs, invented, tags })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsRandom;

    #[test]
    fn pools_share_no_words() {
        let pools = Pools::build(&mut Random::new(OsRandom), 100, 6).unwrap();
        let all: Vec<_> = [&pools.adjectives, &pools.nouns, &pools.verbs, &pools.invented, &pools.tags]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(all.iter().collect::<HashSet<_>>().len(), all.len());
        assert!(all.iter().all(|word| word.bytes().all(|b| b.is_ascii_lowercase())));
    }
}

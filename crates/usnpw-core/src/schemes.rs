use crate::Error;
use crate::pools::Pools;
use crate::random::{Random, RandomSource};
use std::collections::{HashMap, HashSet};

/// A pattern for building a username.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    AdjectiveNoun,
    VerbNounTag,
    Invented,
    ThreeWords,
    /// Two initials plus a word. The easiest pattern to recognize, so it is off unless weighted in.
    Initials,
}

/// Unused words a scheme needs, by pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Words {
    pub adjectives: usize,
    pub nouns: usize,
    pub verbs: usize,
    pub invented: usize,
}

impl Words {
    pub fn covers(self, need: Self) -> bool {
        self.adjectives >= need.adjectives
            && self.nouns >= need.nouns
            && self.verbs >= need.verbs
            && self.invented >= need.invented
    }

    pub fn available(pools: &Pools, blocked: &HashSet<String>) -> Self {
        let free = |pool: &[String]| pool.iter().filter(|word| !blocked.contains(*word)).count();
        Self {
            adjectives: free(&pools.adjectives),
            nouns: free(&pools.nouns),
            verbs: free(&pools.verbs),
            invented: free(&pools.invented),
        }
    }
}

impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Self::AdjectiveNoun => "adj_noun",
            Self::VerbNounTag => "verb_noun_tag",
            Self::Invented => "pseudoword_pair",
            Self::ThreeWords => "compound_3",
            Self::Initials => "initials_style",
        }
    }

    pub fn needs(self) -> Words {
        let none = Words::default();
        match self {
            Self::AdjectiveNoun | Self::Initials => Words { adjectives: 1, nouns: 1, ..none },
            Self::VerbNounTag => Words { verbs: 1, nouns: 1, ..none },
            Self::Invented => Words { invented: 1, ..none },
            Self::ThreeWords => Words { adjectives: 1, nouns: 2, ..none },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseStyle {
    Lower,
    Title,
    Mixed,
}

impl CaseStyle {
    const ALL: [Self; 3] = [Self::Lower, Self::Title, Self::Mixed];

    pub fn name(self) -> &'static str {
        match self {
            Self::Lower => "lower",
            Self::Title => "title",
            Self::Mixed => "mixed",
        }
    }
}

const SEPARATORS: [&str; 4] = ["", "_", "-", "."];
const DIGITS: &[u8] = b"0123456789";
const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const BASE36: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// A built name before platform rules are applied.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub text: String,
    pub scheme: Scheme,
    pub separator: &'static str,
    pub case_style: CaseStyle,
    pub words: Vec<String>,
}

/// Remembers recent choices so neighbouring usernames in a batch differ in structure.
pub struct Variety {
    history: usize,
    cap: usize,
    recent: Vec<(Scheme, &'static str, CaseStyle)>,
    counts: HashMap<Scheme, usize>,
}

impl Variety {
    pub fn new(history: usize, max_scheme_share: f64, total: usize) -> Self {
        let cap = (max_scheme_share * total as f64).ceil().max(1.0) as usize;
        Self { history, cap, recent: Vec::new(), counts: HashMap::new() }
    }

    pub fn record(&mut self, candidate: &Candidate) {
        if self.recent.len() == self.history {
            self.recent.remove(0);
        }
        self.recent.push((candidate.scheme, candidate.separator, candidate.case_style));
        *self.counts.entry(candidate.scheme).or_default() += 1;
    }

    fn used(&self, scheme: Scheme) -> usize {
        self.counts.get(&scheme).copied().unwrap_or(0)
    }

    /// Picks a scheme, preferring ones that are under their share, not recent and less used.
    pub fn pick<S: RandomSource>(&self, random: &mut Random<S>, schemes: &[(Scheme, f64)]) -> Result<Scheme, Error> {
        let prefer = |from: Vec<(Scheme, f64)>, keep: &dyn Fn(Scheme) -> bool| {
            let kept: Vec<_> = from.iter().copied().filter(|&(scheme, _)| keep(scheme)).collect();
            if kept.is_empty() { from } else { kept }
        };
        let options = prefer(schemes.to_vec(), &|scheme| self.used(scheme) < self.cap);
        let options = prefer(options, &|scheme| self.recent.iter().all(|&(recent, ..)| recent != scheme));

        const STEPS: usize = 10_000_000;
        let weight = |&(scheme, weight): &(Scheme, f64)| {
            weight.max(0.01) * (self.cap.saturating_sub(self.used(scheme)) + 1) as f64
        };
        let total: f64 = options.iter().map(weight).sum();
        let mut target = random.below(STEPS)? as f64 / STEPS as f64 * total;
        for option in &options {
            target -= weight(option);
            if target < 0.0 {
                return Ok(option.0);
            }
        }
        options.last().map(|option| option.0).ok_or_else(|| Error::invalid("no username schemes are enabled"))
    }

    fn separator<S: RandomSource>(&self, random: &mut Random<S>) -> Result<&'static str, Error> {
        fresh(random, &SEPARATORS, |separator| self.recent.iter().any(|&(_, recent, _)| recent == separator))
    }

    fn case_style<S: RandomSource>(&self, random: &mut Random<S>) -> Result<CaseStyle, Error> {
        fresh(random, &CaseStyle::ALL, |style| self.recent.iter().any(|&(.., recent)| recent == style))
    }

    pub fn build<S: RandomSource>(
        &self,
        random: &mut Random<S>,
        scheme: Scheme,
        pools: &Pools,
    ) -> Result<Candidate, Error> {
        let separator = self.separator(random)?;
        let case_style = self.case_style(random)?;
        let (parts, words, tail) = match scheme {
            Scheme::AdjectiveNoun => {
                let parts = vec![random.choose(&pools.adjectives)?.clone(), random.choose(&pools.nouns)?.clone()];
                (parts.clone(), parts, String::new())
            }
            Scheme::ThreeWords => {
                let parts = vec![
                    random.choose(&pools.adjectives)?.clone(),
                    random.choose(&pools.nouns)?.clone(),
                    random.choose(&pools.nouns)?.clone(),
                ];
                (parts.clone(), parts, String::new())
            }
            Scheme::Invented => {
                let mut parts = vec![random.choose(&pools.invented)?.clone()];
                if random.chance(45)? {
                    parts.push(random.choose(&pools.invented)?.clone());
                }
                (parts.clone(), parts, String::new())
            }
            Scheme::VerbNounTag => {
                let parts = vec![random.choose(&pools.verbs)?.clone(), random.choose(&pools.nouns)?.clone()];
                let tag = match random.below(4)? {
                    0 => random.choose(&pools.tags)?.clone(),
                    1 => text(random, BASE36, 2)?,
                    2 => text(random, LETTERS, 2)?,
                    _ => text(random, LETTERS, 3)?,
                };
                let glue = if random.chance(55)? { separator } else { "" };
                let words = [parts.as_slice(), std::slice::from_ref(&tag)].concat();
                (parts, words, format!("{glue}{tag}"))
            }
            Scheme::Initials => {
                let (adjective, noun) = (random.choose(&pools.adjectives)?, random.choose(&pools.nouns)?);
                let initials = format!("{}{}", &adjective[..1], &noun[..1]);
                let core = match random.below(4)? {
                    0 => random.choose(&pools.invented)?.clone(),
                    1 => noun.clone(),
                    2 => format!("{adjective}{noun}"),
                    _ => format!("{noun}{adjective}"),
                };
                let words = vec![adjective.clone(), noun.clone(), core.clone(), initials.clone()];
                let parts = if random.chance(50)? { vec![initials, core] } else { vec![core, initials] };
                let mut tail = String::new();
                if random.chance(35)? {
                    let len = 1 + random.below(3)?;
                    let mut number = text(random, DIGITS, len)?;
                    // Avoid numbers that read as the start of a birth year.
                    if number.starts_with("19") || number.starts_with("20") {
                        number = text(random, DIGITS, len)?;
                    }
                    let glue = if random.chance(50)? { separator } else { "" };
                    tail = format!("{glue}{number}");
                }
                (parts, words, tail)
            }
        };
        let styled = parts
            .iter()
            .map(|part| {
                let capital = match case_style {
                    CaseStyle::Lower => false,
                    CaseStyle::Title => true,
                    CaseStyle::Mixed => random.chance(35)?,
                };
                Ok(if capital { part[..1].to_ascii_uppercase() + &part[1..] } else { part.clone() })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let text = add_noise(random, styled.join(separator) + &tail, separator)?;
        Ok(Candidate { text, scheme, separator, case_style, words })
    }
}

fn fresh<S: RandomSource, T: Copy>(
    random: &mut Random<S>,
    all: &[T],
    is_recent: impl Fn(T) -> bool,
) -> Result<T, Error> {
    let unused: Vec<T> = all.iter().copied().filter(|&item| !is_recent(item)).collect();
    random.choose(if unused.is_empty() { all } else { &unused }).copied()
}

fn text<S: RandomSource>(random: &mut Random<S>, alphabet: &[u8], len: usize) -> Result<String, Error> {
    (0..len).map(|_| Ok(char::from(*random.choose(alphabet)?))).collect()
}

/// Adds a small random decoration to about half of all names.
fn add_noise<S: RandomSource>(random: &mut Random<S>, name: String, separator: &str) -> Result<String, Error> {
    if !random.chance(55)? {
        return Ok(name);
    }
    Ok(match random.below(5)? {
        0 => {
            let len = 1 + random.below(3)?;
            name + &text(random, DIGITS, len)?
        }
        1 => {
            let len = 1 + random.below(2)?;
            text(random, LETTERS, len)? + &name
        }
        2 if name.len() < 6 => name + &text(random, DIGITS, 2)?,
        2 => {
            let at = 2 + random.below(name.len() - 3)?;
            let len = 1 + random.below(2)?;
            format!("{}{}{}", &name[..at], text(random, DIGITS, len)?, &name[at..])
        }
        3 => {
            let glue = if random.chance(40)? { separator } else { "" };
            let len = 2 + random.below(2)?;
            format!("{name}{glue}{}", text(random, BASE36, len)?)
        }
        _ => {
            let tag = if random.chance(60)? { text(random, BASE36, 2)? } else { text(random, LETTERS, 2)? };
            if random.chance(50)? { format!("{name}{separator}{tag}") } else { format!("{tag}{separator}{name}") }
        }
    })
}

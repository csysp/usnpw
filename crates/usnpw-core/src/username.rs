use crate::pools::Pools;
use crate::random::{OsRandom, Random, RandomSource};
use crate::schemes::{Candidate, Scheme, Variety, Words};
use crate::{Error, ErrorKind, Platform};
use std::collections::{HashMap, HashSet};

pub const MAX_USERNAME_COUNT: usize = 100_000;

const ATTEMPTS: usize = 80_000;
/// Rejections for one username after which a scheme is assumed not to fit the constraints.
const SCHEME_REJECTION_LIMIT: usize = 250;

#[derive(Clone, Debug, PartialEq)]
pub struct UsernameRequest {
    pub count: usize,
    pub min_len: usize,
    pub max_len: usize,
    pub platform: &'static Platform,
    /// Use each word at most once per batch, so names in a batch share no parts.
    pub block_reuse: bool,
    pub disallow_prefixes: Vec<String>,
    pub disallow_substrings: Vec<String>,
    pub no_leading_digit: bool,
    /// Preferred ceiling on any one scheme's share of a batch, 0.10 to 0.80.
    pub max_scheme_share: f64,
    /// How many previous usernames to vary against.
    pub history: usize,
    /// Share of the vocabulary available to one batch, 1 to 6.
    pub pool_scale: usize,
    /// Weight of the initials scheme; zero turns it off.
    pub initials_weight: f64,
}

impl Default for UsernameRequest {
    fn default() -> Self {
        Self {
            count: 10,
            min_len: 8,
            max_len: 16,
            platform: &crate::PLATFORMS[0],
            block_reuse: true,
            disallow_prefixes: Vec::new(),
            disallow_substrings: Vec::new(),
            no_leading_digit: true,
            max_scheme_share: 0.28,
            history: 10,
            pool_scale: 4,
            initials_weight: 0.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsernameRecord {
    pub username: String,
    pub scheme: &'static str,
    /// The separator the scheme chose. Platform rules may have removed it from the name.
    pub separator: &'static str,
    pub case_style: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsernameResult {
    pub records: Vec<UsernameRecord>,
}

pub fn generate_usernames(request: &UsernameRequest) -> Result<UsernameResult, Error> {
    generate_usernames_with(request, OsRandom)
}

/// Like [`generate_usernames`], with a caller-supplied random source.
pub fn generate_usernames_with(request: &UsernameRequest, source: impl RandomSource) -> Result<UsernameResult, Error> {
    let limits = Limits::new(request)?;
    let mut random = Random::new(source);
    let pools = Pools::build(&mut random, request.count, request.pool_scale)?;

    let mut schemes = vec![
        (Scheme::AdjectiveNoun, 1.0),
        (Scheme::VerbNounTag, 1.0),
        (Scheme::Invented, 1.0),
        (Scheme::ThreeWords, 0.9),
    ];
    if request.initials_weight > 0.0 {
        schemes.push((Scheme::Initials, request.initials_weight));
    }

    let mut batch = Batch {
        limits,
        blocked: request.block_reuse.then(HashSet::new),
        emitted: HashSet::new(),
        variety: Variety::new(request.history, request.max_scheme_share, request.count),
    };
    if request.block_reuse {
        let capacity = batch_capacity(Words::available(&pools, &HashSet::new()));
        if request.count > capacity {
            return Err(saturated(request.count, 0, capacity));
        }
    }

    let mut records = Vec::with_capacity(request.count);
    for _ in 0..request.count {
        let mut usable = schemes.clone();
        if let Some(blocked) = &batch.blocked {
            let left = Words::available(&pools, blocked);
            usable.retain(|(scheme, _)| left.covers(scheme.needs()));
        }
        records.push(batch.next(&mut random, &pools, usable, request.count)?);
    }
    Ok(UsernameResult { records })
}

/// The most usernames a batch can hold when no word repeats. Three-word names use two nouns for one
/// name, so the best case never needs them.
fn batch_capacity(words: Words) -> usize {
    words.invented + words.nouns.min(words.adjectives + words.verbs)
}

fn saturated(requested: usize, generated: usize, reachable: usize) -> Error {
    Error::new(
        ErrorKind::Exhausted,
        format!(
            "ran out of unused words: {generated} of {requested} usernames generated. Ask for {} or fewer, \
             raise the pool scale, or allow words to repeat",
            (reachable * 4 / 5).max(1)
        ),
    )
}

struct Limits {
    platform: &'static Platform,
    min_len: usize,
    max_len: usize,
    prefixes: Vec<String>,
    substrings: Vec<String>,
}

impl Limits {
    fn new(request: &UsernameRequest) -> Result<Self, Error> {
        if !(1..=MAX_USERNAME_COUNT).contains(&request.count) {
            return Err(Error::invalid(format!("count must be between 1 and {MAX_USERNAME_COUNT}")));
        }
        if request.min_len == 0 || request.min_len > request.max_len {
            return Err(Error::invalid("the minimum length must be at least 1 and no more than the maximum"));
        }
        if request.history == 0 {
            return Err(Error::invalid("history must be at least 1"));
        }
        if !(0.10..=0.80).contains(&request.max_scheme_share) {
            return Err(Error::invalid("the scheme share must be between 0.10 and 0.80"));
        }
        if !(1..=6).contains(&request.pool_scale) {
            return Err(Error::invalid("the pool scale must be between 1 and 6"));
        }
        if !(0.0..=1_000.0).contains(&request.initials_weight) {
            return Err(Error::invalid("the initials weight must be between 0 and 1000"));
        }
        let platform = request.platform;
        let (min_len, max_len) = (request.min_len.max(platform.min_len), request.max_len.min(platform.max_len));
        if min_len > max_len {
            return Err(Error::invalid(format!(
                "{} usernames must be {} to {} characters, which does not overlap the requested {} to {}",
                platform.name, platform.min_len, platform.max_len, request.min_len, request.max_len
            )));
        }
        // Every supported site ignores case when comparing names, so the filters do too.
        let lower =
            |list: &[String]| list.iter().filter(|s| !s.is_empty()).map(|s| s.to_lowercase()).collect::<Vec<_>>();
        let mut prefixes = lower(&request.disallow_prefixes);
        if request.no_leading_digit {
            prefixes.extend(('0'..='9').map(String::from));
        }
        Ok(Self { platform, min_len, max_len, prefixes, substrings: lower(&request.disallow_substrings) })
    }

    fn allow(&self, name: &str, key: &str) -> bool {
        (self.min_len..=self.max_len).contains(&name.len())
            && !repeats_itself(key)
            && !self.prefixes.iter().any(|prefix| key.starts_with(prefix))
            && !self.substrings.iter().any(|part| key.contains(part))
    }
}

struct Batch {
    limits: Limits,
    /// Words already used, or `None` when reuse is allowed.
    blocked: Option<HashSet<String>>,
    emitted: HashSet<String>,
    variety: Variety,
}

impl Batch {
    fn next<S: RandomSource>(
        &mut self,
        random: &mut Random<S>,
        pools: &Pools,
        mut schemes: Vec<(Scheme, f64)>,
        requested: usize,
    ) -> Result<UsernameRecord, Error> {
        if schemes.is_empty() {
            return Err(saturated(requested, self.emitted.len(), self.emitted.len()));
        }
        let mut picks: HashMap<Scheme, usize> = HashMap::new();
        let mut blocked_by_reuse = false;
        for _ in 0..ATTEMPTS {
            let scheme = self.variety.pick(random, &schemes)?;
            // Picking avoids recent schemes, so one that can never fit (three words in ten characters)
            // would otherwise be picked forever while a workable scheme waits.
            let picked = picks.entry(scheme).or_default();
            *picked += 1;
            if *picked > SCHEME_REJECTION_LIMIT && schemes.len() > 1 {
                schemes.retain(|&(other, _)| other != scheme);
                continue;
            }
            let candidate = self.variety.build(random, scheme, pools)?;
            let name = self.limits.platform.normalize(&candidate.text);
            let key = name.to_ascii_lowercase();
            if !self.limits.allow(&name, &key) || self.emitted.contains(&key) {
                continue;
            }
            if let Some(blocked) = &mut self.blocked {
                let words = words_in(&candidate, &key);
                if words.iter().any(|word| blocked.contains(word)) {
                    blocked_by_reuse = true;
                    continue;
                }
                blocked.extend(words);
            }
            self.variety.record(&candidate);
            self.emitted.insert(key);
            return Ok(UsernameRecord {
                username: name,
                scheme: scheme.name(),
                separator: candidate.separator,
                case_style: candidate.case_style.name(),
            });
        }
        // Reuse is checked last, so hitting it means every other rule could be met.
        if blocked_by_reuse {
            return Err(saturated(requested, self.emitted.len(), self.emitted.len()));
        }
        Err(Error::new(
            ErrorKind::Exhausted,
            "no username fits these rules. Raise the maximum length, lower the minimum, or remove filters",
        ))
    }
}

/// The words a name was built from, plus its visible parts of three or more characters.
fn words_in(candidate: &Candidate, key: &str) -> Vec<String> {
    let parts = key.split(['.', '_', '-']).filter(|part| part.len() >= 3).map(str::to_owned);
    candidate.words.iter().cloned().chain(parts).collect()
}

/// True for names like `axis_axis` or `axisaxis`.
fn repeats_itself(key: &str) -> bool {
    let parts: Vec<&str> = key.split(['.', '_', '-']).filter(|part| !part.is_empty()).collect();
    if parts.windows(2).any(|pair| pair[0] == pair[1] && pair[0].len() >= 3) {
        return true;
    }
    let compact = parts.concat().into_bytes();
    (3..=10).any(|len| compact.windows(2 * len).any(|run| run[..len] == run[len..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PLATFORMS;
    use crate::random::testing::{Broken, Repeatable};

    fn on(name: &str) -> UsernameRequest {
        UsernameRequest { count: 1, platform: Platform::by_name(name).unwrap(), ..Default::default() }
    }

    fn names(request: &UsernameRequest) -> Vec<String> {
        generate_usernames(request).unwrap().records.into_iter().map(|record| record.username).collect()
    }

    /// Single usernames, the common case and the one the old counter tag marked every time.
    fn singles(platform: &str, count: u64) -> Vec<String> {
        (0..count)
            .map(|seed| generate_usernames_with(&on(platform), Repeatable(seed)).unwrap().records.remove(0).username)
            .collect()
    }

    #[test]
    fn names_follow_platform_rules() {
        for platform in &PLATFORMS {
            for name in names(&UsernameRequest { count: 60, ..on(platform.name) }) {
                assert!((8..=16.min(platform.max_len)).contains(&name.len()), "{}: {name}", platform.name);
                assert_eq!(platform.normalize(&name), name, "{}", platform.name);
                assert!(!name.starts_with(|ch: char| ch.is_ascii_digit()), "{}: {name}", platform.name);
            }
        }
    }

    #[test]
    fn names_carry_no_lone_character_marker() {
        for platform in ["generic", "reddit", "x", "github", "discord"] {
            let marked = singles(platform, 500)
                .iter()
                .filter(|name| name.split(['.', '_', '-']).any(|part| part.len() == 1))
                .count();
            assert!(marked < 60, "{platform}: {marked} of 500");
        }
    }

    #[test]
    fn names_do_not_pile_up_at_the_length_limit() {
        let at_limit = singles("reddit", 500).iter().filter(|name| name.len() == 16).count();
        assert!(at_limit < 125, "{at_limit} of 500");
    }

    #[test]
    fn batches_have_no_duplicates() {
        let request = UsernameRequest { count: 400, min_len: 3, max_len: 5, block_reuse: false, ..on("reddit") };
        let names = names(&request);
        assert_eq!(names.iter().map(|name| name.to_lowercase()).collect::<HashSet<_>>().len(), 400);
    }

    #[test]
    fn batches_share_no_words_by_default() {
        let names = names(&UsernameRequest { count: 200, ..on("reddit") });
        let parts: Vec<_> = names
            .iter()
            .flat_map(|name| name.to_lowercase().split(['_', '-']).map(str::to_owned).collect::<Vec<_>>())
            .filter(|part| part.len() >= 3)
            .collect();
        assert_eq!(parts.iter().collect::<HashSet<_>>().len(), parts.len());
    }

    #[test]
    fn short_batches_are_not_starved_by_long_schemes() {
        assert_eq!(names(&UsernameRequest { count: 20, min_len: 3, max_len: 6, ..on("reddit") }).len(), 20);
    }

    #[test]
    fn filters_ignore_case() {
        let request = UsernameRequest {
            count: 50,
            disallow_prefixes: vec!["S".into()],
            disallow_substrings: vec!["A".into()],
            ..on("generic")
        };
        assert!(names(&request).iter().all(|n| !n.to_lowercase().starts_with('s') && !n.to_lowercase().contains('a')));
    }

    #[test]
    fn initials_scheme_is_off_until_weighted() {
        let used = |weight| {
            let request = UsernameRequest { count: 100, initials_weight: weight, ..on("reddit") };
            generate_usernames(&request).unwrap().records.iter().any(|record| record.scheme == "initials_style")
        };
        assert!(!used(0.0));
        assert!(used(5.0));
    }

    #[test]
    fn impossible_requests_say_why() {
        let every_letter = ('a'..='z').map(String::from).collect();
        let error =
            generate_usernames(&UsernameRequest { disallow_prefixes: every_letter, ..on("reddit") }).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Exhausted);
        assert!(error.to_string().contains("no username fits"));

        let error = generate_usernames(&UsernameRequest { count: 50_000, ..on("reddit") }).unwrap_err();
        assert!(error.to_string().contains("ran out of unused words"), "{error}");
    }

    #[test]
    fn invalid_requests_are_refused() {
        let bad = [
            UsernameRequest { count: 0, ..on("reddit") },
            UsernameRequest { count: MAX_USERNAME_COUNT + 1, ..on("reddit") },
            UsernameRequest { min_len: 0, ..on("reddit") },
            UsernameRequest { min_len: 9, max_len: 8, ..on("reddit") },
            UsernameRequest { min_len: 16, max_len: 20, ..on("x") },
            UsernameRequest { history: 0, ..on("reddit") },
            UsernameRequest { max_scheme_share: f64::NAN, ..on("reddit") },
            UsernameRequest { pool_scale: 7, ..on("reddit") },
            UsernameRequest { initials_weight: -1.0, ..on("reddit") },
        ];
        for request in bad {
            assert_eq!(generate_usernames(&request).unwrap_err().kind(), ErrorKind::InvalidRequest, "{request:?}");
        }
    }

    #[test]
    fn random_source_failure_is_reported() {
        assert_eq!(generate_usernames_with(&on("reddit"), Broken).unwrap_err().kind(), ErrorKind::RandomSource);
    }

    #[test]
    fn repetition_is_detected() {
        for name in ["axis_axis", "axisaxis", "xxabcabc"] {
            assert!(repeats_itself(name), "{name}");
        }
        for name in ["axis_node", "ab_ab", "banana"] {
            assert!(!repeats_itself(name), "{name}");
        }
    }
}

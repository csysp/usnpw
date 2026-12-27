use crate::{Error, ErrorKind};
use zeroize::Zeroizing;

/// Supplies random bytes. Production code uses [`OsRandom`]; tests substitute a fixed sequence.
pub trait RandomSource {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), Error>;
}

/// The operating system's cryptographic random source. It has no fallback: a failure is an error.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(buffer).map_err(|cause| {
            Error::new(ErrorKind::RandomSource, format!("the operating system could not supply random bytes: {cause}"))
        })
    }
}

const BUFFER_LEN: usize = 256;

/// Unbiased choices drawn from a [`RandomSource`], buffered to avoid one system call per draw.
pub struct Random<S> {
    source: S,
    buffer: Zeroizing<[u8; BUFFER_LEN]>,
    used: usize,
}

impl<S: RandomSource> Random<S> {
    pub fn new(source: S) -> Self {
        Self { source, buffer: Zeroizing::new([0; BUFFER_LEN]), used: BUFFER_LEN }
    }

    /// Fills `out` directly from the source.
    pub fn bytes(&mut self, out: &mut [u8]) -> Result<(), Error> {
        self.source.fill(out)
    }

    fn next_u32(&mut self) -> Result<u32, Error> {
        if self.used == BUFFER_LEN {
            self.source.fill(self.buffer.as_mut_slice())?;
            self.used = 0;
        }
        let mut word = [0; 4];
        let taken = &mut self.buffer[self.used..self.used + 4];
        word.copy_from_slice(taken);
        taken.fill(0);
        self.used += 4;
        Ok(u32::from_le_bytes(word))
    }

    /// Uniform integer in `0..bound`. Values that would favour small results are redrawn.
    pub fn below(&mut self, bound: usize) -> Result<usize, Error> {
        let bound =
            u32::try_from(bound).ok().filter(|&b| b > 0).ok_or_else(|| Error::invalid("nothing to choose from"))?;
        let biased = bound.wrapping_neg() % bound; // 2^32 mod bound
        loop {
            let word = self.next_u32()?;
            if word >= biased {
                return Ok((word % bound) as usize);
            }
        }
    }

    pub fn choose<'a, T>(&mut self, items: &'a [T]) -> Result<&'a T, Error> {
        Ok(&items[self.below(items.len())?])
    }

    /// True in `percent` out of 100 calls.
    pub(crate) fn chance(&mut self, percent: usize) -> Result<bool, Error> {
        Ok(self.below(100)? < percent)
    }

    /// Moves a uniform random sample of `count` items to the front and drops the rest.
    pub(crate) fn sample<T>(&mut self, items: &mut Vec<T>, count: usize) -> Result<(), Error> {
        for i in 0..count.min(items.len()) {
            let j = i + self.below(items.len() - i)?;
            items.swap(i, j);
        }
        items.truncate(count);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Deterministic SplitMix64 stream, for repeatable statistical tests only.
    pub struct Repeatable(pub u64);

    impl RandomSource for Repeatable {
        fn fill(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
            for chunk in buffer.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes()[..chunk.len()]);
            }
            Ok(())
        }
    }

    pub struct Broken;

    impl RandomSource for Broken {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::new(ErrorKind::RandomSource, "unavailable"))
        }
    }

    /// Replays the given words, then fails.
    pub struct Words(pub Vec<u32>);

    impl RandomSource for Words {
        fn fill(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
            for chunk in buffer.chunks_mut(4) {
                let word = if self.0.is_empty() { u32::MAX } else { self.0.remove(0) };
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn below_is_uniform() {
        for bound in [2, 10, 62, 85] {
            let draws = 200_000;
            let mut counts = vec![0_u32; bound];
            let mut random = Random::new(Repeatable(1));
            for _ in 0..draws {
                counts[random.below(bound).unwrap()] += 1;
            }
            let expected = draws as f64 / bound as f64;
            let chi2: f64 = counts.iter().map(|&c| (f64::from(c) - expected).powi(2) / expected).sum();
            let freedom = (bound - 1) as f64;
            assert!(chi2 < freedom + 5.0 * (2.0 * freedom).sqrt(), "bound {bound}: chi2 {chi2}");
        }
    }

    #[test]
    fn below_redraws_values_that_would_bias_the_result() {
        // 2^32 mod 3 is 1, so a zero word must be skipped and the next word used.
        assert_eq!(Random::new(Words(vec![0, 5])).below(3).unwrap(), 2);
        assert_eq!(Random::new(Words(vec![1])).below(3).unwrap(), 1);
    }

    #[test]
    fn below_rejects_empty_ranges() {
        assert_eq!(Random::new(OsRandom).below(0).unwrap_err().kind(), ErrorKind::InvalidRequest);
    }

    #[test]
    fn source_failures_are_reported() {
        assert_eq!(Random::new(Broken).below(5).unwrap_err().kind(), ErrorKind::RandomSource);
    }
}

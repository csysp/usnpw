use std::fmt;
use zeroize::Zeroizing;

/// Generated text that is wiped from memory when dropped and hidden from `Debug` output.
///
/// Wiping covers this buffer only. Copies made by a terminal, clipboard or window toolkit are beyond its reach.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Builds a secret in a buffer that must not outgrow `capacity` bytes: growing would leave an
    /// unwiped copy of the contents behind.
    pub(crate) fn build(
        capacity: usize,
        fill: impl FnOnce(&mut String) -> Result<(), crate::Error>,
    ) -> Result<Self, crate::Error> {
        let mut secret = Self(Zeroizing::new(String::with_capacity(capacity)));
        fill(&mut secret.0)?;
        debug_assert!(secret.0.len() <= capacity, "secret buffer was reallocated");
        Ok(secret)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

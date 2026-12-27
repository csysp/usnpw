/// Username rules for one site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform {
    pub name: &'static str,
    pub min_len: usize,
    pub max_len: usize,
    lowercase: bool,
    /// The punctuation this site allows. It may not repeat, or start or end a name.
    separators: &'static str,
}

const fn platform(
    name: &'static str,
    min_len: usize,
    max_len: usize,
    lowercase: bool,
    separators: &'static str,
) -> Platform {
    Platform { name, min_len, max_len, lowercase, separators }
}

pub const PLATFORMS: [Platform; 15] = [
    platform("generic", 1, 32, false, "._-"),
    platform("reddit", 3, 20, false, "_-"),
    platform("x", 4, 15, true, "_"),
    platform("github", 1, 39, true, "-"),
    platform("discord", 2, 32, true, "._"),
    platform("facebook", 5, 50, true, "."),
    platform("linkedin", 3, 100, true, "-"),
    platform("instagram", 3, 30, true, "._"),
    platform("pinterest", 3, 30, true, "_"),
    platform("snapchat", 3, 15, true, "._-"),
    platform("telegram", 5, 32, true, "_"),
    platform("tiktok", 2, 24, true, "._"),
    platform("douyin", 2, 24, true, "._"),
    platform("vk", 5, 32, true, "._"),
    platform("youtube", 3, 30, true, "._-"),
];

impl Platform {
    pub fn by_name(name: &str) -> Option<&'static Self> {
        PLATFORMS.iter().find(|platform| platform.name == name)
    }

    /// Applies the site's character rules. Length is checked separately: cutting a name leaves half a word.
    pub fn normalize(&self, name: &str) -> String {
        let mut out = String::with_capacity(name.len());
        for ch in name.chars() {
            let ch = if self.lowercase { ch.to_ascii_lowercase() } else { ch };
            let separator = self.separators.contains(ch);
            if ch.is_ascii_alphanumeric() || separator && !out.ends_with(|last| self.separators.contains(last)) {
                out.push(ch);
            }
        }
        out.trim_matches(|ch| self.separators.contains(ch)).to_owned()
    }
}

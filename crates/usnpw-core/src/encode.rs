use crate::{Error, Secret};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Text encodings for random bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Hex,
    Base64,
    /// URL-safe alphabet, no padding.
    Base64Url,
    /// Crockford Base32: the bytes as one big-endian integer, zero-extended on the left to a multiple
    /// of 5 bits. Leading zeros are kept, so the length depends only on the number of bytes.
    Crock32,
    /// `Crock32` plus Crockford's check symbol, the integer modulo 37.
    Crock32Check,
    Base58,
    /// Base58 with a 4-byte double SHA-256 checksum and no version byte.
    Base58Check,
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const CROCK32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CROCK32_CHECK: &[u8; 37] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";
const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

impl Encoding {
    pub const ALL: [Self; 7] =
        [Self::Hex, Self::Base64, Self::Base64Url, Self::Crock32, Self::Crock32Check, Self::Base58, Self::Base58Check];

    pub fn name(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Base64 => "base64",
            Self::Base64Url => "base64url",
            Self::Crock32 => "crock32",
            Self::Crock32Check => "crock32check",
            Self::Base58 => "base58",
            Self::Base58Check => "base58check",
        }
    }

    pub fn encode(self, data: &[u8]) -> Result<Secret, Error> {
        // Hex is the longest encoding; the extra room covers checksums and padding.
        Secret::build(2 * data.len() + 16, |out| {
            match self {
                Self::Hex => data.iter().for_each(|&byte| {
                    out.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
                    out.push(char::from(b"0123456789abcdef"[usize::from(byte & 15)]));
                }),
                Self::Base64 => {
                    push_bits(out, data, 6, 0, BASE64);
                    while out.len() % 4 != 0 {
                        out.push('=');
                    }
                }
                Self::Base64Url => push_bits(out, data, 6, 0, BASE64URL),
                Self::Crock32 => push_crock32(out, data),
                Self::Crock32Check => {
                    push_crock32(out, data);
                    let check = out.bytes().fold(0, |sum, ch| {
                        let value = CROCK32.iter().position(|&c| c == ch).unwrap_or_default();
                        (sum * 32 + value) % 37
                    });
                    out.push(char::from(CROCK32_CHECK[check]));
                }
                Self::Base58 => push_base58(out, data),
                Self::Base58Check => {
                    let checksum = Sha256::digest(Sha256::digest(data));
                    let mut payload = Zeroizing::new(Vec::with_capacity(data.len() + 4));
                    payload.extend_from_slice(data);
                    payload.extend_from_slice(&checksum[..4]);
                    push_base58(out, &payload);
                }
            }
            Ok(())
        })
    }
}

fn push_crock32(out: &mut String, data: &[u8]) {
    // Each byte leaves 3 bits over, and 2 zero bits complete them to 5.
    let leading = (data.len() % 5 * 2 % 5) as u32;
    push_bits(out, data, 5, leading, CROCK32);
}

/// Emits `width` bits at a time, most significant first, after `leading` zero bits (fewer than `width`).
/// Appends zero bits to complete the last group.
fn push_bits(out: &mut String, data: &[u8], width: u32, leading: u32, alphabet: &[u8]) {
    let mask = (1_u32 << width) - 1;
    let (mut pending, mut bits) = (0_u32, leading);
    for &byte in data {
        pending = (pending << 8 | u32::from(byte)) & 0xFFFF;
        bits += 8;
        while bits >= width {
            bits -= width;
            out.push(char::from(alphabet[(pending >> bits & mask) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(alphabet[(pending << (width - bits) & mask) as usize]));
    }
}

fn push_base58(out: &mut String, data: &[u8]) {
    let zeros = data.iter().take_while(|&&byte| byte == 0).count();
    // Base58 digits, least significant first. 1.37 digits per byte is enough; twice the length is safe.
    let mut digits = Zeroizing::new(Vec::<u8>::with_capacity(2 * data.len()));
    for &byte in &data[zeros..] {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut() {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(digits.iter().rev().map(|&digit| char::from(BASE58[usize::from(digit)])));
}

/// Splits text into groups of `size` characters, filling the last group with `pad` when given.
/// A `size` of zero leaves the text unchanged.
pub fn group(text: &Secret, size: usize, separator: &str, pad: Option<char>) -> Result<Secret, Error> {
    if size == 0 {
        return Ok(text.clone());
    }
    if size > crate::MAX_LENGTH {
        return Err(Error::invalid(format!("group size must be <= {}", crate::MAX_LENGTH)));
    }
    let text = text.expose();
    let count = text.chars().count();
    let capacity = text.len() + count.div_ceil(size) * separator.len() + if pad.is_some() { 4 * size } else { 0 };
    Secret::build(capacity, |out| {
        for (i, ch) in text.chars().enumerate() {
            if i > 0 && i % size == 0 {
                out.push_str(separator);
            }
            out.push(ch);
        }
        if let Some(pad) = pad {
            out.extend(std::iter::repeat_n(pad, (size - count % size) % size));
        }
        Ok(())
    })
}

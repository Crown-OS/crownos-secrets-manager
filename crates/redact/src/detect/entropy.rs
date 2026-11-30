//! Long random tokens that no rule names, by their entropy.
//!
//! A candidate is a run of at least 24 base64url characters (`A-Z a-z 0-9 - _`). It is a token
//! when all of these are true:
//!
//! 1. Its Shannon entropy is at most [`ENTROPY_MARGIN_BITS`] below the mean entropy of a random
//!    string of the same length and alphabet. A fixed threshold does not work: a random string
//!    of 24 characters has about 4.25 bits a character, and `SomeVeryLongTypeName123` has 4.3.
//! 2. Its letter case and digits change often ([`MIN_CLASS_CHANGE_RATE`]). An upper-case letter
//!    before a lower-case one starts a word and does not count, so `WpColorManagementOutputV1`
//!    changes about once a word and a random token about every second character.
//! 3. It has at least two of upper case, lower case and digits. A run of one class is a word, a
//!    constant name or a number.
//!
//! These are not tokens:
//!
//! - A run of hex digits with the length of a digest: 32 (MD5, a UUID without dashes), 40
//!   (SHA-1, git commits) and 64 (SHA-256, git SHA-256 commits, image ids). A git log shows
//!   many of them, and hex carries only 4 bits a character, so entropy cannot tell a digest
//!   from a key. A hex key of another length is a token. A hex key of a digest length is
//!   found by its name, by the `Bearer` rule or by the vault match.
//! - A UUID, and a run that holds one.
//! - The payload of a `data:` URL, such as base64 image data. It is public content, and it is
//!   often thousands of characters.
//! - An SSH public key, and a subresource integrity hash such as `sha512-…` in a lock file.
//! - The name in a `<secret:NAME>` placeholder.

use std::sync::LazyLock;

use regex::Regex;

use super::{SecretKind, SecretMatch};
use crate::util::shannon::{entropy, expected_random_entropy};

const MIN_TOKEN_LENGTH: usize = 24;
pub(crate) const ENTROPY_MARGIN_BITS: f64 = 0.5;
pub(crate) const MIN_CLASS_CHANGE_RATE: f64 = 0.25;
const DIGEST_HEX_LENGTHS: [usize; 3] = [32, 40, 64];
const PLACEHOLDER_PREFIX: &str = "<secret:";

static UUID: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}").ok()
});

static PUBLIC_DATA: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)data:[a-z0-9.+/\-]*(?:;[a-z0-9.+/=\-]+)*;base64,[A-Za-z0-9+/=]+|\bsha(?:256|384|512)-[A-Za-z0-9+/=]+|\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[ \t]+[A-Za-z0-9+/=]+",
    )
    .ok()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharacterClass {
    Upper,
    Lower,
    Digit,
    Separator,
}

const fn class_of(byte: u8) -> CharacterClass {
    match byte {
        b'A'..=b'Z' => CharacterClass::Upper,
        b'a'..=b'z' => CharacterClass::Lower,
        b'0'..=b'9' => CharacterClass::Digit,
        _ => CharacterClass::Separator,
    }
}

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// The byte ranges of the maximal runs of token characters that are long enough.
fn candidate_runs(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let bytes = text.as_bytes();
    let mut position = 0;
    std::iter::from_fn(move || {
        while position < bytes.len() {
            let start = position;
            while bytes.get(position).copied().is_some_and(is_token_byte) {
                position += 1;
            }
            let end = position;
            position += 1;
            if end - start >= MIN_TOKEN_LENGTH {
                return Some((start, end));
            }
        }
        None
    })
}

/// How often the class changes between neighbours, for each pair without a separator.
fn class_change_rate(token: &[u8]) -> f64 {
    let (changes, pairs) = token
        .windows(2)
        .filter_map(|pair| match pair {
            [left, right] => Some((class_of(*left), class_of(*right))),
            _ => None,
        })
        .filter(|pair| {
            !matches!(
                pair,
                (CharacterClass::Separator, _) | (_, CharacterClass::Separator)
            )
        })
        .fold((0u32, 0u32), |(changes, pairs), (left, right)| {
            let starts_word = left == CharacterClass::Upper && right == CharacterClass::Lower;
            let changed = left != right && !starts_word;
            (changes + u32::from(changed), pairs + 1)
        });
    if pairs == 0 {
        0.0
    } else {
        f64::from(changes) / f64::from(pairs)
    }
}

/// Whether `token`, a candidate run, looks random. See the module documentation.
pub(crate) fn is_random_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if UUID.as_ref().is_some_and(|uuid| uuid.is_match(token)) {
        return false;
    }
    let has = |class| bytes.iter().any(|&byte| class_of(byte) == class);
    let (upper, lower, digit, separator) = (
        has(CharacterClass::Upper),
        has(CharacterClass::Lower),
        has(CharacterClass::Digit),
        has(CharacterClass::Separator),
    );
    let is_hex = bytes.iter().all(u8::is_ascii_hexdigit);
    let alphabet = if is_hex {
        if DIGEST_HEX_LENGTHS.contains(&bytes.len()) {
            return false;
        }
        16
    } else {
        26 * u32::from(upper)
            + 26 * u32::from(lower)
            + 10 * u32::from(digit)
            + 2 * u32::from(separator)
    };
    let classes = u8::from(upper) + u8::from(lower) + u8::from(digit);
    classes >= 2
        && entropy(bytes) >= expected_random_entropy(bytes.len(), alphabet) - ENTROPY_MARGIN_BITS
        && class_change_rate(bytes) >= MIN_CLASS_CHANGE_RATE
}

pub(super) fn matches(text: &str) -> impl Iterator<Item = SecretMatch> + '_ {
    let public: Vec<(usize, usize)> = PUBLIC_DATA
        .as_ref()
        .map(|public| {
            public
                .find_iter(text)
                .map(|found| (found.start(), found.end()))
                .collect()
        })
        .unwrap_or_default();
    candidate_runs(text).filter_map(move |(start, end)| {
        let is_public = public
            .iter()
            .any(|&(public_start, public_end)| public_start <= start && end <= public_end);
        let names_a_secret = text
            .get(..start)
            .is_some_and(|before| before.ends_with(PLACEHOLDER_PREFIX));
        let token = text.get(start..end)?;
        (!is_public && !names_a_secret && is_random_token(token)).then_some(SecretMatch {
            kind: SecretKind::HighEntropyToken,
            start,
            end,
        })
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn tokens(text: &str) -> Vec<&str> {
        matches(text).map(|hit| &text[hit.start..hit.end]).collect()
    }

    #[test]
    fn random_tokens_are_found() {
        for token in [
            "Xq7vR2mK9pL4wT8zN3bH6cJ1",
            "k3j9x2m8q7w1z5v4b6n0p2r8t4y6u1",
            "a7f3c9e1b5d2f8a4c6e0b9d3f7a1c5e2b8d4f6",
            "d8Fh2_kQ9-xLm3Vp7RtZ1wNc5YbJ0sGe",
        ] {
            assert_eq!(tokens(&format!("value {token} here")), [token], "{token}");
        }
    }

    #[test]
    fn identifiers_hashes_and_public_data_pass() {
        for text in [
            "getUserAccountSettingsForCurrentSession",
            "WpColorManagementOutputV1 ZwlrOutputConfigurationHeadV1",
            "PFN_vkGetPhysicalDeviceSurfacePresentModesKHR",
            "x86_64-unknown-linux-gnu rust-analyzer-aarch64-pc-windows-msvc",
            "CROWNOS_SECRETS_DEBUG_ADMIN_EXECUTABLES",
            "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
            "image sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
            "md5 d41d8cd98f00b204e9800998ecf8427e",
            "id 550e8400-e29b-41d4-a716-446655440000 and 6F9619FF-8B86-D011-B42D-00CF4FC964FF",
            "\"integrity\": \"sha512-9MBPO5Z3X1nYGFqTJyohl6Gmf/5ejGLJ1r+Kn9ad7hDg+Woi2MXzXjMULccIwMnLciyZH4nCIMpWQAs049KEeMvOcNADVxo0UBIQPfSmxB3CWKedngg7sWZdLvLczpe0tLg==\"",
            "<img src=\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==\">",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@host",
            "<secret:k9x2m8q7w1z5v4b6n0p2r8t4y6u1>",
        ] {
            assert!(tokens(text).is_empty(), "{text}: {:?}", tokens(text));
        }
    }

    #[test]
    fn a_hex_run_that_is_not_a_digest_length_is_a_token() {
        let key = "8a2a2ede48cd0e7fa4280e13";
        assert_eq!(tokens(key), [key]);
    }

    #[test]
    fn the_class_change_rate_ignores_word_starts_and_separators() {
        assert!(class_change_rate(b"ColorManagement") < 0.1);
        assert!(class_change_rate(b"a1b2c3") > 0.99);
        assert!(class_change_rate(b"ab-cd").abs() < 1e-9);
    }
}

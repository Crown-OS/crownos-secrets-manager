//! Finds the stored values in screen text for `match_secrets`, inside the daemon. Only the
//! ranges and the secret names leave it.
//!
//! The service makes one matcher at each unlock and after each change to the values, and drops
//! it at lock. The Aho-Corasick automaton holds the values in its own memory; the zeroing
//! allocator of the daemon (`main.rs`) zeroes that memory when the matcher is dropped.

use std::collections::{HashMap, HashSet};

use aho_corasick::{AhoCorasick, MatchKind};
use secrecy::ExposeSecret as _;
use secrets_core::{SecretKind, SecretName};
use secrets_protocol::VaultMatch;
use secrets_protocol::matching::{MAX_MATCHES, MIN_MATCHED_VALUE_BYTES};
use secrets_vault::OpenVault;

use crate::ServiceError;

pub(crate) struct ValueMatcher {
    automaton: AhoCorasick,
    /// The secret of each pattern, by pattern index.
    names: Vec<SecretName>,
}

impl std::fmt::Debug for ValueMatcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ValueMatcher")
            .field("values", &self.names.len())
            .finish_non_exhaustive()
    }
}

impl ValueMatcher {
    /// A matcher over every value of `vault` except user names and values shorter than
    /// [`MIN_MATCHED_VALUE_BYTES`]. A user name is not a secret, and it shows in many ordinary
    /// places on screen, such as the account menu of a web page.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Matcher`] when the automaton cannot be made.
    pub(crate) fn new(vault: &OpenVault) -> Result<Self, ServiceError> {
        let (names, values): (Vec<SecretName>, Vec<&[u8]>) = vault
            .rules()
            .secrets
            .iter()
            .filter(|(_, entry)| entry.kind != SecretKind::Username)
            .filter_map(|(name, _)| Some((name.clone(), vault.value(name)?.expose_secret())))
            .filter(|(_, value)| value.len() >= MIN_MATCHED_VALUE_BYTES)
            .unzip();
        let automaton = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(&values)
            .map_err(|error| ServiceError::Matcher(error.to_string()))?;
        Ok(Self { automaton, names })
    }

    /// Every occurrence of every stored value in `texts`, also where two values overlap, so
    /// that the redaction covers the union of their ranges. Occurrences of one value that
    /// overlap each other, such as in a run of one character, are one range. Two secrets with
    /// the same value give one range, with the name of the first.
    ///
    /// # Errors
    ///
    /// [`ServiceError::TooManyMatches`] above [`MAX_MATCHES`], so that the reply fits one frame.
    pub(crate) fn find(&self, texts: &[String]) -> Result<Vec<VaultMatch>, ServiceError> {
        let mut found: Vec<VaultMatch> = Vec::new();
        for (text_index, text) in texts.iter().enumerate() {
            let mut last_range_of_value: HashMap<usize, usize> = HashMap::new();
            let mut reported_ranges: HashSet<(usize, usize)> = HashSet::new();
            for hit in self.automaton.find_overlapping_iter(text.as_bytes()) {
                let value = hit.pattern().as_usize();
                let Some(name) = self.names.get(value) else {
                    continue;
                };
                let overlapping = last_range_of_value
                    .get(&value)
                    .and_then(|index| found.get_mut(*index))
                    .filter(|range| hit.start() < range.end);
                if let Some(range) = overlapping {
                    range.end = hit.end();
                    continue;
                }
                if !reported_ranges.insert((hit.start(), hit.end())) {
                    continue;
                }
                if found.len() == MAX_MATCHES {
                    return Err(ServiceError::TooManyMatches);
                }
                last_range_of_value.insert(value, found.len());
                found.push(VaultMatch {
                    text_index,
                    start: hit.start(),
                    end: hit.end(),
                    name: name.clone(),
                });
            }
        }
        Ok(found)
    }
}

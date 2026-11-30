//! Finds the stored values in screen text for `match_secrets`, inside the daemon. Only the
//! ranges and the secret names leave it.
//!
//! The service makes one matcher at each unlock and after each change to the values, and drops
//! it at lock. The Aho-Corasick automaton holds the values in its own memory; the zeroing
//! allocator of the daemon (`main.rs`) zeroes that memory when the matcher is dropped.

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
            .match_kind(MatchKind::LeftmostLongest)
            .build(&values)
            .map_err(|error| ServiceError::Matcher(error.to_string()))?;
        Ok(Self { automaton, names })
    }

    /// Every stored value in `texts`, without overlaps; the longest value wins at a place.
    ///
    /// # Errors
    ///
    /// [`ServiceError::TooManyMatches`] above [`MAX_MATCHES`], so that the reply fits one frame.
    pub(crate) fn find(&self, texts: &[String]) -> Result<Vec<VaultMatch>, ServiceError> {
        let mut found = Vec::new();
        for (text_index, text) in texts.iter().enumerate() {
            for hit in self.automaton.find_iter(text.as_bytes()) {
                let Some(name) = self.names.get(hit.pattern().as_usize()) else {
                    continue;
                };
                if found.len() == MAX_MATCHES {
                    return Err(ServiceError::TooManyMatches);
                }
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

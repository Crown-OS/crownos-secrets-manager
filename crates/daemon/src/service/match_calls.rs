//! `match_secrets`: where the stored values are in screen text, so that the caller can redact
//! them. The reply has ranges and secret names, never a value.

use std::time::Instant;

use secrets_protocol::VaultMatch;
use secrets_protocol::matching::{MAX_MATCH_BYTES, MAX_MATCH_TEXTS};

use super::{SecretsService, ServiceError};
use crate::util::rate::RateDecision;
use crate::value_matcher::ValueMatcher;
use crate::{Caller, audit};

/// The context engine, computer use and Suja each call once for each snapshot, screenshot or
/// context pack, and computer use calls for all its agents. This leaves room for that and stops
/// a loop.
pub(super) const MATCH_CALLS_PER_MINUTE: u32 = 1200;

impl SecretsService {
    /// The stored values in `texts`. A successful call writes no audit line, because the
    /// callers call for each screen; a refusal writes one. A call while the vault is locked
    /// writes none either: the callers call for each screen while it is locked, and the lock
    /// itself is in the audit trail.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotRedactionCaller`] for a program that is not a redaction caller,
    /// [`ServiceError::RateLimited`], [`ServiceError::TooLarge`] above the call limits,
    /// [`ServiceError::Locked`] while the vault is locked, and
    /// [`ServiceError::TooManyMatches`].
    pub fn match_secrets(
        &mut self,
        caller: &Caller,
        texts: &[String],
        now: Instant,
    ) -> Result<Vec<VaultMatch>, ServiceError> {
        if let RateDecision::Refused { first } =
            self.match_limiter
                .decide(&caller.to_string(), MATCH_CALLS_PER_MINUTE, now)
        {
            if first {
                audit::match_refused(caller, "rate-limited; further refusals are not logged");
            }
            return Err(ServiceError::RateLimited);
        }
        if !self.redaction_callers.allows(caller) {
            audit::match_refused(caller, "not-a-redaction-caller");
            return Err(ServiceError::NotRedactionCaller);
        }
        self.find_stored_values(texts, now).inspect_err(|error| {
            if let Some(outcome) = refusal_outcome(error) {
                audit::match_refused(caller, outcome);
            }
        })
    }

    fn find_stored_values(
        &mut self,
        texts: &[String],
        now: Instant,
    ) -> Result<Vec<VaultMatch>, ServiceError> {
        let bytes: usize = texts.iter().map(String::len).sum();
        if texts.len() > MAX_MATCH_TEXTS || bytes > MAX_MATCH_BYTES {
            return Err(ServiceError::TooLarge);
        }
        self.lock_if_expired(now);
        let contents = self.vault.contents(now)?;
        let matcher = match &mut self.value_matcher {
            Some(matcher) => matcher,
            empty => empty.insert(ValueMatcher::new(contents)?),
        };
        matcher.find(texts)
    }

    /// Makes the matcher again from the unlocked values, after an unlock or a change. While
    /// the vault is locked, there is no matcher.
    pub(crate) fn rebuild_value_matcher(&mut self, now: Instant) {
        self.value_matcher = None;
        let Ok(contents) = self.vault.contents(now) else {
            return;
        };
        match ValueMatcher::new(contents) {
            Ok(matcher) => self.value_matcher = Some(matcher),
            Err(error) => tracing::warn!(%error, "no value matcher; match_secrets makes one later"),
        }
    }
}

/// The audit outcome of a refused match, or `None` for a call while the vault is locked.
const fn refusal_outcome(error: &ServiceError) -> Option<&'static str> {
    match error {
        ServiceError::Locked => None,
        ServiceError::TooLarge => Some("too-large"),
        ServiceError::TooManyMatches => Some("too-many-matches"),
        ServiceError::Matcher(_) => Some("matcher-failed"),
        ServiceError::Vault(_) => Some("vault-failed"),
        _ => Some("failed"),
    }
}

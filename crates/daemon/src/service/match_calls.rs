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
    /// callers call for each screen; a refusal writes one.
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

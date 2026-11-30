//! The detectors and the vault match together, for callers that send text or pictures on.

use std::borrow::Cow;

use secrets_core::SecretName;

use crate::text::detected;
use crate::util::spans::{Span, merged};
use crate::{RedactError, SecretsMatcher, VaultMatch, redact_text_with_names};

/// A secret in one of the texts of a [`Redactor`] call: a byte range, with the secret name
/// when the vault knows the value. Overlapping detector and vault spans are one finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub text_index: usize,
    pub start: usize,
    pub end: usize,
    pub name: Option<SecretName>,
}

/// Runs the detectors and the vault match of the secrets daemon on each call. When the vault
/// match fails, the call fails, so a caller never sends text that only the detectors cleaned.
#[derive(Debug)]
pub struct Redactor {
    matcher: SecretsMatcher,
}

impl Redactor {
    /// Connects to the secrets daemon of this session.
    ///
    /// # Errors
    ///
    /// [`RedactError::Unavailable`] when the daemon does not run.
    pub fn connect() -> Result<Self, RedactError> {
        SecretsMatcher::connect().map(Self::new)
    }

    pub const fn new(matcher: SecretsMatcher) -> Self {
        Self { matcher }
    }

    /// Each text with its secret values replaced: `<secret:NAME>` where the vault knows the
    /// value, else `<secret>`. A text without a secret comes back borrowed.
    ///
    /// # Errors
    ///
    /// [`RedactError::Locked`] or [`RedactError::Unavailable`] from the vault match. Then send
    /// none of the texts.
    pub fn redact_texts<'text>(
        &mut self,
        texts: &[&'text str],
    ) -> Result<Vec<Cow<'text, str>>, RedactError> {
        let by_text = self.vault_matches_by_text(texts)?;
        Ok(texts
            .iter()
            .zip(by_text)
            .map(|(text, vault_matches)| redact_text_with_names(text, &vault_matches))
            .collect())
    }

    /// As [`Self::redact_texts`], for one text.
    ///
    /// # Errors
    ///
    /// As [`Self::redact_texts`].
    pub fn redact_text<'text>(&mut self, text: &'text str) -> Result<Cow<'text, str>, RedactError> {
        let mut redacted = self.redact_texts(&[text])?;
        Ok(redacted.pop().unwrap_or(Cow::Borrowed("")))
    }

    /// Where the secrets are in `texts`, in order of text and place. A caller that has the
    /// on-screen box of each text fills those boxes with [`crate::redact_image`].
    ///
    /// # Errors
    ///
    /// [`RedactError::Locked`] or [`RedactError::Unavailable`] from the vault match. Then send
    /// no text and no picture.
    pub fn find(&mut self, texts: &[&str]) -> Result<Vec<Finding>, RedactError> {
        let by_text = self.vault_matches_by_text(texts)?;
        Ok(texts
            .iter()
            .zip(&by_text)
            .enumerate()
            .flat_map(|(text_index, (text, vault_matches))| {
                let known = vault_matches.iter().map(|found| Span {
                    start: found.start,
                    end: found.end,
                    name: Some(&found.name),
                });
                merged(text, known.chain(detected(text)))
                    .into_iter()
                    .map(move |span| Finding {
                        text_index,
                        start: span.start,
                        end: span.end,
                        name: span.name.cloned(),
                    })
            })
            .collect())
    }

    fn vault_matches_by_text(
        &mut self,
        texts: &[&str],
    ) -> Result<Vec<Vec<VaultMatch>>, RedactError> {
        let mut by_text: Vec<Vec<VaultMatch>> = vec![Vec::new(); texts.len()];
        for found in self.matcher.match_spans(texts)? {
            if let Some(matches) = by_text.get_mut(found.text_index) {
                matches.push(found);
            }
        }
        Ok(by_text)
    }
}

//! Redact the span, keep the line: each secret value becomes a placeholder, and the name before
//! `=` and every other part of the text stay.

use std::borrow::Cow;

use secrets_core::SecretName;

use crate::VaultMatch;
use crate::detect::find_secrets;
use crate::util::spans::{Span, merged, replaced};

/// What a value that the vault does not know becomes. A value that the vault knows becomes
/// `<secret:NAME>`.
pub const SECRET_PLACEHOLDER: &str = "<secret>";

fn placeholder(name: Option<&SecretName>) -> Cow<'static, str> {
    name.map_or(Cow::Borrowed(SECRET_PLACEHOLDER), |name| {
        Cow::Owned(format!("<secret:{name}>"))
    })
}

/// The spans of the detectors in `text`, without names.
pub(crate) fn detected<'name>(
    text: &str,
) -> impl Iterator<Item = Span<&'name SecretName>> + use<'name> {
    find_secrets(text).into_iter().map(|hit| Span {
        start: hit.start,
        end: hit.end,
        name: None,
    })
}

/// `text` with each secret value that a detector finds replaced by `<secret>`.
/// `OPENAI_API_KEY=sk-proj-…` becomes `OPENAI_API_KEY=<secret>`. Text without a secret comes
/// back borrowed.
pub fn redact_text(text: &str) -> Cow<'_, str> {
    replaced(text, &merged(text, detected(text)), placeholder)
}

/// As [`redact_text`], and each range in `vault_matches` becomes `<secret:NAME>`. A detector
/// span that overlaps a vault match gets the name too. Give the matches of this text only:
/// the function does not read [`VaultMatch::text_index`].
pub fn redact_text_with_names<'text>(
    text: &'text str,
    vault_matches: &[VaultMatch],
) -> Cow<'text, str> {
    let known = vault_matches.iter().map(|found| Span {
        start: found.start,
        end: found.end,
        name: Some(&found.name),
    });
    replaced(
        text,
        &merged(text, known.chain(detected(text))),
        placeholder,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use secrets_protocol::VaultMatch;

    use super::*;

    fn vault_match(start: usize, end: usize, name: &str) -> VaultMatch {
        VaultMatch {
            text_index: 0,
            start,
            end,
            name: name.parse().unwrap(),
        }
    }

    #[test]
    fn the_span_goes_and_the_line_stays() {
        assert_eq!(
            redact_text("export OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOp_QrStUvWx # prod"),
            "export OPENAI_API_KEY=<secret> # prod"
        );
        assert_eq!(
            redact_text("psql postgres://app:hunter2@db:5432/app -c 'select 1'"),
            "psql postgres://app:<secret>@db:5432/app -c 'select 1'"
        );
    }

    #[test]
    fn text_without_secrets_comes_back_borrowed() {
        assert!(matches!(
            redact_text("KEYBOARD_LAYOUT=us"),
            Cow::Borrowed("KEYBOARD_LAYOUT=us")
        ));
    }

    #[test]
    fn redaction_is_stable() {
        let once = redact_text("TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij");
        assert_eq!(redact_text(&once), once);
    }

    #[test]
    fn vault_matches_give_the_name() {
        let text = "pin zq-71-plover-anvil and OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUv";
        let code_start = text.find("zq-71").unwrap();
        let value_start = text.find("sk-proj").unwrap();
        let matches = [
            vault_match(
                code_start,
                code_start + "zq-71-plover-anvil".len(),
                "door_code",
            ),
            vault_match(value_start, text.len(), "openai_api_key"),
        ];
        assert_eq!(
            redact_text_with_names(text, &matches),
            "pin <secret:door_code> and OPENAI_API_KEY=<secret:openai_api_key>"
        );
    }

    #[test]
    fn a_vault_match_out_of_range_still_redacts_safely() {
        let text = "naïve value";
        let redacted = redact_text_with_names(text, &[vault_match(3, 999, "odd")]);
        assert_eq!(redacted, "na<secret:odd>");
    }
}

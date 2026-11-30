//! Things that must never reach an agent or a model, even when they are on screen.

mod documents;
mod entropy;
mod names;
mod rules;

use std::cmp::Reverse;

pub use documents::is_secret_document;
pub use names::secret_names;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    AwsAccessKey,
    PrivateKey,
    Jwt,
    /// A provider key by its prefix, or a value after a secret name such as `API_KEY=`.
    ApiToken,
    /// The password in a URL, such as `postgres://user:password@host`.
    UrlPassword,
    /// A webhook URL that holds its own secret, such as a Slack webhook.
    WebhookUrl,
    /// A long random token that no other rule names.
    HighEntropyToken,
    PaymentCard,
    Iban,
}

/// Where a secret value is in the text. For a rule that matches a name and a value, such as
/// `OPENAI_API_KEY=sk-…`, the span covers the value only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub kind: SecretKind,
    pub start: usize,
    pub end: usize,
}

/// Every secret in `text`, in order of appearance. Matches that overlap become one match. It
/// has the kind of the match that starts first; when two start together, of the longer one;
/// when they are also equally long, of the rule that comes first.
pub fn find_secrets(text: &str) -> Vec<SecretMatch> {
    let mut found: Vec<SecretMatch> = rules::matches(text).chain(entropy::matches(text)).collect();
    found.sort_by_key(|hit| (hit.start, Reverse(hit.end)));
    let mut joined: Vec<SecretMatch> = Vec::with_capacity(found.len());
    for hit in found {
        match joined.last_mut() {
            Some(last) if hit.start < last.end => last.end = last.end.max(hit.end),
            _ => joined.push(hit),
        }
    }
    joined
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<SecretKind> {
        find_secrets(text).into_iter().map(|hit| hit.kind).collect()
    }

    #[test]
    fn keys_tokens_and_cards_are_found() {
        assert_eq!(
            kinds("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"),
            vec![SecretKind::AwsAccessKey]
        );
        assert_eq!(
            kinds("-----BEGIN RSA PRIVATE KEY-----"),
            vec![SecretKind::PrivateKey]
        );
        assert_eq!(
            kinds(
                "Authorization: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
            ),
            vec![SecretKind::Jwt]
        );
        assert_eq!(
            kinds("api_key = 'a1b2c3d4e5f6g7h8i9j0k1l2'"),
            vec![SecretKind::ApiToken]
        );
        assert_eq!(
            kinds("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"),
            vec![SecretKind::ApiToken]
        );
        assert_eq!(
            kinds("card 4111 1111 1111 1111 exp 12/29"),
            vec![SecretKind::PaymentCard]
        );
        assert_eq!(
            kinds("IBAN GB82 WEST 1234 5698 7654 32"),
            vec![SecretKind::Iban]
        );
    }

    #[test]
    fn ordinary_numbers_and_words_pass() {
        assert!(find_secrets("order 4111111111111112 shipped").is_empty());
        assert!(find_secrets("the token of appreciation was small").is_empty());
        assert!(find_secrets("commit 3f9a8c1 fixes #1234, see line 42").is_empty());
        assert!(find_secrets("phone +1 555 0100 2000").is_empty());
    }

    #[test]
    fn matches_come_back_in_text_order() {
        let text = "AKIAIOSFODNN7EXAMPLE then 4111111111111111";
        let found = find_secrets(text);
        assert_eq!(found.len(), 2);
        assert!(found[0].start < found[1].start);
        assert_eq!(&text[found[1].start..found[1].end], "4111111111111111");
    }

    #[test]
    fn provider_keys_in_env_lines_are_found() {
        for line in [
            "NVIDIA_NIM_API_KEY=nvapi-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOp_QrStUvWx-Yz0123456789",
            "ANTHROPIC_API_KEY=sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz",
            "export DB_PASSWORD='correct-horse-battery'",
            "HF_TOKEN=hf_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            r#"{"apiKey": "AbCdEfGhIjKlMnOpQrSt"}"#,
            "Authorization: Bearer AbCdEfGhIjKlMnOpQrStUvWx",
        ] {
            assert!(!find_secrets(line).is_empty(), "{line}");
        }
    }

    #[test]
    fn the_span_of_a_named_value_covers_the_value_only() {
        let line = "NVIDIA_NIM_API_KEY=abcdefgh12345678";
        let found = find_secrets(line);
        assert_eq!(found.len(), 1);
        assert_eq!(&line[found[0].start..found[0].end], "abcdefgh12345678");
    }

    #[test]
    fn names_that_only_contain_a_secret_word_pass() {
        assert!(find_secrets("KEYBOARD_LAYOUT=us-international").is_empty());
        assert!(find_secrets("PASSPORT_COUNTRY=netherlands").is_empty());
        assert!(find_secrets("OPENAI_API_KEY=").is_empty());
        assert!(find_secrets("OPENAI_API_KEY=<secret>").is_empty());
    }

    #[test]
    fn overlapping_matches_become_one() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let line = format!("TOKEN={jwt}");
        let found = find_secrets(&line);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(&line[found[0].start..found[0].end], jwt);
    }
}

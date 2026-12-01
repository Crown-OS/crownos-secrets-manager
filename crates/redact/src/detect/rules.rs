//! The rules that find a secret by its form, or by the secret name in front of it.

use std::sync::LazyLock;

use regex::Regex;

use super::{SecretKind, SecretMatch};
use crate::util::luhn;

/// A name that ends with a secret word as a whole segment: `OPENAI_API_KEY`, `db.password`,
/// `apiKey` and `clientSecret` are secret names. `KEYBOARD_LAYOUT`, `PASSPORT` and
/// `PASSWORD_MIN_LENGTH` are not. `key` and `pass` need a segment in front, because a line
/// such as `Key: Description` is ordinary text.
const ASSIGNMENT_NAME: &str = r"(?:(?:[A-Za-z0-9]+[_.\-])+(?:key|pass)|(?:[A-Za-z0-9]+[_.\-])*(?:api[_\-]?key|token|secret|password|passwd|pwd|credentials?)|(?-i:[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*?(?:Key|Token|Secret|Password|Passwd|Pass|Pwd|Credentials?)))";

/// The names that are secret names also inside code. `key` and `pass` alone are not, because
/// `cache_key = "user"` and `pass = "first"` are ordinary code.
const CODE_NAME: &str = r"(?:(?:[A-Za-z0-9]+[_.\-])*(?:(?:api|access|private|secret|signing|encryption|master|auth)[_\-]?key|token|secret|password|passwd|pwd|credentials?)|(?-i:[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*?(?:ApiKey|AccessKey|PrivateKey|SecretKey|SigningKey|EncryptionKey|MasterKey|AuthKey|Token|Secret|Password|Passwd|Pwd|Credentials?)))";

/// A value holds no white space, quotes, brackets, `#`, `;` or `,`. So the `<secret>`
/// placeholder, `${VARIABLE}` and a call such as `read_key(path)` are not values.
const VALUE: &str = r#"[^\s'"`#<>(){}\[\];,]"#;

/// What may follow a value. Without it, `build_key(user)` would give the value `build_key`.
const VALUE_END: &str = r#"(?:['"`,;#}\]]|\s|$)"#;

type Verify = fn(&str) -> bool;

const fn always(_: &str) -> bool {
    true
}

fn luhn_digits(text: &str) -> bool {
    let digits: String = text.chars().filter(char::is_ascii_digit).collect();
    (13..=19).contains(&digits.len()) && luhn::is_valid(&digits)
}

fn iban(text: &str) -> bool {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    luhn::iban_is_valid(&compact)
}

/// An unquoted value after a secret name is a secret unless it is a reference to one: a
/// variable (`$TOKEN`, `%TOKEN%`), a path, a member (`config.api_key`), or an identifier in
/// camel case or Pascal case (`hashedPassword`, `SecretString`).
fn is_literal_value(value: &str) -> bool {
    static REFERENCE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"^(?:[$%].*|~?\.{0,2}/.*|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+|[A-Za-z][a-z0-9]+(?:[A-Z][a-z0-9]+)+)$",
        )
        .ok()
    });
    REFERENCE
        .as_ref()
        .is_none_or(|reference| !reference.is_match(value))
}

/// The rules in order of priority, as kind, pattern and check. A pattern with a `value` group
/// matches the value only; else the whole match is the secret.
fn rule_sources() -> Vec<(SecretKind, String, Verify)> {
    let rule = |kind, pattern: &str, verify: Verify| (kind, pattern.to_owned(), verify);
    let token = |pattern: &str| rule(SecretKind::ApiToken, pattern, always);
    vec![
        rule(
            SecretKind::AwsAccessKey,
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            always,
        ),
        rule(
            SecretKind::PrivateKey,
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?P<value>(?:\s+[A-Za-z0-9+/=]+)*)",
            always,
        ),
        rule(
            SecretKind::Jwt,
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            always,
        ),
        rule(
            SecretKind::ApiToken,
            &format!(
                r#"(?im)^[ \t]*(?:export[ \t]+|set[ \t]+|-[ \t]+)?['"]?{ASSIGNMENT_NAME}['"]?[ \t]*[:=][ \t]*['"]?(?P<value>{VALUE}{{8,}}){VALUE_END}"#
            ),
            is_literal_value,
        ),
        token(&format!(
            r#"(?i)(?:^|[^A-Za-z0-9_\-])['"]?{CODE_NAME}['"]?[ \t]*(?:=>|:=|[:=])[ \t]*['"`](?P<value>[^'"`\s<>]{{8,}})['"`]"#
        )),
        rule(
            SecretKind::ApiToken,
            r#"(?i)(?:^|\s)--?(?:api[_\-]?key|(?:auth|access)[_\-]?token|token|client[_\-]?secret|secret|password|passwd|pass|pwd)(?:=|[ \t]+)['"]?(?P<value>[^\s'"`<>;|&]{8,})"#,
            is_literal_value,
        ),
        token(r"(?i)\bbearer[ \t]+(?P<value>[A-Za-z0-9_\-.~+/=]{16,})"),
        token(
            r#"(?i)\bauthorization['"]?[ \t]*[:=][ \t]*['"]?basic[ \t]+(?P<value>[A-Za-z0-9+/=]{8,})"#,
        ),
        rule(
            SecretKind::UrlPassword,
            r#"(?i)\b[a-z][a-z0-9+.\-]*://[^\s:/?#@'"<>]*:(?P<value>[^\s/?#'"<>]+)@"#,
            always,
        ),
        rule(
            SecretKind::WebhookUrl,
            r"https://hooks\.slack\.com/(?:services|workflows|triggers)/(?P<value>[A-Za-z0-9_/\-]{20,})",
            always,
        ),
        rule(
            SecretKind::WebhookUrl,
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/(?P<value>[0-9]+/[A-Za-z0-9_\-]{20,})",
            always,
        ),
        token(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
        token(r"\bgithub_pat_[A-Za-z0-9_]{50,}"),
        token(r"\bsk-[A-Za-z0-9_\-]{20,}"),
        token(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
        token(r"\bnvapi-[A-Za-z0-9_\-]{20,}"),
        token(r"\bhf_[A-Za-z0-9]{30,}"),
        token(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),
        token(r"\bAIza[0-9A-Za-z_\-]{35}"),
        token(r"\bglpat-[A-Za-z0-9_\-]{20,}"),
        token(r"\bnpm_[A-Za-z0-9]{36}\b"),
        token(r"\bpypi-[A-Za-z0-9_\-]{50,}"),
        rule(
            SecretKind::PaymentCard,
            r"\b(?:\d[ -]?){13,19}\b",
            luhn_digits,
        ),
        rule(
            SecretKind::Iban,
            r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b",
            iban,
        ),
    ]
}

struct Rule {
    kind: SecretKind,
    pattern: Regex,
    verify: Verify,
}

/// A pattern that does not compile is left out. The test `every_rule_compiles` finds it.
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    rule_sources()
        .into_iter()
        .filter_map(|(kind, source, verify)| {
            Some(Rule {
                kind,
                pattern: Regex::new(&source).ok()?,
                verify,
            })
        })
        .collect()
});

/// The matches of every rule, rule by rule.
pub(super) fn matches(text: &str) -> impl Iterator<Item = SecretMatch> + '_ {
    RULES.iter().flat_map(move |rule| {
        rule.pattern
            .captures_iter(text)
            .filter_map(move |captures| {
                let hit = captures
                    .name("value")
                    .filter(|value| !value.is_empty())
                    .or_else(|| captures.get(0))?;
                (rule.verify)(hit.as_str()).then_some(SecretMatch {
                    kind: rule.kind,
                    start: hit.start(),
                    end: hit.end(),
                })
            })
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn values(text: &str) -> Vec<&str> {
        let mut found: Vec<SecretMatch> = matches(text).collect();
        found.sort_by_key(|hit| hit.start);
        found.iter().map(|hit| &text[hit.start..hit.end]).collect()
    }

    #[test]
    fn every_rule_compiles() {
        for (_, source, _) in rule_sources() {
            assert!(Regex::new(&source).is_ok(), "{source}");
        }
        assert_eq!(RULES.len(), rule_sources().len());
    }

    #[test]
    fn a_url_keeps_everything_but_its_password() {
        assert_eq!(
            values("DATABASE_URL=postgres://app:hunter2@db:5432/app"),
            ["hunter2"]
        );
        assert_eq!(values("redis://:s3cr3t-pass@cache:6379/0"), ["s3cr3t-pass"]);
        assert!(values("ssh://git@github.com/crown-os/repo.git").is_empty());
        assert!(values("https://example.com/a:b@c").is_empty());
        assert_eq!(values("postgres://u:p@ss:w0rd@db/app"), ["p@ss:w0rd"]);
        assert_eq!(
            values("mysql://app:pa:ss@db/app and mail@example.com"),
            ["pa:ss"]
        );
        assert!(values("https://example.com?x=1#a:b@c").is_empty());
        assert!(values("https://example.com:8443/path").is_empty());
    }

    #[test]
    fn the_body_of_a_private_key_goes_with_its_header() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nQyNTUxOQAAACD+/abc=\n-----END OPENSSH PRIVATE KEY-----";
        let found = values(pem);
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("b3BlbnNzaC1rZXktdjEAAAAA") && found[0].contains("abc="));
        assert!(!found[0].contains("END"));
    }

    #[test]
    fn references_and_code_are_not_values() {
        for line in [
            "API_KEY=$OPENAI_API_KEY",
            "DB_PASSWORD=${DB_PASSWORD}",
            "SSH_KEY=~/.ssh/id_ed25519",
            "api_key = config.api_key",
            "password: hashedPassword,",
            "token = request.headers[\"Authorization\"]",
            "cache_key = build_cache_key(user)",
            "let cache_key = \"user-profile-settings\";",
            "gh auth login --with-token < token.txt",
            "--password-file /run/secrets/db",
            "Key: Description of the key",
            "    api_key: SecretString,",
            "    apiKey: process.env.OPENAI_API_KEY,",
        ] {
            assert!(values(line).is_empty(), "{line}: {:?}", values(line));
        }
    }

    #[test]
    fn quoted_values_in_code_and_flags_in_commands_are_found() {
        assert_eq!(
            values(r#"client = Client(api_key="AbCdEf123456")"#),
            ["AbCdEf123456"]
        );
        assert_eq!(
            values(r#"const config = { clientSecret: 'zz9-plural-z-alpha' };"#),
            ["zz9-plural-z-alpha"]
        );
        assert_eq!(
            values("mysql --user=app --password=hunter2hunter2 app"),
            ["hunter2hunter2"]
        );
        assert_eq!(
            values("Authorization: Basic YWxhZGRpbjpvcGVuc2VzYW1l"),
            ["YWxhZGRpbjpvcGVuc2VzYW1l"]
        );
    }
}

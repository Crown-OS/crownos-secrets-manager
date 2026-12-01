//! The names in text that showed a secret, without any value.

use std::sync::LazyLock;

use regex::Regex;

static ASSIGNMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"^[ \t]*(?:export[ \t]+)?['"]?(?P<name>[A-Za-z_][A-Za-z0-9_.\-]*)['"]?[ \t]*[:=][ \t]*(?P<value>.*?)[ \t]*$"#,
    )
    .ok()
});

const KEY_BLOCK_BEGIN: &str = "-----BEGIN";
const KEY_BLOCK_END: &str = "-----END";

/// What may stay of text that showed a secret: the name of each assignment line, as
/// `NAME=<secret>` when it has a value and `NAME=<empty>` when it has none. Every value goes,
/// not only the ones a detector matched, because a value such as `postgres://user:pass@host`
/// holds a secret no detector names. Lines that are not assignments go too, and so does each
/// line of a PEM or OpenSSH key block, from its `-----BEGIN` line to its `-----END` line.
pub fn secret_names<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let Some(assignment) = ASSIGNMENT.as_ref() else {
        return Vec::new();
    };
    let mut inside_key_block = false;
    let mut names = Vec::new();
    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with(KEY_BLOCK_BEGIN) {
            inside_key_block = true;
        }
        if inside_key_block {
            inside_key_block = !trimmed.starts_with(KEY_BLOCK_END);
            continue;
        }
        if let Some(name) = assignment_name(assignment, line) {
            names.push(name);
        }
    }
    names
}

fn assignment_name(assignment: &Regex, line: &str) -> Option<String> {
    let captures = assignment.captures(line)?;
    let name = captures.name("name")?.as_str();
    let value = captures
        .name("value")
        .map_or("", |value| value.as_str().trim_matches(['\'', '"']));
    if looks_like_key_body_line(name, value) {
        return None;
    }
    Some(if value.is_empty() {
        format!("{name}=<empty>")
    } else {
        format!("{name}=<secret>")
    })
}

/// A base64 line of a key whose `-----BEGIN` line is not in the text: the padding `=` makes
/// it look like an assignment. A real name has a `_`, `.` or `-`, or a value that is not only
/// padding.
fn looks_like_key_body_line(name: &str, value: &str) -> bool {
    !name.contains(['_', '.', '-']) && value.chars().all(|character| character == '=')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_stay() {
        let lines = [
            "# provider keys",
            "NVIDIA_NIM_API_KEY=nvapi-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "export OPENAI_API_KEY=\"sk-proj-AbCdEfGhIjKlMnOp\"",
            "ANTHROPIC_API_KEY=",
            "DATABASE_URL=postgres://user:hunter2@db/app",
            "api_key: AbCdEfGhIjKlMnOpQrSt",
            "some prose next to the file",
        ];
        assert_eq!(
            secret_names(lines),
            vec![
                "NVIDIA_NIM_API_KEY=<secret>",
                "OPENAI_API_KEY=<secret>",
                "ANTHROPIC_API_KEY=<empty>",
                "DATABASE_URL=<secret>",
                "api_key=<secret>",
            ]
        );
    }

    #[test]
    fn what_stays_holds_no_secret() {
        let names = secret_names(["OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWx"]);
        assert!(
            names
                .iter()
                .all(|line| super::super::find_secrets(line).is_empty())
        );
    }

    #[test]
    fn a_key_block_leaves_no_line() {
        let lines = [
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==",
            "c2hhcmVkU2VjcmV0S2V5Qg==",
            "-----END OPENSSH PRIVATE KEY-----",
            "AWS_SECRET_ACCESS_KEY=abc",
        ];
        assert_eq!(secret_names(lines), vec!["AWS_SECRET_ACCESS_KEY=<secret>"]);
    }

    #[test]
    fn a_key_body_line_without_its_begin_line_goes() {
        assert!(secret_names(["c2hhcmVkU2VjcmV0S2V5Qg==", "c2hhcmVkU2VjcmV0S2V5Qw="]).is_empty());
    }
}
